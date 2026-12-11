//! webprobe-h3: an HTTP/3 upstream client (F-27 slice 3b).
//!
//! [`send`] takes a raw HTTP/1.1-shaped request, sends it over QUIC and
//! HTTP/3 to an endpoint the origin advertised in `Alt-Svc`, and returns
//! the response in the HTTP/1.1 shape the HTTP/2 client also gives
//! (`HTTP/1.1 200`, header lines, `Content-Length`, body), so history,
//! the scanner and Repeater read it like any other. QUIC comes from quinn and HTTP/3 from h3; nothing
//! here frames QUIC or QPACK by hand. Every call has a deadline, and the
//! caller falls back to TCP on any error.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};

/// The longest a QUIC handshake may take. Kept short: where UDP is blocked
/// the handshake gets no answer at all, and the caller then falls back to
/// TCP after this long, not after the whole deadline.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// The largest response body read; past it the call fails.
pub const MAX_BODY: usize = 64 * 1024 * 1024;

/// Why an HTTP/3 exchange failed. Every kind but [`H3Error::AfterSend`]
/// failed before the request could leave, so the caller may send it again
/// over TCP.
#[derive(Debug, thiserror::Error)]
pub enum H3Error {
    #[error("bad request: {0}")]
    Request(String),
    #[error("cannot resolve {0}")]
    Resolve(String),
    #[error("QUIC: {0}")]
    Quic(String),
    #[error("HTTP/3: {0}")]
    H3(String),
    #[error("timed out")]
    Timeout,
    #[error("response body over {MAX_BODY} bytes")]
    TooLarge,
    /// The exchange failed after the request started to go out, so the
    /// origin may have received it and acted on it. Sending it again would
    /// repeat a write: the caller reports this as the request's result.
    #[error("HTTP/3 request sent, no complete answer: {0}")]
    AfterSend(String),
}

impl H3Error {
    /// True when the origin may have received the request.
    pub fn may_have_reached_origin(&self) -> bool {
        matches!(self, H3Error::AfterSend(_))
    }
}

/// Headers that do not exist in HTTP/3 (RFC 9114 §4.2) or are carried as
/// pseudo-headers; they are dropped from the request.
const DROPPED: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "host",
];

/// A parsed raw request.
struct Parsed {
    method: http::Method,
    path: String,
    host: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_request(raw: &[u8]) -> Result<Parsed, H3Error> {
    let bad = |s: &str| H3Error::Request(s.to_string());
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| bad("no end of head"))?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| bad("head is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("");
    let path = first.next().unwrap_or("");
    if method.is_empty() || path.is_empty() {
        return Err(bad("no request line"));
    }
    let method = http::Method::from_bytes(method.as_bytes()).map_err(|_| bad("method"))?;
    let mut host = None;
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "transfer-encoding" && !value.eq_ignore_ascii_case("identity") {
            return Err(bad("chunked request bodies are sent over TCP"));
        }
        if name == "host" {
            host = Some(value.clone());
        }
        if !DROPPED.contains(&name.as_str()) {
            headers.push((name, value));
        }
    }
    Ok(Parsed {
        method,
        path: path.to_string(),
        host,
        headers,
        body: raw[end + 4..].to_vec(),
    })
}

/// The response in the HTTP/1.1 shape the rest of the app reads, as the
/// HTTP/2 client gives it: `HTTP/1.1 <status>`, the header lines without
/// framing or connection headers, then `Content-Length` and the body. The
/// caller records the protocol (`HTTP/3`) beside it.
pub fn render_response(head: &http::Response<()>, body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {}\r\n", head.status().as_u16()).into_bytes();
    for (name, value) in head.headers() {
        let lower = name.as_str();
        if lower == "content-length" || DROPPED.contains(&lower) {
            continue;
        }
        out.extend_from_slice(lower.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

/// An HTTP/3 response and when it came, measured from the moment the
/// request's headers were handed to QUIC: to the response head (the first
/// byte a sender can see; QUIC hides earlier ones) and to the end of its
/// body.
#[derive(Debug)]
pub struct Timed {
    pub raw: Vec<u8>,
    pub to_first_byte: Duration,
    pub to_end: Duration,
}

/// [`send_timed`] without the timings.
pub fn send(
    host: &str,
    port: u16,
    server_name: &str,
    raw: &[u8],
    tls: &rustls::ClientConfig,
    deadline: Duration,
) -> Result<Vec<u8>, H3Error> {
    send_timed(host, port, server_name, raw, tls, deadline).map(|t| t.raw)
}

/// Sends `raw` over HTTP/3 to `host:port` (the `Alt-Svc` endpoint),
/// presenting `server_name` (the origin's host) in TLS and `:authority`.
/// `tls` is the upstream client configuration; its ALPN is replaced by
/// `h3` and TLS 1.3 is required, as QUIC demands. Blocks the calling
/// thread for at most `deadline`.
pub fn send_timed(
    host: &str,
    port: u16,
    server_name: &str,
    raw: &[u8],
    tls: &rustls::ClientConfig,
    deadline: Duration,
) -> Result<Timed, H3Error> {
    let req = parse_request(raw)?;
    let addr: SocketAddr = (host, port)
        .to_socket_addrs()
        .map_err(|_| H3Error::Resolve(host.to_string()))?
        .next()
        .ok_or_else(|| H3Error::Resolve(host.to_string()))?;
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|e| H3Error::Quic(e.to_string()))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| H3Error::Quic(e.to_string()))?;
    let server_name = server_name.to_string();
    // Set just before the request's first frame is handed to QUIC: from
    // then on any failure, a timeout included, may come after the origin
    // has the request.
    let sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = sent.clone();
    let result = rt.block_on(async move {
        tokio::time::timeout(deadline, exchange(addr, &server_name, quic, req, &flag))
            .await
            .map_err(|_| H3Error::Timeout)?
    });
    match result {
        Err(e) if sent.load(std::sync::atomic::Ordering::SeqCst) => {
            Err(H3Error::AfterSend(e.to_string()))
        }
        other => other,
    }
}

async fn exchange(
    addr: SocketAddr,
    server_name: &str,
    quic: quinn::crypto::rustls::QuicClientConfig,
    req: Parsed,
    sent: &std::sync::atomic::AtomicBool,
) -> Result<Timed, H3Error> {
    let q = |e: &dyn std::fmt::Display| H3Error::Quic(e.to_string());
    let h = |e: &dyn std::fmt::Display| H3Error::H3(e.to_string());
    let bind: SocketAddr = if addr.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let mut endpoint = quinn::Endpoint::client(bind).map_err(|e| q(&e))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let connecting = endpoint.connect(addr, server_name).map_err(|e| q(&e))?;
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| H3Error::Timeout)?
        .map_err(|e| q(&e))?;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| h(&e))?;
    let drive = tokio::spawn(async move { driver.wait_idle().await });
    let authority = req.host.clone().unwrap_or_else(|| server_name.to_string());
    let uri = format!("https://{authority}{}", req.path);
    let mut builder = http::Request::builder().method(req.method).uri(uri);
    for (name, value) in &req.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder
        .body(())
        .map_err(|e| H3Error::Request(e.to_string()))?;
    sent.store(true, std::sync::atomic::Ordering::SeqCst);
    let sent_at = std::time::Instant::now();
    let mut stream = sender.send_request(request).await.map_err(|e| h(&e))?;
    if !req.body.is_empty() {
        stream
            .send_data(Bytes::from(req.body))
            .await
            .map_err(|e| h(&e))?;
    }
    stream.finish().await.map_err(|e| h(&e))?;
    let head = stream.recv_response().await.map_err(|e| h(&e))?;
    let to_first_byte = sent_at.elapsed();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.map_err(|e| h(&e))? {
        if body.len() + chunk.remaining() > MAX_BODY {
            return Err(H3Error::TooLarge);
        }
        while chunk.has_remaining() {
            let part = chunk.chunk();
            body.extend_from_slice(part);
            let n = part.len();
            chunk.advance(n);
        }
    }
    let to_end = sent_at.elapsed();
    drop(stream);
    drop(sender);
    drive.abort();
    endpoint.close(0u32.into(), b"done");
    Ok(Timed {
        raw: render_response(&head, &body),
        to_first_byte,
        to_end,
    })
}

#[cfg(any(test, feature = "test-origin"))]
pub mod test_origin;

#[cfg(test)]
mod tests;
