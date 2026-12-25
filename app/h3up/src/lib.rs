//! webprobe-h3: an HTTP/3 upstream client (F-27 slice 3b).
//!
//! [`send`] takes a raw HTTP/1.1-shaped request, sends it over QUIC and
//! HTTP/3 to an endpoint the origin advertised in `Alt-Svc`, and returns
//! the response in the HTTP/1.1 shape the HTTP/2 client also gives
//! (`HTTP/3 200 OK`, header lines, `Content-Length`, body), so history,
//! the scanner and Repeater read it like any other. QUIC comes from quinn and HTTP/3 from h3; nothing
//! here frames QUIC or QPACK by hand. Every call has a deadline, and the
//! caller falls back to TCP on any error.
//!
//! [`Pool`] keeps the connections open between sends (one per endpoint,
//! TLS name and TLS policy), so a run of requests does one QUIC handshake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use webprobe_support::streaming::{BodyMode, ResponseSink};

/// The longest the QUIC handshake may take, over all of the endpoint's
/// addresses. Kept short: where UDP is blocked the handshake gets no answer
/// at all, and the caller then falls back to TCP after this long, not after
/// the whole deadline.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// How long one address may be silent before the next is tried beside it
/// (RFC 8305 §5 recommends 250 ms). A closed UDP port is as silent as a slow
/// one, so waiting out each address in turn would use up
/// [`CONNECT_TIMEOUT`] on the first.
const NEXT_ADDRESS_AFTER: Duration = Duration::from_millis(250);

/// The largest response body held; past it the response streams to its sink,
/// or the call fails when there is none that takes it.
pub const MAX_BODY: usize = if cfg!(test) { 1 << 20 } else { 64 << 20 };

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

/// The version in the status line of a recorded HTTP/3 response. A client
/// that speaks HTTP/1.1 gets `HTTP/1.1` on the wire.
pub const RECORDED: &str = "HTTP/3";

/// The response in the HTTP/1 text shape the rest of the app reads, as the
/// HTTP/2 client gives it: `HTTP/3 <status>` with the usual phrase for the
/// code, the header lines without framing or connection headers, then
/// `Content-Length` and the body.
pub fn render_response(head: &http::Response<()>, body: &[u8]) -> Vec<u8> {
    let mut out = render_head(
        RECORDED,
        head,
        &format!("Content-Length: {}\r\n", body.len()),
    );
    out.extend_from_slice(body);
    out
}

/// The head of [`render_response`] under `version`, with `framing` as its
/// framing header.
fn render_head(version: &str, head: &http::Response<()>, framing: &str) -> Vec<u8> {
    let status = head.status();
    let phrase = status.canonical_reason();
    let phrase = phrase.map(|p| format!(" {p}")).unwrap_or_default();
    let mut out = format!("{version} {}{phrase}\r\n", status.as_u16()).into_bytes();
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
    out.extend_from_slice(framing.as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

/// An HTTP/3 response and when it came, measured from the moment the
/// request's headers were handed to QUIC: to the response head (the first
/// byte a sender can see; QUIC hides earlier ones) and to the end of its
/// body.
#[derive(Debug)]
pub struct Timed {
    /// The response; its head alone, without a framing header, when a sink
    /// took the body as a stream or did not want it.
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
    send_to(host, port, server_name, raw, tls, deadline, None)
}

/// [`send_timed`] that asks `sink`, once the response head is in, how to read
/// the body (#1805). `deadline` holds up to the head, and for a body read
/// whole; a streamed one may take as long as it likes, with `deadline` (or the
/// sink's own idle limit) as the longest wait for more of it. After a sink has
/// chosen to stream, the result is `Ok` whatever happens to the body: part of
/// it is with the client, and [`ResponseSink::end`] says how it ended.
pub fn send_to(
    host: &str,
    port: u16,
    server_name: &str,
    raw: &[u8],
    tls: &rustls::ClientConfig,
    deadline: Duration,
    sink: Option<&mut (dyn ResponseSink + '_)>,
) -> Result<Timed, H3Error> {
    let started = std::time::Instant::now();
    let req = parse_request(raw)?;
    let addrs = resolve(host, port, deadline)?;
    let quic = quic_config(tls)?;
    // A sink writes to its client and may block there. The tasks that drive
    // the QUIC connection then need a thread of their own.
    let mut builder = if sink.is_some() {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(1);
        builder
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    let rt = builder
        .enable_all()
        .build()
        .map_err(|e| H3Error::Quic(e.to_string()))?;
    let server_name = server_name.to_string();
    // Set just before the request's first frame is handed to QUIC: from
    // then on any failure, a timeout included, may come after the origin
    // has the request.
    let sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = sent.clone();
    let left = deadline.saturating_sub(started.elapsed());
    let limits = Limits::new(left, deadline);
    let result = rt.block_on(exchange(
        &addrs,
        &server_name,
        quic,
        req,
        (&flag, limits),
        sink,
    ));
    match result {
        Err(e) if sent.load(std::sync::atomic::Ordering::SeqCst) => {
            Err(H3Error::AfterSend(e.to_string()))
        }
        other => other,
    }
}

async fn exchange(
    addrs: &[SocketAddr],
    server_name: &str,
    quic: quinn::crypto::rustls::QuicClientConfig,
    req: Parsed,
    (sent, limits): (&std::sync::atomic::AtomicBool, Limits),
    sink: Option<&mut (dyn ResponseSink + '_)>,
) -> Result<Timed, H3Error> {
    let (_, open) = limits
        .within(connect_any(addrs, server_name, quic))
        .await??;
    let mut sender = open.sender.clone();
    let result = request(&mut sender, server_name, req, (sent, limits), sink).await;
    drop(sender);
    open.close();
    result
}

/// One open HTTP/3 connection: its QUIC endpoint and connection, the h3
/// request sender, and the task driving the connection.
struct Open {
    endpoint: quinn::Endpoint,
    quic: quinn::Connection,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    drive: tokio::task::JoinHandle<()>,
}

impl Open {
    /// Whether a new request may go on it: QUIC has not closed it (idle
    /// timeout, GOAWAY, an error).
    fn usable(&self) -> bool {
        self.quic.close_reason().is_none() && !self.drive.is_finished()
    }

    fn close(self) {
        self.drive.abort();
        self.endpoint.close(0u32.into(), b"done");
    }
}

/// Connects to the first of `addrs` that answers, tried in their order: the
/// next one starts when the one before has failed or has been silent for
/// [`NEXT_ADDRESS_AFTER`]. Returns the address too. Without a connection the
/// error is the first that says more than "timed out".
async fn connect_any(
    addrs: &[SocketAddr],
    server_name: &str,
    quic: quinn::crypto::rustls::QuicClientConfig,
) -> Result<(SocketAddr, Open), H3Error> {
    let quic = Arc::new(quic);
    let mut rest = addrs.iter().copied();
    let mut tries = tokio::task::JoinSet::new();
    let mut error = H3Error::Timeout;
    let until = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    loop {
        if let Some(addr) = rest.next() {
            let (name, quic) = (server_name.to_string(), quic.clone());
            tries.spawn(async move { (addr, connect(addr, &name, quic).await) });
        }
        let wake = if rest.len() > 0 {
            until.min(tokio::time::Instant::now() + NEXT_ADDRESS_AFTER)
        } else {
            until
        };
        match tokio::time::timeout_at(wake, tries.join_next()).await {
            Ok(Some(Ok((addr, Ok(open))))) => return Ok((addr, open)),
            Ok(Some(Ok((_, Err(e))))) => {
                if matches!(error, H3Error::Timeout) {
                    error = e;
                }
            }
            Ok(Some(Err(e))) => return Err(H3Error::Quic(e.to_string())),
            // Every address was tried and failed.
            Ok(None) => return Err(error),
            Err(_) if tokio::time::Instant::now() >= until => return Err(error),
            // Silent so far: the next address starts beside it.
            Err(_) => {}
        }
    }
}

async fn connect(
    addr: SocketAddr,
    server_name: &str,
    quic: Arc<quinn::crypto::rustls::QuicClientConfig>,
) -> Result<Open, H3Error> {
    let q = |e: &dyn std::fmt::Display| H3Error::Quic(e.to_string());
    let h = |e: &dyn std::fmt::Display| H3Error::H3(e.to_string());
    let bind: SocketAddr = if addr.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let mut endpoint = quinn::Endpoint::client(bind).map_err(|e| q(&e))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(quic));
    let connecting = endpoint.connect(addr, server_name).map_err(|e| q(&e))?;
    let conn = connecting.await.map_err(|e| q(&e))?;
    let quic = conn.clone();
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| h(&e))?;
    let drive = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    Ok(Open {
        endpoint,
        quic,
        sender,
        drive,
    })
}

/// How long an exchange may take.
#[derive(Clone, Copy)]
struct Limits {
    /// For everything up to the response head, and a body read whole.
    until: Option<tokio::time::Instant>,
    /// Between two pieces of a streamed body.
    idle: Duration,
}

impl Limits {
    fn new(left: Duration, idle: Duration) -> Self {
        Limits {
            until: tokio::time::Instant::now().checked_add(left),
            idle,
        }
    }

    async fn within<F: Future>(self, work: F) -> Result<F::Output, H3Error> {
        match self.until {
            Some(until) => tokio::time::timeout_at(until, work)
                .await
                .map_err(|_| H3Error::Timeout),
            None => Ok(work.await),
        }
    }
}

/// How often a wait for more of a streamed body looks whether the sink has
/// been cancelled.
const CANCEL_CHECK: Duration = Duration::from_millis(100);

async fn request(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    server_name: &str,
    req: Parsed,
    (sent, limits): (&std::sync::atomic::AtomicBool, Limits),
    mut sink: Option<&mut (dyn ResponseSink + '_)>,
) -> Result<Timed, H3Error> {
    let h = |e: &dyn std::fmt::Display| H3Error::H3(e.to_string());
    let authority = req.host.clone().unwrap_or_else(|| server_name.to_string());
    let uri = format!("https://{authority}{}", req.path);
    let is_head = req.method == http::Method::HEAD;
    let mut builder = http::Request::builder().method(req.method).uri(uri);
    for (name, value) in &req.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder
        .body(())
        .map_err(|e| H3Error::Request(e.to_string()))?;
    sent.store(true, std::sync::atomic::Ordering::SeqCst);
    let sent_at = std::time::Instant::now();
    let start = async {
        let mut stream = sender.send_request(request).await.map_err(|e| h(&e))?;
        if !req.body.is_empty() {
            stream
                .send_data(Bytes::from(req.body))
                .await
                .map_err(|e| h(&e))?;
        }
        stream.finish().await.map_err(|e| h(&e))?;
        let head = stream.recv_response().await.map_err(|e| h(&e))?;
        Ok::<_, H3Error>((stream, head))
    };
    let (mut stream, head) = limits.within(start).await??;
    let to_first_byte = sent_at.elapsed();
    let timed = |raw| Timed {
        raw,
        to_first_byte,
        to_end: sent_at.elapsed(),
    };
    let bare = render_head(RECORDED, &head, "");
    if let Some(sink) = sink.as_deref_mut() {
        match sink.head(&bare) {
            BodyMode::Buffer => {}
            // The dropped stream tells the server to stop.
            BodyMode::HeadOnly => return Ok(timed(bare)),
            BodyMode::Stream if is_head || matches!(head.status().as_u16(), 204 | 304) => {
                let sent = sink.wire(&render_head("HTTP/1.1", &head, "Content-Length: 0\r\n"));
                sink.end(sent.is_ok());
                return Ok(timed(bare));
            }
            BodyMode::Stream => {
                stream_body(stream, &head, Vec::new(), sink, limits.idle).await;
                return Ok(timed(bare));
            }
        }
    }
    let mut body = Vec::new();
    let read = async {
        while let Some(mut chunk) = stream.recv_data().await.map_err(|e| h(&e))? {
            while chunk.has_remaining() {
                let part = chunk.chunk();
                body.extend_from_slice(part);
                let n = part.len();
                chunk.advance(n);
            }
            if body.len() > MAX_BODY {
                return Ok(false);
            }
        }
        Ok::<_, H3Error>(true)
    };
    if limits.within(read).await?? {
        return Ok(timed(render_response(&head, &body)));
    }
    // Too large to hold: on as a stream, when the sink takes that (#1826).
    let Some(sink) = sink else {
        return Err(H3Error::TooLarge);
    };
    if !sink.oversized(&bare) {
        return Err(H3Error::TooLarge);
    }
    stream_body(stream, &head, body, sink, limits.idle).await;
    Ok(timed(bare))
}

/// Pass a response on to `sink` as it arrives, behind `held`, what of its
/// body was read before. As from HTTP/2: chunks for the client, whose
/// protocol is HTTP/1.1 here, and the bare bytes for the stored copy.
/// `idle`: the longest silence, when the sink names none.
async fn stream_body<S: h3::quic::RecvStream>(
    mut stream: h3::client::RequestStream<S, Bytes>,
    head: &http::Response<()>,
    held: Vec<u8>,
    sink: &mut (dyn ResponseSink + '_),
    idle: Duration,
) {
    let idle = sink
        .idle_timeout_ms()
        .map_or(idle, webprobe_support::dns::wait);
    let mut taken = sink
        .wire(&render_head(
            "HTTP/1.1",
            head,
            "Transfer-Encoding: chunked\r\n",
        ))
        .is_ok();
    if taken && !held.is_empty() {
        taken = pass_chunk(sink, &held);
    }
    drop(held);
    let mut complete = false;
    while taken {
        sink.flush();
        let quiet = tokio::time::Instant::now();
        // A wait cut short loses nothing: what has arrived stays
        // with the stream.
        let next = loop {
            if sink.cancelled() || quiet.elapsed() >= idle {
                break None;
            }
            let wait = CANCEL_CHECK.min(idle.saturating_sub(quiet.elapsed()));
            if let Ok(next) = tokio::time::timeout(wait, stream.recv_data()).await {
                break Some(next);
            }
        };
        match next {
            Some(Ok(Some(mut chunk))) if chunk.has_remaining() => {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                taken = pass_chunk(sink, &bytes);
            }
            Some(Ok(Some(_))) => {}
            Some(Ok(None)) => {
                complete = sink.wire(b"0\r\n\r\n").is_ok();
                break;
            }
            // Reset by the server, gone quiet, or cancelled.
            Some(Err(_)) | None => break,
        }
    }
    // A body left before its end: dropping the stream tells the
    // server to stop. `stop_sending` would panic here when a read
    // is still pending (h3-quinn 0.0.10).
    drop(stream);
    sink.end(complete);
}

/// One piece of a body, for the stored copy and as a chunk for the client.
/// False once the client is gone.
fn pass_chunk(sink: &mut (dyn ResponseSink + '_), bytes: &[u8]) -> bool {
    sink.payload(bytes);
    let mut framed = format!("{:x}\r\n", bytes.len()).into_bytes();
    framed.extend_from_slice(bytes);
    framed.extend_from_slice(b"\r\n");
    sink.wire(&framed).is_ok()
}

/// Where a pooled send goes: the Alt-Svc endpoint `host:port`, the name
/// presented in TLS and `:authority`, and `tls_key`, which names the TLS
/// policy the client configuration was built from, so a send under another
/// policy never shares a connection made under this one.
#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    pub host: &'a str,
    pub port: u16,
    pub server_name: &'a str,
    pub tls_key: &'a str,
}

/// The most connections a [`Pool`] keeps open.
pub const POOL_MAX: usize = 64;

/// Open HTTP/3 connections kept between sends (F-27 slice 3: QUIC
/// connection pooling), one per Alt-Svc endpoint, TLS name and TLS policy,
/// as the HTTP/1 and HTTP/2 pools key theirs. A connection QUIC has closed
/// (its idle timeout, the origin going away, an error) is replaced by a new
/// one on the next send; one whose request failed is dropped. The pool owns
/// one runtime with one worker, which drives the open connections between
/// sends.
#[derive(Default)]
pub struct Pool {
    rt: std::sync::OnceLock<std::io::Result<tokio::runtime::Runtime>>,
    open: std::sync::Mutex<std::collections::HashMap<PoolKey, Arc<Open>>>,
}

type PoolKey = (SocketAddr, String, String);

impl Pool {
    fn runtime(&self) -> Result<&tokio::runtime::Runtime, H3Error> {
        self.rt
            .get_or_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name("h3-pool")
                    .enable_all()
                    .build()
            })
            .as_ref()
            .map_err(|e| H3Error::Quic(e.to_string()))
    }

    /// How many connections are open in the pool now.
    pub fn len(&self) -> usize {
        let open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        open.values().filter(|o| o.usable()).count()
    }

    /// Whether no connection is open in the pool.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// [`send_timed`] on a pooled connection to `to`. When a reused
    /// connection fails an idempotent request (GET, HEAD, OPTIONS, TRACE),
    /// the request is sent once more on a new connection, as RFC 9110
    /// §9.2.2 allows: QUIC may have lost the old one without telling us.
    pub fn send_timed(
        &self,
        to: &Target<'_>,
        raw: &[u8],
        tls: &rustls::ClientConfig,
        deadline: Duration,
    ) -> Result<Timed, H3Error> {
        self.send_to(to, raw, tls, deadline, None)
    }

    /// [`Pool::send_timed`] with a sink for the response, as [`send_to`].
    /// A response that has begun to stream is `Ok`, so it is never sent again.
    pub fn send_to(
        &self,
        to: &Target<'_>,
        raw: &[u8],
        tls: &rustls::ClientConfig,
        deadline: Duration,
        mut sink: Option<&mut (dyn ResponseSink + '_)>,
    ) -> Result<Timed, H3Error> {
        let started = std::time::Instant::now();
        match self.send_once(to, raw, tls, deadline, sink.as_deref_mut()) {
            Err((reused, _))
                if reused
                    && parse_request(raw).is_ok_and(|r| {
                        matches!(r.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE")
                    }) =>
            {
                let left = deadline.saturating_sub(started.elapsed());
                self.send_once(to, raw, tls, left, sink).map_err(|(_, e)| e)
            }
            other => other.map_err(|(_, e)| e),
        }
    }

    /// One try; an error says whether it was on a reused connection.
    fn send_once(
        &self,
        to: &Target<'_>,
        raw: &[u8],
        tls: &rustls::ClientConfig,
        deadline: Duration,
        sink: Option<&mut (dyn ResponseSink + '_)>,
    ) -> Result<Timed, (bool, H3Error)> {
        let Target {
            host,
            port,
            server_name,
            tls_key,
        } = *to;
        let fresh_err = |e| (false, e);
        let started = std::time::Instant::now();
        let req = parse_request(raw).map_err(fresh_err)?;
        let addrs = resolve(host, port, deadline).map_err(fresh_err)?;
        let rt = self.runtime().map_err(fresh_err)?;
        let key = |addr| -> PoolKey { (addr, server_name.to_string(), tls_key.to_string()) };
        let pooled = {
            let open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            addrs.iter().find_map(|addr| {
                let key = key(*addr);
                let conn = open.get(&key).filter(|o| o.usable())?.clone();
                Some((key, conn))
            })
        };
        let reused = pooled.is_some();
        let (key, conn) = match pooled {
            Some(pooled) => pooled,
            None => {
                let quic = quic_config(tls).map_err(fresh_err)?;
                let left = deadline.saturating_sub(started.elapsed());
                let (addr, fresh) = rt
                    .block_on(async {
                        tokio::time::timeout(left, connect_any(&addrs, server_name, quic))
                            .await
                            .map_err(|_| H3Error::Timeout)?
                    })
                    .map_err(fresh_err)?;
                let key = key(addr);
                let fresh = Arc::new(fresh);
                let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
                open.retain(|_, o| o.usable());
                if open.len() >= POOL_MAX
                    && let Some(evict) = open.keys().next().cloned()
                {
                    open.remove(&evict);
                }
                open.insert(key.clone(), fresh.clone());
                (key, fresh)
            }
        };
        let sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = sent.clone();
        let mut sender = conn.sender.clone();
        let name = server_name.to_string();
        let left = deadline.saturating_sub(started.elapsed());
        let limits = Limits::new(left, deadline);
        let result = rt.block_on(request(&mut sender, &name, req, (&flag, limits), sink));
        if result.is_err() {
            let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            if open.get(&key).is_some_and(|o| Arc::ptr_eq(o, &conn)) {
                open.remove(&key);
            }
        }
        match result {
            Err(e) if sent.load(std::sync::atomic::Ordering::SeqCst) => {
                Err((reused, H3Error::AfterSend(e.to_string())))
            }
            other => other.map_err(|e| (reused, e)),
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let open = std::mem::take(&mut *self.open.lock().unwrap_or_else(|e| e.into_inner()));
        for conn in open.into_values() {
            if let Ok(conn) = Arc::try_unwrap(conn) {
                conn.drive.abort();
                conn.endpoint.close(0u32.into(), b"done");
            }
        }
        // The runtime is dropped off any async context (Drop may run on a
        // runtime thread only if a caller dropped the pool there).
        if let Some(Ok(rt)) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

/// The endpoint's addresses as every other connection gets them: the user's
/// hostname overrides, the lookup cache and the address preference apply
/// (#1804). Waits no longer than `deadline`.
fn resolve(host: &str, port: u16, deadline: Duration) -> Result<Vec<SocketAddr>, H3Error> {
    // Zero milliseconds would mean "no limit".
    let ms = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX);
    match webprobe_support::dns::resolve(host, port, ms.max(1)) {
        Ok(addrs) if !addrs.is_empty() => Ok(addrs),
        Ok(_) => Err(H3Error::Resolve(host.to_string())),
        // The text starts with "dns <host>: ".
        Err(e) => Err(H3Error::Resolve(e.trim_start_matches("dns ").to_string())),
    }
}

fn quic_config(
    tls: &rustls::ClientConfig,
) -> Result<quinn::crypto::rustls::QuicClientConfig, H3Error> {
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|e| H3Error::Quic(e.to_string()))
}

#[cfg(any(test, feature = "test-origin"))]
pub mod test_origin;

#[cfg(test)]
mod tests;
