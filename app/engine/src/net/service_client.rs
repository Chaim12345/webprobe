//! Requests to services WebProbe itself uses (the AI endpoint). Unlike a
//! target, a service has to prove who it is: it is sent a key. Session
//! rules, extensions, the scope and the history have no part in them.

use super::*;
use std::io::{Read, Write};
use webprobe_support::tls::verified_client_config_with_roots;
use webprobe_upstream::upstream::{self, UpstreamError};

/// The most of an answer that is read.
const MAX_ANSWER: usize = 64 * 1024 * 1024;

/// Why a service gave no answer.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    Upstream(#[from] UpstreamError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Tls(#[from] rustls::Error),
    #[error("not a host name: {0}")]
    Name(String),
    #[error(
        "the certificate of {host} is not trusted ({why}); a private CA can be added in the settings, under Custom CA certificates"
    )]
    Untrusted { host: String, why: String },
    #[error("the answer is over {} MB", MAX_ANSWER >> 20)]
    TooLarge,
    #[error("no response")]
    Empty,
}

/// Send `request` (HTTP/1.1, with `Connection: close`) through the upstream
/// proxy settings and read the whole answer. With `tls` the certificate and
/// the name are checked against the public roots and the CA certificates
/// added in the settings.
pub fn ask_service(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    request: &[u8],
) -> Result<Vec<u8>, ServiceError> {
    let route = shared.upstream_for(host);
    let timeout = webprobe_support::dns::socket_timeout(
        webprobe_support::dns::read_timeout_ms_for(webprobe_support::dns::PROJECT),
    );
    let mut conn = if tls {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let name = rustls::pki_types::ServerName::try_from(bare.to_string())
            .map_err(|_| ServiceError::Name(host.to_string()))?;
        let roots = shared.egress.tls_roots.lock().clone();
        let mut config = (*verified_client_config_with_roots(roots)).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = rustls::ClientConnection::new(Arc::new(config), name)?;
        // scope: a service WebProbe itself uses, not a target
        let tcp = upstream::connect_tls_target(&route, host, port)?;
        tcp.set_read_timeout(timeout)?;
        UpstreamConn::Tls(Box::new(rustls::StreamOwned::new(client, tcp)))
    } else {
        // scope: a service WebProbe itself uses, not a target
        let tcp = upstream::connect_target(&route, host, port)?;
        tcp.set_read_timeout(timeout)?;
        UpstreamConn::Plain(tcp)
    };
    let sent = if tls {
        request.to_vec()
    } else {
        upstream::absolute_form_request(&route, request, host, port)
    };
    let explain = |e: std::io::Error| {
        let refused = e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            .filter(|tls| matches!(tls, rustls::Error::InvalidCertificate(_)));
        match refused {
            Some(why) => ServiceError::Untrusted {
                host: host.to_string(),
                why: why.to_string(),
            },
            None => ServiceError::Io(e),
        }
    };
    conn.write_all(&sent).map_err(explain)?;
    conn.flush().map_err(explain)?;
    loop {
        let head = read_response_head(&mut conn).map_err(explain)?;
        if head.is_empty() {
            return Err(ServiceError::Empty);
        }
        // An interim answer (100, 103) stands before the real one.
        if !util::parse_http(&head).status.starts_with('1') {
            return read_rest(&mut conn, head);
        }
    }
}

/// `head` with the body that follows it on `conn`.
fn read_rest(conn: &mut impl Read, head: Vec<u8>) -> Result<Vec<u8>, ServiceError> {
    let headers = util::parse_http(&head).headers;
    let chunked = util::get_header(&headers, "Transfer-Encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let length = util::get_header(&headers, "Content-Length")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|_| !chunked);
    let start = head.len();
    let mut out = head;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let body = &out[start..];
        let whole = match length {
            Some(length) => body.len() >= length,
            None => {
                chunked
                    && body.ends_with(b"0\r\n\r\n")
                    && webprobe_codec::codec::decode_chunked(body).is_some()
            }
        };
        if whole {
            return Ok(out);
        }
        if body.len() > MAX_ANSWER {
            return Err(ServiceError::TooLarge);
        }
        match conn.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            // Closed without the TLS goodbye: as good as an end.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(out),
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TLS server under `shared`'s own CA that answers one request, and
    /// what it was sent (nothing when the client did not trust it).
    fn service(shared: &Shared) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = shared.mitm.server_config("localhost").unwrap();
        let served = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, stream);
            let got = read_response_head(&mut tls).unwrap_or_default();
            let _ = tls.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            );
            got
        });
        (port, served)
    }

    const REQUEST: &[u8] =
        b"POST /v1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer k\r\n\r\n";

    #[test]
    fn a_service_with_an_unknown_certificate_gets_no_request() {
        let shared = Shared::in_memory();
        let (port, served) = service(&shared);
        let error = ask_service(&shared, "localhost", port, true, REQUEST).unwrap_err();
        assert!(matches!(error, ServiceError::Untrusted { .. }), "{error:?}");
        assert!(served.join().unwrap().is_empty());
    }

    #[test]
    fn a_service_under_an_added_ca_is_asked() {
        let shared = Shared::in_memory();
        shared
            .egress
            .tls_roots
            .lock()
            .add(shared.mitm.ca_der())
            .unwrap();
        let (port, served) = service(&shared);
        let answer = ask_service(&shared, "localhost", port, true, REQUEST).unwrap();
        assert!(answer.ends_with(b"2\r\nok\r\n0\r\n\r\n"));
        assert_eq!(served.join().unwrap(), REQUEST);
    }
}
