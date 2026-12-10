//! HTTP plumbing for the team server, mirroring `app/core/src/rest_api.rs`:
//! hand-read HTTP/1.1 on a standard listener, one named thread per
//! connection, explicit caps, and a fail-closed loopback posture (design
//! §8: no cleartext network mode; a non-loopback bind without TLS is
//! refused outright in this slice).

use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use webprobe_support::util::spawn_named;

use crate::ServerState;
use crate::routes::{self, IncomingRequest, Response};
use crate::store::MAX_UPLOAD_BYTES;

/// Following the REST API's `MAX_API_CLIENTS` (design §6).
pub const MAX_CLIENTS: usize = 32;
const MAX_HEAD_BYTES: usize = 64 * 1024;
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The default listener: loopback only, an unassigned high port that does
/// not collide with the Burp REST API's 1337.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8722";

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("cannot bind {address}: {reason}")]
    Listen { address: SocketAddr, reason: String },
    #[error("cannot read the bound address: {0}")]
    LocalAddress(String),
    #[error(
        "refused to bind {0}: the team server is loopback-only until TLS lands (design §8); \
         a non-loopback bind without TLS would expose history bodies and bearer tokens"
    )]
    NonLoopback(SocketAddr),
    #[error(
        "no accounts file at {}; create the first account with \
         `webprobe-server account add NAME --data-dir DIR`", .0.display()
    )]
    NoAccountsFile(PathBuf),
}

/// Fail closed (design §8): this slice has no TLS, so only a loopback
/// socket may serve. TLS-required non-loopback binds arrive with the
/// hardening slice.
pub fn check_bound(address: SocketAddr) -> Result<(), ServeError> {
    if address.ip().is_loopback() {
        Ok(())
    } else {
        Err(ServeError::NonLoopback(address))
    }
}

/// Bind and validate. The accounts file must exist before serving: the
/// admin runs `account add` first, which is how the flow teaches itself.
pub fn bind(address: SocketAddr, data_dir: &std::path::Path) -> Result<TcpListener, ServeError> {
    let accounts = data_dir.join(crate::accounts::ACCOUNTS_FILE_NAME);
    if !accounts.exists() {
        return Err(ServeError::NoAccountsFile(accounts));
    }
    let listener = TcpListener::bind(address).map_err(|e| ServeError::Listen {
        address,
        reason: e.to_string(),
    })?;
    let bound = listener
        .local_addr()
        .map_err(|e| ServeError::LocalAddress(e.to_string()))?;
    check_bound(bound)?;
    Ok(listener)
}

pub fn accept_loop(listener: TcpListener, state: Arc<ServerState>) {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        // Bound the number of client threads so unauthenticated sockets
        // cannot exhaust them (the REST API's client-slot pattern).
        if !acquire_client_slot(&active) {
            drop(stream);
            continue;
        }
        let (state, slot) = (Arc::clone(&state), Arc::clone(&active));
        spawn_named("teamserver-client", move || {
            let _slot = ClientSlot(slot);
            handle(stream, &state);
        });
    }
}

fn acquire_client_slot(active: &Arc<AtomicUsize>) -> bool {
    let mut count = active.load(Ordering::Acquire);
    loop {
        if count >= MAX_CLIENTS {
            return false;
        }
        match active.compare_exchange_weak(count, count + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(current) => count = current,
        }
    }
}

struct ClientSlot(Arc<AtomicUsize>);

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One request per connection (`Connection: close`). The SSE feed of
/// slice 3 will be the one long-lived response.
fn handle(mut stream: TcpStream, state: &ServerState) {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    match read_request(&mut stream) {
        RequestRead::Closed => {}
        RequestRead::TooLarge => respond(
            &mut stream,
            &Response::json_error(413, "the upload exceeds this server's 64 MiB cap"),
        ),
        RequestRead::Request(request) => {
            // DNS rebinding: a page loaded from another origin can point
            // this host at the loopback listener. Reject any Host that is
            // not loopback before anything else (the REST API's rule).
            if !host_is_loopback(&request.headers) {
                respond(
                    &mut stream,
                    &Response::json_error(400, "the Host header must name a loopback address"),
                );
                return;
            }
            respond(&mut stream, &routes::dispatch(&request, state));
        }
    }
}

enum RequestRead {
    Request(IncomingRequest),
    TooLarge,
    Closed,
}

/// Read one HTTP/1.1 request: request line, headers, Content-Length body
/// (the REST API's reader, with the team server's upload cap). Chunked
/// bodies are not part of the contract. A body shorter than Content-Length
/// is a truncated request and is rejected.
fn read_request(stream: &mut TcpStream) -> RequestRead {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return RequestRead::Closed,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return RequestRead::Closed;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = match lines.next() {
        Some(line) => line,
        None => return RequestRead::Closed,
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(path), ..) = (parts.next(), parts.next()) else {
        return RequestRead::Closed;
    };
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    // A client may claim any length; past the cap it is an error, not a
    // bigger buffer. The 413 goes out before the rest of the body arrives.
    if content_length > MAX_UPLOAD_BYTES {
        return RequestRead::TooLarge;
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return RequestRead::Closed,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_length);
    RequestRead::Request(IncomingRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
    })
}

/// DNS-rebinding guard: the Host header must name loopback.
fn host_is_loopback(headers: &[(String, String)]) -> bool {
    let Some((_, host)) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
    else {
        return false;
    };
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((v6, _)) => v6,
            None => return false,
        }
    } else {
        host.split_once(':').map(|(name, _)| name).unwrap_or(host)
    };
    if name.eq_ignore_ascii_case("localhost") {
        return true;
    }
    name.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

fn respond(stream: &mut TcpStream, response: &Response) {
    use std::io::Write;
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&response.body);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_may_bind() {
        assert!(check_bound("127.0.0.1:0".parse().expect("addr")).is_ok());
        assert!(check_bound("[::1]:0".parse().expect("addr")).is_ok());
        assert!(matches!(
            check_bound("0.0.0.0:0".parse().expect("addr")),
            Err(ServeError::NonLoopback(_))
        ));
        assert!(matches!(
            check_bound("10.0.0.8:8722".parse().expect("addr")),
            Err(ServeError::NonLoopback(_))
        ));
    }

    #[test]
    fn the_host_header_must_name_loopback() {
        let cases: &[(&str, bool)] = &[
            ("127.0.0.1:8722", true),
            ("127.0.0.1", true),
            ("localhost", true),
            ("localhost:8722", true),
            ("[::1]:8722", true),
            ("example.com", false),
            ("127.0.0.1.evil.example", false),
            ("10.0.0.8", false),
        ];
        for (host, expected) in cases {
            let headers = vec![("Host".to_string(), host.to_string())];
            assert_eq!(host_is_loopback(&headers), *expected, "{host}");
        }
        assert!(!host_is_loopback(&[]), "no Host header is not loopback");
    }
}
