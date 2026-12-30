//! Reaching a browser's DevTools (CDP) endpoint: the WebSocket, the small
//! HTTP lookups beside it and why either failed. The browser crawl, the DOM
//! probe and the page renderer each speak the protocol in their own way;
//! this is the part they share.

/// How long the DevTools WebSocket upgrade may take before the browser is
/// treated as unreachable.
const CDP_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Why a DevTools (CDP) connection or call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CdpError {
    #[error("not a ws:// url")]
    NotWebSocketUrl,
    /// The TCP connection to the browser could not be made.
    #[error("{0}")]
    Connect(String),
    /// The WebSocket upgrade failed.
    #[error("{0}")]
    Handshake(String),
    /// The command could not be written.
    #[error("{0}")]
    Send(String),
    /// The browser answered the command with an error object.
    #[error("{0}")]
    Protocol(String),
    /// No answer to the command within the deadline (the method's name).
    #[error("{0}: timeout")]
    Timeout(String),
    /// The browser closed the connection: it has ended, or the page has.
    #[error("the browser has ended")]
    Ended,
    /// The scan was stopped, so the command was not sent or its answer not
    /// waited for.
    #[error("the scan was stopped")]
    Stopped,
}

/// The probe and crawl entry points report errors as text; the typed error
/// becomes that text at their boundary.
impl From<CdpError> for String {
    fn from(error: CdpError) -> String {
        error.to_string()
    }
}

/// The DevTools socket.
pub(crate) type Socket = tungstenite::WebSocket<std::net::TcpStream>;

/// How long one read waits.
pub(crate) const READ_SLICE: std::time::Duration = std::time::Duration::from_millis(200);

/// Open the DevTools WebSocket at `ws_url`. Reads on it return after a
/// short slice, so the caller can check stop flags and deadlines.
pub(crate) fn open(ws_url: &str) -> Result<Socket, CdpError> {
    let rest = ws_url
        .strip_prefix("ws://")
        .ok_or(CdpError::NotWebSocketUrl)?;
    let authority = rest.split('/').next().unwrap_or("");
    let tcp =
        std::net::TcpStream::connect(authority).map_err(|e| CdpError::Connect(e.to_string()))?;
    // The handshake gets its own generous deadline: with the 200 ms
    // poll timeout already set, a browser that answers the upgrade
    // slowly (a loaded machine) failed the whole probe with
    // "Interrupted handshake (WouldBlock)".
    tcp.set_read_timeout(Some(CDP_HANDSHAKE_TIMEOUT)).ok();
    let (ws, _) =
        tungstenite::client(ws_url, tcp).map_err(|e| CdpError::Handshake(e.to_string()))?;
    // Short poll slices from here on: the event loop checks stop flags
    // and deadlines between reads.
    ws.get_ref().set_read_timeout(Some(READ_SLICE)).ok();
    Ok(ws)
}

/// GET `path` from the DevTools HTTP endpoint on `port`; the body.
pub(crate) fn http_get_local(port: u16, path: &str) -> Option<String> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    // DevTools keeps the connection open: read up to Content-Length.
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        let t = String::from_utf8_lossy(&buf);
        if let Some((head, body)) = t.split_once("\r\n\r\n") {
            let cl = head.lines().find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            });
            if cl.map(|n| body.len() >= n).unwrap_or(false) {
                break;
            }
        }
    }
    let t = String::from_utf8_lossy(&buf).into_owned();
    t.split_once("\r\n\r\n").map(|x| x.1.to_string())
}
