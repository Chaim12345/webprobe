//! The two request kinds that answer more than once: WebSocket (a `ws://`
//! or `wss://` URL) and server-sent events (a request that accepts
//! `text/event-stream`). Both go out through the WebSocket Repeater's
//! connector (upstream proxy and TLS settings), and run until the caller
//! says stop, the server closes, or a cap is reached.

use std::io::{Read, Write};
use std::time::Duration;

use webprobe_codec::codec::{ChunkCursor, Chunked, scan_chunked};
use webprobe_support::io_traits::ProxyIo;
use webprobe_support::util;

use super::{Prepared, SavedRequest, authorize};
use crate::api_workbench::{Vars, resolve};
use crate::net::{self, Shared};

/// The most messages one session receives.
pub const MAX_STREAM_MESSAGES: usize = 500;
/// The most bytes received in one session.
const MAX_STREAM_BYTES: usize = 4 << 20;
/// How long one read waits, so that stop is seen promptly.
const SLICE: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    WebSocket,
    Events,
}

/// Which of the two kinds `r` is; None for an ordinary request.
pub fn stream_kind(r: &SavedRequest, vars: &Vars) -> Option<StreamKind> {
    let url = resolve(&r.url, vars).to_ascii_lowercase();
    if url.starts_with("ws://") || url.starts_with("wss://") {
        return Some(StreamKind::WebSocket);
    }
    r.headers
        .iter()
        .any(|h| {
            h.enabled
                && h.name.eq_ignore_ascii_case("accept")
                && h.value.to_ascii_lowercase().contains("text/event-stream")
        })
        .then_some(StreamKind::Events)
}

/// What happened, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// The status line of the answer.
    Open(String),
    Sent(String),
    /// `kind` is "text", "binary", or an event's name.
    Received {
        kind: String,
        data: Vec<u8>,
    },
    /// A close, a ping, a cap.
    Note(String),
}

/// What the caller wants done on an open WebSocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outgoing {
    Text(String),
    Close,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StreamError {
    #[error("the request could not be authenticated: {0}")]
    Auth(String),
    #[error("not connected: {0}")]
    Connect(String),
    #[error("the server did not open a WebSocket: {0}")]
    NotUpgraded(String),
    #[error("the answer is not an event stream: {0}")]
    NotEvents(String),
}

/// The head of `raw` as request line and headers.
fn head_lines(raw: &[u8], drop: &[&str]) -> (String, String) {
    let parts = util::parse_http(raw);
    let headers: String = parts
        .headers
        .iter()
        .filter(|(k, _)| !drop.iter().any(|d| k.eq_ignore_ascii_case(d)))
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect();
    (parts.first, headers)
}

fn connect(
    shared: &Shared,
    p: &Prepared,
    request: &[u8],
) -> Result<(net::WsClientConn, Vec<u8>), StreamError> {
    let (conn, head) = net::stream_client_connect(shared, &p.host, p.port, p.https, request)
        .map_err(|e| StreamError::Connect(e.to_string()))?;
    // Without it a read would never return to look at stop.
    if let Some(socket) = conn.socket() {
        socket
            .set_read_timeout(Some(SLICE))
            .map_err(|e| StreamError::Connect(e.to_string()))?;
    }
    Ok((conn, head))
}

fn timed_out(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Open the request's WebSocket, send what `next` hands over and report what
/// comes back, until `stop`, a close or a cap. Blocks.
pub fn run_websocket(
    shared: &Shared,
    p: &Prepared,
    allow: &dyn Fn(&Prepared) -> Option<String>,
    next: &mut dyn FnMut() -> Option<Outgoing>,
    stop: &dyn Fn() -> bool,
    on: &mut dyn FnMut(StreamEvent),
) -> Result<(), StreamError> {
    let p = authorize(shared, p, allow).map_err(|e| StreamError::Auth(e.to_string()))?;
    let (line, headers) = head_lines(
        &p.raw,
        &[
            "upgrade",
            "connection",
            "content-length",
            "sec-websocket-key",
            "sec-websocket-version",
            // Compressed frames would need the extension's state.
            "sec-websocket-extensions",
        ],
    );
    let target = line.split_whitespace().nth(1).unwrap_or("/");
    let key = util::b64_encode(&rand::random::<[u8; 16]>());
    let handshake = format!(
        "GET {target} HTTP/1.1\r\n{headers}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let (mut conn, head) = connect(shared, &p, handshake.as_bytes())?;
    let parts = util::parse_http(&head);
    if parts.status != "101" {
        return Err(StreamError::NotUpgraded(parts.first));
    }
    on(StreamEvent::Open(parts.first));
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    // A fragmented message in progress: its opcode and payload so far.
    let mut partial: Option<(u8, Vec<u8>)> = None;
    let (mut received, mut bytes) = (0usize, 0usize);
    while !stop() {
        while let Some(out) = next() {
            match out {
                Outgoing::Text(text) => {
                    let frame = net::build_ws_frame(0x81, text.as_bytes(), true);
                    if let Err(e) = conn.write_all(&frame).and_then(|()| conn.flush()) {
                        on(StreamEvent::Note(format!("the send failed: {e}")));
                        return Ok(());
                    }
                    on(StreamEvent::Sent(text));
                }
                Outgoing::Close => {
                    let _ = conn.write_all(&net::ws_close_frame(1000, "", true));
                    on(StreamEvent::Note("closed".into()));
                    return Ok(());
                }
            }
        }
        while let Some((opcode, _, payload, used)) = net::parse_ws_frame(&buf) {
            let fin = buf.first().is_some_and(|b| b & 0x80 != 0);
            buf.drain(..used);
            match opcode {
                0x8 => {
                    let code = payload
                        .get(..2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]).to_string())
                        .unwrap_or_else(|| "no code".into());
                    let _ = conn.write_all(&net::ws_close_frame(1000, "", true));
                    on(StreamEvent::Note(format!("the server closed ({code})")));
                    return Ok(());
                }
                0x9 => {
                    let _ = conn.write_all(&net::build_ws_frame(0x8a, &payload, true));
                    on(StreamEvent::Note("ping (answered)".into()));
                }
                0xa => on(StreamEvent::Note("pong".into())),
                _ => {
                    let (op, data) = match (opcode, partial.take()) {
                        (0x0, Some((op, mut data))) => {
                            data.extend_from_slice(&payload);
                            (op, data)
                        }
                        (op, _) => (op, payload),
                    };
                    if !fin && data.len() <= MAX_STREAM_BYTES {
                        partial = Some((op, data));
                        continue;
                    }
                    received += 1;
                    bytes += data.len();
                    let kind = if op == 0x2 { "binary" } else { "text" };
                    on(StreamEvent::Received {
                        kind: kind.into(),
                        data,
                    });
                    if received >= MAX_STREAM_MESSAGES || bytes >= MAX_STREAM_BYTES {
                        on(StreamEvent::Note("the receive cap was reached".into()));
                        return Ok(());
                    }
                }
            }
        }
        match conn.read(&mut chunk) {
            Ok(0) => {
                on(StreamEvent::Note("the connection closed".into()));
                return Ok(());
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if timed_out(&e) => {}
            Err(e) => {
                on(StreamEvent::Note(format!("the connection failed: {e}")));
                return Ok(());
            }
        }
    }
    let _ = conn.write_all(&net::ws_close_frame(1000, "", true));
    Ok(())
}

/// The events of a `text/event-stream` body, fed as it arrives.
#[derive(Default)]
struct Events {
    line: Vec<u8>,
    name: String,
    data: Vec<u8>,
    has_data: bool,
}

impl Events {
    fn feed(&mut self, bytes: &[u8], out: &mut Vec<(String, Vec<u8>)>) {
        for &b in bytes {
            if b != b'\n' {
                self.line.push(b);
                continue;
            }
            let mut line = std::mem::take(&mut self.line);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.is_empty() {
                let name = std::mem::take(&mut self.name);
                let data = std::mem::take(&mut self.data);
                if std::mem::take(&mut self.has_data) {
                    let name = if name.is_empty() {
                        "message".to_string()
                    } else {
                        name
                    };
                    out.push((name, data));
                }
                continue;
            }
            let (field, value) = match line.iter().position(|&b| b == b':') {
                Some(i) => (&line[..i], &line[i + 1..]),
                None => (&line[..], &line[line.len()..]),
            };
            let value = value.strip_prefix(b" ").unwrap_or(value);
            match field {
                b"event" => self.name = String::from_utf8_lossy(value).into_owned(),
                b"data" => {
                    if self.has_data {
                        self.data.push(b'\n');
                    }
                    self.data.extend_from_slice(value);
                    self.has_data = true;
                }
                _ => {}
            }
        }
    }
}

/// Send the request and report its events until `stop`, the end of the
/// stream or a cap. Blocks.
pub fn run_event_stream(
    shared: &Shared,
    p: &Prepared,
    allow: &dyn Fn(&Prepared) -> Option<String>,
    stop: &dyn Fn() -> bool,
    on: &mut dyn FnMut(StreamEvent),
) -> Result<(), StreamError> {
    let p = authorize(shared, p, allow).map_err(|e| StreamError::Auth(e.to_string()))?;
    let parts = util::parse_http(&p.raw);
    let body = &p.raw[parts.head_len.min(p.raw.len())..];
    let (line, headers) = head_lines(&p.raw, &["accept-encoding"]);
    let mut request = format!("{line}\r\n{headers}\r\n").into_bytes();
    request.extend_from_slice(body);
    let (mut conn, head) = connect(shared, &p, &request)?;
    let parts = util::parse_http(&head);
    let header = |name: &str| {
        util::get_header(&parts.headers, name)
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    if parts.status != "200" || !header("content-type").starts_with("text/event-stream") {
        return Err(StreamError::NotEvents(format!(
            "{} {}",
            parts.first,
            header("content-type")
        )));
    }
    let chunked = header("transfer-encoding").contains("chunked");
    on(StreamEvent::Open(parts.first.clone()));
    let mut wire = Vec::new();
    let mut cursor = ChunkCursor::default();
    let mut events = Events::default();
    let mut chunk = [0u8; 8192];
    let (mut received, mut bytes) = (0usize, 0usize);
    while !stop() {
        let n = match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if timed_out(&e) => continue,
            Err(e) => {
                on(StreamEvent::Note(format!("the connection failed: {e}")));
                return Ok(());
            }
        };
        bytes += n;
        let mut found = Vec::new();
        let mut ended = false;
        if chunked {
            wire.extend_from_slice(&chunk[..n]);
            let state = scan_chunked(&wire, &mut cursor, |d| events.feed(d, &mut found));
            ended = !matches!(state, Chunked::Partial);
        } else {
            events.feed(&chunk[..n], &mut found);
        }
        for (kind, data) in found {
            received += 1;
            on(StreamEvent::Received { kind, data });
            if received >= MAX_STREAM_MESSAGES {
                break;
            }
        }
        if ended {
            break;
        }
        if received >= MAX_STREAM_MESSAGES || bytes >= MAX_STREAM_BYTES {
            on(StreamEvent::Note("the receive cap was reached".into()));
            return Ok(());
        }
    }
    on(StreamEvent::Note("the stream ended".into()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::net::TcpListener;
    use std::time::Instant;

    use super::*;
    use crate::api_client::{Auth, prepare};

    fn saved(url: String) -> SavedRequest {
        SavedRequest {
            method: "GET".into(),
            url,
            auth: Auth::None,
            ..SavedRequest::default()
        }
    }

    fn built(r: &SavedRequest) -> Prepared {
        prepare(r, &Auth::None, &Vars::default(), &|_| Ok(Vec::new())).unwrap()
    }

    fn read_head(s: &mut std::net::TcpStream) -> String {
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap() == 1 {
            got.push(b[0]);
        }
        String::from_utf8(got).unwrap()
    }

    #[test]
    fn a_websocket_request_sends_its_messages_and_lists_the_answers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let head = read_head(&mut s);
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
                .unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 256];
            let got = loop {
                if let Some((_, _, payload, _)) = net::parse_ws_frame(&buf) {
                    break payload;
                }
                let n = s.read(&mut chunk).unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
            };
            s.write_all(&net::build_ws_frame(0x81, &got, false))
                .unwrap();
            s.write_all(&net::ws_close_frame(1000, "", false)).unwrap();
            head
        });
        let r = saved(format!("ws://127.0.0.1:{port}/chat"));
        assert_eq!(
            stream_kind(&r, &Vars::default()),
            Some(StreamKind::WebSocket)
        );
        let shared = Shared::in_memory();
        let queued = RefCell::new(vec![Outgoing::Text("hello".into())]);
        let mut seen = Vec::new();
        let until = Instant::now() + Duration::from_secs(10);
        run_websocket(
            &shared,
            &built(&r),
            &|_| None,
            &mut || queued.borrow_mut().pop(),
            &|| Instant::now() > until,
            &mut |e| seen.push(e),
        )
        .unwrap();
        let head = server.join().unwrap();
        assert!(head.starts_with("GET /chat HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Sec-WebSocket-Key: "), "{head}");
        assert!(
            seen.contains(&StreamEvent::Sent("hello".into())),
            "{seen:?}"
        );
        assert!(
            seen.contains(&StreamEvent::Received {
                kind: "text".into(),
                data: b"hello".to_vec()
            }),
            "{seen:?}"
        );
    }

    #[test]
    fn a_chunked_event_stream_is_read_event_by_event() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_head(&mut s);
            let body = "event: tick\r\ndata: 1\r\ndata: 2\r\n\r\n: note\n\ndata:3\n\n";
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                body.len()
            );
            s.write_all(answer.as_bytes()).unwrap();
        });
        let mut r = saved(format!("http://127.0.0.1:{port}/events"));
        r.headers
            .push(super::super::Param::new("Accept", "text/event-stream"));
        assert_eq!(stream_kind(&r, &Vars::default()), Some(StreamKind::Events));
        let shared = Shared::in_memory();
        let done = Cell::new(false);
        let mut seen = Vec::new();
        let until = Instant::now() + Duration::from_secs(10);
        run_event_stream(
            &shared,
            &built(&r),
            &|_| None,
            &|| done.get() || Instant::now() > until,
            &mut |e| {
                if let StreamEvent::Received { kind, data } = e {
                    seen.push((kind, String::from_utf8(data).unwrap()));
                }
            },
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(
            seen,
            [
                ("tick".to_string(), "1\n2".to_string()),
                ("message".to_string(), "3".to_string())
            ]
        );
    }
}
