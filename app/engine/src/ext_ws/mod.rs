//! WebSockets an extension opens itself (Montoya `createWebSocket`, MX-3).
//!
//! The connection is here; the extension's side of it is `WsSocket.java`.
//! The bridge picks the socket's id, so an event can never arrive before it
//! knows the socket. Frames, in the order they are written on the bridge:
//!
//! - call `ws.create` {socket, host, port, secure, handshake}, answered with
//!   {status, response}
//! - `ws.client-send` {socket, binary, payload}, `ws.client-close` {socket}
//! - `ws.client-message` {socket, binary, payload} and one
//!   `ws.client-closed` {socket} back
//!
//! The bridge's reader thread hands these over and never waits for a socket,
//! so neither side may run ahead: each counts what it sent and the other has
//! not dealt with (`ws.client-ack` for messages an extension has handled,
//! `ws.client-written` for those that went out) and stops at [`WINDOW`].

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_support::io_traits::{wait_readable, wait_writable};
use webprobe_support::sync::Mutex;
use webprobe_support::util::{b64_decode, b64_encode, spawn_contained};

use crate::ext_pipe::BridgeLink;
use crate::net::{self, ExtWsOpen, WsClientConn};
use webprobe_support::ext::HttpService;

/// What the sockets need of WebProbe.
pub trait Host: Send + Sync {
    /// Connect and run the handshake given.
    fn open(&self, svc: &HttpService, handshake: &[u8]) -> ExtWsOpen;
    /// A line for the event log.
    fn note(&self, text: &str);
}

/// Bytes one side sends before it waits for the other. `WsSocket.java` has
/// the same three numbers.
const WINDOW: usize = 1024 * 1024;
/// What a message counts for beside its payload, so many empty ones count too.
const PER_MESSAGE: usize = 128;
/// Dealt-with bytes are reported in lots of this size.
const REPORT: usize = WINDOW / 4;
/// How long the server gets to answer a close.
const CLOSE_WAIT: Duration = Duration::from_secs(5);
/// Answers to pings that may wait for a server that does not read.
const MAX_PONGS: usize = 64;

/// The bytes of messages the extension has not handled yet.
#[derive(Default)]
struct Window {
    /// (outstanding, the socket is over)
    state: Mutex<(usize, bool)>,
    changed: Condvar,
}

impl Window {
    /// Count `n` more, after waiting for room; false when the socket is over.
    fn take(&self, n: usize) -> bool {
        let mut s = self.state.lock();
        while !s.1 && s.0 >= WINDOW {
            s = self.changed.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        if s.1 {
            return false;
        }
        s.0 += n;
        true
    }

    fn give(&self, n: usize) {
        let mut s = self.state.lock();
        s.0 = s.0.saturating_sub(n);
        drop(s);
        self.changed.notify_all();
    }

    fn close(&self) {
        self.state.lock().1 = true;
        self.changed.notify_all();
    }
}

/// What the writer thread is asked for.
enum Out {
    Message {
        binary: bool,
        payload: Vec<u8>,
    },
    Pong(Vec<u8>),
    /// The extension closes: a normal closure, then the server has
    /// [`CLOSE_WAIT`] to answer it.
    Close,
    /// This close frame, and nothing after it.
    Last(Vec<u8>),
}

/// A socket as the bridge's reader thread sees it.
struct Handle {
    out: mpsc::Sender<Out>,
    window: Arc<Window>,
    /// The connection once there is one, and whether the sidecar is gone.
    link: Arc<Mutex<(Option<TcpStream>, bool)>>,
}

/// The WebSockets of one extension.
#[derive(Clone, Default)]
pub struct ExtSockets(Arc<Mutex<HashMap<u64, Handle>>>);

impl ExtSockets {
    /// Answer `ws.create`. The socket is known when this returns, so frames
    /// for it that follow on the bridge find it; the connection is made on
    /// the socket's own thread. `until_answered` is kept until the call has
    /// its answer.
    pub fn create(
        &self,
        msg: &Value,
        link: Option<Arc<dyn Host>>,
        back: BridgeLink,
        until_answered: impl Send + 'static,
    ) {
        let sid = msg["sid"].as_u64().unwrap_or(0);
        let args = &msg["args"];
        let id = args["socket"].as_u64().unwrap_or(0);
        let port = args["port"].as_u64().and_then(|p| u16::try_from(p).ok());
        let svc = HttpService::new(
            args["host"].as_str().unwrap_or(""),
            port.unwrap_or(0),
            args["secure"].as_bool().unwrap_or(false),
        );
        let handshake = payload_of(args, "handshake");
        let (out, asked) = mpsc::channel();
        let window = Arc::new(Window::default());
        let conn = Arc::new(Mutex::new((None, false)));
        self.0.lock().insert(
            id,
            Handle {
                out: out.clone(),
                window: Arc::clone(&window),
                link: Arc::clone(&conn),
            },
        );
        let sockets = self.clone();
        spawn_contained("ext_websocket", move || {
            let opened = match &link {
                Some(l) => l.open(&svc, &handshake),
                None => ExtWsOpen::Failed("this extension host is not linked to WebProbe".into()),
            };
            let (status, response, open) = match opened {
                ExtWsOpen::Open(c, head) => match Wire::new(*c, &conn) {
                    Ok(wire) => ("OPEN", Some(head), Some(wire)),
                    Err(_) => ("FAILED", None, None),
                },
                ExtWsOpen::Refused(answer) => ("NOT_UPGRADED", Some(answer), None),
                ExtWsOpen::UnknownHost => ("UNKNOWN_HOST", None, None),
                ExtWsOpen::Failed(why) => {
                    if let Some(l) = &link {
                        l.note(&format!(
                            "WebSocket to {}:{} not opened: {why}",
                            svc.host, svc.port
                        ));
                    }
                    ("FAILED", None, None)
                }
            };
            if open.is_none() {
                sockets.0.lock().remove(&id);
            }
            let result = json!({"status": status, "response": response.as_deref().map(b64_encode)});
            let _ = back.send(json!({"type": "sent", "sid": sid, "result": result}).to_string());
            drop(until_answered);
            let Some(wire) = open else { return };
            let deflate = response
                .as_deref()
                .and_then(net::ws_deflate_agreed)
                .map(|(_, server_resets)| (flate2::Decompress::new(false), server_resets));
            let pongs = Arc::new(AtomicUsize::new(0));
            let writer = {
                let (wire, back, pongs) = (wire.clone(), back.clone(), Arc::clone(&pongs));
                spawn_contained("ext_websocket", move || {
                    write_loop(&wire, &asked, &pongs, id, &back);
                })
            };
            let ended = Reader {
                id,
                wire: &wire,
                window: &window,
                out: &out,
                pongs: &pongs,
                back: &back,
                deflate,
                partial: None,
            }
            .run();
            let faulted = matches!(ended, End::Fault(..));
            let last = match ended {
                End::Gone => None,
                End::Closed(code) => Some(net::ws_frame(0x88, &code, true)),
                End::Fault(code, why) => {
                    if let Some(l) = &link {
                        l.note(&format!(
                            "WebSocket to {}:{} closed: {why}",
                            svc.host, svc.port
                        ));
                    }
                    Some(net::ws_close_frame(code, why, true))
                }
            };
            match last {
                Some(frame) => {
                    let _ = out.send(Out::Last(frame));
                }
                None => wire.end(),
            }
            sockets.0.lock().remove(&id);
            drop(out);
            let _ = writer.join();
            let _ = back.send(json!({"type": "ws.client-closed", "socket": id}).to_string());
            if faulted {
                wire.drain();
            }
            wire.end();
        });
    }

    /// Take a `ws.client-*` frame from the bridge. One for a socket that is
    /// over is dropped: the bridge hears of the end by `ws.client-closed`.
    pub fn frame(&self, kind: &str, msg: &Value) {
        let sockets = self.0.lock();
        let Some(socket) = msg["socket"].as_u64().and_then(|id| sockets.get(&id)) else {
            return;
        };
        match kind {
            "ws.client-send" => {
                let _ = socket.out.send(Out::Message {
                    binary: msg["binary"].as_bool().unwrap_or(false),
                    payload: payload_of(msg, "payload"),
                });
            }
            "ws.client-close" => {
                let _ = socket.out.send(Out::Close);
            }
            "ws.client-ack" => {
                let n = msg["bytes"].as_u64().unwrap_or(0);
                socket.window.give(usize::try_from(n).unwrap_or(usize::MAX));
            }
            _ => {}
        }
    }

    /// The sidecar is gone: end every connection, also one being opened.
    pub fn close_all(&self) {
        for (_, socket) in self.0.lock().drain() {
            socket.window.close();
            let mut link = socket.link.lock();
            link.1 = true;
            if let Some(tcp) = &link.0 {
                let _ = tcp.shutdown(Shutdown::Both);
            }
        }
    }
}

fn payload_of(v: &Value, key: &str) -> Vec<u8> {
    v[key]
        .as_str()
        .and_then(|text| b64_decode(text).ok())
        .unwrap_or_default()
}

/// The connection, shared by the thread that reads and the one that writes.
/// It does not block, and its lock is not held while either waits, so a
/// server that stops reading does not stop its messages from being read.
#[derive(Clone)]
struct Wire {
    conn: Arc<Mutex<WsClientConn>>,
    tcp: Arc<TcpStream>,
}

impl Wire {
    /// Put the connection where [`ExtSockets::close_all`] finds it.
    fn new(conn: WsClientConn, link: &Mutex<(Option<TcpStream>, bool)>) -> std::io::Result<Self> {
        conn.set_nonblocking(true)?;
        let tcp = conn.tcp().try_clone()?;
        let mut link = link.lock();
        if link.1 {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        link.0 = Some(tcp.try_clone()?);
        Ok(Wire {
            conn: Arc::new(Mutex::new(conn)),
            tcp: Arc::new(tcp),
        })
    }

    fn end(&self) {
        let _ = self.tcp.shutdown(Shutdown::Both);
    }

    /// Give the server time to read a close it did not ask for: ending the
    /// connection with its bytes unread would reset it, and the close frame
    /// with its reason would be lost.
    fn drain(&self) {
        let _ = self.tcp.shutdown(Shutdown::Write);
        let until = Instant::now() + CLOSE_WAIT;
        let mut chunk = vec![0u8; 64 * 1024];
        while Instant::now() < until {
            let read = self.conn.lock().read(&mut chunk);
            match read {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    wait_readable(&[&self.tcp], Duration::from_millis(100));
                }
                Err(_) => return,
            }
        }
    }

    /// Write one whole frame, waiting for a server that is slow to read up to
    /// the project's timeout without progress.
    fn write(&self, mut bytes: &[u8]) -> std::io::Result<()> {
        let patience = webprobe_support::dns::wait(webprobe_support::dns::read_timeout_ms());
        let mut until = Instant::now() + patience;
        loop {
            // TLS may still hold what it took: only a flush says it is out.
            let done = if bytes.is_empty() {
                self.conn.lock().flush().map(|()| None)
            } else {
                self.conn.lock().write(bytes).map(Some)
            };
            match done {
                Ok(None) => return Ok(()),
                Ok(Some(0)) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(Some(n)) => {
                    bytes = &bytes[n..];
                    until = Instant::now() + patience;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() > until {
                        return Err(std::io::ErrorKind::TimedOut.into());
                    }
                    wait_writable(&self.tcp, Duration::from_millis(100));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Write what is asked for, in order, until the socket ends.
fn write_loop(
    wire: &Wire,
    asked: &mpsc::Receiver<Out>,
    pongs: &AtomicUsize,
    id: u64,
    back: &BridgeLink,
) {
    let mut unreported = 0;
    // Set once a close went out: nothing but pongs follows it.
    let mut closing: Option<Instant> = None;
    loop {
        let next = match closing {
            None => asked
                .recv()
                .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
            Some(until) => asked.recv_timeout(until.saturating_duration_since(Instant::now())),
        };
        let written = match next {
            Ok(Out::Message { binary, payload }) => {
                unreported += payload.len() + PER_MESSAGE;
                if closing.is_some() {
                    Ok(())
                } else {
                    wire.write(&net::ws_frame(
                        if binary { 0x82 } else { 0x81 },
                        &payload,
                        true,
                    ))
                }
            }
            Ok(Out::Pong(payload)) => {
                pongs.fetch_sub(1, Ordering::Relaxed);
                wire.write(&net::ws_frame(0x8a, &payload, true))
            }
            Ok(Out::Close) if closing.is_some() => Ok(()),
            Ok(Out::Close) => {
                closing = Some(Instant::now() + CLOSE_WAIT);
                wire.write(&net::ws_close_frame(1000, "", true))
            }
            Ok(Out::Last(frame)) => {
                if closing.is_none() {
                    let _ = wire.write(&frame);
                }
                return;
            }
            // The server did not answer the close in time.
            Err(mpsc::RecvTimeoutError::Timeout) => return wire.end(),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        if written.is_err() {
            // The reader sees the end and tells the extension.
            return wire.end();
        }
        if unreported >= REPORT {
            let line = json!({"type": "ws.client-written", "socket": id, "bytes": unreported});
            let _ = back.send(line.to_string());
            unreported = 0;
        }
    }
}

/// How reading ended.
enum End {
    /// The connection is over.
    Gone,
    /// The server closed, with this code (empty for none).
    Closed(Vec<u8>),
    /// WebProbe closes, with this code and reason.
    Fault(u16, &'static str),
}

const TOO_BIG: End = End::Fault(1009, "a message is over the 16 MiB limit");

/// The message a fragment belongs to.
struct Partial {
    binary: bool,
    compressed: bool,
    payload: Vec<u8>,
}

struct Reader<'a> {
    id: u64,
    wire: &'a Wire,
    window: &'a Window,
    out: &'a mpsc::Sender<Out>,
    pongs: &'a AtomicUsize,
    back: &'a BridgeLink,
    /// The server's compression, if one was agreed, and whether it starts
    /// afresh with each message.
    deflate: Option<(flate2::Decompress, bool)>,
    partial: Option<Partial>,
}

impl Reader<'_> {
    /// Read until the socket ends, passing messages on.
    fn run(&mut self) -> End {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let read = self.wire.conn.lock().read(&mut chunk);
            match read {
                Ok(0) => return End::Gone,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // A write can take in bytes that TLS then holds, which
                    // the socket does not show: look again soon.
                    wait_readable(&[&self.wire.tcp], Duration::from_millis(100));
                    continue;
                }
                Err(_) => return End::Gone,
            }
            let mut used = 0;
            loop {
                let rest = &buf[used..];
                match net::ws_frame_header(rest) {
                    Some((_, _, _, len)) if len > net::MAX_WS_FRAME => return TOO_BIG,
                    Some(_) => {}
                    None => break,
                }
                let Some((first, payload, n)) = net::ws_parse_frame(rest) else {
                    break;
                };
                used += n;
                if let Some(end) = self.frame(first, payload) {
                    return end;
                }
            }
            buf.drain(..used);
        }
    }

    fn frame(&mut self, first: u8, payload: Vec<u8>) -> Option<End> {
        const PROTOCOL: Option<End> = Some(End::Fault(1002, "protocol error"));
        match first & 0x0f {
            0x8 => return Some(End::Closed(payload.into_iter().take(2).collect())),
            0x9 => {
                if self.pongs.fetch_add(1, Ordering::Relaxed) < MAX_PONGS {
                    let _ = self.out.send(Out::Pong(payload));
                } else {
                    self.pongs.fetch_sub(1, Ordering::Relaxed);
                }
                return None;
            }
            0xa => return None,
            op @ (0x1 | 0x2) if self.partial.is_none() => {
                let compressed = first & 0x40 != 0;
                if compressed && self.deflate.is_none() {
                    return PROTOCOL;
                }
                self.partial = Some(Partial {
                    binary: op == 0x2,
                    compressed,
                    payload,
                });
            }
            0x0 => match &mut self.partial {
                Some(p) if p.payload.len() + payload.len() > net::WS_MAX_MESSAGE => {
                    return Some(TOO_BIG);
                }
                Some(p) => p.payload.extend_from_slice(&payload),
                None => return PROTOCOL,
            },
            _ => return PROTOCOL,
        }
        if first & 0x80 == 0 {
            return None;
        }
        let whole = self.partial.take()?;
        let payload = match (&mut self.deflate, whole.compressed) {
            (Some((z, reset)), true) => match net::ws_inflate(z, *reset, &whole.payload) {
                Some(plain) => plain,
                None => {
                    return Some(End::Fault(
                        1009,
                        "a compressed message is damaged or over the 16 MiB limit",
                    ));
                }
            },
            _ => whole.payload,
        };
        if !self.window.take(payload.len() + PER_MESSAGE) {
            return Some(End::Gone);
        }
        let line = json!({
            "type": "ws.client-message", "socket": self.id,
            "binary": whole.binary, "payload": b64_encode(&payload),
        });
        // The writer to the sidecar is gone with the sidecar.
        self.back.send(line.to_string()).err().map(|_| End::Gone)
    }
}

#[cfg(test)]
mod tests;
