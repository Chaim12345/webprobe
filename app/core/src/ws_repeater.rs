//! WebSocket Repeater (R-07): send messages over a WebSocket and watch the
//! replies, as Burp's Repeater does for a WebSocket message sent from
//! Proxy > WebSockets history.
//!
//! A session either attaches to a live proxied connection (messages go to
//! the server or to the client, injected into the Proxy's relay), or owns a
//! connection of its own, opened from an editable upgrade request (Burp's
//! "clone" / "reconnect"; such a connection can only send to the server).
//! Each session keeps its own message list (sent and received), separate
//! from Proxy history.

use crate::sync::Mutex;
use std::collections::VecDeque;
use std::io::Read;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};

use crate::idle_backoff::IdleBackoff;
use crate::net::{self, Shared};

/// One message of a session's history pane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsRepMessage {
    /// To the server (true) or to the client / from the server (false).
    pub to_server: bool,
    /// Sent from Repeater (true) or received (false).
    pub sent: bool,
    /// "text", "binary", "ping", "pong", "close".
    pub opcode: String,
    pub payload: Vec<u8>,
    pub ts: u64,
}

/// A session keeps its newest messages, within these limits.
pub(crate) const MAX_MESSAGES: usize = 10_000;
pub(crate) const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default)]
struct Kept {
    list: VecDeque<WsRepMessage>,
    /// The payload bytes of `list`.
    bytes: usize,
    /// How many older ones made room.
    dropped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsRepState {
    Disconnected,
    Connecting,
    Connected,
    Closed(String),
}

pub struct WsSession {
    pub id: u64,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// The upgrade request (editable before connecting).
    pub handshake: Mutex<String>,
    /// The proxied connection this session is attached to, if any.
    pub attached: Option<u64>,
    state: Mutex<WsRepState>,
    messages: Mutex<Kept>,
    stamp: AtomicU64,
    /// Frames for the own connection's writer thread.
    out: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    /// Tells the own connection's thread to stop. Held while `generation`
    /// changes and while a connection reports its state, so a close and a
    /// connect that ends at that moment do not cross.
    stop: Mutex<Option<Arc<AtomicBool>>>,
    /// Identifies the current owned connection; stale reader threads must
    /// not close a later reconnect.
    generation: AtomicU64,
    /// What the session sends by itself, when it has such a part to play.
    script: Mutex<Option<Script>>,
}

/// The part of a protocol a session plays by itself on a connection of its
/// own, so that the tester does not have to answer by hand in time: a
/// GraphQL subscription's first message, its start once the server has
/// accepted the connection, and the answers to the server's pings. What it
/// sends is in the message list like anything else sent.
pub struct Script {
    /// Asked each time a connection is open: the text messages to send
    /// first. A script that keeps count of a connection starts again here.
    pub on_open: Opened,
    /// The text messages to send for one the server sent.
    pub answer: Answer,
}

/// What to send first on a new connection.
pub type Opened = Box<dyn FnMut() -> Vec<String> + Send>;
/// What to send for a text message from the server.
pub type Answer = Box<dyn FnMut(&[u8]) -> Vec<String> + Send>;

impl WsSession {
    pub fn state(&self) -> WsRepState {
        self.state.lock().clone()
    }

    fn set_state(&self, s: WsRepState) {
        *self.state.lock() = s;
        self.stamp.fetch_add(1, Ordering::SeqCst);
    }

    pub fn messages(&self) -> Vec<WsRepMessage> {
        self.messages.lock().list.iter().cloned().collect()
    }

    /// How many messages the session has, and how many older ones it no
    /// longer keeps.
    pub fn message_count(&self) -> (usize, usize) {
        let kept = self.messages.lock();
        (kept.list.len(), kept.dropped)
    }

    /// The messages at these places of the list, without copying them.
    pub fn each_message(&self, places: Range<usize>, show: impl FnMut(&WsRepMessage)) {
        let kept = self.messages.lock();
        let shown = kept.list.iter().skip(places.start).take(places.len());
        shown.for_each(show);
    }

    /// Changes whenever the state or the message list changes.
    pub fn stamp(&self) -> u64 {
        self.stamp.load(Ordering::SeqCst)
    }

    pub(crate) fn push(&self, m: WsRepMessage) {
        {
            let mut kept = self.messages.lock();
            kept.bytes += m.payload.len();
            kept.list.push_back(m);
            while kept.list.len() > MAX_MESSAGES
                || (kept.bytes > MAX_MESSAGE_BYTES && kept.list.len() > 1)
            {
                let Some(oldest) = kept.list.pop_front() else {
                    break;
                };
                kept.bytes -= oldest.payload.len();
                kept.dropped += 1;
            }
        }
        self.stamp.fetch_add(1, Ordering::SeqCst);
    }

    /// What the session's script sends for a text message from the server.
    fn answers(&self, message: &[u8]) -> Vec<String> {
        match self.script.lock().as_mut() {
            Some(script) => (script.answer)(message),
            None => Vec::new(),
        }
    }

    /// Whether messages can go to the client (only on a proxied connection).
    pub fn can_send_to_client(&self) -> bool {
        self.attached.is_some()
    }
}

/// The live sessions (newest tab last), from `Shared::tool_state`.
pub fn sessions(shared: &Shared) -> Vec<Arc<WsSession>> {
    shared.tool_state.get().unwrap_or_default()
}

/// The session with this id, when it is still live.
pub fn session_by_id(shared: &Shared, id: u64) -> Option<Arc<WsSession>> {
    sessions(shared).into_iter().find(|s| s.id == id)
}

/// A new session, listed in `Shared::tool_state`. `attached`: a live
/// proxied connection (`Shared::ws_live`) to send over.
pub fn new_session(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    handshake: &str,
    attached: Option<u64>,
) -> Arc<WsSession> {
    let state = if attached.is_some_and(|s| shared.ws.live.lock().contains_key(&s)) {
        WsRepState::Connected
    } else {
        WsRepState::Disconnected
    };
    let s = Arc::new(WsSession {
        id: shared.ws.next_socket.fetch_add(1, Ordering::SeqCst),
        host: host.to_string(),
        port,
        tls,
        handshake: Mutex::new(handshake.to_string()),
        attached: attached.filter(|_| state == WsRepState::Connected),
        state: Mutex::new(state),
        messages: Mutex::new(Kept::default()),
        stamp: AtomicU64::new(0),
        out: Mutex::new(None),
        stop: Mutex::new(None),
        generation: AtomicU64::new(0),
        script: Mutex::new(None),
    });
    let mut all = sessions(shared);
    all.push(Arc::clone(&s));
    shared.tool_state.insert(all);
    s
}

/// A session for a message of Proxy > WebSockets history: attached to its
/// connection while that is live, else ready to open a new one with the
/// connection's upgrade request.
pub fn from_history(shared: &Shared, socket: u64, host: &str, tls_hint: bool) -> Arc<WsSession> {
    let live = shared.ws.live.lock().get(&socket).cloned();
    if let Some(live) = live {
        return new_session(
            shared,
            &live.host,
            live.port,
            live.tls,
            &String::from_utf8_lossy(&live.handshake),
            Some(socket),
        );
    }
    let handshake = shared.ws.history.upgrade_request(socket);
    let handshake = handshake.map(|e| e.text().into_owned());
    let (h, port) = net::split_h_p(host, if tls_hint { 443 } else { 80 });
    let handshake = handshake.unwrap_or_else(|| format!("GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"));
    new_session(shared, &h, port, tls_hint || port == 443, &handshake, None)
}

/// A session that will play a GraphQL subscription once it is connected
/// ([`connect`]): the upgrade request names the protocol and carries the
/// endpoint's headers, the connection's first message is sent when it opens,
/// the operation when the server accepts the connection, and a ping is
/// answered. The events then arrive as messages of the session. Each
/// reconnect does the same again. `init` is the payload of the connection's
/// first message: an empty object, or what the server wants there (a
/// token). It is sent and shown in the session's messages, and kept nowhere
/// else: a saved project holds a session's upgrade request, not its
/// messages.
pub fn subscription(
    shared: &Shared,
    endpoint: &crate::graphql::Endpoint,
    built: &crate::graphql::Built,
    protocol: crate::graphql::WsProtocol,
    init: &serde_json::Value,
) -> Arc<WsSession> {
    use crate::graphql::WsStep;
    let s = new_session(
        shared,
        &endpoint.host,
        endpoint.port,
        endpoint.https,
        &endpoint.websocket_handshake(protocol),
        None,
    );
    let [init, start] = built.websocket_messages_with(protocol, init);
    // The operation is started once on a connection: a server closes one
    // that sends the same id twice. A new connection starts it again.
    let started = Arc::new(AtomicBool::new(false));
    let opened = Arc::clone(&started);
    *s.script.lock() = Some(Script {
        on_open: Box::new(move || {
            opened.store(false, Ordering::SeqCst);
            vec![init.clone()]
        }),
        answer: Box::new(move |message| match protocol.step(message) {
            WsStep::Start if !started.swap(true, Ordering::SeqCst) => vec![start.clone()],
            WsStep::Answer(text) => vec![text],
            WsStep::Start | WsStep::Nothing => Vec::new(),
        }),
    });
    s
}

/// Burp's "Clone": a new session with the same target and upgrade request,
/// on a connection of its own.
pub fn clone_session(shared: &Shared, s: &WsSession) -> Arc<WsSession> {
    let hs = s.handshake.lock().clone();
    new_session(shared, &s.host, s.port, s.tls, &hs, None)
}

/// Why a WebSocket Repeater action failed. The text is what the toast shows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WsRepError {
    #[error("This session uses a proxied connection; clone it to open a new one")]
    ProxiedSession,
    /// The connection or handshake failed (the transport's own words).
    #[error("{0}")]
    Connect(String),
    #[error("{0}")]
    NonBlocking(String),
    #[error("The proxied connection has closed")]
    ProxiedClosed,
    #[error("A connection opened from Repeater can only send to the server")]
    ServerOnly,
    #[error("Not connected")]
    NotConnected,
    #[error("not hex")]
    NotHex,
    #[error("odd number of hex digits")]
    OddHexDigits,
    #[error("not hex: {0}")]
    BadHexPair(String),
}

/// Open (or reopen: Burp's "Reconnect") the session's own connection with
/// its current upgrade request; a reader thread records what arrives.
/// Blocks for the connect and handshake: call it off the UI thread. A
/// [`close`] meanwhile gives the connection up; that is not an error.
pub fn connect(shared: &Arc<Shared>, s: &Arc<WsSession>) -> Result<(), WsRepError> {
    if s.attached.is_some() {
        return Err(WsRepError::ProxiedSession);
    }
    close(s);
    let generation = {
        let _stop = s.stop.lock();
        s.set_state(WsRepState::Connecting);
        s.generation.fetch_add(1, Ordering::SeqCst) + 1
    };
    let hs = s
        .handshake
        .lock()
        .replace("\r\n", "\n")
        .replace('\n', "\r\n");
    let hs = if hs.ends_with("\r\n\r\n") {
        hs
    } else {
        format!("{}\r\n\r\n", hs.trim_end())
    };
    let opened = net::ws_client_connect(shared, &s.host, s.port, s.tls, hs.as_bytes())
        .map_err(WsRepError::Connect)
        .and_then(|(conn, _resp)| match conn.set_nonblocking(true) {
            Ok(()) => Ok(conn),
            Err(e) => Err(WsRepError::NonBlocking(e.to_string())),
        });
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let stop = Arc::new(AtomicBool::new(false));
    let mut conn = {
        let mut current = s.stop.lock();
        if s.generation.load(Ordering::SeqCst) != generation {
            return Ok(());
        }
        match opened {
            Ok(conn) => {
                // What the session says first is queued before anything the
                // tester sends on this connection.
                let first = (s.script.lock().as_mut())
                    .map(|script| (script.on_open)())
                    .unwrap_or_default();
                for text in first {
                    let _ = tx.send(net::ws_frame(0x81, text.as_bytes(), true));
                    s.push(sent_text(text.into_bytes()));
                }
                *s.out.lock() = Some(tx);
                *current = Some(Arc::clone(&stop));
                s.set_state(WsRepState::Connected);
                conn
            }
            Err(e) => {
                s.set_state(WsRepState::Closed(e.to_string()));
                return Err(e);
            }
        }
    };
    let (session, shared) = (Arc::clone(s), Arc::clone(shared));
    crate::util::spawn_contained("ws_repeater", move || {
        let reason = run(&mut conn, &session, &rx, &stop);
        let current = session.stop.lock();
        if session.generation.load(Ordering::SeqCst) == generation {
            session.set_state(WsRepState::Closed(reason));
        }
        drop(current);
        shared.wake();
    });
    Ok(())
}

/// The own connection's loop: write queued frames, read and record server
/// frames (fragments joined), answer pings. Returns why it ended.
fn run(
    conn: &mut net::WsClientConn,
    s: &WsSession,
    rx: &mpsc::Receiver<Vec<u8>>,
    stop: &AtomicBool,
) -> String {
    let mut buf: Vec<u8> = Vec::new();
    let mut partial: Option<(u8, Vec<u8>)> = None;
    let mut chunk = [0u8; 16384];
    let mut backoff = IdleBackoff::standard();
    loop {
        if stop.load(Ordering::SeqCst) {
            let _ = conn.write_frame(&net::ws_close_frame(1000, "", true));
            return "Closed by the user".into();
        }
        let mut progressed = false;
        while let Ok(frame) = rx.try_recv() {
            progressed = true;
            if let Err(e) = conn.write_frame(&frame) {
                return format!("write: {e}");
            }
        }
        match conn.read(&mut chunk) {
            Ok(0) => return "The server closed the connection".into(),
            Ok(n) => {
                progressed = true;
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return format!("read: {e}"),
        }
        while let Some((first, payload, used)) = net::ws_parse_frame(&buf) {
            buf.drain(..used);
            let opcode = first & 0x0f;
            let fin = first & 0x80 != 0;
            let record = |op: u8, p: Vec<u8>| {
                s.push(WsRepMessage {
                    to_server: false,
                    sent: false,
                    opcode: opcode_name(op).into(),
                    payload: p,
                    ts: crate::util::now_secs(),
                })
            };
            match opcode {
                0x9 => {
                    let _ = conn.write_frame(&net::ws_frame(0x8a, &payload, true));
                    record(opcode, payload);
                }
                0x8 => {
                    record(opcode, payload.clone());
                    let _ = conn.write_frame(&net::ws_frame(0x88, &payload, true));
                    return "Closed by the server".into();
                }
                0xa => record(opcode, payload),
                0x1 | 0x2 if fin => {
                    if let Some(why) = received(conn, s, opcode, payload) {
                        return why;
                    }
                }
                0x1 | 0x2 => partial = Some((opcode, payload)),
                0x0 => {
                    if let Some((op, mut p)) = partial.take() {
                        p.extend_from_slice(&payload);
                        if p.len() > net::WS_MAX_MESSAGE {
                            return "Message too big".into();
                        }
                        if fin {
                            if let Some(why) = received(conn, s, op, p) {
                                return why;
                            }
                        } else {
                            partial = Some((op, p));
                        }
                    }
                }
                _ => {}
            }
        }
        if buf.len() > net::WS_MAX_MESSAGE + 16 {
            return "Frame too big".into();
        }
        if let Some(wait) = backoff.observe(progressed) {
            std::thread::sleep(wait);
        }
    }
}

/// A whole text or binary message from the server, in one frame or put
/// together from several: record it, and send what the session's script
/// answers to a text message. Returns why the connection ends, if it does.
fn received(
    conn: &mut net::WsClientConn,
    s: &WsSession,
    opcode: u8,
    payload: Vec<u8>,
) -> Option<String> {
    let answers = if opcode == 0x1 {
        s.answers(&payload)
    } else {
        Vec::new()
    };
    s.push(WsRepMessage {
        to_server: false,
        sent: false,
        opcode: opcode_name(opcode).into(),
        payload,
        ts: crate::util::now_secs(),
    });
    for text in answers {
        if let Err(e) = conn.write_frame(&net::ws_frame(0x81, text.as_bytes(), true)) {
            return Some(format!("write: {e}"));
        }
        s.push(sent_text(text.into_bytes()));
    }
    None
}

/// A text message the session sent to the server.
fn sent_text(payload: Vec<u8>) -> WsRepMessage {
    WsRepMessage {
        to_server: true,
        sent: true,
        opcode: "text".into(),
        payload,
        ts: crate::util::now_secs(),
    }
}

fn opcode_name(op: u8) -> &'static str {
    match op {
        1 => "text",
        2 => "binary",
        8 => "close",
        9 => "ping",
        10 => "pong",
        _ => "other",
    }
}

/// Send a message. `to_server` false needs an attached proxied connection.
/// Frames to the server are masked, to the client not.
pub fn send(
    shared: &Shared,
    s: &WsSession,
    to_server: bool,
    binary: bool,
    payload: &[u8],
) -> Result<(), WsRepError> {
    let frame = net::ws_frame(if binary { 0x82 } else { 0x81 }, payload, to_server);
    match s.attached {
        Some(socket) => {
            let live = shared
                .ws
                .live
                .lock()
                .get(&socket)
                .cloned()
                .ok_or(WsRepError::ProxiedClosed)?;
            live.inject
                .send((to_server, frame))
                .map_err(|_| WsRepError::ProxiedClosed)?;
        }
        None => {
            if !to_server {
                return Err(WsRepError::ServerOnly);
            }
            let out = s.out.lock().clone().ok_or(WsRepError::NotConnected)?;
            if s.state() != WsRepState::Connected {
                return Err(WsRepError::NotConnected);
            }
            out.send(frame).map_err(|_| WsRepError::NotConnected)?;
        }
    }
    s.push(WsRepMessage {
        to_server,
        sent: true,
        opcode: if binary { "binary" } else { "text" }.into(),
        payload: payload.to_vec(),
        ts: crate::util::now_secs(),
    });
    Ok(())
}

/// #1131: close a session and drop it from the registry (its tab closed or
/// the project changed), so no session or reader stays behind.
pub fn forget(shared: &Shared, id: u64) {
    let mut all = sessions(shared);
    if let Some(i) = all.iter().position(|s| s.id == id) {
        close(&all.remove(i));
        shared.tool_state.insert(all);
    }
}

/// [`forget`] every session.
pub fn forget_all(shared: &Shared) {
    for s in sessions(shared) {
        close(&s);
    }
    shared.tool_state.insert(Vec::<Arc<WsSession>>::new());
}

/// Close the session's own connection, or give up the one being opened
/// (attached sessions just detach).
pub fn close(s: &WsSession) {
    let mut current = s.stop.lock();
    if let Some(stop) = current.take() {
        stop.store(true, Ordering::SeqCst);
    } else if s.state() == WsRepState::Connecting {
        s.generation.fetch_add(1, Ordering::SeqCst);
        s.set_state(WsRepState::Closed("Closed by the user".into()));
    }
    *s.out.lock() = None;
}

/// Parse "41 42 ff" / "4142ff" hex into bytes (the binary editor).
pub fn parse_hex(text: &str) -> Result<Vec<u8>, WsRepError> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WsRepError::NotHex);
    }
    if !digits.len().is_multiple_of(2) {
        return Err(WsRepError::OddHexDigits);
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&digits[i..i + 2], 16)
                .map_err(|_| WsRepError::BadHexPair(digits[i..i + 2].to_string()))
        })
        .collect()
}
