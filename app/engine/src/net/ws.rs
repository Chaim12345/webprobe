// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

use webprobe_primitives::idle_backoff::IdleBackoff;

pub fn ws_opcode_name(opcode: u8) -> &'static str {
    match opcode & 0x0f {
        0 => "continuation",
        1 => "text",
        2 => "binary",
        8 => "close",
        9 => "ping",
        10 => "pong",
        _ => "unknown",
    }
}

/// Largest frame payload the relay buffers to parse, record and intercept.
/// Bigger frames are relayed raw (Burp also refuses to hold huge messages).
pub const MAX_WS_FRAME: usize = 16 * 1024 * 1024;

/// Header of one frame: (first byte, masked, payload offset incl. mask,
/// declared payload length). None when the header is incomplete.
pub fn ws_frame_header(buf: &[u8]) -> Option<(u8, bool, usize, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let masked = buf[1] & 0x80 != 0;
    let mut len = (buf[1] & 0x7f) as usize;
    let mut offset = 2;
    if len == 126 {
        if buf.len() < offset + 2 {
            return None;
        }
        len = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
        offset += 2;
    } else if len == 127 {
        if buf.len() < offset + 8 {
            return None;
        }
        let mut wide = [0u8; 8];
        wide.copy_from_slice(&buf[offset..offset + 8]);
        len = usize::try_from(u64::from_be_bytes(wide)).unwrap_or(usize::MAX);
        offset += 8;
    }
    if masked {
        // The mask key is part of the header: without it, it is incomplete.
        if buf.len() < offset + 4 {
            return None;
        }
        offset += 4;
    }
    Some((buf[0], masked, offset, len))
}

/// Parse one complete frame: (opcode, masked, payload, bytes consumed).
/// Text/binary payloads are unmasked; None when more bytes are needed.
pub fn parse_ws_frame(buf: &[u8]) -> Option<(u8, bool, Vec<u8>, usize)> {
    let (first, masked, start, len) = ws_frame_header(buf)?;
    let opcode = first & 0x0f;
    if len > MAX_WS_FRAME {
        return Some((opcode, masked, Vec::new(), buf.len()));
    }
    if buf.len() < start + len {
        return None;
    }
    let mut payload = buf[start..start + len].to_vec();
    if masked {
        let mask = [
            buf[start - 4],
            buf[start - 3],
            buf[start - 2],
            buf[start - 1],
        ];
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Some((opcode, masked, payload, start + len))
}

/// Rebuild a WebSocket frame around a (possibly edited) payload. `first` is
/// the original first byte (FIN, RSV bits and opcode), so a final frame stays
/// final. Client frames must stay masked (the server requires it); server
/// frames are unmasked.
pub fn build_ws_frame(first: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mask_bit = if masked { 0x80u8 } else { 0 };
    let len = payload.len();
    let mut out = vec![first];
    if len > 65_535 {
        out.push(127 | mask_bit);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    } else if len > 125 {
        out.push(126 | mask_bit);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push((len as u8) | mask_bit);
    }
    if masked {
        // RFC 6455 5.3: a fresh, unpredictable key per frame.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        let mut x = nanos ^ (len as u64).rotate_left(17) ^ 0x2545_F491_4F6C_DD1D;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let mask = (x as u32).to_be_bytes();
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// Largest WebSocket message (all its fragments) the relay assembles;
/// a bigger one closes the connection with 1009 (Message Too Big).
pub const MAX_WS_MESSAGE: usize = MAX_WS_FRAME;

/// A message being assembled from its fragments.
pub struct WsPartial {
    /// First frame's first byte (opcode, RSV1 for permessage-deflate).
    first: u8,
    payload: Vec<u8>,
    /// The frames as received, forwarded unchanged when nothing changed.
    raw: Vec<u8>,
}

/// One direction of a relayed WebSocket: bytes of an incomplete frame, the
/// message being assembled, and the connection's extensions.
#[derive(Default)]
pub struct WsStream {
    pub buf: Vec<u8>,
    /// Extensions whose handlers watch this socket.
    watch: Option<Arc<WsWatch>>,
    /// The connection (for history rows).
    socket: u64,
    partial: Option<WsPartial>,
    /// permessage-deflate negotiated: this direction's inflater, and
    /// whether the sender resets its context per message.
    inflate: Option<(flate2::Decompress, bool)>,
    /// A close (1009 or protocol error) was sent: drop everything after.
    closed: bool,
    /// The message the user has in the intercept. What comes behind it waits
    /// in `buf`; the other direction goes on.
    held: Option<WsHeld>,
    /// How far `buf` was searched for control frames behind that message.
    searched: usize,
}

/// A message on its way through the relay: what is left to do is to record
/// and forward it.
struct WsReady {
    opcode: u8,
    /// The frames as received, forwarded unchanged when nothing changed.
    raw: Vec<u8>,
    payload: Vec<u8>,
    changed: bool,
    ann: webprobe_support::ext::Annotations,
}

/// A message in the intercept, and where its verdict arrives.
struct WsHeld {
    id: u64,
    verdict: mpsc::Receiver<Option<Vec<u8>>>,
    message: WsReady,
}

impl WsStream {
    pub fn watched(watch: &Option<Arc<WsWatch>>) -> Self {
        WsStream {
            watch: watch.clone(),
            ..Default::default()
        }
    }

    /// One direction of connection `socket`; `deflate` = Some(no context
    /// takeover for this sender) when permessage-deflate was negotiated.
    pub fn new(watch: &Option<Arc<WsWatch>>, socket: u64, deflate: Option<bool>) -> Self {
        WsStream {
            watch: watch.clone(),
            socket,
            inflate: deflate.map(|nct| (flate2::Decompress::new(false), nct)),
            ..Default::default()
        }
    }
}

/// What a chunk of WebSocket bytes produced: bytes for the destination,
/// bytes back to the sender (a close the proxy sends), and whether the
/// connection is over.
#[derive(Default, Debug)]
pub struct WsOut {
    pub forward: Vec<u8>,
    pub back: Vec<u8>,
    pub closed: bool,
}

/// The largest WebSocket message the proxy and Repeater assemble.
pub const WS_MAX_MESSAGE: usize = MAX_WS_MESSAGE;

/// One WebSocket frame around `payload` (`first`: FIN, RSV and opcode).
pub fn ws_frame(first: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    build_ws_frame(first, payload, masked)
}

/// The first complete frame of `buf`: (first byte, unmasked payload, bytes
/// used). None while incomplete; a frame over the limit comes back with an
/// empty payload.
pub fn ws_parse_frame(buf: &[u8]) -> Option<(u8, Vec<u8>, usize)> {
    let (_, _, payload, used) = parse_ws_frame(buf)?;
    Some((buf[0], payload, used))
}

/// A close frame with `code` and `reason`, masked when a client sends it.
pub fn ws_close_frame(code: u16, reason: &str, masked: bool) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(reason.as_bytes());
    build_ws_frame(0x88, &p, masked)
}

/// The permessage-deflate parameters a 101 response agreed to:
/// (client no context takeover, server no context takeover).
pub fn ws_deflate_agreed(response: &[u8]) -> Option<(bool, bool)> {
    let parts = util::parse_http(response);
    let ext = parts
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Sec-WebSocket-Extensions"))
        .map(|(_, v)| v.clone())
        .collect::<Vec<_>>()
        .join(",");
    ext.split(',').find_map(|e| {
        let mut params = e.split(';').map(|p| p.trim().to_ascii_lowercase());
        (params.next()? == "permessage-deflate").then(|| {
            let rest: Vec<String> = params.collect();
            (
                rest.iter().any(|p| p == "client_no_context_takeover"),
                rest.iter().any(|p| p == "server_no_context_takeover"),
            )
        })
    })
}

/// Burp's "Strip Sec-WebSocket-Extensions headers in incoming requests"
/// (proxy.miscellaneous, default on): with the header gone no extension
/// (permessage-deflate) is negotiated, so both peers see plain frames.
pub fn ws_strip_extensions(req: &[u8]) -> Vec<u8> {
    let Some(end) = util::find_head_end(req) else {
        return req.to_vec();
    };
    let head = String::from_utf8_lossy(&req[..end]);
    let mut out = String::new();
    for line in head.split("\r\n") {
        if line
            .to_ascii_lowercase()
            .starts_with("sec-websocket-extensions:")
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    // `head` ended with its blank line: one CRLF pair too many now.
    while out.ends_with("\r\n\r\n\r\n") {
        out.pop();
        out.pop();
    }
    let mut v = out.into_bytes();
    v.extend_from_slice(&req[end..]);
    v
}

/// Inflate one permessage-deflate message (RFC 7692 §7.2.2), bounded by
/// [`MAX_WS_MESSAGE`]. None when the data is not valid or too big.
pub fn ws_inflate(z: &mut flate2::Decompress, reset: bool, data: &[u8]) -> Option<Vec<u8>> {
    if reset {
        z.reset(false);
    }
    let mut input = data.to_vec();
    input.extend_from_slice(&[0, 0, 0xff, 0xff]);
    let mut out: Vec<u8> = Vec::new();
    let mut at = 0;
    loop {
        if out.capacity() - out.len() < 32 * 1024 {
            out.reserve(64 * 1024);
        }
        let (in0, out0) = (z.total_in(), z.total_out());
        let status = z
            .decompress_vec(&input[at..], &mut out, flate2::FlushDecompress::Sync)
            .ok()?;
        at += (z.total_in() - in0) as usize;
        if out.len() > MAX_WS_MESSAGE {
            return None;
        }
        if at >= input.len() || status == flate2::Status::StreamEnd {
            return Some(out);
        }
        if z.total_in() == in0 && z.total_out() == out0 && out.capacity() > out.len() {
            return None;
        }
    }
}

/// The extensions watching one proxied WebSocket (Montoya proxy WebSocket
/// creation and message handlers). Dropping the last reference (both
/// directions closed) tells them the socket closed.
pub struct WsWatch {
    socket: u64,
    hooks: Vec<Arc<dyn webprobe_support::ext::ProxyHooks>>,
}

impl WsWatch {
    /// `socket` is the connection's own id, the one `ws.live` lists it
    /// under: the extension's ProxyWebSocket sends and closes by it, so a
    /// fresh id here left every send failing as closed (#865).
    pub fn open(
        shared: &Shared,
        socket: u64,
        host: &str,
        port: u16,
        secure: bool,
        upgrade: &[u8],
    ) -> Option<Arc<WsWatch>> {
        let exts = shared.ext_hooks.lock().active_hooks();
        if exts.is_empty() {
            return None;
        }
        let svc = webprobe_support::ext::HttpService::new(host, port, secure);
        let hooks: Vec<_> = exts
            .into_iter()
            .filter(|e| e.ws_open(socket, &svc, upgrade))
            .collect();
        (!hooks.is_empty()).then(|| Arc::new(WsWatch { socket, hooks }))
    }

    /// Run one data message through every watching extension; the first
    /// drop wins, the last intercept verdict counts.
    fn message(
        &self,
        stage: webprobe_support::ext::WsStage,
        to_server: bool,
        binary: bool,
        payload: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> webprobe_support::ext::WsVerdict {
        use webprobe_support::ext::WsVerdict;
        let mut verdict = WsVerdict::Continue;
        for h in &self.hooks {
            match h.ws_message(self.socket, stage, to_server, binary, payload, ann) {
                WsVerdict::Drop => return WsVerdict::Drop,
                WsVerdict::Continue => {}
                v => verdict = v,
            }
        }
        verdict
    }
}

impl Drop for WsWatch {
    fn drop(&mut self) {
        for h in &self.hooks {
            h.ws_close(self.socket);
        }
    }
}

/// Burp holds a WebSocket message when Intercept is on and the direction is
/// enabled in Proxy settings > WebSocket interception rules.
pub fn ws_should_hold(shared: &Shared, client_to_server: bool) -> bool {
    shared.intercept.on.load(Ordering::SeqCst)
        && if client_to_server {
            shared.ws.intercept_client.load(Ordering::SeqCst)
        } else {
            shared.ws.intercept_server.load(Ordering::SeqCst)
        }
}

/// Relay one chunk of a WebSocket stream in one direction (bytes for the
/// destination only; see [`ws_relay_chunk`]).
pub fn intercept_ws_stream(
    shared: &Shared,
    host: &str,
    chunk: &[u8],
    st: &mut WsStream,
    client_to_server: bool,
) -> Vec<u8> {
    ws_relay_chunk(shared, host, chunk, st, client_to_server).forward
}

/// Relay one chunk of a WebSocket stream in one direction. Frames are
/// parsed as they complete; data messages are assembled from their
/// fragments (control frames in between pass at once), inflated when
/// permessage-deflate is on, and then go through extension handlers,
/// WebSocket match and replace, interception and history as one message.
/// An unchanged message is forwarded as its original frames, byte for
/// byte; a changed one as a single frame. A frame or message over
/// [`MAX_WS_MESSAGE`] closes both sides with 1009; a fragment out of place
/// with 1002.
pub fn ws_relay_chunk(
    shared: &Shared,
    host: &str,
    chunk: &[u8],
    st: &mut WsStream,
    client_to_server: bool,
) -> WsOut {
    ws_relay_chunk_alive(shared, host, chunk, st, client_to_server, &|| true)
}

/// [`ws_relay_chunk`], which waits for the user's verdict on a held message
/// and lets it go when `alive` says either side of the connection closed.
pub fn ws_relay_chunk_alive(
    shared: &Shared,
    host: &str,
    chunk: &[u8],
    st: &mut WsStream,
    client_to_server: bool,
    alive: &dyn Fn() -> bool,
) -> WsOut {
    let mut all = ws_relay_on(shared, host, chunk, st, client_to_server);
    while let Some(held) = st.held.take() {
        let verdict = intercept_wait(shared, held.id, &held.verdict, alive);
        all.forward.extend(ws_release(
            shared,
            host,
            st,
            held,
            verdict,
            client_to_server,
        ));
        let out = ws_relay_on(shared, host, &[], st, client_to_server);
        all.forward.extend(out.forward);
        all.back.extend(out.back);
        all.closed |= out.closed;
    }
    all
}

/// The work of [`ws_relay_chunk`] that needs no waiting: a message for the
/// intercept is put there and stays in `st`, with all that comes behind it,
/// until a later call finds its verdict. Pings and pongs pass it: a peer that
/// hears none while the user reads would end the connection.
fn ws_relay_on(
    shared: &Shared,
    host: &str,
    chunk: &[u8],
    st: &mut WsStream,
    client_to_server: bool,
) -> WsOut {
    let mut out = WsOut::default();
    if st.closed {
        out.closed = true;
        return out;
    }
    let direction = if client_to_server {
        "client -> server"
    } else {
        "server -> client"
    };
    st.buf.extend_from_slice(chunk);
    if let Some(held) = st.held.take() {
        let verdict = match held.verdict.try_recv() {
            Err(mpsc::TryRecvError::Empty) => {
                st.held = Some(held);
                out.forward = ws_pass_control(shared, host, st, client_to_server);
                return out;
            }
            Ok(verdict) => verdict,
            Err(mpsc::TryRecvError::Disconnected) => None,
        };
        out.forward = ws_release(shared, host, st, held, verdict, client_to_server);
    }
    let fail = |st: &mut WsStream, out: &mut WsOut, code: u16, why: &str| {
        shared.log(&format!(
            "WebSocket to {host} closed by the proxy ({code}): {why}"
        ));
        // Destination and sender both get a close; masking follows the
        // direction each frame travels.
        out.forward
            .extend(ws_close_frame(code, why, client_to_server));
        out.back
            .extend(ws_close_frame(code, why, !client_to_server));
        out.closed = true;
        st.closed = true;
        st.buf.clear();
        st.partial = None;
    };
    while let Some((first, masked, start, len)) = ws_frame_header(&st.buf) {
        let opcode = first & 0x0f;
        let control = opcode >= 0x8;
        if first & 0x30 != 0
            || (control && (first & 0x70 != 0 || first & 0x80 == 0 || len > 125))
            || matches!(opcode, 0x3..=0x7 | 0xb..=0xf)
            || masked != client_to_server
        {
            fail(st, &mut out, 1002, "invalid WebSocket frame");
            return out;
        }
        if len > MAX_WS_MESSAGE {
            fail(st, &mut out, 1009, "frame too big");
            return out;
        }
        if st.buf.len() < start + len {
            break;
        }
        let raw: Vec<u8> = st.buf.drain(..start + len).collect();
        let Some((_, _, payload, _)) = parse_ws_frame(&raw) else {
            break;
        };
        let opcode = first & 0x0f;
        let fin = first & 0x80 != 0;
        if opcode >= 0x8 {
            // Control frames (close, ping, pong) pass at once, also between
            // the fragments of a message, and are recorded.
            ws_record(
                shared,
                host,
                st.socket,
                direction,
                ws_opcode_name(opcode),
                &payload,
            );
            out.forward.extend_from_slice(&raw);
            continue;
        }
        match (opcode, st.partial.as_mut()) {
            (0, Some(p)) => {
                if p.payload.len() + payload.len() > MAX_WS_MESSAGE {
                    fail(st, &mut out, 1009, "message too big");
                    return out;
                }
                p.payload.extend_from_slice(&payload);
                p.raw.extend_from_slice(&raw);
            }
            (1 | 2, None) => {
                st.partial = Some(WsPartial {
                    first,
                    payload,
                    raw,
                })
            }
            (0, None) => {
                fail(st, &mut out, 1002, "continuation frame without a message");
                return out;
            }
            (1 | 2, Some(_)) => {
                fail(st, &mut out, 1002, "new message before the last one ended");
                return out;
            }
            _ => {
                // Reserved opcodes: relayed untouched, as received.
                ws_record(
                    shared,
                    host,
                    st.socket,
                    direction,
                    ws_opcode_name(opcode),
                    &payload,
                );
                out.forward.extend_from_slice(&raw);
                continue;
            }
        }
        if !fin {
            continue;
        }
        let Some(msg) = st.partial.take() else {
            continue;
        };
        match ws_message(shared, host, st, msg, client_to_server) {
            Ok(bytes) => out.forward.extend(bytes),
            Err((code, why)) => {
                fail(st, &mut out, code, &why);
                return out;
            }
        }
        if st.held.is_some() {
            out.forward
                .extend(ws_pass_control(shared, host, st, client_to_server));
            break;
        }
    }
    out
}

/// Take the pings and pongs behind a held message out of the buffer, to go on
/// before it. Everything else stays where it is.
fn ws_pass_control(
    shared: &Shared,
    host: &str,
    st: &mut WsStream,
    client_to_server: bool,
) -> Vec<u8> {
    let direction = if client_to_server {
        "client -> server"
    } else {
        "server -> client"
    };
    let mut pass = Vec::new();
    while let Some((first, masked, start, len)) = ws_frame_header(&st.buf[st.searched..]) {
        let end = st.searched.saturating_add(start).saturating_add(len);
        if end > st.buf.len() {
            break;
        }
        // With FIN and without RSV bits: 0x89 is a ping, 0x8a a pong.
        if !matches!(first, 0x89 | 0x8a) || len > 125 || masked != client_to_server {
            st.searched = end;
            continue;
        }
        let raw: Vec<u8> = st.buf.drain(st.searched..end).collect();
        if let Some((opcode, _, payload, _)) = parse_ws_frame(&raw) {
            let name = ws_opcode_name(opcode);
            ws_record(shared, host, st.socket, direction, name, &payload);
        }
        pass.extend(raw);
    }
    pass
}

pub fn ws_record(
    shared: &Shared,
    host: &str,
    socket: u64,
    direction: &str,
    opcode: &str,
    payload: &[u8],
) -> u64 {
    push_ws_in(shared, socket, host, direction, opcode, payload)
}

/// One complete data message: inflate, extension handlers, match and
/// replace, interception, history; the bytes to forward (empty when it was
/// dropped, or put into the intercept: then `st` holds it).
fn ws_message(
    shared: &Shared,
    host: &str,
    st: &mut WsStream,
    msg: WsPartial,
    client_to_server: bool,
) -> Result<Vec<u8>, (u16, String)> {
    let direction = if client_to_server {
        "client -> server"
    } else {
        "server -> client"
    };
    let opcode = msg.first & 0x0f;
    let binary = opcode == 0x2;
    let compressed = msg.first & 0x40 != 0;
    let mut payload = msg.payload;
    // permessage-deflate: shown and edited inflated, forwarded plain (RSV1
    // clear), so the receiver's inflate context is never involved.
    let mut changed = false;
    if compressed {
        let Some((z, reset)) = st.inflate.as_mut() else {
            return Err((1002, "compressed message without permessage-deflate".into()));
        };
        payload = ws_inflate(z, *reset, &payload)
            .ok_or((1009, "compressed message invalid or too big".to_string()))?;
        changed = true;
    }
    let mut hold = ws_should_hold(shared, client_to_server)
        && (!shared.ws.intercept_in_scope.load(Ordering::SeqCst) || ws_in_scope(shared, host));
    let watch = st.watch.clone();
    let mut ann = webprobe_support::ext::Annotations::default();
    if let Some(w) = &watch {
        let before = payload.clone();
        match w.message(
            webprobe_support::ext::WsStage::Received,
            client_to_server,
            binary,
            &mut payload,
            &mut ann,
        ) {
            webprobe_support::ext::WsVerdict::Drop => {
                shared.log(&format!(
                    "An extension dropped a WebSocket message ({direction}, {host})"
                ));
                return Ok(Vec::new());
            }
            webprobe_support::ext::WsVerdict::Intercept => hold = true,
            webprobe_support::ext::WsVerdict::DoNotIntercept => hold = false,
            webprobe_support::ext::WsVerdict::Continue => {}
        }
        changed |= payload != before;
    }
    // WebSocket match and replace (Proxy settings), before interception as
    // for HTTP messages.
    if (!shared.ws.rules_in_scope_only.load(Ordering::SeqCst) || ws_in_scope(shared, host))
        && let Some(new) = ws_rules_applied(shared, client_to_server, binary, &payload)
    {
        payload = new;
        changed = true;
    }
    let message = WsReady {
        opcode,
        raw: msg.raw,
        payload,
        changed,
        ann,
    };
    if hold {
        let id = shared.next_queue_item_id();
        let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>();
        shared.intercept.queue.lock().push(InterceptItem::new(
            id,
            host,
            0,
            message.payload.clone(),
            tx,
            InterceptKind::WebSocket {
                to_server: client_to_server,
            },
        ));
        shared.wake();
        shared.log(&format!("Intercepted WebSocket message queued (id {id})"));
        st.searched = 0;
        st.held = Some(WsHeld {
            id,
            verdict: rx,
            message,
        });
        return Ok(Vec::new());
    }
    Ok(ws_deliver(shared, host, st, message, client_to_server))
}

/// The user's verdict on a held message: the bytes to forward, empty when it
/// was dropped (`None`).
fn ws_release(
    shared: &Shared,
    host: &str,
    st: &WsStream,
    held: WsHeld,
    verdict: Option<Vec<u8>>,
    client_to_server: bool,
) -> Vec<u8> {
    let mut message = held.message;
    let Some(payload) = verdict else {
        shared.log(&format!(
            "Intercepted WebSocket message dropped (id {})",
            held.id
        ));
        return Vec::new();
    };
    if payload != message.payload {
        message.payload = payload;
        message.changed = true;
    }
    ws_deliver(shared, host, st, message, client_to_server)
}

/// The rest of a message's way: history, and the extensions' last word.
fn ws_deliver(
    shared: &Shared,
    host: &str,
    st: &WsStream,
    message: WsReady,
    client_to_server: bool,
) -> Vec<u8> {
    let direction = if client_to_server {
        "client -> server"
    } else {
        "server -> client"
    };
    let WsReady {
        opcode,
        raw,
        mut payload,
        mut changed,
        mut ann,
    } = message;
    // History keeps the message as the received stage, match and replace
    // and interception left it, with its annotations; the to-be-sent stage
    // comes after (Burp 2026.7.1, golden montoya-websocket: a message an
    // extension's MessageHandler drops on its way to the server is still in
    // history, unedited).
    let hid = ws_record(
        shared,
        host,
        st.socket,
        direction,
        ws_opcode_name(opcode),
        &payload,
    );
    if !ann.notes.is_empty() || ann.highlight.is_some() {
        shared.ws.annotations.lock().insert(hid, ann.clone());
    }
    if let Some(w) = &st.watch {
        let before = payload.clone();
        if w.message(
            webprobe_support::ext::WsStage::ToBeSent,
            client_to_server,
            opcode == 0x2,
            &mut payload,
            &mut ann,
        ) == webprobe_support::ext::WsVerdict::Drop
        {
            shared.log(&format!(
                "An extension dropped a WebSocket message ({direction}, {host})"
            ));
            return Vec::new();
        }
        changed |= payload != before;
    }
    if !changed {
        return raw;
    }
    shared.ws.edited.lock().insert(hid);
    // One final frame, RSV bits clear, masked when it goes to the server.
    build_ws_frame(0x80 | opcode, &payload, client_to_server)
}

/// A message after the WebSocket match and replace rules; None when none of
/// them changed it. With conversion tags switched on for the rules, the tags
/// make the replacements.
fn ws_rules_applied(
    shared: &Shared,
    to_server: bool,
    binary: bool,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let held = shared.ws.rules.lock();
    if held.is_empty() {
        return None;
    }
    let Some(tags) = super::rule_text().and_then(|tags| tags.ws_replacements(shared)) else {
        return held.apply(to_server, binary, payload);
    };
    // Tags can take a while: the other connections do not wait for them.
    let rules = held.clone();
    drop(held);
    rules.apply_made(to_server, binary, payload, Some(&*tags))
}

/// Whether a WebSocket host is in the Target scope (either scheme).
pub fn ws_in_scope(shared: &Shared, host: &str) -> bool {
    in_scope(shared, &format!("http://{host}/")) || in_scope(shared, &format!("https://{host}/"))
}

/// One upgraded WebSocket connection: its id (history rows), the
/// extensions watching it, permessage-deflate if it was agreed (client no
/// context takeover, server no context takeover), and the frames Repeater
/// injects into it (to the server: true).
pub struct WsSetup {
    pub watch: Option<Arc<WsWatch>>,
    pub socket: u64,
    pub deflate: Option<(bool, bool)>,
    pub inject: Option<mpsc::Receiver<(bool, Vec<u8>)>>,
    /// Frames an extension sends (`ProxyWebSocket.send*`): relayed as if the
    /// peer had sent them, so handlers and the intercept see them.
    pub ext_inject: Option<mpsc::Receiver<(bool, Vec<u8>)>>,
}

impl WsSetup {
    fn streams(&self) -> (WsStream, WsStream) {
        (
            WsStream::new(&self.watch, self.socket, self.deflate.map(|d| d.0)),
            WsStream::new(&self.watch, self.socket, self.deflate.map(|d| d.1)),
        )
    }
}

/// A live proxied WebSocket that WebSocket Repeater can attach to.
#[derive(Clone)]
pub struct LiveWs {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// The upgrade request as sent upstream.
    pub handshake: Vec<u8>,
    /// Frames to write: (to the server, the whole frame).
    pub inject: mpsc::Sender<(bool, Vec<u8>)>,
    /// Frames an extension sends: the relay runs them through the same
    /// handlers, match and replace and intercept as the peer's own frames,
    /// and records them itself. (to the server, the whole frame).
    pub ext_inject: mpsc::Sender<(bool, Vec<u8>)>,
}

/// The handshake is done: what the relay needs. The connection is listed
/// in `Shared::ws_live` until the relay ends.
pub fn ws_setup(
    shared: &Shared,
    socket: u64,
    host: &str,
    port: u16,
    secure: bool,
    req_out: &[u8],
    response: &[u8],
) -> WsSetup {
    let (tx, rx) = mpsc::channel();
    let (ext_tx, ext_rx) = mpsc::channel();
    shared.ws.live.lock().insert(
        socket,
        LiveWs {
            host: host.to_string(),
            port,
            tls: secure,
            handshake: req_out.to_vec(),
            inject: tx,
            ext_inject: ext_tx,
        },
    );
    WsSetup {
        watch: WsWatch::open(shared, socket, host, port, secure, req_out),
        socket,
        deflate: ws_deflate_agreed(response),
        inject: Some(rx),
        ext_inject: Some(ext_rx),
    }
}

/// The proxy's own answer to a handshake whose server it could not reach
/// (#650 item 1). The `X-WebProbe-Error` header says the 502 came from
/// WebProbe, not from the server, and whether the name did not resolve
/// (`unknown-host`) or the connection failed (`connect`), so a client such
/// as the sidecar's createWebSocket can tell the three apart.
pub(crate) fn upstream_unreachable(
    e: &webprobe_upstream::upstream::UpstreamError,
) -> &'static [u8] {
    if matches!(e, webprobe_upstream::upstream::UpstreamError::Resolve(_)) {
        b"HTTP/1.1 502 Bad Gateway\r\nX-WebProbe-Error: unknown-host\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    } else {
        b"HTTP/1.1 502 Bad Gateway\r\nX-WebProbe-Error: connect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    }
}

/// The server's handshake answer as the client gets it: without an
/// `X-WebProbe-Error` header of the server's own, so only the proxy's own
/// 502 ([`upstream_unreachable`]) carries the marker and a server's answer
/// always reads as the server's (#650 review). Unchanged when absent.
pub(crate) fn server_answer(response: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let parts = util::parse_http(response);
    if parts
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("X-WebProbe-Error"))
    {
        std::borrow::Cow::Owned(util::remove_header(response, "X-WebProbe-Error"))
    } else {
        std::borrow::Cow::Borrowed(response)
    }
}

/// Capture and relay a plain-HTTP WebSocket upgrade; frames are recorded and
/// held by `intercept_ws_stream` (the TLS path is `handle_tls_websocket`).
/// #904: the upgrade response passes the HTTP response rules and the
/// extension response hooks before the client sees it, as other proxied
/// responses do. None: a hook dropped it.
#[expect(
    clippy::too_many_arguments,
    reason = "the handshake needs the request it sent and its listener context; a struct for one call adds nothing"
)]
fn handshake_response(
    shared: &Shared,
    svc: &webprobe_support::ext::HttpService,
    method: &str,
    path: &str,
    req_out: &[u8],
    mr_on: bool,
    upstream: &[u8],
    ann: &mut webprobe_support::ext::Annotations,
) -> Option<Vec<u8>> {
    let mut resp = if mr_on {
        shared.mr.response.lock().clone().apply(upstream)
    } else {
        upstream.to_vec()
    };
    shared
        .ext_handle_response(svc, method, path, req_out, &mut resp, ann)
        .then_some(resp)
}

/// History keeps the server's upgrade response when rules or hooks changed
/// what the client got (#942).
fn handshake_originals(upstream: &[u8], delivered: &[u8]) -> super::hist::Originals {
    super::hist::Originals {
        req: None,
        resp: (upstream != delivered).then(|| upstream.to_vec().into()),
        timing: None,
    }
}

/// Frames are relayed only when the server upgraded and the client was told
/// so: an edit that turns the 101 into anything else ends the exchange.
fn both_upgraded(upstream: &[u8], delivered: &[u8]) -> bool {
    util::parse_http(upstream).status == "101" && util::parse_http(delivered).status == "101"
}

/// The server's answer to an upgrade request: the head of a 101, so that no
/// frame behind it is taken, or any other response with its body. Interim
/// responses are read past.
fn upgrade_answer<U: ResponseRead>(upstream: &mut U, method: &str) -> std::io::Result<Vec<u8>> {
    let mut answer = loop {
        let head = read_response_head(upstream)?;
        let status = util::parse_http(&head).status;
        if head.is_empty() || status == "101" {
            return Ok(head);
        }
        if !status.starts_with('1') {
            break head;
        }
    };
    match webprobe_codec::codec::read_message(upstream, &mut answer, method, None) {
        Ok((whole, _)) => Ok(whole),
        // A body that breaks off is still what the server answered.
        Err(_) => Ok(answer),
    }
}

/// A handshake the server has answered.
struct Handshake<'a> {
    host: &'a str,
    port: u16,
    secure: bool,
    /// The port a Host header without one means, for the history entry.
    default_port: u16,
    /// The request as sent to the server.
    req_out: &'a [u8],
    /// The server's answer, and what the client gets of it.
    response: &'a [u8],
    delivered: &'a [u8],
}

/// Finish a handshake the server has answered: record it, tell the
/// extensions of the socket, answer the client, in this order.
///
/// - Recorded first, so a creation handler that looks the connection up in
///   the history finds it. A client that is gone by now leaves it there too:
///   the server did answer.
/// - The extensions before the client: a creation handler has run, and its
///   message handlers are in place, before the client can send a frame or
///   anything watching the client can see the upgrade. With the client
///   answered first, a busy machine left the socket open for most of a second
///   before the extension knew of it.
///
/// Err: the client is gone. Ok(None): the upgrade was not accepted, no
/// extension was told, and the client has the answer that says so.
fn finish_handshake<C: ProxyIo>(
    shared: &Shared,
    client: &mut C,
    h: &Handshake<'_>,
) -> Result<Option<WsSetup>, ()> {
    let socket = shared.ws.next_socket.fetch_add(1, Ordering::SeqCst);
    push_ws_handshake(shared, socket, h.host, "request", h.req_out);
    push_ws_handshake(shared, socket, h.host, "response", h.delivered);
    record(
        shared,
        h.req_out,
        Some(h.delivered.to_vec()),
        None,
        h.default_port,
        h.secure,
        listener_port(&*client, shared),
        false,
        &Default::default(),
        handshake_originals(h.response, h.delivered),
    );
    let setup = both_upgraded(h.response, h.delivered).then(|| {
        ws_setup(
            shared, socket, h.host, h.port, h.secure, h.req_out, h.response,
        )
    });
    if client.write_all(&server_answer(h.delivered)).is_err() {
        if setup.is_some() {
            shared.ws.connection_ended(socket);
        }
        return Err(());
    }
    Ok(setup)
}

/// A handshake stays with its own server: an extension that gave it another
/// service (#1863) is told so in the log.
fn keep_own_server(shared: &Shared, ann: &mut webprobe_support::ext::Annotations) {
    if let Some(to) = ann.service.take() {
        let to = to.origin();
        shared.log(&format!(
            "An extension sent a WebSocket handshake to {to}: not supported, it goes to its own server"
        ));
    }
}

/// `default_port` is the port a portless Host means: 80 on a direct proxy
/// connection, the CONNECT port inside a cleartext tunnel, as for every
/// other request the tunnel carries (`serve_plain`).
pub fn handle_websocket<C: ProxyIo>(
    shared: Arc<Shared>,
    mut client: C,
    req: Vec<u8>,
    default_port: u16,
) {
    let parts = util::parse_http(&req);
    let (host, port) = host_of(&parts, default_port);
    if super::engine::redirect_forces_tls(&shared, listener_port(&client, &shared)) {
        // The listener's redirect asks for TLS to the server.
        return handle_tls_websocket(&shared, &mut client, req, host, port);
    }
    let req_session = match apply_session_rules(&shared, &req, default_port, false) {
        Ok(request) => request,
        Err(error) => {
            shared.log(&error);
            return;
        }
    };
    // #939: the HTTP rules' "Only apply to in-scope items" covers upgrades.
    let mr_on = mr_applies(&shared, &host, port, false, &req_session);
    let mut req_out = request_rules_applied(&shared, &host, port, false, &req_session);
    if shared.ws.strip_extensions.load(Ordering::SeqCst) {
        req_out = ws_strip_extensions(&req_out);
    }
    // #2025: a "sign request" rule for the Proxy signs the handshake too.
    match sign_proxied(&shared, &req_out, default_port, false) {
        Ok(Some(signed)) => req_out = signed,
        Ok(None) => {}
        Err(error) => {
            shared.log(&error.0);
            return;
        }
    }
    // #1101: the handshake follows the listener's redirect, as HTTP
    // requests on the same listener do; the destination is where it goes.
    let (up_host, up_port) =
        super::engine::upstream_target(&shared, listener_port(&client, &shared), &host, port);
    let mut ann = webprobe_support::ext::Annotations {
        listener: super::engine::listener_name(&client, &shared),
        source_ip: super::engine::client_ip(&client),
        destination_host: super::engine::destination_host(&shared, &up_host),
        ..Default::default()
    };
    if !shared.ext_handle_request(
        &webprobe_support::ext::HttpService::new(&host, port, false),
        &parts.method,
        &path_of(&parts),
        &mut req_out,
        &mut ann,
    ) {
        shared.log("WebSocket handshake dropped by an extension hook");
        return;
    }
    keep_own_server(&shared, &mut ann);
    // #831: "Drop all out-of-scope requests" covers upgrades too; they do
    // not pass through the shared send path that enforces it.
    let came_in_on = listener_port(&client, &shared);
    if let Some(why) =
        super::out_of_scope::proxied_drop(&shared, came_in_on, false, &host, port, &req_out)
    {
        shared.log(&why);
        return;
    }
    let config = shared.upstream_for(&up_host);
    let mut upstream = match webprobe_upstream::upstream::connect_target(&config, &up_host, up_port)
    {
        Ok(s) => s,
        Err(e) => {
            shared.log(&format!(
                "WebSocket upstream connect to {up_host}:{up_port} failed: {e}"
            ));
            let _ = client.write_all(upstream_unreachable(&e));
            return;
        }
    };
    let routed_request =
        webprobe_upstream::upstream::absolute_form_request(&config, &req_out, &up_host, up_port);
    if let Err(e) = upstream.write_all(&routed_request) {
        shared.log(&format!(
            "WebSocket upstream write to {up_host}:{up_port} failed: {e}"
        ));
        return;
    }
    let response = match upgrade_answer(&mut upstream, &parts.method) {
        Ok(r) if !r.is_empty() => r,
        _ => {
            shared.log(&format!(
                "WebSocket upstream {up_host}:{up_port} closed without a response"
            ));
            return;
        }
    };
    let Some(delivered) = handshake_response(
        &shared,
        &webprobe_support::ext::HttpService::new(&host, port, false),
        &parts.method,
        &path_of(&parts),
        &req_out,
        mr_on,
        &response,
        &mut ann,
    ) else {
        shared.log("WebSocket handshake response dropped by an extension hook");
        return;
    };
    let handshake = Handshake {
        host: &host,
        port,
        secure: false,
        default_port,
        req_out: &req_out,
        response: &response,
        delivered: &delivered,
    };
    let Ok(setup) = finish_handshake(&shared, &mut client, &handshake) else {
        return;
    };
    let Some(setup) = setup else {
        shared.log(&format!(
            "WebSocket upgrade for {host}:{port} was not accepted"
        ));
        return;
    };
    shared.log(&format!(
        "WebSocket upgraded for {host}:{port}; capturing frames"
    ));
    let (mut client, mut upstream) = (client, upstream);
    relay_ws_tls(&shared, &mut client, &mut upstream, host, setup);
}

pub fn write_nonblocking<W: ProxyIo + ?Sized>(
    stream: &mut W,
    mut bytes: &[u8],
) -> std::io::Result<()> {
    // A peer that stops reading ends the relay after the normal timeout.
    let deadline = std::time::Instant::now()
        + webprobe_support::dns::wait(webprobe_support::dns::read_timeout_ms());
    // A stream with a socket waits for the kernel to say it can take more
    // (AR-06). One without (an HTTP/2 stream) backs off from 2 ms to 30 ms;
    // a write that moves bytes resets it, so a busy peer stays responsive.
    let mut backoff = IdleBackoff::standard();
    while !bytes.is_empty() {
        match stream.write(bytes) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "socket write returned zero",
                ));
            }
            Ok(n) => {
                backoff.reset();
                bytes = &bytes[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() > deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "the peer stopped reading",
                    ));
                }
                match stream.socket() {
                    Some(socket) => {
                        let left = deadline.saturating_duration_since(std::time::Instant::now());
                        webprobe_support::io_traits::wait_writable(
                            socket,
                            left.min(Duration::from_millis(250)),
                        )
                    }
                    None => std::thread::sleep(backoff.idle_for()),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The two ends of a relayed WebSocket.
struct WsEnds<'a, C, U> {
    client: &'a mut C,
    upstream: &'a mut U,
}

impl<C: ProxyIo, U: ProxyIo> WsEnds<'_, C, U> {
    /// Write what one direction of the relay produced. False when the
    /// connection is over.
    fn write(&mut self, out: &WsOut, to_server: bool) -> bool {
        let (forwarded, _) = if to_server {
            (
                write_nonblocking(self.upstream, &out.forward),
                write_nonblocking(self.client, &out.back),
            )
        } else {
            (
                write_nonblocking(self.client, &out.forward),
                write_nonblocking(self.upstream, &out.back),
            )
        };
        forwarded.is_ok() && !out.closed
    }
}

/// Whether to read more for a direction: behind a held message only as much
/// is kept as one message may have.
fn ws_takes_more(st: &WsStream) -> bool {
    st.held.is_none() || st.buf.len() <= MAX_WS_MESSAGE
}

/// Take a held message whose receiver is gone out of the intercept.
fn ws_let_go(shared: &Shared, st: &mut WsStream) {
    if let Some(held) = st.held.take() {
        shared.intercept.queue.lock().retain(|i| i.id != held.id);
        shared.log(&format!(
            "Intercepted WebSocket message dropped (id {})",
            held.id
        ));
        shared.wake();
    }
}

pub fn relay_ws_tls<C: ProxyIo, U: ProxyIo>(
    shared: &Shared,
    client: &mut C,
    upstream: &mut U,
    host: String,
    setup: WsSetup,
) {
    let _ = client.set_nonblocking_io(true);
    let _ = upstream.set_nonblocking_io(true);
    let mut ends = WsEnds { client, upstream };
    let (from_client, from_upstream) = setup.streams();
    let (socket, inject, ext_inject) = (setup.socket, setup.inject, setup.ext_inject);
    // The directions, each with whether it goes to the server: the peers' own
    // bytes, then an extension's frames. Those are whole and uncompressed:
    // their own parser state, so they never splice into a half-read frame of
    // the peer.
    let mut streams = [
        (true, from_client),
        (false, from_upstream),
        (true, WsStream::new(&setup.watch, socket, None)),
        (false, WsStream::new(&setup.watch, socket, None)),
    ];
    drop(setup.watch);
    let mut chunk = [0u8; 16384];
    let mut backoff = IdleBackoff::standard();
    // Until either side closes: a WebSocket has no half-open state worth
    // relaying, and waiting for the other side as well kept this thread and
    // the upstream connection for as long as an idle server stayed. One
    // exception: what the server sent before it closed, and the user still
    // has in the intercept, goes to the client when it is let go.
    let mut server_gone = false;
    'relay: loop {
        let mut progressed = false;
        // A write that failed says the server is gone, but what it sent before
        // may still be unread: this round reads it.
        let read_server = !server_gone;
        // Messages WebSocket Repeater sends over this connection.
        if let Some(rx) = &inject {
            while let Ok((to_server, frame)) = rx.try_recv() {
                progressed = true;
                let sent = if to_server {
                    write_nonblocking(ends.upstream, &frame)
                } else {
                    write_nonblocking(ends.client, &frame)
                };
                if sent.is_err() {
                    break;
                }
            }
        }
        // Messages an extension sends: relayed as the peer's own, so the
        // handlers, match and replace and the intercept see them.
        if let Some(rx) = &ext_inject {
            while let Ok((to_server, frame)) = rx.try_recv() {
                progressed = true;
                if to_server && server_gone {
                    continue;
                }
                let st = &mut streams[if to_server { 2 } else { 3 }].1;
                let out = ws_relay_on(shared, &host, &frame, st, to_server);
                if !ends.write(&out, to_server) {
                    if out.closed || !to_server {
                        break 'relay;
                    }
                    server_gone = true;
                }
            }
        }
        // Messages the user has decided on. The other direction went on
        // meanwhile.
        for (to_server, st) in &mut streams {
            if st.held.is_some() {
                let out = ws_relay_on(shared, &host, &[], st, *to_server);
                progressed |= st.held.is_none();
                if !ends.write(&out, *to_server) {
                    if out.closed || !*to_server {
                        break 'relay;
                    }
                    server_gone = true;
                }
            }
        }
        let mut client_gone = false;
        for (to_server, st) in &mut streams[..2] {
            if !ws_takes_more(st) || (!read_server && !*to_server) {
                continue;
            }
            let read = if *to_server {
                ends.client.read(&mut chunk)
            } else {
                ends.upstream.read(&mut chunk)
            };
            match read {
                Ok(0) if *to_server => client_gone = true,
                Ok(0) => server_gone = true,
                // Read only to notice when the client leaves.
                Ok(_) if *to_server && server_gone => progressed = true,
                Ok(n) => {
                    progressed = true;
                    let out = ws_relay_on(shared, &host, &chunk[..n], st, *to_server);
                    if !ends.write(&out, *to_server) {
                        if out.closed || !*to_server {
                            break 'relay;
                        }
                        server_gone = true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) if *to_server => client_gone = true,
                Err(_) => server_gone = true,
            }
        }
        if client_gone {
            break;
        }
        if server_gone {
            for (to_server, st) in &mut streams {
                if *to_server {
                    ws_let_go(shared, st);
                }
            }
            if streams.iter().all(|(_, st)| st.held.is_none()) {
                break;
            }
        }
        if progressed {
            backoff.reset();
            continue;
        }
        // Nothing to relay: block until a side has bytes (or closes).
        // Injected messages and verdicts arrive on channels the kernel cannot
        // watch, so a connection that waits for them looks more often. A
        // side without a socket (an HTTP/2 stream) is polled as before.
        let sides = [ends.client.socket(), ends.upstream.socket()];
        if sides.iter().any(Option::is_none) {
            std::thread::sleep(backoff.idle_for());
            continue;
        }
        // poll already blocks; do not carry a spin penalty forward.
        backoff.reset();
        let sockets: Vec<_> = sides
            .into_iter()
            .zip(&streams)
            // A closed socket is always readable.
            .filter(|(_, (to_server, st))| ws_takes_more(st) && (*to_server || !server_gone))
            .filter_map(|(socket, _)| socket)
            .collect();
        let looks = inject.is_some() || streams.iter().any(|(_, st)| st.held.is_some());
        let idle = Duration::from_millis(if looks { 20 } else { 250 });
        webprobe_support::io_traits::wait_readable(&sockets, idle);
    }
    // Nobody is left to send a held message to.
    for (_, st) in &mut streams {
        ws_let_go(shared, st);
    }
    // The service is recorded before the live entry goes: a lookup during
    // teardown finds it in one place or the other (#998).
    shared.ws.connection_ended(socket);
}

/// The client stream is borrowed: the caller keeps the concrete TLS
/// connection so it can send close_notify when the relay ends. Frames read
/// ahead of the upgrade arrive through a [`Preloaded`] wrapper.
pub fn handle_tls_websocket<C: ProxyIo>(
    shared: &Shared,
    client: &mut C,
    req: Vec<u8>,
    host: String,
    port: u16,
) {
    let parts = util::parse_http(&req);
    let req_session = match apply_session_rules(shared, &req, port, true) {
        Ok(request) => request,
        Err(error) => {
            shared.log(&error);
            return;
        }
    };
    // #939: the HTTP rules' "Only apply to in-scope items" covers upgrades.
    let mr_on = mr_applies(shared, &host, port, true, &req_session);
    let mut req_out = request_rules_applied(shared, &host, port, true, &req_session);
    if shared.ws.strip_extensions.load(Ordering::SeqCst) {
        req_out = ws_strip_extensions(&req_out);
    }
    // #2025: a "sign request" rule for the Proxy signs the handshake too.
    match sign_proxied(shared, &req_out, port, true) {
        Ok(Some(signed)) => req_out = signed,
        Ok(None) => {}
        Err(error) => {
            shared.log(&error.0);
            return;
        }
    }
    // #1101: the handshake follows the listener's redirect, as HTTPS
    // requests on the same listener do; the destination is where it goes.
    let (up_host, up_port) =
        super::engine::upstream_target(shared, listener_port(&*client, shared), &host, port);
    let mut ann = webprobe_support::ext::Annotations {
        listener: super::engine::listener_name(client, shared),
        source_ip: super::engine::client_ip(client),
        destination_host: super::engine::destination_host(shared, &up_host),
        ..Default::default()
    };
    if !shared.ext_handle_request(
        &webprobe_support::ext::HttpService::new(&host, port, true),
        &parts.method,
        &path_of(&parts),
        &mut req_out,
        &mut ann,
    ) {
        shared.log("TLS WebSocket handshake dropped by an extension hook");
        return;
    }
    keep_own_server(shared, &mut ann);
    // #831: "Drop all out-of-scope requests" covers upgrades too.
    let came_in_on = listener_port(&*client, shared);
    if let Some(why) =
        super::out_of_scope::proxied_drop(shared, came_in_on, true, &host, port, &req_out)
    {
        shared.log(&why);
        return;
    }
    let config = shared.upstream_for(&up_host);
    let upstream_tcp =
        match webprobe_upstream::upstream::connect_tls_target(&config, &up_host, up_port) {
            Ok(stream) => stream,
            Err(e) => {
                shared.log(&format!("TLS WebSocket upstream connection failed: {e}"));
                let _ = client.write_all(upstream_unreachable(&e));
                return;
            }
        };
    let tunnel = TlsWsTunnel {
        host: &host,
        port,
        parts: &parts,
        req_out: &req_out,
        mr_on,
    };
    if super::legacy_tls::wanted(shared, &up_host) {
        // #1709: a host listed as speaking only old TLS.
        match super::legacy_tls::connect(shared, upstream_tcp, &up_host, &up_host) {
            Ok(mut upstream) => {
                finish_tls_websocket(shared, client, &mut upstream, &tunnel, &mut ann);
            }
            Err(e) => {
                shared.log(&format!("TLS WebSocket upstream connection failed: {e}"));
                let _ = client.write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nX-WebProbe-Error: connect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        return;
    }
    let server_name = match rustls::pki_types::ServerName::try_from(up_host.clone()) {
        Ok(name) => name,
        Err(e) => {
            shared.log(&format!("TLS WebSocket hostname invalid: {e}"));
            return;
        }
    };
    let conn = match rustls::ClientConnection::new(
        super::upgrade_tls_config(shared, &up_host),
        server_name,
    ) {
        Ok(conn) => conn,
        Err(e) => {
            shared.log(&format!("TLS WebSocket client setup failed: {e}"));
            return;
        }
    };
    let mut upstream = rustls::StreamOwned::new(conn, upstream_tcp);
    if finish_tls_websocket(shared, client, &mut upstream, &tunnel, &mut ann) {
        upstream.conn.send_close_notify();

        let _ = client.flush();
        let _ = upstream.flush();
    }
}

/// What a TLS WebSocket handshake carries from the client's side of the
/// proxy to its upstream side.
struct TlsWsTunnel<'a> {
    host: &'a str,
    port: u16,
    parts: &'a util::HttpParts,
    req_out: &'a [u8],
    mr_on: bool,
}

/// The upstream half of a TLS WebSocket, over whichever TLS connection
/// `upstream` is: send the handshake, answer the client, and relay frames
/// until one side closes. False when it ended before the relay.
fn finish_tls_websocket<C: ProxyIo, U: ProxyIo + ResponseRead>(
    shared: &Shared,
    client: &mut C,
    upstream: &mut U,
    tunnel: &TlsWsTunnel<'_>,
    ann: &mut webprobe_support::ext::Annotations,
) -> bool {
    let TlsWsTunnel {
        host,
        port,
        parts,
        req_out,
        mr_on,
    } = *tunnel;
    if let Err(e) = upstream.write_all(&util::origin_form(req_out)) {
        shared.log(&format!("TLS WebSocket upstream write failed: {e}"));
        return false;
    }
    let response = match upgrade_answer(upstream, &parts.method) {
        Ok(response) if !response.is_empty() => response,
        _ => {
            shared.log("TLS WebSocket upstream closed without an upgrade response");
            return false;
        }
    };
    let Some(delivered) = handshake_response(
        shared,
        &webprobe_support::ext::HttpService::new(host, port, true),
        &parts.method,
        &path_of(parts),
        req_out,
        mr_on,
        &response,
        ann,
    ) else {
        shared.log("TLS WebSocket handshake response dropped by an extension hook");
        return false;
    };
    let handshake = Handshake {
        host,
        port,
        secure: true,
        default_port: port,
        req_out,
        response: &response,
        delivered: &delivered,
    };
    let Ok(setup) = finish_handshake(shared, client, &handshake) else {
        return false;
    };
    let Some(setup) = setup else {
        return false;
    };
    shared.log(&format!(
        "TLS WebSocket upgraded for {host}:{port}; capturing frames"
    ));
    relay_ws_tls(shared, client, upstream, host.to_string(), setup);
    true
}
