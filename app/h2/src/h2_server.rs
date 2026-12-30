//! HTTP/2 server role (R-05): the browser side of the proxy listener when
//! the client negotiated `h2` by ALPN. It shares framing with the client
//! role (`h2.rs`: frame parsing and writing, padding, flags) and maps every
//! stream onto the ordinary per-request pipeline: each request is turned
//! into HTTP/1.1 bytes and handed to a [`Handler`] on its own thread
//! (intercept, match and replace, extensions, history and streaming all
//! work per stream); the handler writes an HTTP/1.1 response into a
//! [`ResponseWriter`], which this connection turns back into HEADERS and
//! DATA frames under flow control.
//!
//! One thread per connection runs the frame loop over a non-blocking
//! stream. Hostile input is bounded: frame size (our SETTINGS), SETTINGS /
//! WINDOW_UPDATE validation, concurrent streams, header list size and the
//! HPACK dynamic table (size updates above our SETTINGS_HEADER_TABLE_SIZE
//! are refused before the decoder sees them), CONTINUATION floods, RST
//! floods ("rapid reset"), PING/SETTINGS floods (output buffer bound). A
//! connection error sends GOAWAY and closes; nothing panics on input.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use crate::h2::{
    DEFAULT_MAX_FRAME, DEFAULT_WINDOW, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM,
    FRAME_CONTINUATION, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_PING, FRAME_PRIORITY,
    FRAME_PUSH_PROMISE, FRAME_RST_STREAM, FRAME_SETTINGS, FRAME_WINDOW_UPDATE, PREFACE,
    data_payload, header_fragment, is_connection_header, parse_frame, write_frame,
};
pub use crate::hpack_block::HEADER_TABLE_SIZE;
use crate::hpack_block::decode_block;
use webprobe_primitives::idle_backoff::IdleBackoff;
use webprobe_support::streaming::{Dechunker, Fed};

/// Streams a client may have open at once (our SETTINGS).
pub const MAX_CONCURRENT_STREAMS: usize = 100;
/// Largest decoded header list (SETTINGS_MAX_HEADER_LIST_SIZE).
pub const MAX_HEADER_LIST: usize = 64 * 1024;
/// Largest header block (HEADERS + CONTINUATION payloads) accepted.
const MAX_HEADER_BLOCK: usize = 2 * MAX_HEADER_LIST;
/// CONTINUATION frames allowed after one HEADERS frame.
const MAX_CONTINUATIONS: usize = 64;
/// Response bytes queued per stream before its handler is made to wait.
const PENDING_LIMIT: usize = 256 * 1024;
/// Largest piece of a response a handler hands over in one go: with
/// [`PENDING_LIMIT`] it bounds what a stream holds, however large the body.
const PIECE: usize = 64 * 1024;
/// Response bytes a stream may frame before the next stream has its turn.
const TURN: usize = 64 * 1024;
/// Output bytes queued before responses wait for the socket. A client may
/// allow a window of many megabytes and read slower than that.
const OUTPUT_LOW: usize = 256 * 1024;
/// Output bytes queued before the peer is judged to be flooding us
/// (PING / SETTINGS replies it never reads). Responses stop at
/// [`OUTPUT_LOW`], so they never reach it.
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_WINDOW: i64 = 0x7fff_ffff;

const NO_ERROR: u32 = 0x0;
const PROTOCOL_ERROR: u32 = 0x1;
const INTERNAL_ERROR: u32 = 0x2;
const FLOW_CONTROL_ERROR: u32 = 0x3;
const STREAM_CLOSED: u32 = 0x5;
const FRAME_SIZE_ERROR: u32 = 0x6;
const REFUSED_STREAM: u32 = 0x7;
const CANCEL: u32 = 0x8;
const COMPRESSION_ERROR: u32 = 0x9;
const ENHANCE_YOUR_CALM: u32 = 0xb;

/// Runs one request: `raw` is the request as HTTP/1.1 bytes; the response
/// goes into the writer as HTTP/1.1 bytes (head, then the body framed by
/// Content-Length, chunked, or ended by dropping the writer). A body larger
/// than the connection holds is not all in `raw`: the handler reads the rest
/// from the writer ([`ResponseWriter::has_more_body`]).
pub type Handler = Arc<dyn Fn(Vec<u8>, ResponseWriter) + Send + Sync>;

/// Where a stream's handler writes its HTTP/1.1 response. Writes fail once
/// the client reset the stream or the connection closed (a streaming
/// response then stops reading upstream).
pub struct ResponseWriter {
    tx: mpsc::SyncSender<Vec<u8>>,
    closed: Arc<AtomicBool>,
    body: Option<RestOfBody>,
    // Last: dropped after `tx`, so the loop it wakes sees the end.
    wake: Wake,
}

impl ResponseWriter {
    /// Whether the request's body goes on after what the handler was given:
    /// it is read from here, as HTTP/1.1 bytes, while the client sends it
    /// (#1826). A read of nothing is its end, or the client is gone; the
    /// body's own framing tells which.
    pub fn has_more_body(&self) -> bool {
        self.body.is_some()
    }
}

/// The handler's end of a request body that is still on its way. At most a
/// flow-control window of it waits here: the client may send as much more as
/// was read.
struct RestOfBody {
    rx: mpsc::Receiver<BodyPart>,
    part: Vec<u8>,
    /// How much of `part` was read.
    at: usize,
    read: Arc<AtomicUsize>,
}

/// Body bytes as HTTP/1.1 has them, and what they count in the stream's
/// flow-control window.
struct BodyPart {
    bytes: Vec<u8>,
    counts: usize,
}

/// The connection's end of a request body that its handler reads as it comes.
struct Upload {
    /// None once the handler reads no more.
    tx: Option<mpsc::Sender<BodyPart>>,
    /// Bytes of the window the handler has read since it was last given back.
    read: Arc<AtomicUsize>,
    /// The client did not declare a length: the handler gets chunks.
    chunked: bool,
}

impl Upload {
    /// Hand over `data`, which counts `counts` in the window; `last`: the
    /// body ends with it.
    fn pass(&mut self, data: Vec<u8>, counts: usize, last: bool) {
        let mut bytes = data;
        if self.chunked {
            bytes = chunk(&bytes);
            if last {
                bytes.extend_from_slice(b"0\r\n\r\n");
            }
        }
        if bytes.is_empty() && counts == 0 {
            return;
        }
        if let Some(tx) = &self.tx
            && tx.send(BodyPart { bytes, counts }).is_err()
        {
            self.tx = None;
        }
    }
}

/// `data` as one chunk of a chunked body; nothing for no data, which would
/// end the body.
fn chunk(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    [format!("{:x}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat()
}

/// Ends the connection loop's idle wait: after each write of a handler, after
/// it read of the request's body and, on drop, when its response is over.
struct Wake(mpsc::SyncSender<()>);

impl Wake {
    fn now(&self) {
        // One wake waiting to be seen is enough.
        let _ = self.0.try_send(());
    }
}

impl Drop for Wake {
    fn drop(&mut self) {
        self.now();
    }
}

/// First wait of the connection loop after progress. The wait doubles while
/// nothing comes, so a request is seen after at most about as long as the
/// connection has been quiet, and never more than [`MAX_IDLE`] late.
const MIN_IDLE: Duration = Duration::from_micros(250);
const MAX_IDLE: Duration = Duration::from_millis(30);

impl Write for ResponseWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "the HTTP/2 stream was closed",
            ));
        }
        let piece = &buf[..buf.len().min(PIECE)];
        if !piece.is_empty() {
            self.tx.send(piece.to_vec()).map_err(|_| {
                std::io::Error::new(ErrorKind::BrokenPipe, "the HTTP/2 connection closed")
            })?;
            self.wake.now();
        }
        Ok(piece.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for ResponseWriter {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(body) = &mut self.body else {
            return Ok(0);
        };
        while body.at == body.part.len() {
            // As long as a read of an HTTP/1.1 client may take.
            let limit = webprobe_support::dns::wait(webprobe_support::dns::read_timeout_ms());
            let next = match body.rx.recv_timeout(limit) {
                Ok(next) => next,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let why = "the client sent no more of the body";
                    return Err(std::io::Error::new(ErrorKind::TimedOut, why));
                }
            };
            body.part = next.bytes;
            body.at = 0;
            body.read.fetch_add(next.counts, Ordering::SeqCst);
            self.wake.now();
        }
        let left = &body.part[body.at..];
        let n = left.len().min(buf.len());
        buf[..n].copy_from_slice(&left[..n]);
        body.at += n;
        Ok(n)
    }
}

/// How much of the HTTP/1.1 response body is still to come.
enum BodyLeft {
    Length(u64),
    Chunked(Box<Dechunker>),
    Close,
}

enum Resp {
    Head(Vec<u8>),
    Body(BodyLeft),
    Done,
}

struct Stream {
    id: u32,
    method: String,
    head: Vec<u8>,
    body: Vec<u8>,
    /// The handler has the request, or as much of it as was held.
    req_done: bool,
    /// The rest of the body, until the client has sent all of it.
    upload: Option<Upload>,
    recv_window: i64,
    send_window: i64,
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    closed: Arc<AtomicBool>,
    resp: Resp,
    pending: Vec<u8>,
    /// The response ends once `pending` is sent.
    ending: bool,
    finished: bool,
    /// HPACK block of the chunked body's trailer section: sent as the
    /// HEADERS frame that ends the stream (F-27 slice 1b: gRPC status).
    trailers: Option<Vec<u8>>,
    /// The response broke off: once `pending` is sent the stream is reset,
    /// since an ordinary end would pass what there is for the whole.
    cut: bool,
}

/// A connection error: GOAWAY with this code, then close.
struct ConnError(u32, String);

/// What the connection knows about its peer and its streams.
struct Conn {
    handler: Handler,
    /// Most bytes of a request body that are held for its handler. A larger
    /// one is read by the handler as it comes.
    max_body: usize,
    dec: hpack::Decoder<'static>,
    streams: HashMap<u32, Stream>,
    last_stream: u32,
    opened: usize,
    resets: usize,
    settings_seen: bool,
    peer_initial_window: i64,
    peer_max_frame: usize,
    send_window: i64,
    recv_window: i64,
    /// Header block being collected: (stream, END_STREAM, fragments, frames).
    block: Option<(u32, bool, Vec<u8>, usize)>,
    goaway_received: bool,
    out: Vec<u8>,
    /// The stream that framed a response last: the next turn starts after it.
    served: u32,
    /// Handed to every handler's writer.
    wake: mpsc::SyncSender<()>,
}

/// Serve one HTTP/2 connection whose preface may still be unread. `io`
/// must be non-blocking (or return `WouldBlock`/`TimedOut` when idle); it
/// returns when the peer closes, after GOAWAY, or on an I/O error.
pub fn serve<S: Read + Write>(io: &mut S, handler: Handler) {
    serve_holding(io, webprobe_codec::codec::MAX_BODY, handler);
}

/// As [`serve`], holding at most `max_body` bytes of a request body: the
/// handler of a larger one reads it as it comes (#1826).
pub fn serve_holding<S: Read + Write>(io: &mut S, max_body: usize, handler: Handler) {
    let (wake, woken) = mpsc::sync_channel::<()>(1);
    let mut conn = Conn::new(handler, wake);
    conn.max_body = max_body;
    conn.dec.set_max_table_size(HEADER_TABLE_SIZE);
    // Our SETTINGS: MAX_CONCURRENT_STREAMS, MAX_HEADER_LIST_SIZE, ENABLE_PUSH 0.
    let mut settings = Vec::new();
    for (id, v) in [
        (0x2u16, 0u32),
        (0x3, MAX_CONCURRENT_STREAMS as u32),
        (0x6, MAX_HEADER_LIST as u32),
    ] {
        settings.extend_from_slice(&id.to_be_bytes());
        settings.extend_from_slice(&v.to_be_bytes());
    }
    let _ = write_frame(&mut conn.out, FRAME_SETTINGS, 0, 0, &settings);
    let mut inbuf: Vec<u8> = Vec::new();
    let mut preface_done = false;
    let mut chunk = vec![0u8; 16384];
    let mut backoff = IdleBackoff::new(MIN_IDLE, MAX_IDLE);
    let result: Result<(), ConnError> = loop {
        let mut progressed = false;
        match io.read(&mut chunk) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                inbuf.extend_from_slice(&chunk[..n]);
                progressed = true;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => break Ok(()),
        }
        if !preface_done && inbuf.len() >= PREFACE.len() {
            if &inbuf[..PREFACE.len()] != PREFACE {
                break Err(ConnError(
                    PROTOCOL_ERROR,
                    "no HTTP/2 connection preface".into(),
                ));
            }
            inbuf.drain(..PREFACE.len());
            preface_done = true;
        }
        if preface_done {
            let mut used = 0;
            let parsed: Result<(), ConnError> = loop {
                match parse_frame(&inbuf[used..], DEFAULT_MAX_FRAME) {
                    Ok(Some((f, n))) => {
                        used += n;
                        if let Err(e) = conn.frame(f) {
                            break Err(e);
                        }
                    }
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(ConnError(FRAME_SIZE_ERROR, e)),
                }
            };
            inbuf.drain(..used);
            if let Err(e) = parsed {
                break Err(e);
            }
        }
        progressed |= conn.pump_uploads();
        progressed |= conn.pump_responses();
        if conn.out.len() > MAX_OUTPUT {
            break Err(ConnError(
                ENHANCE_YOUR_CALM,
                "the peer does not read what it asks for".into(),
            ));
        }
        if !conn.out.is_empty() {
            match io.write(&conn.out) {
                Ok(n) => {
                    conn.out.drain(..n);
                    progressed = true;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(_) => break Ok(()),
            }
        }
        // TLS records buffered by an earlier blocked write go out here.
        let _ = io.flush();
        if conn.goaway_received && conn.streams.is_empty() && conn.out.is_empty() {
            break Ok(());
        }
        if let Some(wait) = backoff.observe(progressed) {
            // A handler with output ends the wait early.
            let _ = woken.recv_timeout(wait);
        }
    };
    if let Err(ConnError(code, _why)) = result {
        let mut p = conn.last_stream.to_be_bytes().to_vec();
        p.extend_from_slice(&code.to_be_bytes());
        let _ = write_frame(&mut conn.out, FRAME_GOAWAY, 0, 0, &p);
        // Best effort: the GOAWAY may not fit a full send buffer.
        for _ in 0..50 {
            match io.write(&conn.out) {
                Ok(n) if n > 0 => {
                    conn.out.drain(..n);
                    if conn.out.is_empty() {
                        break;
                    }
                }
                Ok(_) => break,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(_) => break,
            }
        }
        let _ = io.flush();
    }
    // Handlers still writing see a closed stream.
    for s in conn.streams.values() {
        s.closed.store(true, Ordering::SeqCst);
    }
}

/// Writes a header block as one HEADERS frame and as many CONTINUATION
/// frames as the peer's `max_frame` needs (RFC 9113 §6.2, §6.10): a block
/// that fits goes in one frame, a larger one is split rather than sent as an
/// oversized frame the peer must treat as a connection error. END_STREAM,
/// when asked for, rides on the HEADERS frame; END_HEADERS on the last.
fn write_header_block(
    out: &mut Vec<u8>,
    id: u32,
    block: &[u8],
    max_frame: usize,
    end_stream: bool,
) -> std::io::Result<()> {
    let max = max_frame.max(1);
    let first = &block[..block.len().min(max)];
    let rest: Vec<&[u8]> = block[first.len()..].chunks(max).collect();
    let mut flags = if end_stream { FLAG_END_STREAM } else { 0 };
    if rest.is_empty() {
        flags |= FLAG_END_HEADERS;
    }
    write_frame(out, FRAME_HEADERS, flags, id, first)?;
    for (i, part) in rest.iter().enumerate() {
        let last = i + 1 == rest.len();
        write_frame(
            out,
            FRAME_CONTINUATION,
            if last { FLAG_END_HEADERS } else { 0 },
            id,
            part,
        )?;
    }
    Ok(())
}

/// A header field as an HPACK literal without indexing, never Huffman: our
/// encoder keeps no dynamic table, so the peer's table size cannot matter.
fn encode_field(out: &mut Vec<u8>, name: &str, value: impl AsRef<[u8]>) {
    let value = value.as_ref();
    fn int(out: &mut Vec<u8>, mut v: usize, prefix: u8, flags: u8) {
        let max = (1usize << prefix) - 1;
        if v < max {
            out.push(flags | v as u8);
            return;
        }
        out.push(flags | max as u8);
        v -= max;
        while v >= 128 {
            out.push((v % 128) as u8 | 0x80);
            v /= 128;
        }
        out.push(v as u8);
    }
    out.push(0x00);
    int(out, name.len(), 7, 0);
    out.extend_from_slice(name.as_bytes());
    int(out, value.len(), 7, 0);
    out.extend_from_slice(value);
}

impl Conn {
    fn new(handler: Handler, wake: mpsc::SyncSender<()>) -> Self {
        Conn {
            handler,
            max_body: webprobe_codec::codec::MAX_BODY,
            dec: hpack::Decoder::new(),
            streams: HashMap::new(),
            last_stream: 0,
            opened: 0,
            resets: 0,
            settings_seen: false,
            peer_initial_window: DEFAULT_WINDOW,
            peer_max_frame: DEFAULT_MAX_FRAME,
            send_window: DEFAULT_WINDOW,
            recv_window: DEFAULT_WINDOW,
            block: None,
            goaway_received: false,
            out: Vec::new(),
            served: 0,
            wake,
        }
    }

    fn stream_reset(&mut self, id: u32, code: u32) {
        let _ = write_frame(&mut self.out, FRAME_RST_STREAM, 0, id, &code.to_be_bytes());
        if let Some(s) = self.streams.remove(&id) {
            s.closed.store(true, Ordering::SeqCst);
        }
    }

    fn frame(&mut self, f: crate::h2::Frame) -> Result<(), ConnError> {
        let err = |code: u32, why: &str| Err(ConnError(code, why.to_string()));
        if !self.settings_seen && f.ty != FRAME_SETTINGS {
            return err(PROTOCOL_ERROR, "the first frame must be SETTINGS");
        }
        if let Some((sid, _, _, _)) = &self.block
            && (f.ty != FRAME_CONTINUATION || f.stream != *sid)
        {
            return err(PROTOCOL_ERROR, "header block interrupted");
        }
        match f.ty {
            FRAME_SETTINGS => {
                if f.stream != 0 {
                    return err(PROTOCOL_ERROR, "SETTINGS on a stream");
                }
                if f.flags & FLAG_ACK != 0 {
                    return if f.payload.is_empty() {
                        Ok(())
                    } else {
                        err(FRAME_SIZE_ERROR, "SETTINGS ACK with a payload")
                    };
                }
                if !f.payload.len().is_multiple_of(6) {
                    return err(FRAME_SIZE_ERROR, "SETTINGS length");
                }
                for p in f.payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([p[0], p[1]]);
                    let v = u32::from_be_bytes([p[2], p[3], p[4], p[5]]);
                    match id {
                        0x2 if v > 1 => return err(PROTOCOL_ERROR, "ENABLE_PUSH"),
                        0x4 => {
                            if v as i64 > MAX_WINDOW {
                                return err(FLOW_CONTROL_ERROR, "INITIAL_WINDOW_SIZE");
                            }
                            let delta = v as i64 - self.peer_initial_window;
                            self.peer_initial_window = v as i64;
                            for s in self.streams.values_mut() {
                                s.send_window += delta;
                                if s.send_window > MAX_WINDOW {
                                    return err(FLOW_CONTROL_ERROR, "stream window overflow");
                                }
                            }
                        }
                        0x5 => {
                            if !(16_384..=0xff_ffff).contains(&v) {
                                return err(PROTOCOL_ERROR, "MAX_FRAME_SIZE");
                            }
                            self.peer_max_frame = v as usize;
                        }
                        _ => {}
                    }
                }
                self.settings_seen = true;
                let _ = write_frame(&mut self.out, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                Ok(())
            }
            FRAME_PING => {
                if f.stream != 0 {
                    return err(PROTOCOL_ERROR, "PING on a stream");
                }
                if f.payload.len() != 8 {
                    return err(FRAME_SIZE_ERROR, "PING length");
                }
                if f.flags & FLAG_ACK == 0 {
                    let _ = write_frame(&mut self.out, FRAME_PING, FLAG_ACK, 0, &f.payload);
                }
                Ok(())
            }
            FRAME_GOAWAY => {
                if f.stream != 0 {
                    return err(PROTOCOL_ERROR, "GOAWAY on a stream");
                }
                self.goaway_received = true;
                Ok(())
            }
            FRAME_WINDOW_UPDATE => {
                if f.payload.len() != 4 {
                    return err(FRAME_SIZE_ERROR, "WINDOW_UPDATE length");
                }
                let inc =
                    (u32::from_be_bytes([f.payload[0], f.payload[1], f.payload[2], f.payload[3]])
                        & 0x7fff_ffff) as i64;
                if f.stream == 0 {
                    if inc == 0 {
                        return err(PROTOCOL_ERROR, "zero WINDOW_UPDATE");
                    }
                    self.send_window += inc;
                    if self.send_window > MAX_WINDOW {
                        return err(FLOW_CONTROL_ERROR, "connection window overflow");
                    }
                } else if f.stream > self.last_stream {
                    return err(PROTOCOL_ERROR, "WINDOW_UPDATE on an idle stream");
                } else if let Some(s) = self.streams.get_mut(&f.stream) {
                    if inc == 0 {
                        self.stream_reset(f.stream, PROTOCOL_ERROR);
                        return Ok(());
                    }
                    s.send_window += inc;
                    if s.send_window > MAX_WINDOW {
                        self.stream_reset(f.stream, FLOW_CONTROL_ERROR);
                    }
                }
                Ok(())
            }
            FRAME_RST_STREAM => {
                if f.payload.len() != 4 {
                    return err(FRAME_SIZE_ERROR, "RST_STREAM length");
                }
                if f.stream == 0 || f.stream > self.last_stream {
                    return err(PROTOCOL_ERROR, "RST_STREAM on stream 0 or an idle stream");
                }
                if let Some(s) = self.streams.remove(&f.stream) {
                    s.closed.store(true, Ordering::SeqCst);
                }
                self.resets += 1;
                // Rapid reset (CVE-2023-44487): most streams cancelled.
                if self.resets > 100 && self.resets * 2 > self.opened {
                    return err(ENHANCE_YOUR_CALM, "too many streams reset by the client");
                }
                Ok(())
            }
            FRAME_PRIORITY => {
                if f.stream == 0 {
                    return err(PROTOCOL_ERROR, "PRIORITY on stream 0");
                }
                if f.payload.len() != 5 {
                    self.stream_reset(f.stream, FRAME_SIZE_ERROR);
                }
                Ok(())
            }
            FRAME_PUSH_PROMISE => err(PROTOCOL_ERROR, "a client cannot push"),
            FRAME_HEADERS => {
                if f.stream == 0 || f.stream.is_multiple_of(2) {
                    return err(PROTOCOL_ERROR, "HEADERS on stream 0 or an even stream");
                }
                let frag = header_fragment(f.flags, &f.payload)
                    .map_err(|e| ConnError(PROTOCOL_ERROR, e.to_string()))?
                    .to_vec();
                if frag.len() > MAX_HEADER_BLOCK {
                    return err(COMPRESSION_ERROR, "header block too large");
                }
                let end_stream = f.flags & FLAG_END_STREAM != 0;
                if f.flags & FLAG_END_HEADERS == 0 {
                    self.block = Some((f.stream, end_stream, frag, 0));
                    return Ok(());
                }
                self.headers(f.stream, end_stream, frag)
            }
            FRAME_CONTINUATION => {
                let Some((sid, end_stream, mut block, frames)) = self.block.take() else {
                    return err(PROTOCOL_ERROR, "CONTINUATION without HEADERS");
                };
                if frames + 1 > MAX_CONTINUATIONS
                    || block.len() + f.payload.len() > MAX_HEADER_BLOCK
                {
                    return err(ENHANCE_YOUR_CALM, "CONTINUATION flood");
                }
                block.extend_from_slice(&f.payload);
                if f.flags & FLAG_END_HEADERS == 0 {
                    self.block = Some((sid, end_stream, block, frames + 1));
                    return Ok(());
                }
                self.headers(sid, end_stream, block)
            }
            FRAME_DATA => {
                if f.stream == 0 {
                    return err(PROTOCOL_ERROR, "DATA on stream 0");
                }
                if f.stream > self.last_stream {
                    return err(PROTOCOL_ERROR, "DATA on an idle stream");
                }
                let len = f.payload.len() as i64;
                self.recv_window -= len;
                if self.recv_window < 0 {
                    return err(FLOW_CONTROL_ERROR, "connection receive window exceeded");
                }
                // Give the connection window back at once (a dropped stream's
                // DATA counts too); the stream's only while it reads.
                if len > 0 {
                    let _ = write_frame(
                        &mut self.out,
                        FRAME_WINDOW_UPDATE,
                        0,
                        0,
                        &(len as u32).to_be_bytes(),
                    );
                    self.recv_window += len;
                }
                let payload = data_payload(f.flags, &f.payload)
                    .map_err(|e| ConnError(PROTOCOL_ERROR, e.to_string()))?
                    .to_vec();
                let ends = f.flags & FLAG_END_STREAM != 0;
                let Some(s) =
                    (self.streams.get_mut(&f.stream)).filter(|s| !s.req_done || s.upload.is_some())
                else {
                    self.stream_reset(f.stream, STREAM_CLOSED);
                    return Ok(());
                };
                s.recv_window -= len;
                if s.recv_window < 0 {
                    self.stream_reset(f.stream, FLOW_CONTROL_ERROR);
                    return Ok(());
                }
                if let Some(upload) = &mut s.upload {
                    // The window comes back as the handler reads.
                    upload.pass(payload, len as usize, ends);
                    if ends {
                        s.upload = None;
                    }
                    return Ok(());
                }
                s.body.extend_from_slice(&payload);
                let over = s.body.len() > self.max_body;
                if ends {
                    self.dispatch(f.stream, true);
                    return Ok(());
                }
                self.give_back(f.stream, len);
                if over {
                    self.dispatch(f.stream, false);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// A complete header block for stream `id`.
    fn headers(&mut self, id: u32, end_stream: bool, block: Vec<u8>) -> Result<(), ConnError> {
        let decoded = decode_block(&mut self.dec, &block, MAX_HEADER_LIST)
            .map_err(|e| ConnError(COMPRESSION_ERROR, e.to_string()))?;
        if let Some(s) = self.streams.get_mut(&id) {
            // Trailers: they must end the stream; their fields are dropped.
            if end_stream && let Some(mut upload) = s.upload.take() {
                upload.pass(Vec::new(), 0, true);
                return Ok(());
            }
            if s.req_done || !end_stream {
                self.stream_reset(id, PROTOCOL_ERROR);
                return Ok(());
            }
            self.dispatch(id, true);
            return Ok(());
        }
        if id <= self.last_stream {
            return Err(ConnError(
                STREAM_CLOSED,
                "HEADERS on a closed stream".into(),
            ));
        }
        self.last_stream = id;
        self.opened += 1;
        if self.goaway_received || self.streams.len() >= MAX_CONCURRENT_STREAMS {
            self.stream_reset(id, REFUSED_STREAM);
            return Ok(());
        }
        let Some((method, head)) = decoded.as_deref().and_then(request_head) else {
            self.stream_reset(id, PROTOCOL_ERROR);
            return Ok(());
        };
        // A body that says it is too large to hold is not waited for.
        let declared = (decoded.iter().flatten())
            .find(|(name, _)| name.as_slice() == b"content-length")
            .and_then(|(_, value)| std::str::from_utf8(value).ok()?.trim().parse().ok());
        let over = declared.is_some_and(|length: usize| length > self.max_body);
        let closed = Arc::new(AtomicBool::new(false));
        self.streams.insert(
            id,
            Stream {
                id,
                method,
                head,
                body: Vec::new(),
                req_done: false,
                upload: None,
                recv_window: DEFAULT_WINDOW,
                send_window: self.peer_initial_window,
                rx: None,
                closed,
                resp: Resp::Head(Vec::new()),
                pending: Vec::new(),
                ending: false,
                finished: false,
                trailers: None,
                cut: false,
            },
        );
        if end_stream || over {
            self.dispatch(id, end_stream);
        }
        Ok(())
    }

    /// Let the client send `n` more body bytes on stream `id`.
    fn give_back(&mut self, id: u32, n: i64) {
        if n == 0 {
            return;
        }
        if let Some(s) = self.streams.get_mut(&id) {
            s.recv_window += n;
            let more = (n as u32).to_be_bytes();
            let _ = write_frame(&mut self.out, FRAME_WINDOW_UPDATE, 0, id, &more);
        }
    }

    /// Run the request of stream `id`: it is `whole`, or its handler reads
    /// the rest of the body as it comes.
    fn dispatch(&mut self, id: u32, whole: bool) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.req_done = true;
        let mut raw = std::mem::take(&mut s.head);
        let mut held = std::mem::take(&mut s.body);
        let declared = String::from_utf8_lossy(&raw)
            .to_ascii_lowercase()
            .contains("\r\ncontent-length:");
        let chunked = !whole && !declared;
        let framing = if chunked {
            Some("Transfer-Encoding: chunked".to_string())
        } else {
            (!declared && !held.is_empty()).then(|| format!("Content-Length: {}", held.len()))
        };
        if let Some(framing) = framing {
            raw.truncate(raw.len() - 2);
            raw.extend_from_slice(format!("{framing}\r\n\r\n").as_bytes());
        }
        if chunked {
            held = chunk(&held);
        }
        raw.append(&mut held);
        let mut body = None;
        if !whole {
            let (tx, rx) = mpsc::channel();
            let read = Arc::new(AtomicUsize::new(0));
            s.upload = Some(Upload {
                tx: Some(tx),
                read: Arc::clone(&read),
                chunked,
            });
            body = Some(RestOfBody {
                rx,
                part: Vec::new(),
                at: 0,
                read,
            });
        }
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(16);
        s.rx = Some(rx);
        let writer = ResponseWriter {
            tx,
            closed: Arc::clone(&s.closed),
            body,
            wake: Wake(self.wake.clone()),
        };
        let handler = Arc::clone(&self.handler);
        webprobe_support::util::spawn_contained("h2_server", move || handler(raw, writer));
    }

    /// Give the clients of uploads the window their handlers have read. True
    /// when there was any.
    fn pump_uploads(&mut self) -> bool {
        let read: Vec<(u32, usize)> = (self.streams.iter())
            .filter_map(|(&id, s)| Some((id, s.upload.as_ref()?.read.swap(0, Ordering::SeqCst))))
            .filter(|&(_, n)| n > 0)
            .collect();
        for &(id, n) in &read {
            self.give_back(id, n as i64);
        }
        !read.is_empty()
    }

    /// Move handler output into frames: HEADERS as soon as the head is in,
    /// DATA as flow control allows, while the socket keeps up. The streams
    /// take turns, so a large download does not hold back the others. True
    /// when anything moved.
    fn pump_responses(&mut self) -> bool {
        let mut moved = false;
        let mut ids: Vec<u32> = self.streams.keys().copied().collect();
        ids.sort_unstable();
        let next = ids.partition_point(|&id| id <= self.served);
        ids.rotate_left(next);
        for id in ids {
            if self.out.len() >= OUTPUT_LOW {
                break;
            }
            let Some(s) = self.streams.get_mut(&id) else {
                continue;
            };
            // Pull from the handler while there is room (bounded memory).
            let mut gone = false;
            while !s.finished && !s.ending && s.pending.len() < PENDING_LIMIT {
                let Some(rx) = s.rx.as_ref() else { break };
                match rx.try_recv() {
                    Ok(bytes) => {
                        moved = true;
                        feed_response(s, &bytes, &mut self.out, self.peer_max_frame);
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        gone = true;
                        break;
                    }
                }
            }
            if gone {
                s.rx = None;
                moved = true;
                if matches!(s.resp, Resp::Head(_)) {
                    // No response at all (dropped by intercept or an extension).
                    self.stream_reset(id, CANCEL);
                    continue;
                }
                // A body that runs until the close ends here; any other had
                // more to come.
                s.cut |= matches!(&s.resp, Resp::Body(left) if !matches!(left, BodyLeft::Close));
                s.ending = !s.cut;
            }
            // DATA within the windows.
            let mut sent = 0;
            while sent < s.pending.len().min(TURN) && self.send_window > 0 && s.send_window > 0 {
                let left = &s.pending[sent..];
                let n = (left.len() as i64)
                    .min(self.send_window)
                    .min(s.send_window)
                    .min(self.peer_max_frame as i64) as usize;
                let last = s.ending && n == left.len() && s.trailers.is_none();
                let _ = write_frame(
                    &mut self.out,
                    FRAME_DATA,
                    if last { FLAG_END_STREAM } else { 0 },
                    id,
                    &left[..n],
                );
                sent += n;
                self.send_window -= n as i64;
                s.send_window -= n as i64;
                moved = true;
                if last {
                    s.finished = true;
                }
            }
            if sent > 0 {
                s.pending.drain(..sent);
                self.served = id;
            }
            if s.ending && s.pending.is_empty() && !s.finished {
                match s.trailers.take() {
                    Some(block) => {
                        let _ = write_header_block(
                            &mut self.out,
                            id,
                            &block,
                            self.peer_max_frame,
                            true,
                        );
                    }
                    None => {
                        let _ = write_frame(&mut self.out, FRAME_DATA, FLAG_END_STREAM, id, &[]);
                    }
                }
                s.finished = true;
                moved = true;
            }
            if s.cut && s.pending.is_empty() {
                self.stream_reset(id, INTERNAL_ERROR);
                moved = true;
                continue;
            }
            if s.finished && s.upload.is_some() {
                // The answer is complete: the client need not send the rest
                // (RFC 9113 8.1).
                self.stream_reset(id, NO_ERROR);
            } else if s.finished && s.req_done {
                self.streams.remove(&id);
            }
        }
        moved
    }
}

/// HTTP/1.1 bytes of the handler, into the stream's frames. The header
/// block is split to the peer's `max_frame`, as the trailers are (#1480).
fn feed_response(s: &mut Stream, bytes: &[u8], out: &mut Vec<u8>, max_frame: usize) {
    let Resp::Head(buf) = &mut s.resp else {
        feed_body(s, bytes);
        return;
    };
    buf.extend_from_slice(bytes);
    // A loop, not recursion: an upstream can send any number of interim
    // responses before the final one.
    // `start` walks past interim heads without copying what follows them.
    let mut start = 0;
    let (head, rest) = loop {
        let Some(end) = webprobe_support::util::find_head_end(&buf[start..]) else {
            buf.drain(..start);
            return;
        };
        let head = &buf[start..start + end];
        // An interim (1xx) response is not the final one (RFC 9113 8.1):
        // it goes out as a HEADERS frame without END_STREAM, and the final
        // response follows on the same stream. 101 has no meaning in
        // HTTP/2 (8.6) and is not passed on.
        match interim_status(head) {
            Some(status) => {
                if status != 101 {
                    let block = response_block(head);
                    let _ = write_header_block(out, s.id, &block, max_frame, false);
                }
                start += end;
            }
            None => break (head.to_vec(), buf[start + end..].to_vec()),
        }
    };
    let kind = webprobe_codec::codec::response_body_kind(&head, &s.method);
    let left = match kind {
        webprobe_codec::codec::BodyKind::None => None,
        webprobe_codec::codec::BodyKind::Length(n) => Some(BodyLeft::Length(n as u64)),
        webprobe_codec::codec::BodyKind::Chunked => Some(BodyLeft::Chunked(Box::default())),
        webprobe_codec::codec::BodyKind::UntilEof => Some(BodyLeft::Close),
    };
    let block = response_block(&head);
    let _ = write_header_block(out, s.id, &block, max_frame, left.is_none());
    match left {
        None => {
            s.resp = Resp::Done;
            s.finished = true;
        }
        Some(l) => {
            s.resp = Resp::Body(l);
            feed_body(s, &rest);
        }
    }
}

/// The status of an interim (1xx) response head, if `head` is one.
fn interim_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|b| *b == b'\n').next()?;
    let status: u16 = std::str::from_utf8(line)
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    (100..200).contains(&status).then_some(status)
}

fn feed_body(s: &mut Stream, input: &[u8]) {
    let Resp::Body(left) = &mut s.resp else {
        return;
    };
    match left {
        BodyLeft::Close => s.pending.extend_from_slice(input),
        BodyLeft::Length(n) => {
            let take = (input.len() as u64).min(*n) as usize;
            s.pending.extend_from_slice(&input[..take]);
            *n -= take as u64;
            if *n == 0 {
                s.ending = true;
                s.resp = Resp::Done;
            }
        }
        BodyLeft::Chunked(d) => {
            let pending = &mut s.pending;
            match d.feed(input, |b| pending.extend_from_slice(b)) {
                Fed::Done(_) => {
                    let block = trailer_block(d.trailers());
                    s.trailers = (!block.is_empty()).then_some(block);
                    s.ending = true;
                    s.resp = Resp::Done;
                }
                Fed::Malformed => {
                    s.cut = true;
                    s.resp = Resp::Done;
                }
                Fed::More => {}
            }
        }
    }
}

/// The HPACK block of a chunked body's trailer fields (names lower-cased;
/// pseudo and connection-specific fields dropped). Empty when none remain.
fn trailer_block(fields: &[(String, String)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (k, v) in fields {
        let name = k.to_ascii_lowercase();
        if name.starts_with(':')
            || is_connection_header(&name)
            || name == "host"
            || name.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            continue;
        }
        encode_field(&mut block, &name, v);
    }
    block
}

/// The HPACK block of a response head (status and ordinary headers;
/// connection-specific ones dropped, names lower-cased).
fn response_block(head: &[u8]) -> Vec<u8> {
    // As bytes: a value need not be UTF-8.
    let mut lines = head
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status = String::from_utf8_lossy(lines.next().unwrap_or_default())
        .split_whitespace()
        .nth(1)
        .filter(|c| c.len() == 3)
        .unwrap_or("502")
        .to_string();
    let mut block = Vec::new();
    encode_field(&mut block, ":status", &status);
    for line in lines.take_while(|l| !l.is_empty()) {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let (k, v) = (&line[..colon], &line[colon + 1..]);
        let name = String::from_utf8_lossy(k.trim_ascii()).to_ascii_lowercase();
        if name.is_empty() || is_connection_header(&name) || name == "host" {
            continue;
        }
        encode_field(&mut block, &name, v.trim_ascii());
    }
    block
}

/// A header name as browsers write it over HTTP/1: "user-agent" is
/// "User-Agent". HTTP/2 has lower case only, and its sender makes it so again;
/// a server that speaks HTTP/1 gets what the browser would have sent it.
fn http1_name(name: &str) -> String {
    let mut first = true;
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        out.push(if first { c.to_ascii_uppercase() } else { c });
        first = c == '-';
    }
    out
}

/// The HTTP/1.1 head of a decoded h2 request and its method; `None` when
/// the request is malformed (RFC 9113 §8.3).
fn request_head(fields: &[(Vec<u8>, Vec<u8>)]) -> Option<(String, Vec<u8>)> {
    let (mut method, mut path, mut authority, mut scheme) = (None, None, None, None);
    let mut headers: Vec<(String, &[u8])> = Vec::new();
    let mut cookies: Vec<&[u8]> = Vec::new();
    let mut regular = false;
    for (n, v) in fields {
        let name = std::str::from_utf8(n).ok()?;
        let value = v.as_slice();
        if value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
            || name.bytes().any(|b| {
                b.is_ascii_uppercase()
                    || b == b'\r'
                    || b == b'\n'
                    || b == b':' && !name.starts_with(':')
            })
        {
            return None;
        }
        if let Some(p) = name.strip_prefix(':') {
            if regular {
                return None;
            }
            let slot = match p {
                "method" => &mut method,
                "path" => &mut path,
                "authority" => &mut authority,
                "scheme" => &mut scheme,
                _ => return None,
            };
            if slot
                .replace(String::from_utf8_lossy(value).into_owned())
                .is_some()
            {
                return None;
            }
            continue;
        }
        regular = true;
        if is_connection_header(name) && name != "te" {
            return None;
        }
        if name == "te" && !value.eq_ignore_ascii_case(b"trailers") {
            return None;
        }
        if name == "cookie" {
            cookies.push(value);
            continue;
        }
        headers.push((name.to_string(), value));
    }
    let method = method?;
    let path = path.filter(|p| !p.is_empty())?;
    scheme?;
    let host = authority.or_else(|| {
        headers
            .iter()
            .find(|(k, _)| k == "host")
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
    })?;
    // Shown as Burp shows an HTTP/2 request: HTTP/1-style text, version
    // HTTP/2 (an HTTP/1 upstream gets HTTP/1.1, see net::as_http1).
    let mut out = format!("{method} {path} HTTP/2\r\nHost: {host}\r\n").into_bytes();
    let cookie = cookies.join(&b"; "[..]);
    let cookie = (!cookies.is_empty()).then_some(("cookie", cookie.as_slice()));
    let headers = headers.iter().filter(|(k, _)| k != "host");
    for (k, v) in headers.map(|(k, v)| (k.as_str(), *v)).chain(cookie) {
        out.extend_from_slice(http1_name(k).as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Some((method, out))
}

// Local-type impl of the support-crate trait (moved with io_traits in L8, #38).
impl webprobe_support::io_traits::ProxyIo for ResponseWriter {
    fn set_nonblocking_io(&self, _: bool) -> std::io::Result<()> {
        Ok(())
    }
    /// The client reset the stream or the connection closed.
    fn peer_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod upload_tests;
#[cfg(test)]
mod wake_tests;

#[cfg(test)]
mod trailer_frame_tests {
    use super::*;

    fn frames(out: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
        let mut rest = out;
        let mut v = Vec::new();
        // The peer's default limit: a frame over it fails to parse.
        while let Some((f, used)) = crate::h2::parse_frame(rest, DEFAULT_MAX_FRAME).unwrap() {
            v.push((f.ty, f.flags, f.payload));
            rest = &rest[used..];
        }
        assert!(rest.is_empty());
        v
    }

    /// The #1426 review case: 4096 fields of `a: b` count 8 KiB against
    /// MAX_TRAILERS but encode to 20,480 bytes, over the 16,384-byte default
    /// frame. The block goes out as HEADERS plus CONTINUATION, each within
    /// the peer's limit, and reassembles to the same block.
    #[test]
    fn a_trailer_block_over_the_peers_frame_size_is_split() {
        let fields: Vec<(String, String)> = (0..4096).map(|_| ("a".into(), "b".into())).collect();
        let block = trailer_block(&fields);
        assert!(block.len() > DEFAULT_MAX_FRAME, "{}", block.len());
        let mut out = Vec::new();
        write_header_block(&mut out, 1, &block, DEFAULT_MAX_FRAME, true).unwrap();
        let f = frames(&out);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].0, FRAME_HEADERS);
        assert_eq!(f[0].1 & FLAG_END_STREAM, FLAG_END_STREAM);
        assert_eq!(f[0].1 & FLAG_END_HEADERS, 0);
        assert_eq!(f[1].0, FRAME_CONTINUATION);
        assert_eq!(f[1].1, FLAG_END_HEADERS);
        let joined: Vec<u8> = f.iter().flat_map(|x| x.2.clone()).collect();
        assert_eq!(joined, block);
    }

    /// #1805: a response that breaks off is reset once what there is of it is
    /// out. With an ordinary end the browser would take it for the whole.
    #[test]
    fn a_response_that_breaks_off_is_reset() {
        let whole = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let until_close = "HTTP/1.1 200 OK\r\n\r\nhi";
        let short = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi";
        let no_last_chunk = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n";
        let bad_chunk = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\nzz\r\n";
        for (response, cut) in [
            (whole, false),
            (until_close, false),
            (short, true),
            (no_last_chunk, true),
            (bad_chunk, true),
        ] {
            let mut conn = Conn::new(Arc::new(|_, _| {}), mpsc::sync_channel(1).0);
            conn.last_stream = 1;
            conn.opened = 1;
            conn.settings_seen = true;
            let (tx, rx) = mpsc::sync_channel(1);
            let mut s = stream("GET");
            s.rx = Some(rx);
            conn.streams.insert(1, s);
            tx.send(response.as_bytes().to_vec()).unwrap();
            drop(tx);
            while conn.pump_responses() {}
            assert!(conn.streams.is_empty(), "{response}");
            let sent = frames(&conn.out);
            let body: Vec<u8> = (sent.iter())
                .filter(|f| f.0 == FRAME_DATA)
                .flat_map(|f| f.2.clone())
                .collect();
            assert_eq!(body, b"hi", "{response}");
            let (ty, flags, payload) = sent.last().unwrap();
            if cut {
                assert_eq!(*ty, FRAME_RST_STREAM, "{response}");
                assert_eq!(payload[..], INTERNAL_ERROR.to_be_bytes());
            } else {
                assert_eq!((*ty, *flags), (FRAME_DATA, FLAG_END_STREAM), "{response}");
            }
        }
    }

    /// #1826: the handler of a request over the limit may answer without the
    /// rest of it. What still comes is dropped, and once the answer is out
    /// the client is told that the rest is not needed.
    #[test]
    fn a_request_over_the_limit_is_answered() {
        const ANSWER: &[u8] = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nno";
        for client_ends_first in [false, true] {
            let (got, seen) = mpsc::channel();
            let handler: Handler = Arc::new(move |raw: Vec<u8>, mut out: ResponseWriter| {
                out.write_all(ANSWER).unwrap();
                got.send(raw).unwrap();
            });
            let mut conn = Conn::new(handler, mpsc::sync_channel(1).0);
            conn.max_body = 64 * 1024;
            conn.settings_seen = true;
            let mut block = Vec::new();
            for (name, value) in [
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "h.test"),
                (":path", "/up"),
            ] {
                encode_field(&mut block, name, value);
            }
            let mut frame = |ty, flags, payload| {
                let f = crate::h2::Frame {
                    ty,
                    flags,
                    stream: 1,
                    payload,
                };
                assert!(conn.frame(f).is_ok());
            };
            frame(FRAME_HEADERS, FLAG_END_HEADERS, block);
            let part = vec![b'u'; DEFAULT_MAX_FRAME];
            let parts = 64 * 1024 / part.len() + 1;
            for _ in 0..parts + 2 {
                frame(FRAME_DATA, 0, part.clone());
            }
            if client_ends_first {
                frame(FRAME_DATA, FLAG_END_STREAM, part.clone());
            }
            let raw = seen.recv_timeout(Duration::from_secs(20)).unwrap();
            assert!(raw.starts_with(b"POST /up HTTP/2\r\n"));
            assert!(raw.ends_with(&chunk(&part.repeat(parts))));
            assert!(raw.len() < part.len() * (parts + 1));
            while conn.pump_responses() || !conn.streams.is_empty() {
                std::thread::yield_now();
            }
            let sent = frames(&conn.out);
            let answer = (sent.iter())
                .position(|f| (f.0, f.1) == (FRAME_DATA, FLAG_END_STREAM))
                .unwrap();
            let body: Vec<u8> = (sent[..=answer].iter())
                .filter(|f| f.0 == FRAME_DATA)
                .flat_map(|f| f.2.clone())
                .collect();
            assert_eq!(body, b"no");
            let reset: Vec<_> = sent[answer + 1..].iter().map(|f| (f.0, &f.2)).collect();
            if client_ends_first {
                assert!(reset.is_empty());
            } else {
                assert_eq!(
                    reset,
                    [(FRAME_RST_STREAM, &NO_ERROR.to_be_bytes().to_vec())]
                );
            }
        }
    }

    /// #1805: header values are bytes, in both directions.
    #[test]
    fn header_values_that_are_not_utf8_keep_their_bytes() {
        let field = |n: &[u8], v: &[u8]| (n.to_vec(), v.to_vec());
        let (_, head) = request_head(&[
            field(b":method", b"GET"),
            field(b":scheme", b"https"),
            field(b":authority", b"h.test"),
            field(b":path", b"/"),
            field(b"x-a", b"caf\xe9"),
            field(b"cookie", b"a=\xff"),
            field(b"cookie", b"b=1"),
        ])
        .unwrap();
        assert_eq!(
            head,
            b"GET / HTTP/2\r\nHost: h.test\r\nX-A: caf\xe9\r\nCookie: a=\xff; b=1\r\n\r\n"
        );
        assert_eq!(http1_name("sec-ch-ua-mobile"), "Sec-Ch-Ua-Mobile");
        let block = response_block(b"HTTP/1.1 200 OK\r\nX-B: \xe9 \r\n\r\n");
        let fields = hpack::Decoder::new().decode(&block).unwrap();
        assert_eq!(fields, [field(b":status", b"200"), field(b"x-b", b"\xe9")]);
    }

    #[test]
    fn a_small_trailer_block_is_one_headers_frame() {
        let block = trailer_block(&[("grpc-status".into(), "0".into())]);
        let mut out = Vec::new();
        write_header_block(&mut out, 3, &block, DEFAULT_MAX_FRAME, true).unwrap();
        let f = frames(&out);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].1, FLAG_END_STREAM | FLAG_END_HEADERS);
        assert_eq!(f[0].2, block);
    }

    fn stream(method: &str) -> Stream {
        Stream {
            id: 1,
            method: method.into(),
            head: Vec::new(),
            body: Vec::new(),
            req_done: true,
            upload: None,
            recv_window: DEFAULT_WINDOW,
            send_window: DEFAULT_WINDOW,
            rx: None,
            closed: Arc::new(AtomicBool::new(false)),
            resp: Resp::Head(Vec::new()),
            pending: Vec::new(),
            ending: false,
            finished: false,
            trailers: None,
            cut: false,
        }
    }

    /// #1802: with windows far larger than the output buffer, two large
    /// responses are framed in turns, and only as fast as the socket takes
    /// them. Every byte still goes out, in order.
    #[test]
    fn large_responses_take_turns_and_wait_for_the_socket() {
        const LEN: usize = 6 * 1024 * 1024;
        let body: Vec<u8> = (0..LEN).map(|i| (i / 7 % 251) as u8).collect();
        let mut conn = Conn::new(Arc::new(|_, _| {}), mpsc::sync_channel(1).0);
        conn.send_window = MAX_WINDOW;
        for id in [1, 3] {
            let mut s = stream("GET");
            s.id = id;
            s.send_window = MAX_WINDOW;
            s.resp = Resp::Done;
            s.pending = body.clone();
            s.ending = true;
            conn.streams.insert(id, s);
        }
        // Nothing is written yet: the queue stops far below the flood limit.
        for _ in 0..200 {
            conn.pump_responses();
        }
        assert!(conn.out.len() >= OUTPUT_LOW);
        assert!(conn.out.len() < OUTPUT_LOW + 2 * TURN, "{}", conn.out.len());
        let mut got: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut ended = Vec::new();
        loop {
            let mut at = 0;
            while let Ok(Some((f, n))) = parse_frame(&conn.out[at..], DEFAULT_MAX_FRAME) {
                at += n;
                assert_eq!(f.ty, FRAME_DATA);
                got.entry(f.stream)
                    .or_default()
                    .extend_from_slice(&f.payload);
                if f.flags & FLAG_END_STREAM != 0 {
                    ended.push(f.stream);
                }
            }
            assert_eq!(at, conn.out.len());
            conn.out.clear();
            let len = |id| got.get(&id).map_or(0, Vec::len);
            assert!(len(1).abs_diff(len(3)) <= TURN, "{} {}", len(1), len(3));
            if !conn.pump_responses() {
                break;
            }
        }
        ended.sort_unstable();
        assert_eq!(ended, [1, 3]);
        assert!(got[&1] == body && got[&3] == body);
        assert!(conn.streams.is_empty());
    }

    /// #1480: a response whose header block is over the peer's frame size
    /// goes out as HEADERS plus CONTINUATION, each within the limit. With a
    /// body, END_STREAM is left for the DATA frames; without, it rides on
    /// the HEADERS frame.
    #[test]
    fn response_headers_over_the_peers_frame_size_are_split() {
        let many: String = (0..2000)
            .map(|i| format!("x-h{i}: {}\r\n", "v".repeat(10)))
            .collect();
        for (method, body, end_stream) in [("GET", "hi", 0), ("HEAD", "", FLAG_END_STREAM)] {
            let mut s = stream(method);
            let mut out = Vec::new();
            let head = format!("HTTP/1.1 200 OK\r\n{many}Content-Length: 2\r\n\r\n{body}");
            feed_response(&mut s, head.as_bytes(), &mut out, DEFAULT_MAX_FRAME);
            let f = frames(&out);
            let headers: Vec<_> = f.iter().take_while(|x| x.0 != FRAME_DATA).collect();
            assert!(headers.len() >= 2, "{}", headers.len());
            assert_eq!(headers[0].0, FRAME_HEADERS);
            assert_eq!(headers[0].1, end_stream);
            assert!(headers[1..].iter().all(|x| x.0 == FRAME_CONTINUATION));
            assert_eq!(headers.last().unwrap().1, FLAG_END_HEADERS);
            assert!(headers.iter().all(|x| x.2.len() <= DEFAULT_MAX_FRAME));
            let joined: Vec<u8> = headers.iter().flat_map(|x| x.2.clone()).collect();
            assert_eq!(
                joined,
                response_block(&head.as_bytes()[..head.len() - body.len()])
            );
            assert_eq!(s.finished, body.is_empty());
        }
    }

    /// An interim response (100 Continue, 103 Early Hints) goes out as a
    /// HEADERS frame without END_STREAM, and the final response follows on
    /// the same stream. A 101 is not passed on. Fed in one piece and byte by
    /// byte.
    #[test]
    fn interim_responses_precede_the_final_one() {
        let wire = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        for split in [false, true] {
            let mut s = stream("GET");
            let mut out = Vec::new();
            if split {
                for b in wire.as_bytes() {
                    feed_response(&mut s, std::slice::from_ref(b), &mut out, DEFAULT_MAX_FRAME);
                }
            } else {
                feed_response(&mut s, wire.as_bytes(), &mut out, DEFAULT_MAX_FRAME);
            }
            let f = frames(&out);
            let headers: Vec<_> = f.iter().filter(|x| x.0 == FRAME_HEADERS).collect();
            assert_eq!(headers.len(), 3, "100, 103 and 200; no 101");
            assert!(headers.iter().all(|x| x.1 & FLAG_END_STREAM == 0));
            assert_eq!(
                headers[0].2,
                response_block(b"HTTP/1.1 100 Continue\r\n\r\n")
            );
            assert_eq!(
                headers[2].2,
                response_block(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
            );
            assert_eq!(s.pending, b"hi", "the final response's body");
        }
    }

    /// Many interim responses in one read do not recurse.
    #[test]
    fn a_flood_of_interim_responses_is_handled_in_a_loop() {
        let mut wire = "HTTP/1.1 100 Continue\r\n\r\n".repeat(200_000);
        wire.push_str("HTTP/1.1 204 No Content\r\n\r\n");
        let mut s = stream("GET");
        let mut out = Vec::new();
        feed_response(&mut s, wire.as_bytes(), &mut out, DEFAULT_MAX_FRAME);
        assert!(s.finished);
    }

    /// A peer that advertised a smaller frame size gets smaller fragments.
    #[test]
    fn fragments_follow_the_peers_advertised_frame_size() {
        let block = vec![0u8; 50];
        let mut out = Vec::new();
        write_header_block(&mut out, 1, &block, 16, true).unwrap();
        let f = frames(&out);
        assert_eq!(f.len(), 4);
        assert!(f.iter().all(|x| x.2.len() <= 16));
        assert_eq!(f[3].1, FLAG_END_HEADERS);
        assert!(f[1..3].iter().all(|x| x.1 == 0));
    }
}
