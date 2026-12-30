//! Several requests at a time on one HTTP/2 connection (#1803).
//!
//! A [`Mux`] is shared by the threads that send to one server. Each thread
//! writes its own request and waits for its own response; whichever of them
//! finds nobody reading reads the socket for all, and hands every frame to
//! the stream it belongs to. Nobody holds the connection while it waits for
//! the server, so a new request goes out at once.
//!
//! One stream cannot hold the others:
//! - Each stream has its own receive window, given back as its thread takes
//!   the data. A response nobody reads stops at that window, and the
//!   connection's window is given back as data arrives.
//! - A stream that is stopped, timed out or given up is reset (RST_STREAM);
//!   what the server had still sent for it is read and dropped.
//! - After a GOAWAY the streams the server took go on to their end, those
//!   above its last id fail as not processed, and no new one starts.

use super::*;
use std::collections::{HashMap, VecDeque};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use webprobe_support::io_traits::ProxyIo;
use webprobe_support::streaming::ResponseSink;

type Sink<'a, 'b> = Option<&'a mut (dyn ResponseSink + 'b)>;

/// The longest a thread waits before it looks at its own limits again.
const TURN: Duration = Duration::from_millis(100);
/// The most one thread reads from the socket before others get the
/// connection.
const READ_TURN: usize = 1 << 20;
/// How long a server that was asked whether it is there may take to say
/// anything, before no request starts on its connection again.
const PROBE_WAIT: Duration = Duration::from_secs(2);
/// RFC 9113 §7: the peer sent more than a window allowed.
const FLOW_CONTROL_ERROR: u32 = 0x3;
/// The most of a request body one thread writes before others do.
const SEND_TURN: usize = 256 * 1024;

/// What the reader hands to a stream's thread.
enum Event {
    Headers {
        fields: Fields,
        end: bool,
    },
    /// `counted` is what flow control counts: the payload with its padding.
    Data {
        payload: Vec<u8>,
        counted: usize,
        end: bool,
    },
    Reset(u32),
    /// The stream is over for a reason of this side's.
    Broke(&'static str),
}

/// What has arrived for a stream and its thread has not taken yet.
#[derive(Default)]
struct Inbox {
    events: VecDeque<Event>,
    /// A header block still short of its END_HEADERS.
    block: Vec<u8>,
    /// That block's HEADERS frame had END_STREAM.
    pending_end: bool,
    first_at: Option<Instant>,
    /// The server ended or reset the stream, or this side reset it.
    ended: bool,
    /// Bytes of data in `events`, as flow control counts them.
    waiting: usize,
}

/// What a pool asks of a connection, answered without waiting for it: a
/// thread that writes a large body holds the connection meanwhile.
#[derive(Default)]
struct Signs {
    /// Requests in flight.
    open: AtomicUsize,
    /// When the last of them ended, in milliseconds since [`epoch`].
    idle_from: AtomicU64,
    /// No request starts on it any more.
    over: AtomicBool,
    /// It ended without a GOAWAY while it carried more than one request.
    cut_many: AtomicBool,
}

fn epoch() -> Instant {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *START.get_or_init(Instant::now)
}

/// Whether a connection takes another request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// A request can start now.
    Open,
    /// As many streams are open as the server allows: later, or on another
    /// connection.
    Full,
    /// No request starts on it again (a GOAWAY, an error, its end).
    Over,
}

struct State<S> {
    conn: Conn<S>,
    signs: Arc<Signs>,
    /// Bytes read that are not a whole frame yet.
    inbuf: Vec<u8>,
    inboxes: HashMap<u32, Inbox>,
    /// The header block of a stream that was given up, short of its end: it
    /// is decoded all the same, since the header table is the connection's.
    late_block: Vec<u8>,
    /// A thread waits for the socket and reads it next.
    reading: bool,
    /// Why the connection carries nothing more.
    dead: Option<StreamError>,
    /// When the server last sent anything.
    heard: Instant,
    /// When a PING went out because a request timed out on a connection
    /// that had been silent; `None` once anything is heard again.
    probe: Option<Instant>,
}

fn now_ms() -> u64 {
    u64::try_from(epoch().elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Why a request got no response, and whether any of it reached the wire.
#[derive(Debug, Clone)]
pub struct Failure {
    pub error: StreamError,
    /// The request's head was written: the server may have acted on it.
    pub sent: bool,
    /// The connection ended under it before anything of an answer came.
    pub cut: bool,
}

impl Failure {
    /// The server certainly did not process the request, so another
    /// connection may carry it: nothing of it was written, the server
    /// refused the stream, or its GOAWAY left the stream out.
    pub fn replayable(&self) -> bool {
        !self.sent || self.error.retryable()
    }
}

/// A response and what is known of its exchange.
#[derive(Debug)]
pub struct Answer {
    /// In the shape of HTTP/1.1, as [`Conn::exchange`] gives it.
    pub response: Vec<u8>,
    pub timing: webprobe_support::hist::Timing,
    /// See [`Conn::take_odd_headers`].
    pub odd_headers: Vec<String>,
}

/// What ends a request from this side.
pub struct Limits<'a> {
    /// The longest wait for the server to go on with this stream; `None`
    /// for no limit. A streaming sink's own idle limit comes before it.
    pub idle: Option<Duration>,
    /// True when the request is to stop (a stopped scan, Cancel).
    pub stopped: &'a (dyn Fn() -> bool + 'a),
}

impl Limits<'_> {
    /// No limit and no stop.
    pub fn none() -> Limits<'static> {
        Limits {
            idle: None,
            stopped: &|| false,
        }
    }
}

/// One HTTP/2 connection for several requests at a time.
pub struct Mux<S> {
    signs: Arc<Signs>,
    state: Mutex<State<S>>,
    /// Frames were handed out, the reader left, or a stream ended.
    changed: Condvar,
    /// The connection's socket again, to wait on while nobody holds the
    /// connection. Without one a reader waits with the connection held.
    socket: Option<TcpStream>,
    /// Its number, for the timing of each request on it.
    connection: u32,
}

impl<S: Read + Write + ProxyIo> Mux<S> {
    pub fn new(io: S) -> Self {
        let connection = (io.socket()).map_or(0, webprobe_support::connections::number_of);
        let socket = io.socket().and_then(|s| s.try_clone().ok());
        let signs = Arc::new(Signs::default());
        signs.idle_from.store(now_ms(), Ordering::SeqCst);
        Mux {
            signs: signs.clone(),
            state: Mutex::new(State {
                conn: Conn::new(io),
                signs,
                inbuf: Vec::new(),
                inboxes: HashMap::new(),
                late_block: Vec::new(),
                reading: false,
                dead: None,
                heard: Instant::now(),
                probe: None,
            }),
            changed: Condvar::new(),
            socket,
            connection,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many requests are in flight. Does not wait for the connection.
    pub fn open(&self) -> usize {
        self.signs.open.load(Ordering::SeqCst)
    }

    /// No request starts on this connection again. Does not wait for it,
    /// and knows only what was read: see [`Self::standing`].
    pub fn over(&self) -> bool {
        self.signs.over.load(Ordering::SeqCst)
    }

    /// The connection ended without a GOAWAY while more than one request
    /// was on it: the server, or something before it, cut the connection,
    /// perhaps for what one of them sent, and all of them failed.
    pub fn cut_many(&self) -> bool {
        self.signs.cut_many.load(Ordering::SeqCst)
    }

    /// For how long no request has been in flight; `None` while one is.
    /// Does not wait for the connection.
    pub fn idle_for(&self) -> Option<Duration> {
        let since = self.signs.idle_from.load(Ordering::SeqCst);
        (self.open() == 0).then(|| Duration::from_millis(now_ms().saturating_sub(since)))
    }

    /// Whether another request can start now. What the server sent while
    /// nobody was reading (a GOAWAY, a PING, the end of the connection) is
    /// taken in first.
    pub fn standing(&self) -> Standing {
        let mut st = self.lock();
        if !st.reading && self.socket.is_some() {
            st.read_frames(true);
        }
        match st.refusal() {
            None => Standing::Open,
            Some(_) if self.over() => Standing::Over,
            Some(_) => Standing::Full,
        }
    }

    /// [`Self::standing`] is [`Standing::Open`].
    pub fn accepts(&self) -> bool {
        self.standing() == Standing::Open
    }

    /// Have every waiting request look at its limits now: after a stop.
    pub fn wake(&self) {
        self.changed.notify_all();
    }

    /// The connection itself, for what is asked of its socket or its TLS
    /// session. Not for reading or writing.
    pub fn with_io<R>(&self, f: impl FnOnce(&mut S) -> R) -> R {
        f(&mut self.lock().conn.io)
    }

    /// Run a request to its end, beside the others on this connection.
    pub fn exchange(
        &self,
        req: &H2Request,
        mut sink: Sink<'_, '_>,
        limits: &Limits<'_>,
    ) -> Result<Answer, Failure> {
        let mut st = self.lock();
        // A server that was asked whether it is there may have answered.
        if st.probe.is_some() && !st.reading && self.socket.is_some() {
            st.read_frames(true);
        }
        if let Some(error) = st.refusal() {
            return Err(Failure {
                error,
                sent: false,
                cut: false,
            });
        }
        // From when the request goes out, not from when this thread asked
        // for the connection: another may have been writing a long body.
        let sent_ms = webprobe_support::util::now_millis();
        let sent = Instant::now();
        let id = match st.conn.start_request(req) {
            Ok(id) => id,
            Err(error) => {
                // Nothing refuses a stream here but the socket: the
                // connection is of no more use to anyone.
                let sent = st.conn.committed;
                st.kill(error.clone());
                drop(st);
                self.changed.notify_all();
                return Err(Failure {
                    error,
                    sent,
                    cut: sent,
                });
            }
        };
        st.inboxes.insert(id, Inbox::default());
        self.signs.open.fetch_add(1, Ordering::SeqCst);
        // The response is put together here, by this thread: what its sink
        // does (a slow client) is not done with the connection held.
        let mut rx = StreamRx::new(0);
        let mut body: &[u8] = &req.body;
        let mut progress = Instant::now();
        let outcome = loop {
            let events: Vec<Event> = (st.inboxes.get_mut(&id))
                .map(|inbox| {
                    inbox.waiting = 0;
                    inbox.events.drain(..).collect()
                })
                .unwrap_or_default();
            if !events.is_empty() {
                progress = Instant::now();
                drop(st);
                let mut taken = 0;
                let applied = events
                    .into_iter()
                    .try_for_each(|event| apply(&mut rx, event, &mut sink, &mut taken));
                st = self.lock();
                if !rx.done && applied.is_ok() {
                    st.credit_stream(id, &mut rx.unacked, taken);
                }
                match applied {
                    Err(error) => break Err(error),
                    Ok(()) if rx.done => break Ok(()),
                    Ok(()) => continue,
                }
            }
            if let Some((last, code)) = st.conn.goaway
                && last < id
            {
                break Err(StreamError::GoAway { code, last });
            }
            if let Some(error) = &st.dead {
                break Err(error.clone());
            }
            if (limits.stopped)() || sink.as_deref().is_some_and(|s| s.cancelled()) {
                break Err(StreamError::fatal("h2: the request was stopped"));
            }
            let streaming = sink.as_deref().filter(|_| rx.streaming());
            let limit = streaming
                .and_then(|s| s.idle_timeout_ms())
                .map(Duration::from_millis)
                .or(limits.idle);
            let waited = progress.elapsed();
            if limit.is_some_and(|limit| waited >= limit) {
                // Nothing at all came from the server for that long: the
                // connection may be gone without a word (a changed network,
                // a sleep), and writes to it still succeed. The server is
                // asked, and until it answers no new request starts here.
                if limit.is_some_and(|limit| st.heard.elapsed() * 10 >= limit * 9) {
                    st.ask_if_alive();
                }
                break Err(StreamError::fatal("h2 read: timed out"));
            }
            if !body.is_empty() && st.conn.settings_seen {
                match st.send_body(id, &mut body) {
                    Ok(0) => {}
                    Ok(_) => {
                        progress = Instant::now();
                        // Others may have waited for the connection; the
                        // lock alone would mostly come back to this thread.
                        drop(st);
                        std::thread::yield_now();
                        st = self.lock();
                        continue;
                    }
                    Err(error) => {
                        st.kill(error.clone());
                        break Err(error);
                    }
                }
            }
            let turn = limit.map_or(TURN, |limit| TURN.min(limit - waited));
            if st.reading {
                st = (self.changed.wait_timeout(st, turn))
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
                continue;
            }
            st.reading = true;
            if let Some(socket) = &self.socket {
                drop(st);
                webprobe_support::io_traits::wait_readable(&[socket], turn);
                st = self.lock();
            }
            st.reading = false;
            st.read_frames(self.socket.is_some());
            self.changed.notify_all();
        };
        let inbox = st.inboxes.remove(&id).unwrap_or_default();
        st.conn.streams.remove(&id);
        let cut = st.dead.is_some() && inbox.first_at.is_none();
        // The server is told when this side is done with a stream that is
        // not over: it stops sending, and its window is its own again.
        if (!inbox.ended || !body.is_empty()) && st.dead.is_none() {
            let told = write_frame(
                &mut st.conn.io,
                FRAME_RST_STREAM,
                0,
                id,
                &CANCEL.to_be_bytes(),
            );
            if let Err(e) = told {
                st.kill(StreamError::fatal(format!("h2 reset: {e}")));
            }
        }
        self.signs.idle_from.store(now_ms(), Ordering::SeqCst);
        self.signs.open.fetch_sub(1, Ordering::SeqCst);
        drop(st);
        // There is room for another stream, and a reader may be wanted.
        self.changed.notify_all();
        if let Err(error) = outcome {
            if !rx.streaming() {
                return Err(Failure {
                    error,
                    sent: true,
                    cut,
                });
            }
            // The client has the head and part of the body: that is the
            // response, cut short.
            if let Some(s) = sink {
                s.end(false);
            }
        }
        let nanos = |d: Duration| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        let timing = webprobe_support::hist::Timing {
            sent_ms,
            start_nanos: inbox.first_at.map(|at| nanos(at.duration_since(sent))),
            end_nanos: Some(nanos(sent.elapsed())),
            connection: self.connection,
        };
        let odd_headers = std::mem::take(&mut rx.odd);
        match rx.finish() {
            Ok(response) => Ok(Answer {
                response,
                timing,
                odd_headers,
            }),
            Err(error) => Err(Failure {
                error,
                sent: true,
                cut,
            }),
        }
    }
}

/// Take one event into the response, as the frame it came from is taken by
/// a connection with one request ([`Conn::handle_stream_frame`]). `taken`
/// counts the data the stream's window is to get back.
fn apply(
    rx: &mut StreamRx,
    event: Event,
    sink: &mut Sink<'_, '_>,
    taken: &mut usize,
) -> Result<(), StreamError> {
    if rx.done {
        // Cut after the head: what else came is not wanted.
        return Ok(());
    }
    match event {
        Event::Headers { fields, end } => {
            rx.absorb_fields(fields)?;
            if end {
                rx.done = true;
                rx.end_stream(sink);
            }
            rx.ask_sink(sink);
        }
        Event::Data {
            payload,
            counted,
            end,
        } => {
            if rx.streaming() {
                if let Some(s) = sink.as_deref_mut() {
                    s.payload(&payload);
                    if !rx.client_gone && !payload.is_empty() {
                        let mut chunk = format!("{:x}\r\n", payload.len()).into_bytes();
                        chunk.extend_from_slice(&payload);
                        chunk.extend_from_slice(b"\r\n");
                        rx.client_gone = s.wire(&chunk).is_err();
                    }
                    s.flush();
                }
                if rx.client_gone {
                    return Err(StreamError::fatal(
                        "h2: the client closed the streaming response",
                    ));
                }
            } else {
                rx.body.extend_from_slice(&payload);
                rx.outgrown(sink);
            }
            if rx.body.len() > MAX_BODY {
                return Err(StreamError::fatal("h2: response body too large"));
            }
            if end {
                rx.end_stream(sink);
                rx.done = true;
            } else {
                *taken += counted;
            }
        }
        Event::Reset(code) => return Err(StreamError::Reset(code)),
        Event::Broke(why) => return Err(StreamError::fatal(why)),
    }
    Ok(())
}

impl<S: Read + Write + ProxyIo> State<S> {
    /// Send a PING, unless one is on its way.
    fn ask_if_alive(&mut self) {
        if self.probe.is_none() && self.dead.is_none() {
            self.probe = Some(Instant::now());
            let asked = write_frame(&mut self.conn.io, FRAME_PING, 0, 0, b"wp-alive");
            if let Err(e) = asked {
                self.kill(StreamError::fatal(format!("h2 ping: {e}")));
            }
        }
    }

    /// Why no request can start now, if none can.
    fn refusal(&mut self) -> Option<StreamError> {
        if let Some(asked) = self.probe {
            if asked.elapsed() < PROBE_WAIT {
                return Some(StreamError::fatal("h2: the connection is silent"));
            }
            // The requests still on it end as their own limits say.
            self.conn.retired = true;
            self.signs.over.store(true, Ordering::SeqCst);
        }
        if let Some(error) = &self.dead {
            return Some(error.clone());
        }
        if let Some((last, code)) = self.conn.goaway {
            return Some(StreamError::GoAway { code, last });
        }
        if self.conn.retired {
            return Some(StreamError::fatal("h2: connection retired"));
        }
        let limit = (self.conn.peer_max_streams.unwrap_or(u32::MAX)).min(LOCAL_MAX_STREAMS);
        (self.conn.streams.len() as u32 >= limit)
            .then(|| StreamError::fatal(format!("h2: concurrent stream limit {limit} reached")))
    }

    /// The connection is over, for every stream on it.
    fn kill(&mut self, error: StreamError) {
        let unanswered = self.inboxes.values().filter(|inbox| !inbox.ended).count();
        if self.dead.is_none() && self.conn.goaway.is_none() && unanswered > 1 {
            self.signs.cut_many.store(true, Ordering::SeqCst);
        }
        self.conn.retired = true;
        self.dead.get_or_insert(error);
        self.signs.over.store(true, Ordering::SeqCst);
    }

    /// Write what the windows allow of `body` on stream `id`, at most
    /// [`SEND_TURN`]; `body` is left with the rest. Returns the bytes written.
    fn send_body(&mut self, id: u32, body: &mut &[u8]) -> Result<usize, StreamError> {
        let mut written = 0;
        while !body.is_empty() && written < SEND_TURN {
            let stream_window = self.conn.streams.get(&id).map_or(0, |s| s.stream_window);
            let allowance = self.conn.send_window.min(stream_window);
            if allowance <= 0 {
                break;
            }
            let n = (allowance as usize)
                .min(self.conn.max_frame)
                .min(body.len());
            let flags = if n == body.len() { FLAG_END_STREAM } else { 0 };
            write_frame(&mut self.conn.io, FRAME_DATA, flags, id, &body[..n])
                .map_err(|e| StreamError::fatal(format!("h2 data: {e}")))?;
            self.conn.send_window -= n as i64;
            if let Some(s) = self.conn.streams.get_mut(&id) {
                s.stream_window -= n as i64;
            }
            *body = &body[n..];
            written += n;
        }
        Ok(written)
    }

    /// Give stream `id` its window back for `n` bytes its thread has taken,
    /// once enough have gathered in `unacked`.
    fn credit_stream(&mut self, id: u32, unacked: &mut u32, n: usize) {
        if n == 0 || self.conn.credit_lost || self.dead.is_some() {
            return;
        }
        let mut credit = Vec::new();
        take_credit(&mut credit, unacked, id, n);
        self.write_credit(&credit);
    }

    fn write_credit(&mut self, credit: &[u8]) {
        let io = &mut self.conn.io;
        if !credit.is_empty() && io.write_all(credit).and_then(|()| io.flush()).is_err() {
            // As in a connection with one request: what the server already
            // sent is still read, and nothing more is written.
            self.conn.credit_lost = true;
            self.conn.retired = true;
        }
    }

    /// Read what has arrived and hand its frames out. With `ready` the
    /// connection has a socket and nothing is waited for; without, one read
    /// is waited for with the connection held.
    fn read_frames(&mut self, ready: bool) {
        if self.dead.is_some() {
            return;
        }
        let mut ended = None;
        let mut chunk = vec![0u8; 64 * 1024];
        let mut got = 0;
        if ready {
            let _ = self.conn.io.set_nonblocking_io(true);
        }
        loop {
            use std::io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
            match self.conn.io.read(&mut chunk) {
                Ok(0) => {
                    ended = Some(StreamError::fatal(
                        "h2 read: the server closed the connection",
                    ));
                    break;
                }
                Ok(n) => {
                    self.heard = Instant::now();
                    self.probe = None;
                    self.inbuf.extend_from_slice(&chunk[..n]);
                    got += n;
                    if !ready || got >= READ_TURN {
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), WouldBlock | TimedOut) => break,
                Err(e) if e.kind() == Interrupted => {}
                Err(e) => {
                    ended = Some(StreamError::fatal(format!("h2 read: {e}")));
                    break;
                }
            }
        }
        if ready {
            let _ = self.conn.io.set_nonblocking_io(false);
        }
        // What came before the end of the connection is still handed out.
        let mut used = 0;
        loop {
            match parse_frame(&self.inbuf[used..], DEFAULT_MAX_FRAME) {
                Ok(Some((frame, n))) => {
                    used += n;
                    if let Err(error) = self.frame(frame) {
                        ended = Some(error);
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    ended = Some(StreamError::fatal(format!("h2 read: {e}")));
                    break;
                }
            }
        }
        self.inbuf.drain(..used);
        if let Some(error) = ended {
            self.kill(error);
        }
        if self.conn.goaway.is_some() || self.conn.retired {
            self.signs.over.store(true, Ordering::SeqCst);
        }
    }

    /// A stream of this connection that is over on this side: frames the
    /// server sent before it knew are read and dropped.
    fn given_up(&self, id: u32) -> bool {
        id % 2 == 1 && id < self.conn.next_id
    }

    fn frame(&mut self, f: Frame) -> Result<(), StreamError> {
        if let Some(open) = self.conn.cont_stream
            && !(f.ty == FRAME_CONTINUATION && f.stream == open)
        {
            return Err(StreamError::fatal(
                "h2: header block interrupted before CONTINUATION",
            ));
        }
        match f.ty {
            FRAME_HEADERS | FRAME_CONTINUATION | FRAME_DATA => {
                if !self.inboxes.contains_key(&f.stream) && !self.given_up(f.stream) {
                    return Err(StreamError::fatal(format!(
                        "h2: frame for unknown stream {}",
                        f.stream
                    )));
                }
                if f.ty == FRAME_DATA {
                    self.data(f)
                } else {
                    self.header_block(f)
                }
            }
            FRAME_RST_STREAM if f.stream != 0 => {
                let code = (f.payload.first_chunk::<4>()).map_or(0, |b| u32::from_be_bytes(*b));
                if let Some(inbox) = self.inboxes.get_mut(&f.stream) {
                    inbox.ended = true;
                    inbox.events.push_back(Event::Reset(code));
                }
                Ok(())
            }
            // The connection's own frames, and a stream's send window.
            _ => self.conn.handle(f, 0, &mut None),
        }
    }

    fn header_block(&mut self, f: Frame) -> Result<(), StreamError> {
        let starts = f.ty == FRAME_HEADERS;
        if !starts && self.conn.cont_stream != Some(f.stream) {
            return Err(StreamError::fatal(
                "h2: CONTINUATION without an open header block",
            ));
        }
        let fragment = if starts {
            header_fragment(f.flags, &f.payload).map_err(StreamError::fatal)?
        } else {
            &f.payload
        };
        let mut inbox = self.inboxes.get_mut(&f.stream);
        if starts && let Some(inbox) = inbox.as_deref_mut() {
            inbox.first_at.get_or_insert_with(Instant::now);
            inbox.pending_end = f.flags & FLAG_END_STREAM != 0;
        }
        let block = match inbox.as_deref_mut() {
            Some(inbox) => &mut inbox.block,
            None => &mut self.late_block,
        };
        block.extend_from_slice(fragment);
        if block.len() > MAX_HEADER_BLOCK {
            return Err(StreamError::fatal("h2: header block too large"));
        }
        if f.flags & FLAG_END_HEADERS == 0 {
            self.conn.cont_stream = Some(f.stream);
            return Ok(());
        }
        self.conn.cont_stream = None;
        let block = std::mem::take(block);
        // Decoded also for a stream that was given up: the header table is
        // the connection's, and the next block refers to it.
        let fields = crate::hpack_block::decode_block(&mut self.conn.dec, &block, MAX_HEADER_LIST)
            .map_err(|e| StreamError::fatal(format!("h2 decode: {e}")))?;
        if let Some(inbox) = inbox {
            let end = std::mem::take(&mut inbox.pending_end);
            inbox.ended |= end;
            inbox.events.push_back(match fields {
                Some(fields) => Event::Headers { fields, end },
                // Read to its end, so the header table is right: the
                // stream fails, and the others go on.
                None => Event::Broke("h2: header list too large"),
            });
        }
        Ok(())
    }

    fn data(&mut self, f: Frame) -> Result<(), StreamError> {
        let payload = data_payload(f.flags, &f.payload)
            .map_err(StreamError::fatal)?
            .to_vec();
        let (counted, end) = (f.payload.len(), f.flags & FLAG_END_STREAM != 0);
        // The connection's window is given back as data arrives, whoever it
        // is for and however slowly that stream is read.
        if counted > 0 && !self.conn.credit_lost {
            let mut credit = Vec::new();
            take_credit(&mut credit, &mut self.conn.unacked, 0, counted);
            self.write_credit(&credit);
        }
        let Some(inbox) = self.inboxes.get_mut(&f.stream) else {
            return Ok(());
        };
        if inbox.ended && !end && inbox.waiting == 0 && inbox.events.is_empty() {
            // Reset from this side just now: what still comes is dropped.
            return Ok(());
        }
        inbox.ended |= end;
        inbox.waiting += counted;
        // The server may send a stream's window and no more before its
        // thread has taken the data. One that sends past it is not held
        // back by anything else: the stream ends.
        if inbox.waiting > RECV_WINDOW as usize + DEFAULT_MAX_FRAME {
            inbox.events.clear();
            inbox.waiting = 0;
            inbox.ended = true;
            inbox.events.push_back(Event::Broke(
                "h2: the server sent more than the stream's window",
            ));
            let code = FLOW_CONTROL_ERROR.to_be_bytes();
            let told = write_frame(&mut self.conn.io, FRAME_RST_STREAM, 0, f.stream, &code);
            return told.map_err(|e| StreamError::fatal(format!("h2 reset: {e}")));
        }
        inbox.events.push_back(Event::Data {
            payload,
            counted,
            end,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests;
