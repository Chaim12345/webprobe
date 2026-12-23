//! The connections of a run: opened once, reused, and never given a request
//! twice.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use webprobe_h2::h2;

use crate::net::{
    self, ConnReuse, EffectiveTlsPolicy, Http2Choice, ResponseRead, SendContext, Shared,
    UpstreamConn,
};

use super::request::Checked;
use super::run::{Crew, Job, Outcome, Run};

/// How long a blocked read or write goes on before it looks at Cancel. Short
/// timeouts, not a socket shutdown from outside: on Windows a shutdown does
/// not end a read that is already waiting.
const SLICE: Duration = Duration::from_millis(200);
/// Between the held part of a gate and its release: time for the held part to
/// arrive, so that the release is all the server still waits for.
const SETTLE: Duration = Duration::from_millis(50);

/// Why a connection could not be opened.
#[derive(Debug, thiserror::Error)]
pub(super) enum OpenError {
    #[error("{0}")]
    Connect(String),
    #[error("TLS handshake: {0}")]
    Handshake(std::io::Error),
    #[error("the server did not agree to HTTP/2 (ALPN)")]
    NoHttp2,
}

/// A socket that gives up at a deadline or when the run is cancelled.
pub(super) struct Wire {
    conn: UpstreamConn,
    run: Arc<Run>,
    /// Which of the run's connections this is, from 1.
    number: usize,
    deadline: Instant,
    /// When the first byte since [`Wire::expect`] arrived: the final
    /// answer's, when interim ones are understood.
    first: Option<Instant>,
    /// When the last bytes arrived.
    last: Option<Instant>,
}

impl Wire {
    fn open(crew: &Crew) -> Result<Self, OpenError> {
        let (host, port, https) = &crew.run.target;
        let (shared, run) = (&crew.shared, &crew.run);
        let failed = OpenError::Connect;
        let ctx = SendContext {
            http2: Some(Http2Choice {
                want_h2: Some(run.http2),
                strip_connection: false,
                force_h2: false,
                force_h3: false,
                reuse: ConnReuse::default(),
            }),
            ..SendContext::capture()
        };
        shared.conn.opened.fetch_add(1, Ordering::SeqCst);
        let number = run.opened.fetch_add(1, Ordering::SeqCst) + 1;
        let config = shared.upstream_for(host);
        let legacy = *https && net::legacy_tls::wanted(shared, host);
        let conn = if !*https {
            webprobe_upstream::upstream::connect_target_for(&config, host, *port, ctx.task_timeouts)
                .map(UpstreamConn::Plain)
                .map_err(|e| failed(e.to_string()))?
        } else if legacy && run.http2 {
            return Err(OpenError::NoHttp2);
        } else if legacy {
            let tcp = webprobe_upstream::upstream::connect_tls_target_for(
                &config,
                host,
                *port,
                ctx.task_timeouts,
            )
            .map_err(|e| failed(e.to_string()))?;
            let name = net::effective_server_name_with(host, None);
            net::legacy_tls::connect(shared, tcp, host, &name).map_err(|e| failed(e.to_string()))?
        } else {
            let policy = EffectiveTlsPolicy::capture(shared, host);
            net::new_tls_conn(&policy, &config, &ctx, host, *port)
                .map_err(|e| failed(e.to_string()))?
        };
        let tcp = conn.tcp();
        // The release of a gate is a few bytes: they must not wait for more.
        tcp.set_nodelay(true).ok();
        tcp.set_read_timeout(Some(SLICE)).ok();
        tcp.set_write_timeout(Some(SLICE)).ok();
        let mut wire = Wire {
            conn,
            run: run.clone(),
            number,
            deadline: Instant::now() + run.options.timeout,
            first: None,
            last: None,
        };
        wire.handshake()?;
        Ok(wire)
    }

    /// Finish the TLS handshake now, so that a gate's connections are ready
    /// before anything is released.
    fn handshake(&mut self) -> Result<(), OpenError> {
        loop {
            self.may_go_on().map_err(OpenError::Handshake)?;
            let UpstreamConn::Tls(tls) = &mut self.conn else {
                return Ok(());
            };
            if !tls.conn.is_handshaking() {
                if self.run.http2 && tls.conn.alpn_protocol() != Some(b"h2".as_slice()) {
                    return Err(OpenError::NoHttp2);
                }
                return Ok(());
            }
            match tls.conn.complete_io(&mut tls.sock) {
                Ok(_) => {}
                Err(e) if is_wait(&e) => {}
                Err(e) => return Err(OpenError::Handshake(e)),
            }
        }
    }

    fn may_go_on(&self) -> std::io::Result<()> {
        if self.run.is_cancelled() {
            return Err(std::io::Error::other("the run was cancelled"));
        }
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "no complete answer in time",
            ));
        }
        Ok(())
    }

    /// An exchange starts, or its next answer is due.
    fn expect(&mut self) {
        self.deadline = Instant::now() + self.run.options.timeout;
        self.first = None;
    }

    fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.write_all(bytes)?;
        self.flush()
    }
}

fn is_wait(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            self.may_go_on()?;
            match self.conn.read(buf) {
                Err(e) if is_wait(&e) => {}
                Ok(n) => {
                    if n > 0 {
                        let now = Instant::now();
                        self.first.get_or_insert(now);
                        self.last = Some(now);
                    }
                    return Ok(n);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            self.may_go_on()?;
            match self.conn.write(buf) {
                Err(e) if is_wait(&e) => {}
                done => return done,
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        loop {
            self.may_go_on()?;
            match self.conn.flush() {
                Err(e) if is_wait(&e) => {}
                done => return done,
            }
        }
    }
}

impl ResponseRead for Wire {
    /// The socket keeps its short timeout; [`Wire::deadline`] is the limit.
    fn set_read_timeout_ms(&self, _ms: u64) -> std::io::Result<()> {
        Ok(())
    }
    fn send_timeout_ms(&self) -> Option<u64> {
        Some(self.run.options.timeout.as_millis() as u64)
    }
    fn quick_ack(&self) {
        self.conn.quick_ack()
    }
    fn interim_passed(&mut self, more: bool) {
        if webprobe_support::util::understand_interim() {
            self.first = self.last.filter(|_| more);
        }
    }
}

enum Line {
    Http1(Wire),
    Http2(Box<h2::Conn<Wire>>),
}

/// One kept connection of a sender, with the number its rows show.
pub(super) struct Open {
    number: usize,
    line: Line,
}

impl Open {
    fn new(crew: &Crew) -> Result<Self, OpenError> {
        let wire = Wire::open(crew)?;
        Ok(Open {
            number: wire.number,
            line: if crew.run.http2 {
                Line::Http2(Box::new(h2::Conn::new(wire)))
            } else {
                Line::Http1(wire)
            },
        })
    }

    /// Whether another request may go on it.
    fn usable(&mut self) -> bool {
        match &mut self.line {
            // Closed by the server, or holding bytes nobody asked for.
            Line::Http1(wire) => wire.conn.writable(),
            Line::Http2(conn) => conn.idle(),
        }
    }
}

fn ensure<'a>(crew: &Crew, open: &'a mut Option<Open>) -> Result<&'a mut Open, OpenError> {
    if !open.as_mut().is_some_and(Open::usable) {
        *open = None;
    }
    if open.is_none() {
        *open = Some(Open::new(crew)?);
    }
    open.as_mut()
        .ok_or_else(|| OpenError::Connect("the connection was closed".into()))
}

/// A request and its bytes on an HTTP/1 connection.
fn http1_bytes(shared: &Shared, target: &(String, u16, bool), request: &Checked) -> Vec<u8> {
    let raw = net::as_http1(&request.raw);
    let raw = net::set_connection(&raw, "keep-alive");
    if target.2 {
        raw
    } else {
        webprobe_upstream::upstream::absolute_form_request(
            &shared.upstream_for(&target.0),
            &raw,
            &target.0,
            target.1,
        )
    }
}

type Batch = Vec<(Job, Checked)>;

const UNKNOWN: &str = "it may have been processed and is not sent again";

/// Send `jobs` on one connection, or, as a gate, release them together. Every
/// job is answered exactly once.
pub(super) fn send(crew: &Crew, open: &mut Option<Open>, jobs: Vec<Job>, gated: bool) {
    let mut batch: Batch = Vec::with_capacity(jobs.len());
    for job in jobs {
        match crew.prepare(&job) {
            Ok(request) => batch.push((job, request)),
            Err(why) => crew.answer(job, Vec::new(), Outcome::NotSent(why.to_string()), 0),
        }
    }
    if batch.is_empty() {
        return;
    }
    if gated && !crew.run.http2 {
        gate_http1(crew, batch);
        return;
    }
    // Connected before the turn is taken, so that the requests go out when the
    // limiter said they do.
    if let Err(e) = ensure(crew, open) {
        crew.not_sent(batch, &e.to_string());
        return;
    }
    if !crew.take_turn(batch.len(), gated) {
        crew.not_sent(batch, "the run was cancelled");
        return;
    }
    // The wait may have outlived the connection.
    let conn = match ensure(crew, open) {
        Ok(conn) => conn,
        Err(e) => {
            crew.not_sent(batch, &e.to_string());
            return;
        }
    };
    let number = conn.number;
    let keep = match &mut conn.line {
        Line::Http1(wire) => pipeline(crew, wire, batch, number),
        Line::Http2(h2) => streams(crew, h2, batch, gated, number),
    };
    if !keep {
        *open = None;
    }
}

fn millis(from: Instant, to: Instant) -> u64 {
    to.saturating_duration_since(from).as_millis() as u64
}

/// Write every request, then read the answers in order. Returns whether the
/// connection can be used again.
fn pipeline(crew: &Crew, wire: &mut Wire, batch: Batch, number: usize) -> bool {
    let bytes: Vec<u8> = batch
        .iter()
        .flat_map(|(_, r)| http1_bytes(&crew.shared, &crew.run.target, r))
        .collect();
    wire.expect();
    crew.run.count_sent(batch.len());
    let written = wire.send(&bytes);
    let sent = Instant::now();
    let mut broken = written.err().map(|e| format!("write: {e}; {UNKNOWN}"));
    // Bytes read past one answer are the start of the next.
    let mut buffer = Vec::new();
    for (job, request) in batch {
        if let Some(why) = &broken {
            crew.answer(job, request.raw, Outcome::NoAnswer(why.clone()), number);
            continue;
        }
        wire.expect();
        wire.quick_ack();
        let outcome = match net::read_kept(&crew.shared, wire, &mut buffer, &request.method) {
            Ok((response, reusable)) if !response.is_empty() => {
                if !reusable || !net::response_headers_allow_reuse(&response) {
                    broken = Some(format!(
                        "the server closed the connection before answering; {UNKNOWN}"
                    ));
                }
                let ms = millis(sent, wire.first.unwrap_or_else(Instant::now));
                Outcome::Answered { response, ms }
            }
            Ok(_) => {
                let why = format!("the server closed the connection without an answer; {UNKNOWN}");
                broken = Some(why.clone());
                Outcome::NoAnswer(why)
            }
            Err(e) => {
                let why = format!("read: {e}; {UNKNOWN}");
                broken = Some(why.clone());
                Outcome::NoAnswer(why)
            }
        };
        crew.answer(job, request.raw, outcome, number);
    }
    broken.is_none() && buffer.is_empty()
}

/// Send the batch as HTTP/2 streams of one connection. The last bytes of all
/// of them go in one write; for a gate, after the rest has arrived.
fn streams(
    crew: &Crew,
    conn: &mut h2::Conn<Wire>,
    batch: Batch,
    gated: bool,
    number: usize,
) -> bool {
    let mut requests = Vec::with_capacity(batch.len());
    for (_, checked) in &batch {
        // `checked` has a Host header, the one thing this needs.
        requests.extend(h2::request_from_raw(&checked.raw, "https"));
    }
    if requests.len() != batch.len() {
        crew.not_sent(batch, "the request has no usable Host header");
        return true;
    }
    conn.get_mut().expect();
    let burst = match conn.gated_frames(&requests) {
        Ok(burst) => burst,
        Err(e) => {
            crew.not_sent(batch, &e.message());
            return false;
        }
    };
    crew.run.count_sent(batch.len());
    let wire = conn.get_mut();
    let written = wire.send(&burst.held).and_then(|()| {
        if gated {
            crew.run.nap(SETTLE);
        }
        wire.expect();
        wire.send(&burst.release)
    });
    let sent = Instant::now();
    let failed = match written {
        Err(e) => Some(format!("write: {e}; {UNKNOWN}")),
        // One reset stream fails the whole read: which of the others were
        // processed is then not known.
        Ok(()) => conn
            .pump_all()
            .err()
            .map(|e| format!("{}; {UNKNOWN}", e.message())),
    };
    for ((job, request), id) in batch.into_iter().zip(burst.ids) {
        let (whole, first) = (conn.stream_done(id), conn.first_response_at(id));
        let outcome = match (whole, conn.finish_stream(id)) {
            (true, Ok(response)) => Outcome::Answered {
                response,
                ms: millis(sent, first.unwrap_or(sent)),
            },
            (true, Err(e)) => Outcome::NoAnswer(e.message()),
            (false, _) => Outcome::NoAnswer(
                failed
                    .clone()
                    .unwrap_or_else(|| format!("the stream ended early; {UNKNOWN}")),
            ),
        };
        crew.answer(job, request.raw, outcome, number);
    }
    failed.is_none()
}

/// A gate over HTTP/1: a new connection for each request, everything but the
/// last byte written on all of them, then the last bytes one right after the
/// other from this one thread. A loop of small writes spreads less than
/// threads waking up from a barrier.
fn gate_http1(crew: &Crew, batch: Batch) {
    let bytes: Vec<Vec<u8>> = batch
        .iter()
        .map(|(_, r)| http1_bytes(&crew.shared, &crew.run.target, r))
        .collect();
    let opened: Vec<Result<Wire, OpenError>> = std::thread::scope(|s| {
        let waiting: Vec<_> = bytes
            .iter()
            .map(|_| s.spawn(move || Wire::open(crew)))
            .collect();
        waiting
            .into_iter()
            .map(|t| {
                t.join()
                    .unwrap_or_else(|_| Err(OpenError::Connect("the connection failed".into())))
            })
            .collect()
    });
    let mut ready = Vec::with_capacity(batch.len());
    for (((job, request), bytes), wire) in batch.into_iter().zip(bytes).zip(opened) {
        match wire {
            Ok(wire) => ready.push((job, request, bytes, wire)),
            Err(e) => crew.answer(
                job,
                request.raw,
                Outcome::NotSent(format!("not sent: {e}")),
                0,
            ),
        }
    }
    if ready.is_empty() {
        return;
    }
    if !crew.take_turn(ready.len(), true) {
        let batch = ready.into_iter().map(|(job, r, _, _)| (job, r)).collect();
        crew.not_sent(batch, "the run was cancelled");
        return;
    }
    let mut errors: Vec<Option<std::io::Error>> = Vec::with_capacity(ready.len());
    for (_, _, bytes, wire) in &mut ready {
        wire.expect();
        errors.push(wire.send(&bytes[..bytes.len() - 1]).err());
    }
    crew.run.nap(SETTLE);
    if crew.run.is_cancelled() {
        // The server never gets the end of any of them.
        let batch = ready.into_iter().map(|(job, r, _, _)| (job, r)).collect();
        crew.not_sent(batch, "the run was cancelled");
        return;
    }
    crew.run.count_sent(ready.len());
    let mut released = Vec::with_capacity(ready.len());
    for ((_, _, bytes, wire), error) in ready.iter_mut().zip(&mut errors) {
        if error.is_none() {
            wire.expect();
            *error = wire.send(&bytes[bytes.len() - 1..]).err();
        }
        released.push(Instant::now());
    }
    // Read side by side, or the first slow answer would add its time to all
    // the others.
    std::thread::scope(|s| {
        let waiting = ready.into_iter().zip(errors).zip(released);
        for (((job, request, _, mut wire), error), sent) in waiting {
            s.spawn(move || {
                let outcome = match error {
                    Some(e) => Outcome::NoAnswer(format!("write: {e}; {UNKNOWN}")),
                    None => {
                        let mut buffer = Vec::new();
                        match net::read_kept(&crew.shared, &mut wire, &mut buffer, &request.method) {
                            Ok((response, _)) if !response.is_empty() => Outcome::Answered {
                                response,
                                ms: millis(sent, wire.first.unwrap_or_else(Instant::now)),
                            },
                            Ok(_) => Outcome::NoAnswer(format!(
                                "the server closed the connection without an answer; {UNKNOWN}"
                            )),
                            Err(e) => Outcome::NoAnswer(format!("read: {e}; {UNKNOWN}")),
                        }
                    }
                };
                crew.answer(job, request.raw, outcome, wire.number);
            });
        }
    });
}
