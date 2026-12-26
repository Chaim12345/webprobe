//! Kept HTTP/1 connections for the requests of a scan (#2162).
//!
//! A scan keeps its connections when its configuration says so, or the
//! project does for every tool. Used without care they would cost findings and
//! time on some servers. What is done about it here, for the requests that go
//! through the resource pool ([`for_scan`]):
//!
//! * A request that the server may frame otherwise than we do, and one whose
//!   time is measured, has a connection of its own.
//! * A server closes a kept connection when it likes, also while a request is
//!   on its way. A request that ends so, without a byte of an answer, goes
//!   out once more on a new connection: to the checks "no answer" says
//!   something of the target. ([`stale`])
//! * A server with few workers gives each to a connection for as long as that
//!   is open. Our idle ones then keep our other requests waiting, timed probes
//!   too. A request on a new connection that has no answer after a while asks
//!   for the idle ones to be closed ([`Patience`]).
//!
//! A host where this goes on happening has no kept connections for a while.

use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;

use super::{SendContext, Shared};

/// How a request of a scan uses connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ScanConn {
    /// Not a scan's request, or the scan keeps none: as the project says.
    #[default]
    Project,
    /// A connection of its own, closed after it.
    Own,
    /// A kept connection, and kept after it.
    Kept,
    /// The same for a request that a kept connection has failed: a new one.
    KeptNew,
}

/// How long a request on a new connection waits for its answer before it asks
/// for our kept connections to go, the first and the second time that they were
/// in its way. A page that always takes the same time is answered soon after
/// one of the two at most, so it is not taken for that.
const WAITS: [Duration; 2] = [Duration::from_millis(500), Duration::from_millis(1500)];
/// The same for a host where asking has not helped [`MISSES`] times: its pages
/// are slow, and each time costs the others their connections.
const LONG_WAITS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(8)];
const MISSES: u32 = 3;
/// How long a request asks at most, and how long until it asks again: another
/// connection may be kept in its way since.
const ASKS: Duration = Duration::from_millis(500);
const AGAIN: Duration = Duration::from_secs(5);
/// How long a host has no kept connections once they were found to do harm.
const OFF: Duration = Duration::from_secs(600);
/// From so many connections on that were closed under a request, and when they
/// are more than one use in [`STALE_SHARE`], a host's are not kept.
const STALE: u32 = 3;
const STALE_SHARE: u32 = 20;

#[derive(Default)]
struct Host {
    /// Requests sent on a kept connection, and those it failed.
    uses: u32,
    stale: u32,
    /// A connection was kept here last.
    kept: Option<Instant>,
    /// Requests that wait for the kept connections to go.
    waiting: u32,
    /// How often they were what a request waited for, and how often not.
    strikes: usize,
    misses: u32,
    off: Option<Instant>,
}

impl Host {
    fn is_off(&self) -> bool {
        self.off.is_some_and(|since| since.elapsed() < OFF)
    }
}

super::tool_slot!(
    /// By host and port.
    Hosts(Mutex<HashMap<(String, u16), Host>>)
);

fn with<T>(shared: &Shared, host: &str, port: u16, f: impl FnOnce(&mut Host) -> T) -> T {
    let slot = shared.tool_state.get_or_insert::<Hosts>();
    let mut hosts = slot.lock();
    f(hosts.entry((host.to_ascii_lowercase(), port)).or_default())
}

/// The project's keep-alive setting, for every tool.
fn keeps_all(shared: &Shared) -> bool {
    let on = &shared.conn.keep_alive;
    on.load(std::sync::atomic::Ordering::SeqCst)
}

/// Whether `ctx` asks for kept connections, before [`may_keep`].
pub(super) fn wanted(shared: &Shared, ctx: &SendContext) -> bool {
    ctx.scan_conn != ScanConn::Project || keeps_all(shared)
}

/// `ctx` for the request `raw` of a scan. A check that chose its connection
/// itself keeps its choice.
pub(crate) fn for_scan(shared: &Shared, ctx: &SendContext, raw: &[u8]) -> SendContext {
    let mut ctx = ctx.clone();
    let run = shared.scan.run();
    let on = keeps_all(shared)
        || run
            .reuse_connections
            .load(std::sync::atomic::Ordering::SeqCst);
    if !on {
        ctx.scan_conn = ScanConn::Project;
    } else if ctx.http2.is_none() && ctx.scan_conn == ScanConn::Project {
        ctx.scan_conn = if needs_own(raw) || ctx.response_timeout_ms.is_some() {
            ScanConn::Own
        } else {
            ScanConn::Kept
        };
    }
    ctx
}

/// Whether a server may read `raw` otherwise than it is meant: where it ends,
/// or what the connection is for afterwards. What it takes for the rest of
/// one request would be the start of the next.
fn needs_own(raw: &[u8]) -> bool {
    use webprobe_primitives::strict_request::inbound_ambiguity;
    use webprobe_support::util;
    let Some(head) = util::find_head_end(raw) else {
        return true;
    };
    if inbound_ambiguity(raw).is_some() {
        return true;
    }
    let body = raw.len() - head;
    let mut lines = raw[..head]
        .split(|b| *b == b'\n')
        .map(<[u8]>::trim_ascii_end);
    let first = lines.next().unwrap_or_default();
    let words: Vec<&[u8]> = first.split(|b| *b == b' ').collect();
    let plain = matches!(words[..], [method, target, version]
        if !method.is_empty() && method.iter().all(u8::is_ascii_alphabetic)
            && method != b"CONNECT" && !target.is_empty()
            && [b"HTTP/1.1".as_slice(), b"HTTP/2"].contains(&version));
    if !plain || raw[..head].contains(&0) {
        return true;
    }
    let mut length = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            return true;
        };
        let name = &line[..colon];
        // A bare carriage return is a line end to some.
        if name.is_empty() || name.iter().any(u8::is_ascii_whitespace) || line.contains(&b'\r') {
            return true;
        }
        let is = |other: &str| name.eq_ignore_ascii_case(other.as_bytes());
        if is("Transfer-Encoding") || is("Upgrade") || is("Expect") {
            return true;
        }
        if is("Content-Length") {
            let value = std::str::from_utf8(line[colon + 1..].trim_ascii()).ok();
            length = Some(value.and_then(|v| v.parse::<usize>().ok()));
        }
    }
    match length {
        None => body > 0,
        Some(length) => length != Some(body),
    }
}

/// Whether a connection to the host may be taken or kept now, for `ctx`.
pub(super) fn may_keep(shared: &Shared, ctx: &SendContext, host: &str, port: u16) -> bool {
    match ctx.scan_conn {
        ScanConn::Project => true,
        ScanConn::Own => false,
        ScanConn::Kept | ScanConn::KeptNew => {
            with(shared, host, port, |h| !h.is_off() && h.waiting == 0)
        }
    }
}

/// Whether `ctx` may be one of several streams of an HTTP/2 connection.
pub(super) fn may_share(shared: &Shared, ctx: &SendContext, host: &str, port: u16) -> bool {
    match ctx.scan_conn {
        ScanConn::Project => true,
        ScanConn::Own | ScanConn::KeptNew => false,
        ScanConn::Kept => with(shared, host, port, |h| !h.is_off()),
    }
}

/// A connection to the host was put in the pool.
pub(super) fn kept(shared: &Shared, ctx: &SendContext, host: &str, port: u16) {
    if ctx.scan_conn == ScanConn::Project {
        return;
    }
    let unwanted = with(shared, host, port, |h| {
        h.kept = Some(Instant::now());
        h.is_off() || h.waiting > 0
    });
    // A request asked for them to go after [`may_keep`] was read: it may have
    // emptied the pool before this one was in it.
    if unwanted {
        close_idle(shared, host, port);
    }
}

fn close_idle(shared: &Shared, host: &str, port: u16) {
    let pools = [&shared.egress.pool, &shared.egress.tls_pool];
    let closed = pools.map(|pool| pool.lock().take_host(host, port));
    drop(closed);
}

/// The error of a connection that ended before the answer began.
pub(super) fn is_cut(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::NotConnected
            | ErrorKind::UnexpectedEof
    )
}

/// A request of a scan went out on a kept or shared connection; `cut`: that
/// ended without a byte of an answer. The context to send it again with, when it is to be.
pub(super) fn stale(
    shared: &Shared,
    ctx: &SendContext,
    (host, port): (&str, u16),
    cut: bool,
) -> Option<SendContext> {
    if ctx.scan_conn != ScanConn::Kept {
        return None;
    }
    let off = with(shared, host, port, |h| {
        h.uses = h.uses.saturating_add(1);
        h.stale += u32::from(cut);
        let too_often = h.stale >= STALE && h.stale.saturating_mul(STALE_SHARE) > h.uses;
        let now = cut && too_often && !h.is_off();
        if now {
            h.off = Some(Instant::now());
        }
        now
    });
    if off {
        shared.log(&format!(
            "Scanner: {host}:{port} closes kept connections under a request; each request has its own now"
        ));
    }
    // A stop cuts the connections of the scan as well.
    let stop = &shared.scan.run().stop;
    let stopped = stop.load(std::sync::atomic::Ordering::SeqCst) && !ctx.restores;
    (cut && !stopped).then(|| SendContext {
        scan_conn: ScanConn::KeptNew,
        ..ctx.clone()
    })
}

/// A request on a new connection that waits for its answer. It waits, asks for
/// a moment that no connection is kept, waits longer, asks again, and so on.
pub(super) struct Patience<'a> {
    shared: &'a Shared,
    at: (&'a str, u16),
    /// The [`Host::strikes`] it began with.
    level: usize,
    wait: std::cell::Cell<Duration>,
    /// While it asks: whether there were connections to close.
    asking: std::cell::Cell<Option<bool>>,
}

impl<'a> Patience<'a> {
    pub(super) fn new(
        shared: &'a Shared,
        ctx: &SendContext,
        at: (&'a str, u16),
    ) -> Option<Patience<'a>> {
        if ctx.scan_conn == ScanConn::Project {
            return None;
        }
        let (level, misses) = with(shared, at.0, at.1, |h| {
            (!h.is_off()).then_some((h.strikes, h.misses))
        })?;
        let waits = if misses < MISSES { WAITS } else { LONG_WAITS };
        let wait = std::cell::Cell::new(*waits.get(level)?);
        Some(Patience {
            shared,
            at,
            level,
            wait,
            asking: Default::default(),
        })
    }

    /// How long to wait for the answer before [`Self::next`].
    pub(super) fn turn(&self) -> Duration {
        match self.asking.get() {
            Some(_) => ASKS.min(self.wait.get() / 2),
            None => self.wait.get(),
        }
    }

    /// No answer in this turn.
    pub(super) fn next(&self) {
        if let Some(any) = self.asking.take() {
            // They are gone, and it was not that.
            with(self.shared, self.at.0, self.at.1, |h| {
                h.waiting = h.waiting.saturating_sub(1);
                h.misses = h.misses.saturating_add(u32::from(any));
            });
            self.wait.set(AGAIN);
            return;
        }
        let any = with(self.shared, self.at.0, self.at.1, |h| {
            h.waiting += 1;
            h.kept
                .is_some_and(|at| at.elapsed() < super::egress_state::IdleConns::MAX_IDLE)
        });
        self.asking.set(Some(any));
        close_idle(self.shared, self.at.0, self.at.1);
    }

    /// The answer has begun, or the handshake of a new connection is done.
    ///
    /// When it comes while this asks, our connections were in its way. So it
    /// looks when the page takes a little longer than the wait, too: they are
    /// given up only when it is the same after the second, longer wait.
    pub(super) fn answered(&self) {
        let Some(any) = self.asking.take() else {
            return;
        };
        let off = with(self.shared, self.at.0, self.at.1, |h| {
            h.waiting = h.waiting.saturating_sub(1);
            if any && h.strikes == self.level {
                h.strikes += 1;
            }
            let now = h.strikes >= WAITS.len() && !h.is_off();
            if now {
                h.off = Some(Instant::now());
                h.strikes = 0;
                h.misses = 0;
            }
            now
        });
        if off {
            close_idle(self.shared, self.at.0, self.at.1);
            self.shared.log(&format!(
                "Scanner: {}:{} serves few connections at a time; none is kept there now",
                self.at.0, self.at.1
            ));
        }
    }
}

impl Drop for Patience<'_> {
    /// A request that got no answer says nothing of the host.
    fn drop(&mut self) {
        if self.asking.take().is_some() {
            with(self.shared, self.at.0, self.at.1, |h| {
                h.waiting = h.waiting.saturating_sub(1);
            });
        }
    }
}

#[cfg(test)]
#[path = "scan_reuse_tests.rs"]
mod tests;
