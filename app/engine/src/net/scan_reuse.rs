//! Kept HTTP/1 connections for the requests of a scan (#2162).
//!
//! With keep-alive on, a scan would lose findings and time on some servers.
//! What is done about it here, for the requests that go through the resource
//! pool ([`for_scan`]):
//!
//! * A request that the server may frame otherwise than we do, and one whose
//!   time is measured, has a connection of its own.
//! * A server closes a kept connection when it likes, also while a request is
//!   on its way. A request that ends so, without a byte of an answer, goes
//!   out once more on a new connection: to the checks "no answer" says
//!   something of the target. ([`stale`])
//! * A server with few workers gives each to a connection for as long as that
//!   is open. Our idle ones then keep our other requests waiting. A request on
//!   a new connection that has no answer after a while closes the idle ones
//!   ([`Patience`]).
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
    /// Not a scan's request, or keep-alive is off: as the project says.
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
/// whether our kept connections are in its way, the first and the second time.
/// A page that always takes the same time fits one of the two at most, see
/// [`Patience::answered`].
const WAITS: [Duration; 2] = [Duration::from_millis(500), Duration::from_millis(1500)];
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
    /// How often they were what a request waited for.
    strikes: usize,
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

/// `ctx` for the request `raw` of a scan. A check that chose its connection
/// itself keeps its choice.
pub(crate) fn for_scan(shared: &Shared, ctx: &SendContext, raw: &[u8]) -> SendContext {
    let mut ctx = ctx.clone();
    let on = shared
        .conn
        .keep_alive
        .load(std::sync::atomic::Ordering::SeqCst);
    if on && ctx.http2.is_none() && ctx.scan_conn == ScanConn::Project {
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

/// A connection to the host is kept from here on.
pub(super) fn kept(shared: &Shared, ctx: &SendContext, host: &str, port: u16) {
    if ctx.scan_conn != ScanConn::Project {
        with(shared, host, port, |h| h.kept = Some(Instant::now()));
    }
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

/// A request of a scan went out on a kept connection; `cut`: it ended without
/// a byte of an answer. The context to send it again with, when it is to be.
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

/// A request on a new connection that waits for its answer.
pub(super) struct Patience<'a> {
    shared: &'a Shared,
    at: (&'a str, u16),
    /// Which of [`WAITS`].
    level: usize,
    /// Since when no connection is kept for its sake.
    asked: std::cell::Cell<Option<Instant>>,
}

impl<'a> Patience<'a> {
    pub(super) fn new(
        shared: &'a Shared,
        ctx: &SendContext,
        at: (&'a str, u16),
    ) -> Option<Patience<'a>> {
        if !matches!(ctx.scan_conn, ScanConn::Kept | ScanConn::KeptNew) {
            return None;
        }
        let level = with(shared, at.0, at.1, |h| (!h.is_off()).then_some(h.strikes))?;
        (level < WAITS.len()).then(|| Patience {
            shared,
            at,
            level,
            asked: Default::default(),
        })
    }

    /// How long to wait before [`Self::run_out`].
    pub(super) fn wait(&self) -> Duration {
        WAITS[self.level]
    }

    /// No answer yet: close the idle connections to the host, and keep none
    /// until this request is answered.
    pub(super) fn run_out(&self) {
        let any = with(self.shared, self.at.0, self.at.1, |h| {
            let any = h
                .kept
                .is_some_and(|at| at.elapsed() < super::egress_state::IdleConns::MAX_IDLE);
            h.waiting += u32::from(any);
            any
        });
        if any {
            self.asked.set(Some(Instant::now()));
            let egress = &self.shared.egress;
            let closed = [&egress.pool, &egress.tls_pool]
                .map(|pool| pool.lock().take_host(self.at.0, self.at.1));
            drop(closed);
        }
    }

    /// The answer has begun, or the handshake of a new connection is done.
    ///
    /// When it comes soon after our connections went, they were in its way. So
    /// it looks when the page takes a little longer than the wait, too: they
    /// are given up only when it is the same after the second, longer wait,
    /// and no fixed time is a little longer than both. A handshake waits for
    /// no page, so there the first time is enough.
    pub(super) fn answered(&self, handshake: bool) {
        let Some(asked) = self.asked.take() else {
            return;
        };
        let soon = asked.elapsed() <= self.wait() / 2;
        let off = with(self.shared, self.at.0, self.at.1, |h| {
            h.waiting = h.waiting.saturating_sub(1);
            if soon && h.strikes == self.level {
                h.strikes = if handshake {
                    WAITS.len()
                } else {
                    h.strikes + 1
                };
            }
            let now = h.strikes >= WAITS.len() && !h.is_off();
            if now {
                h.off = Some(Instant::now());
                h.strikes = 0;
            }
            now
        });
        if off {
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
        if self.asked.take().is_some() {
            with(self.shared, self.at.0, self.at.1, |h| {
                h.waiting = h.waiting.saturating_sub(1);
            });
        }
    }
}

#[cfg(test)]
#[path = "scan_reuse_tests.rs"]
mod tests;
