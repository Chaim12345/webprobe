//! The order the checks of one insertion point run in, and which of them may
//! run side by side on a slow page (#2162).

use std::sync::atomic::Ordering;

use super::*;

/// How long a point's audit takes before a helper is looked for. A point of a
/// fast page is done by then, and is not made to wait for one.
const SLOW_POINT: std::time::Duration = std::time::Duration::from_secs(1);

/// The checks of one insertion point. They go in registry order, one after
/// another. While the page is slow and the request pool has room, a helper
/// takes those of [`CHECKS_ON_THEIR_OWN`] out of that order: a slow page with
/// two parameters used two of ten places for minutes (#2162).
/// Once a helper is looked for, the point's own thread leaves those checks for
/// last and runs what no helper has come to.
pub(super) struct PointChecks<'a> {
    cx: &'a ScanCtx,
    checks: &'a [&'static dyn PointCheck],
    /// By index into `checks`: somebody runs it or has run it.
    taken: Vec<std::sync::atomic::AtomicBool>,
    /// Failed checks in a row on this point. A check failed when more than
    /// half of its own requests got no response.
    failed_checks: std::sync::atomic::AtomicU64,
    skip_after: u64,
    /// A check found that the point's value stalls the server, so nothing
    /// more is sent there.
    slow_pattern: std::sync::atomic::AtomicBool,
}

impl<'a> PointChecks<'a> {
    pub(super) fn new(
        cx: &'a ScanCtx,
        checks: &'a [&'static dyn PointCheck],
        skip_after: u64,
    ) -> Self {
        PointChecks {
            cx,
            checks,
            taken: checks.iter().map(|_| Default::default()).collect(),
            failed_checks: Default::default(),
            skip_after,
            slow_pattern: Default::default(),
        }
    }

    pub(super) fn failed_in_a_row(&self) -> u64 {
        self.failed_checks.load(Ordering::SeqCst)
    }

    /// Enough checks in a row failed that the rest of the point is skipped.
    pub(super) fn failed(&self) -> bool {
        self.skip_after > 0 && self.failed_in_a_row() >= self.skip_after
    }

    /// Nothing more is to be sent to this point.
    fn done_early(&self) -> bool {
        self.failed() || self.slow_pattern.load(Ordering::SeqCst)
    }

    fn on_its_own(&self, i: usize) -> bool {
        CHECKS_ON_THEIR_OWN.contains(&self.checks[i].id())
    }

    /// Whether the caller is the one to run check `i`.
    fn take(&self, i: usize) -> bool {
        !self.taken[i].swap(true, Ordering::SeqCst)
    }

    /// The first check nobody has taken that a helper may run.
    fn for_helper(&self) -> Option<usize> {
        (0..self.checks.len())
            .find(|&i| self.on_its_own(i) && !self.taken[i].load(Ordering::SeqCst))
    }

    fn run_one(&self, i: usize, st: &mut ScanState, pt: &mut PointRun) {
        let check = self.checks[i];
        let before = crate::net::scanner_sends();
        let started = std::time::Instant::now();
        check.run(self.cx, st, pt);
        if pt.slow_pattern {
            self.slow_pattern.store(true, Ordering::SeqCst);
        }
        let after = crate::net::scanner_sends();
        let (sent, bad) = (after.0 - before.0, after.1 - before.1);
        crate::net::check_stats::record(&self.cx.shared, check.id(), sent, started.elapsed());
        // Once the point has failed it stays so, whatever still ends.
        if sent > 0 && !self.failed() {
            if bad * 2 > sent {
                self.failed_checks.fetch_add(1, Ordering::SeqCst);
            } else {
                self.failed_checks.store(0, Ordering::SeqCst);
            }
        }
    }

    pub(super) fn audit(
        &self,
        st: &mut ScanState,
        pt: &mut PointRun,
        item_failed: &std::sync::atomic::AtomicBool,
    ) {
        let started = std::time::Instant::now();
        let (idx, ip) = (pt.idx, pt.ip);
        let in_order = crate::resource_pool::run_concurrency(&self.cx.shared) <= 1;
        std::thread::scope(|scope| {
            let mut helped = false;
            for i in 0..self.checks.len() {
                if !in_order
                    && !helped
                    && started.elapsed() >= SLOW_POINT
                    && self.for_helper().is_some()
                {
                    helped = true;
                    let context = crate::net::SendContext::capture();
                    scope.spawn(move || {
                        let _worker = webprobe_support::util::enter_worker("scan-point-helper");
                        let _context = context.install();
                        self.help(idx, ip, item_failed);
                    });
                }
                // Left to the helper first.
                if helped && self.on_its_own(i) {
                    continue;
                }
                if self.done_early() {
                    return;
                }
                if self.take(i) {
                    self.run_one(i, st, pt);
                }
            }
            // What no helper has come to, as when the pool stayed full.
            while !self.done_early()
                && let Some(i) = self.for_helper()
            {
                if self.take(i) {
                    self.run_one(i, st, pt);
                }
            }
        });
    }

    /// Run the checks a helper may take, each once the pool has had room.
    fn help(&self, idx: usize, ip: &InsertionPoint, item_failed: &std::sync::atomic::AtomicBool) {
        let permits = crate::resource_pool::scan_permits(&self.cx.shared);
        let over = || {
            self.cx.stopped()
                || self.done_early()
                || item_failed.load(Ordering::SeqCst)
                || self.for_helper().is_none()
        };
        while permits.wait_for_room(&self.cx.shared, over) {
            let Some(i) = self.for_helper().filter(|i| self.take(*i)) else {
                continue;
            };
            let mut st = ScanState::default();
            let mut pt = PointRun {
                idx,
                ip,
                sqli_reported: false,
                cmd_reported: false,
                xpath_reported: false,
                in_script_or_attribute: false,
                slow_pattern: false,
            };
            self.run_one(i, &mut st, &mut pt);
            debug_assert!(
                st.stored_markers.is_empty()
                    && !(pt.sqli_reported
                        || pt.cmd_reported
                        || pt.xpath_reported
                        || pt.in_script_or_attribute
                        || pt.slow_pattern),
                "{} leaves something for the checks after it",
                self.checks[i].id()
            );
        }
    }
}

#[cfg(test)]
#[path = "point_order_tests.rs"]
mod tests;
