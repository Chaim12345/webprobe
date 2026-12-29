//! Requests sent per scan check (RV-17): how many times each check ran and
//! how many Scanner requests it sent from its own thread. Used to compare
//! WebProbe's request volume per item with Burp's, family by family.
//!
//! Counted from the per-thread Scanner send counter around each check's
//! run, so requests a check sends from threads it starts itself are not
//! attributed to it; [`report`]'s `unattributed` is that remainder (the
//! crawl and stage requests that belong to no single check count there too).

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::Shared;

super::tool_slot!(
    /// Check id -> (runs, requests sent on the check's own thread,
    /// milliseconds spent in the check summed over its runs).
    CheckRequests(webprobe_support::sync::Mutex<BTreeMap<&'static str, (u64, u64, u64)>>)
);

super::tool_slot!(
    /// Every Scanner request, whichever thread sent it.
    ScannerRequestsTotal(std::sync::atomic::AtomicU64)
);

super::tool_slot!(
    /// Where the scan's requests waited: see [`waits`].
    pub ScanWaitsSlot(ScanWaits)
);

/// Microseconds and counts, summed over all threads: ten requests that wait
/// one second each are ten seconds.
#[derive(Default)]
pub struct ScanWaits {
    gate_us: AtomicU64,
    gate_alone_us: AtomicU64,
    pool_us: AtomicU64,
    held_us: AtomicU64,
    timed_beside: AtomicU64,
    timed_alone: AtomicU64,
    timed_again: AtomicU64,
    phases: webprobe_support::sync::Mutex<Vec<(&'static str, Duration)>>,
    /// When the first phase began.
    began: OnceLock<Instant>,
    /// How long after that the first issue of each kind of check came.
    first_passive: OnceLock<Duration>,
    first_active: OnceLock<Duration>,
}

/// The scan's waits, to add to.
pub fn waits(shared: &Shared) -> ScanWaitsSlot {
    shared.tool_state.get_or_insert()
}

fn add(to: &AtomicU64, time: Duration) {
    to.fetch_add(time.as_micros() as u64, Ordering::Relaxed);
}

impl ScanWaits {
    /// A request waited for its turn on the host; `alone`: a timed probe that
    /// wants the host to itself.
    pub fn add_gate(&self, alone: bool, time: Duration) {
        let to = if alone {
            &self.gate_alone_us
        } else {
            &self.gate_us
        };
        add(to, time);
    }

    /// A request waited for its place in the resource pool.
    pub fn add_pool(&self, time: Duration) {
        add(&self.pool_us, time);
    }

    /// A timed probe ended; `alone`: nothing else went to the host for `time`.
    pub fn add_timed(&self, alone: bool, time: Duration) {
        if alone {
            self.timed_alone.fetch_add(1, Ordering::Relaxed);
            add(&self.held_us, time);
        } else {
            self.timed_beside.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A timed probe that went beside others is sent again to be measured.
    pub fn add_again(&self) {
        self.timed_again.fetch_add(1, Ordering::Relaxed);
    }

    fn report(&self) -> WaitReport {
        let ms = |of: &AtomicU64| of.load(Ordering::Relaxed) / 1000;
        WaitReport {
            host_gate_millis: ms(&self.gate_us),
            host_gate_alone_millis: ms(&self.gate_alone_us),
            pool_millis: ms(&self.pool_us),
            host_held_millis: ms(&self.held_us),
            timed_beside: self.timed_beside.load(Ordering::Relaxed),
            timed_alone: self.timed_alone.load(Ordering::Relaxed),
            timed_again: self.timed_again.load(Ordering::Relaxed),
        }
    }
}

/// Where the scan's requests waited, summed over its threads.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct WaitReport {
    /// Requests that waited because a timed probe had the host to itself.
    pub host_gate_millis: u64,
    /// Timed probes that waited to have the host to themselves.
    pub host_gate_alone_millis: u64,
    /// Requests that waited for a place in the resource pool.
    pub pool_millis: u64,
    /// How long hosts were held by timed probes.
    pub host_held_millis: u64,
    /// Timed probes sent beside other requests, and alone.
    pub timed_beside: u64,
    pub timed_alone: u64,
    /// Of those beside others: how many had to be measured alone.
    pub timed_again: u64,
}

/// One phase of the scan and how long it took.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PhaseTime {
    pub phase: &'static str,
    pub millis: u64,
}

/// Times a phase of the scan until it is dropped.
pub struct PhaseClock {
    waits: ScanWaitsSlot,
    phase: &'static str,
    started: Instant,
}

/// Begin `phase`. The same phase of a later run is added to it.
pub fn phase(shared: &Shared, phase: &'static str) -> PhaseClock {
    let (waits, started) = (waits(shared), Instant::now());
    waits.began.get_or_init(|| started);
    PhaseClock {
        waits,
        phase,
        started,
    }
}

/// A check reported an issue. Before a scan's first phase nothing is timed.
pub fn found(shared: &Shared, active: bool) {
    let waits = waits(shared);
    let first = if active {
        &waits.first_active
    } else {
        &waits.first_passive
    };
    if let Some(began) = waits.began.get() {
        first.get_or_init(|| began.elapsed());
    }
}

impl Drop for PhaseClock {
    fn drop(&mut self) {
        let took = self.started.elapsed();
        let mut phases = self.waits.phases.lock();
        match phases.iter_mut().find(|(name, _)| *name == self.phase) {
            Some((_, time)) => *time += took,
            None => phases.push((self.phase, took)),
        }
    }
}

/// Count one Scanner request (called at the one place every Scanner
/// request is logged).
pub fn count_request(shared: &Shared) {
    let total: ScannerRequestsTotal = shared.tool_state.get_or_insert();
    total.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Per-check totals with the scan's whole request count, for
/// `webprobe-headless scan --check-stats`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Report {
    pub requests_total: u64,
    pub unattributed: u64,
    pub phases: Vec<PhaseTime>,
    /// From the start of the first phase to the first issue of a passive and
    /// of an active check.
    pub first_passive_millis: Option<u64>,
    pub first_active_millis: Option<u64>,
    pub waits: WaitReport,
    pub checks: Vec<CheckStat>,
}

pub fn report(shared: &Shared) -> Report {
    let total: ScannerRequestsTotal = shared.tool_state.get_or_insert();
    let requests_total = total.load(std::sync::atomic::Ordering::Relaxed);
    let checks = snapshot(shared);
    let attributed: u64 = checks.iter().map(|c| c.requests).sum();
    Report {
        requests_total,
        unattributed: requests_total.saturating_sub(attributed),
        phases: (waits(shared).phases.lock().iter())
            .map(|(phase, time)| PhaseTime {
                phase,
                millis: time.as_millis() as u64,
            })
            .collect(),
        first_passive_millis: millis_of(&waits(shared).first_passive),
        first_active_millis: millis_of(&waits(shared).first_active),
        waits: waits(shared).report(),
        checks,
    }
}

fn millis_of(time: &OnceLock<Duration>) -> Option<u64> {
    time.get().map(|time| time.as_millis() as u64)
}

/// Count one run of `check` that sent `sent` requests and took `elapsed`.
pub fn record(shared: &Shared, check: &'static str, sent: u64, elapsed: std::time::Duration) {
    let slot: CheckRequests = shared.tool_state.get_or_insert();
    let mut map = slot.lock();
    let e = map.entry(check).or_insert((0, 0, 0));
    e.0 += 1;
    e.1 += sent;
    e.2 += elapsed.as_millis() as u64;
}

/// Run `f` as one run of `check`, counting the requests it sends on this
/// thread and the time it takes.
pub fn counted<T>(shared: &Shared, check: &'static str, f: impl FnOnce() -> T) -> T {
    let before = super::scanner_sends().0;
    let started = std::time::Instant::now();
    let out = f();
    record(
        shared,
        check,
        super::scanner_sends().0 - before,
        started.elapsed(),
    );
    out
}

/// One check's totals.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CheckStat {
    pub check: &'static str,
    pub runs: u64,
    pub requests: u64,
    /// Time spent in the check, summed over its runs (runs on parallel
    /// threads overlap, so the sum can exceed the scan's wall time).
    pub millis: u64,
}

/// The totals so far, heaviest first.
pub fn snapshot(shared: &Shared) -> Vec<CheckStat> {
    let slot: CheckRequests = shared.tool_state.get_or_insert();
    let mut rows: Vec<CheckStat> = slot
        .lock()
        .iter()
        .map(|(check, (runs, requests, millis))| CheckStat {
            check,
            runs: *runs,
            requests: *requests,
            millis: *millis,
        })
        .collect();
    rows.sort_by(|a, b| b.requests.cmp(&a.requests).then(a.check.cmp(b.check)));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_and_requests_add_up_per_check_heaviest_first() {
        let shared = Shared::in_memory();
        let ms = std::time::Duration::from_millis;
        record(&shared, "a", 3, ms(5));
        record(&shared, "b", 10, ms(1));
        record(&shared, "a", 4, ms(7));
        let rows = snapshot(&shared);
        assert_eq!(
            rows,
            vec![
                CheckStat {
                    check: "b",
                    runs: 1,
                    requests: 10,
                    millis: 1,
                },
                CheckStat {
                    check: "a",
                    runs: 2,
                    requests: 7,
                    millis: 12,
                },
            ]
        );
        assert_eq!(counted(&shared, "c", || 5), 5);
        assert!(
            snapshot(&shared)
                .iter()
                .any(|r| r.check == "c" && r.runs == 1)
        );
    }

    #[test]
    fn the_first_finding_of_each_kind_is_timed() {
        let shared = Shared::in_memory();
        // An issue of no scan.
        found(&shared, true);
        assert_eq!(report(&shared).first_active_millis, None);
        let _clock = phase(&shared, "crawl");
        std::thread::sleep(Duration::from_millis(5));
        found(&shared, true);
        let first = report(&shared).first_active_millis;
        assert!(first.is_some_and(|ms| ms >= 5), "{first:?}");
        std::thread::sleep(Duration::from_millis(5));
        found(&shared, true);
        assert_eq!(report(&shared).first_active_millis, first);
        assert_eq!(report(&shared).first_passive_millis, None);
    }

    #[test]
    fn a_phase_adds_up_over_its_runs() {
        let shared = Shared::in_memory();
        for name in ["crawl", "audit", "audit"] {
            let clock = phase(&shared, name);
            std::thread::sleep(Duration::from_millis(5));
            drop(clock);
        }
        let phases = report(&shared).phases;
        assert_eq!(phases.len(), 2);
        assert_eq!((phases[0].phase, phases[1].phase), ("crawl", "audit"));
        assert!(phases[1].millis >= 10);
    }
}
