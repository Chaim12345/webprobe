//! Requests sent per scan check (RV-17): how many times each check ran and
//! how many Scanner requests it sent from its own thread. Used to compare
//! WebProbe's request volume per item with Burp's, family by family.
//!
//! Counted from the per-thread Scanner send counter around each check's
//! run, so requests a check sends from threads it starts itself are not
//! attributed to it; [`report`]'s `unattributed` is that remainder (the
//! crawl and stage requests that belong to no single check count there too).

use std::collections::BTreeMap;

use super::Shared;

super::tool_slot!(
    /// Check id -> (runs, requests sent on the check's own thread).
    CheckRequests(webprobe_support::sync::Mutex<BTreeMap<&'static str, (u64, u64)>>)
);

super::tool_slot!(
    /// Every Scanner request, whichever thread sent it.
    ScannerRequestsTotal(std::sync::atomic::AtomicU64)
);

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
        checks,
    }
}

/// Count one run of `check` that sent `sent` requests.
pub fn record(shared: &Shared, check: &'static str, sent: u64) {
    let slot: CheckRequests = shared.tool_state.get_or_insert();
    let mut map = slot.lock();
    let e = map.entry(check).or_insert((0, 0));
    e.0 += 1;
    e.1 += sent;
}

/// Run `f` as one run of `check`, counting the requests it sends on this
/// thread.
pub fn counted<T>(shared: &Shared, check: &'static str, f: impl FnOnce() -> T) -> T {
    let before = super::scanner_sends().0;
    let out = f();
    record(shared, check, super::scanner_sends().0 - before);
    out
}

/// One check's totals.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CheckStat {
    pub check: &'static str,
    pub runs: u64,
    pub requests: u64,
}

/// The totals so far, heaviest first.
pub fn snapshot(shared: &Shared) -> Vec<CheckStat> {
    let slot: CheckRequests = shared.tool_state.get_or_insert();
    let mut rows: Vec<CheckStat> = slot
        .lock()
        .iter()
        .map(|(check, (runs, requests))| CheckStat {
            check,
            runs: *runs,
            requests: *requests,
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
        record(&shared, "a", 3);
        record(&shared, "b", 10);
        record(&shared, "a", 4);
        let rows = snapshot(&shared);
        assert_eq!(
            rows,
            vec![
                CheckStat {
                    check: "b",
                    runs: 1,
                    requests: 10
                },
                CheckStat {
                    check: "a",
                    runs: 2,
                    requests: 7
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
}
