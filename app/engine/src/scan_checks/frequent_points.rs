//! `scanner.frequently_occurring_insertion_points` ("Handling frequent
//! insertion points"): an insertion point that keeps coming back with the
//! same value, and has raised no issue, gets a lightweight audit. When that
//! shows server-side processing, the point gets its full audit after all.
//!
//! Burp does not publish how many times a point must occur, nor what its
//! lightweight audit sends. WebProbe's choices: a point is frequent after
//! [`FREQUENT_AFTER`] full audits in the same task that raised no issue,
//! and the lightweight audit is one request with a marker appended to the
//! value. Its response shows processing when the marker comes back, or the
//! status or body length moves away from the base response.

use super::*;

/// Full audits without an issue before a point counts as frequent.
pub const FREQUENT_AFTER: u32 = 3;

/// The point's identity across audit items: task, origin, type, name and
/// base value.
pub fn frequent_key(cx: &ScanCtx, ip: &InsertionPoint) -> String {
    let mut kind = format!("{:?}", ip.kind);
    let mut parent = ip.parent.as_deref();
    while let Some(p) = parent {
        kind = format!("{:?}/{}={}>{kind}", p.kind, p.name, p.value);
        parent = p.parent.as_deref();
    }
    format!(
        "{}|{}:{}|{kind}|{}|{}",
        cx.shared.scan.current_task(),
        cx.host,
        cx.port,
        ip.name,
        ip.value
    )
}

/// Whether the point is frequent and gets the lightweight audit.
pub fn is_frequent(cx: &ScanCtx, key: &str) -> bool {
    cx.state()
        .frequent_points
        .lock()
        .get(key)
        .is_some_and(|(clean, issue)| !issue && *clean >= FREQUENT_AFTER)
}

/// A full audit of the point finished; `raised` when it reported an issue.
pub fn record_full_audit(cx: &ScanCtx, key: String, raised: bool) {
    let dedup = cx.state();
    let mut seen = dedup.frequent_points.lock();
    let slot = seen.entry(key).or_insert((0, false));
    if raised {
        slot.1 = true;
    } else {
        slot.0 = slot.0.saturating_add(1);
    }
}

/// The lightweight audit: true when the response shows the value is
/// processed server-side, and the point needs its full audit.
pub fn quick_scan_shows_processing(cx: &ScanCtx, idx: usize, ip: &InsertionPoint) -> bool {
    let Some(base) = cx.baseline.resp.as_deref() else {
        return true;
    };
    let marker = format!("wbfq{idx:03}z");
    let req = inject(&cx.req, ip, &format!("{}{marker}'\"<", ip.value));
    let Some(resp) = cx.send(req.as_bytes()) else {
        return false;
    };
    if resp.is_empty() {
        return false;
    }
    if webprobe_support::util::find_sub(&resp, marker.as_bytes()).is_some() {
        return true;
    }
    let (b, r) = (util::parse_http(base), util::parse_http(&resp));
    if b.status != r.status {
        return true;
    }
    let (bl, rl) = (
        base.len().saturating_sub(b.head_len),
        resp.len().saturating_sub(r.head_len),
    );
    bl.abs_diff(rl) > (bl / 10).max(64)
}
