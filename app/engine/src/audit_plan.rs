//! What an extension asked of one `Scanner.startAudit` request (M4 rows 9
//! and 10, #612): the built-in configuration and the ranges of
//! `addRequest(request, ranges)`.
//!
//! * `passive` sends nothing: the request (and its response, when the
//!   extension gave one) goes through the passive checks only. This is
//!   WebProbe's own definition of `LEGACY_PASSIVE_AUDIT_CHECKS`.
//! * `active` is the active scan under WebProbe's own settings.
//! * Ranges restrict the scan to the insertion points whose span in the
//!   request overlaps a range. A span is found by injecting a marker with
//!   the scan's own `inject` and diffing the request, so it is exact for the
//!   bytes the injection rewrites and heuristic only where two points share
//!   bytes. A point whose span cannot be located is dropped when ranges are
//!   given and kept when none are. A range set that matches no point attacks
//!   nothing; there is no fall-back to a full scan.
//!
//! Plans are keyed by audit task id, so concurrent audits never see each
//! other's ranges. This module only stores them; the logic that reads them
//! is `scan::audit_ranges`, and the queue is `tasks`.

use std::collections::HashMap;

use webprobe_support::sync::Mutex;

use crate::net::Shared;

/// Byte range of a request, `start` inclusive, `end` exclusive.
pub type Span = (usize, usize);

/// The mode of an audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Passive,
    Active,
}

impl Mode {
    /// `passive` or `active`. Anything else is refused by the caller.
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "passive" => Some(Mode::Passive),
            "active" => Some(Mode::Active),
            _ => None,
        }
    }
}

/// One queued audit request's plan and what came of it.
#[derive(Clone, Debug)]
pub struct AuditPlan {
    pub mode: Mode,
    /// None: the whole request. Some: only the points that overlap.
    pub ranges: Option<Vec<Span>>,
    /// Insertion points attacked (0 for passive).
    pub points: usize,
    /// Why nothing was attacked, or what was skipped; empty otherwise.
    pub note: String,
    /// Burp's insertion point count for the request: every candidate point,
    /// vetoed ones included (`insertion::burp_point_count`).
    pub count: usize,
    /// Requests the audit's scan sent (Burp's `Audit.requestCount()`: 0 for
    /// a passive audit, which sends nothing).
    pub sent: usize,
}

crate::net::tool_slot!(
    pub(crate) AuditPlans(Mutex<HashMap<u64, AuditPlan>>)
);

/// Queue a task with `queue` and record its plan under the task's id. The
/// plans lock is held across the queueing, so the runner cannot read the
/// plan before it exists.
pub fn register(shared: &Shared, plan: AuditPlan, queue: impl FnOnce() -> u64) -> u64 {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    let mut map = plans.lock();
    let id = queue();
    map.insert(id, plan);
    id
}

/// The plan of audit task `id`, if it is an extension audit.
pub fn plan_of(shared: &Shared, id: u64) -> Option<AuditPlan> {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    plans.lock().get(&id).cloned()
}

pub fn update(shared: &Shared, id: u64, f: impl FnOnce(&mut AuditPlan)) {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    if let Some(p) = plans.lock().get_mut(&id) {
        f(p);
    }
}

/// Forget the plans of deleted tasks.
pub fn forget(shared: &Shared, ids: &[u64]) {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    let mut map = plans.lock();
    for id in ids {
        map.remove(id);
    }
}

/// One Scanner request sent: counted for the audit task that is running,
/// when it is an extension audit.
pub fn count_send(shared: &Shared) {
    let id = shared
        .scan
        .running_task
        .load(std::sync::atomic::Ordering::SeqCst);
    if id != 0 {
        update(shared, id, |p| p.sent += 1);
    }
}

/// Burp's insertion point counts, summed over `ids`.
pub fn count(shared: &Shared, ids: &[u64]) -> usize {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    let map = plans.lock();
    ids.iter()
        .filter_map(|id| map.get(id))
        .map(|p| p.count)
        .sum()
}

/// Requests sent, summed over `ids`.
pub fn sent(shared: &Shared, ids: &[u64]) -> usize {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    let map = plans.lock();
    ids.iter()
        .filter_map(|id| map.get(id))
        .map(|p| p.sent)
        .sum()
}

/// Insertion points attacked and the first note, summed over `ids`.
pub fn totals(shared: &Shared, ids: &[u64]) -> (usize, String) {
    let plans: AuditPlans = shared.tool_state.get_or_insert();
    let map = plans.lock();
    let mut points = 0;
    let mut note = String::new();
    for id in ids {
        if let Some(p) = map.get(id) {
            points += p.points;
            if note.is_empty() {
                note.clone_from(&p.note);
            }
        }
    }
    (points, note)
}
