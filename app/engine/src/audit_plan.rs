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
}

crate::net::tool_slot!(
    pub(crate) AuditPlans(Mutex<HashMap<u64, AuditPlan>>)
);

/// Whether an audit may start.
pub type Ready = Box<dyn Fn() -> bool + Send + Sync>;

crate::net::tool_slot!(
    /// What queued audits wait for, by task id.
    AuditWaits(Mutex<HashMap<u64, Ready>>)
);

/// Queue a task with `queue` that waits for `ready` once it is started. The
/// lock is held across the queueing, as in [`register`].
pub fn queue_with_wait(shared: &Shared, ready: Ready, queue: impl FnOnce() -> u64) -> u64 {
    let waits: AuditWaits = shared.tool_state.get_or_insert();
    let mut map = waits.lock();
    let id = queue();
    map.insert(id, ready);
    id
}

/// What audit task `id` waits for, once.
pub fn take_wait(shared: &Shared, id: u64) -> Option<Ready> {
    let waits: AuditWaits = shared.tool_state.get_or_insert();
    waits.lock().remove(&id)
}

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
        // Of one deleted before it ran.
        drop(take_wait(shared, *id));
    }
    shared.scan.forget_sends(ids);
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

/// Requests the audits' tasks sent, summed over `ids` (Burp's
/// `Audit.requestCount()`: 0 for a passive audit, which sends nothing).
pub fn sent(shared: &Shared, ids: &[u64]) -> usize {
    ids.iter().map(|id| shared.scan.sends_of(*id)).sum()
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
