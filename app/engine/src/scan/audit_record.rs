//! #1031: what the Dashboard's Audit items show for each audited request:
//! its passive and active phase, and the insertion points the audit used
//! (Burp's Passive phases / Active phases / JavaScript phases, insertion
//! point and time columns, and Insertion points pane). Kept in the session's
//! tool state, by history entry id.

use std::collections::BTreeMap;
use std::sync::Arc;

use webprobe_support::sync::Mutex;
use webprobe_support::util::now_secs;

use crate::net::Shared;

/// Records kept at most; the oldest (lowest id) go first.
const MAX_RECORDS: usize = 100_000;

/// Where one phase of an item's audit stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Queued,
    Running,
    Done,
    /// The scan was stopped, or failed, before the phase finished.
    Stopped,
}

impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Phase::Queued => "Queued",
            Phase::Running => "Running",
            Phase::Done => "Done",
            Phase::Stopped => "Stopped",
        }
    }
}

/// One audited item. A phase the audit does not run for the item (a direct
/// active scan has no passive phase) is None.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditRecord {
    pub passive: Option<Phase>,
    pub active: Option<Phase>,
    /// The insertion points of the active phase, as the scanner names them
    /// (`InsertionPoint::describe`).
    pub points: Vec<String>,
    /// Static JavaScript analysis, part of the passive step. None when the
    /// analysis is off or the item has no script for it to read.
    pub javascript: Option<Phase>,
    /// The insertion points whose checks ran to their end. Less than
    /// `points` while running, or when points were skipped or the scan
    /// stopped.
    pub scanned: usize,
    /// When the first phase started running (Unix seconds).
    pub started: Option<u64>,
    /// When the last phase ended; None while one is queued or running.
    pub ended: Option<u64>,
}

impl AuditRecord {
    /// Keep the start and end times in step with the phases, so no writer
    /// has to remember them.
    fn stamp(&mut self) {
        let phases = [self.passive, self.active, self.javascript];
        if phases.contains(&Some(Phase::Running)) {
            self.started.get_or_insert_with(now_secs);
            self.ended = None;
        } else if phases.contains(&Some(Phase::Queued)) {
            self.ended = None;
        } else if self.started.is_some() {
            self.ended.get_or_insert_with(now_secs);
        }
    }
}

/// The session's audit records, shared through its tool state.
#[derive(Clone, Default)]
pub struct AuditRecords(Arc<Mutex<Records>>);

#[derive(Default)]
struct Records {
    by_id: BTreeMap<u64, AuditRecord>,
    revision: u64,
}

impl AuditRecords {
    pub fn of(shared: &Shared) -> Self {
        shared.tool_state.get_or_insert::<Self>()
    }

    pub fn get(&self, id: u64) -> Option<AuditRecord> {
        self.0.lock().by_id.get(&id).cloned()
    }

    /// Changes with every [`Self::update`].
    pub fn revision(&self) -> u64 {
        self.0.lock().revision
    }

    /// Change item `id`'s record, creating it when it has none.
    pub fn update(&self, id: u64, f: impl FnOnce(&mut AuditRecord)) {
        let mut records = self.0.lock();
        records.revision += 1;
        let record = records.by_id.entry(id).or_default();
        f(record);
        record.stamp();
        let map = &mut records.by_id;
        while map.len() > MAX_RECORDS {
            map.pop_first();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_is_timed_from_its_first_running_phase_to_its_last() {
        let r = AuditRecords::default();
        r.update(1, |a| {
            a.passive = Some(Phase::Queued);
            a.active = Some(Phase::Queued);
        });
        assert_eq!(r.get(1).unwrap().started, None, "queued is not started");
        r.update(1, |a| a.passive = Some(Phase::Running));
        assert!(r.get(1).unwrap().started.is_some());
        r.update(1, |a| a.passive = Some(Phase::Done));
        assert_eq!(r.get(1).unwrap().ended, None, "the active phase waits");
        r.update(1, |a| a.active = Some(Phase::Running));
        r.update(1, |a| a.active = Some(Phase::Done));
        let done = r.get(1).unwrap();
        assert!(done.ended >= done.started && done.ended.is_some());
        // A follow-up pass runs it again: the end is open until it ends.
        r.update(1, |a| a.active = Some(Phase::Running));
        assert_eq!(r.get(1).unwrap().ended, None);
    }

    #[test]
    fn records_update_in_place_and_stay_bounded() {
        let r = AuditRecords::default();
        r.update(1, |a| a.passive = Some(Phase::Queued));
        r.update(1, |a| a.passive = Some(Phase::Done));
        assert_eq!(r.get(1).unwrap().passive, Some(Phase::Done));
        assert_eq!(r.get(2), None);
        for id in 0..(MAX_RECORDS as u64 + 5) {
            r.update(id + 10, |_| {});
        }
        assert_eq!(r.revision(), MAX_RECORDS as u64 + 7);
        assert_eq!(r.0.lock().by_id.len(), MAX_RECORDS);
        assert!(r.get(10).is_none(), "the oldest went first");
    }
}
