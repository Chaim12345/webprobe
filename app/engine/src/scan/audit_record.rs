//! #1031: what the Dashboard's Audit items show for each audited request:
//! its passive and active phase, and the insertion points the audit used
//! (Burp's Passive phase / Active phase columns and Insertion points pane).
//! Kept in the session's tool state, by history entry id.

use std::collections::BTreeMap;
use std::sync::Arc;

use webprobe_support::sync::Mutex;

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
        let map = &mut records.by_id;
        f(map.entry(id).or_default());
        while map.len() > MAX_RECORDS {
            map.pop_first();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
