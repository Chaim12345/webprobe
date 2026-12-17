//! Which scan reported an issue. Kept here, under the tool-state slots, so
//! the task queue can count a task's own findings without reaching into
//! the scanner.

use super::Shared;

super::tool_slot!(
    /// Which scan reported an issue, by issue id: the scan task's id, or 0
    /// for an active scan started outside the task queue. Issues from the
    /// live passive audit are not in it. Session only (the Dashboard's task
    /// cards count their own findings with it).
    pub IssueOwners(webprobe_support::sync::Mutex<std::collections::HashMap<u64, u64>>)
);

/// How many issues scan `task` reported this session (#1483): its own,
/// whatever other tasks added to the list meanwhile.
pub fn issues_owned_by(shared: &Shared, task: u64) -> usize {
    let owners: IssueOwners = shared.tool_state.get_or_insert();
    owners
        .lock()
        .values()
        .filter(|owner| **owner == task)
        .count()
}
