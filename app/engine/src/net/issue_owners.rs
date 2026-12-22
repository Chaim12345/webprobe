//! Which scan reported an issue. Kept here, under the tool-state slots, so
//! the task queue can count a task's own findings without reaching into
//! the scanner.

use super::Shared;
use std::{collections::HashMap, sync::Arc};

super::tool_slot!(
    /// Which scan reported an issue, by issue id: the scan task's id, or 0
    /// for an active scan started outside the task queue. Issues from the
    /// live passive audit are not in it. Session only (the Dashboard's task
    /// cards count their own findings with it).
    /// The map is shared with its readers and copied only when it changes
    /// while one still holds it.
    pub IssueOwners(webprobe_support::sync::Mutex<Arc<HashMap<u64, u64>>>)
);

/// How many of the listed issues scan `task` reported this session
/// (#1483): its own, whatever other tasks added to the list meanwhile. An
/// issue that left the list (deleted, or folded into another) is not
/// counted, so the count is of what the task's card lists.
pub fn issues_owned_by(shared: &Shared, task: u64) -> usize {
    // Lock order: issues, then owners.
    let issues = shared.issues.lock();
    let owners: IssueOwners = shared.tool_state.get_or_insert();
    let owners = owners.lock();
    issues
        .iter()
        .filter(|issue| owners.get(&issue.id) == Some(&task))
        .count()
}
