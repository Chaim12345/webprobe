//! #1324 item E: the Dashboard's Audit log, after Burp's documented table
//! (https://portswigger.net/burp/documentation/desktop/running-scans/results/audit-log):
//! a record of the issue events of a task's audit phase. Docs-only, not
//! driven against live Burp.
//!
//! Kept in the project file as Burp keeps it (#1336 item 3): saved with the
//! issues and put back when a project opens.

use crate::net::Shared;

crate::net::tool_slot!(
    /// The Audit log rows, oldest first; bounded, the oldest drops first.
    AuditLog(webprobe_support::sync::Mutex<std::collections::VecDeque<AuditLogEntry>>)
);

crate::net::tool_slot!(
    /// The "#" of the next Audit log row (Burp numbers the items; eviction
    /// does not renumber).
    AuditLogSeq(std::sync::atomic::AtomicU64)
);

/// How many issue events the Audit log remembers (the cap the Dashboard's
/// other records use: [`crate::net::crawl_state::CRAWL_CAPTURED_MAX`]).
pub const AUDIT_LOG_MAX: usize = 10_000;

/// The "Action" of an Audit log row. Burp also logs added evidence and
/// removed issues; WebProbe has no engine source for either (consolidation
/// merges duplicates silently, and no path removes an issue), so every row
/// is a finding for now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditLogAction {
    /// "When Burp finds a new issue."
    FoundIssue,
}

impl AuditLogAction {
    /// The action read back from a project file by its label; None for a
    /// label this build does not know (a newer file's action).
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "Found issue" => Some(AuditLogAction::FoundIssue),
            _ => None,
        }
    }

    /// The table's "Action" cell.
    pub fn label(self) -> &'static str {
        match self {
            AuditLogAction::FoundIssue => "Found issue",
        }
    }
}

/// One Audit log row: an issue event of an audit phase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditLogEntry {
    /// "#", an index number for the item.
    pub n: u64,
    /// "Time" (unix seconds).
    pub ts: u64,
    /// "Source": the scan task's id, 0 for an active scan started outside
    /// the task queue, None for the live audit (mirrors
    /// [`super::IssueOwners`] so the Dashboard's cards scope the same way).
    pub task: Option<u64>,
    /// "Action".
    pub action: AuditLogAction,
    /// "Issue type".
    pub issue: String,
    /// "Host".
    pub host: String,
    /// "Path".
    pub path: String,
    /// "Severity", the issue's stored word (the tab renders Burp's casing).
    pub sev: String,
    /// "Confidence".
    pub confidence: String,
}

/// Record the issues an audit phase reported (Burp's "found a new issue"
/// rows). Manually created issues are not audit-phase events and are not
/// recorded (the docs describe audit-phase issue events only; unconfirmed).
pub fn audit_log_note_found(shared: &Shared, issues: &[super::ScanIssue], owner: Option<u64>) {
    let log: AuditLog = shared.tool_state.get_or_insert();
    let seq: AuditLogSeq = shared.tool_state.get_or_insert();
    let ts = webprobe_support::util::now_secs();
    let mut log = log.lock();
    for i in issues {
        if super::is_manual_issue(i) {
            continue;
        }
        if log.len() >= AUDIT_LOG_MAX {
            log.pop_front();
        }
        let n = seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        log.push_back(AuditLogEntry {
            n,
            ts,
            task: owner,
            action: AuditLogAction::FoundIssue,
            issue: i.name.clone(),
            host: i.host.clone(),
            path: i.path.clone(),
            sev: i.sev.clone(),
            confidence: i.confidence.clone(),
        });
    }
}

/// The rows, oldest first.
pub fn audit_log_rows(shared: &Shared) -> Vec<AuditLogEntry> {
    let log: AuditLog = shared.tool_state.get_or_insert();
    log.lock().iter().cloned().collect()
}

/// Put back a saved record (#1336 item 3), oldest first: the rows a
/// project file holds replace the current ones, the newest
/// [`AUDIT_LOG_MAX`] are kept, and the next row numbers on from the highest
/// "#" restored.
pub fn audit_log_restore(shared: &Shared, rows: Vec<AuditLogEntry>) {
    let log: AuditLog = shared.tool_state.get_or_insert();
    let seq: AuditLogSeq = shared.tool_state.get_or_insert();
    let mut log = log.lock();
    log.clear();
    let skip = rows.len().saturating_sub(AUDIT_LOG_MAX);
    let next = rows.iter().map(|r| r.n).max().unwrap_or(0);
    log.extend(rows.into_iter().skip(skip));
    seq.store(next, std::sync::atomic::Ordering::SeqCst);
}

/// Forget the record (the issue list was replaced by another project's).
pub fn audit_log_clear(shared: &Shared) {
    let log: AuditLog = shared.tool_state.get_or_insert();
    log.lock().clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{MANUAL_ISSUE_TYPE, ScanIssue, issue_type_id};

    fn issue(name: &str, manual: bool) -> ScanIssue {
        let mut i = ScanIssue {
            name: name.into(),
            host: "x.test".into(),
            path: "/a".into(),
            sev: "high".into(),
            confidence: "Certain".into(),
            ..Default::default()
        };
        if manual {
            i.type_id = issue_type_id(MANUAL_ISSUE_TYPE);
        }
        i
    }

    #[test]
    fn found_issues_are_logged_with_their_source_and_bound() {
        let shared = Shared::in_memory();
        let issues = vec![issue("SQL injection", false), issue("XSS", false)];
        audit_log_note_found(&shared, &issues, Some(3));
        // A manually created issue is not an audit-phase event.
        audit_log_note_found(&shared, &[issue("Mine", true)], Some(3));
        let rows = audit_log_rows(&shared);
        assert_eq!(rows.len(), 2, "manual issues are not logged");
        assert_eq!(rows[0].n, 1);
        assert_eq!(rows[1].n, 2);
        assert_eq!(rows[0].task, Some(3));
        assert_eq!(rows[0].action, AuditLogAction::FoundIssue);
        assert_eq!(rows[0].issue, "SQL injection");
        assert_eq!(rows[0].host, "x.test");
        // The ring holds AUDIT_LOG_MAX and the numbering keeps counting.
        let many: Vec<ScanIssue> = (0..AUDIT_LOG_MAX + 5)
            .map(|k| issue(&format!("i{k}"), false))
            .collect();
        audit_log_note_found(&shared, &many, None);
        let rows = audit_log_rows(&shared);
        assert_eq!(rows.len(), AUDIT_LOG_MAX);
        assert_eq!(rows[0].n, 8, "the oldest drop first: 2 + 5 evicted");
        assert_eq!(rows[0].task, None);
        audit_log_clear(&shared);
        assert!(audit_log_rows(&shared).is_empty());
        // Clearing does not renumber.
        audit_log_note_found(&shared, &[issue("again", false)], None);
        assert_eq!(
            audit_log_rows(&shared)[0].n,
            2 + AUDIT_LOG_MAX as u64 + 5 + 1
        );
    }
}
