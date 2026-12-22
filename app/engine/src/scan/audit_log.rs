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
    /// Bumped by every change to the Audit log, so the Dashboard can keep
    /// its filtered and sorted rows until the log changes.
    AuditLogRev(std::sync::atomic::AtomicU64)
);

/// The Audit log's change counter (see [`AuditLogRev`]).
pub fn audit_log_revision(shared: &Shared) -> u64 {
    let rev: AuditLogRev = shared.tool_state.get_or_insert();
    rev.load(std::sync::atomic::Ordering::SeqCst)
}

fn bump(shared: &Shared) {
    let rev: AuditLogRev = shared.tool_state.get_or_insert();
    rev.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

crate::net::tool_slot!(
    /// The "#" of the next Audit log row (Burp numbers the items; eviction
    /// does not renumber).
    AuditLogSeq(std::sync::atomic::AtomicU64)
);

/// How many issue events the Audit log remembers (the cap the Dashboard's
/// other records use: [`crate::net::crawl_state::CRAWL_CAPTURED_MAX`]).
pub const AUDIT_LOG_MAX: usize = 10_000;

/// The "Action" of an Audit log row, with Burp 2026.7.1's labels (the
/// titles of its audit-log action enum, read from the class; #1336 item 5).
/// Burp also has Collaborator and Infiltrator variants of "Evidence added"
/// and "Known issue found"; WebProbe has no source for those.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditLogAction {
    /// "When Burp finds a new issue."
    FoundIssue,
    /// "When Burp discovers that an issue is no longer present, and removes
    /// it from the Issues list": an issue folded into a pervasive one, or
    /// deleted from the Issues list.
    IssueDeleted,
    /// "When Burp discovers more evidence for a known issue": the issue the
    /// others were folded into.
    EvidenceAdded,
}

impl AuditLogAction {
    /// The action read back from a project file by its label; None for a
    /// label this build does not know (a newer file's action).
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            // "Found issue" is what builds before #1336 item 5 wrote.
            "Issue found" | "Found issue" => Some(AuditLogAction::FoundIssue),
            "Issue deleted" => Some(AuditLogAction::IssueDeleted),
            "Evidence added" => Some(AuditLogAction::EvidenceAdded),
            _ => None,
        }
    }

    /// The table's "Action" cell.
    pub fn label(self) -> &'static str {
        match self {
            AuditLogAction::FoundIssue => "Issue found",
            AuditLogAction::IssueDeleted => "Issue deleted",
            AuditLogAction::EvidenceAdded => "Evidence added",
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
    /// "Comment": the user's note on the row (right-click > Add comment);
    /// empty until one is added (#1336 item 4).
    pub comment: String,
    /// The issue the row is about (its id in the Issues list), for the
    /// row's Advisory / Request / Response detail and its issue actions
    /// (#1336 item 2); 0 for a row restored from a file that predates it.
    pub issue_id: u64,
    /// "Insertion point": where an active check found the issue, empty
    /// when it has none (#1411).
    pub insertion_point: String,
}

/// Record the issues an audit phase reported (Burp's "found a new issue"
/// rows). Manually created issues are not audit-phase events and are not
/// recorded (the docs describe audit-phase issue events only; unconfirmed).
pub fn audit_log_note_found(shared: &Shared, issues: &[super::ScanIssue], owner: Option<u64>) {
    let rows: Vec<_> = issues.iter().map(|i| (i, owner)).collect();
    audit_log_note(shared, &rows, AuditLogAction::FoundIssue);
}

/// Record issues that left the Issues list ("Issue deleted"), each with
/// the scan that reported it as its source. Manual issues are skipped as in
/// [`audit_log_note_found`].
pub fn audit_log_note_deleted(shared: &Shared, issues: &[super::ScanIssue]) {
    audit_log_note_owned(shared, issues, AuditLogAction::IssueDeleted);
}

/// Record issues that gained evidence ("Evidence added"), each with the
/// scan that reported it as its source.
pub fn audit_log_note_evidence(shared: &Shared, issues: &[super::ScanIssue]) {
    audit_log_note_owned(shared, issues, AuditLogAction::EvidenceAdded);
}

fn audit_log_note_owned(shared: &Shared, issues: &[super::ScanIssue], action: AuditLogAction) {
    if issues.is_empty() {
        return;
    }
    let owners = super::issue_owners(shared);
    let rows: Vec<_> = issues
        .iter()
        .map(|i| (i, owners.get(&i.id).copied()))
        .collect();
    audit_log_note(shared, &rows, action);
}

fn audit_log_note(
    shared: &Shared,
    issues: &[(&super::ScanIssue, Option<u64>)],
    action: AuditLogAction,
) {
    let log: AuditLog = shared.tool_state.get_or_insert();
    let seq: AuditLogSeq = shared.tool_state.get_or_insert();
    let ts = webprobe_support::util::now_secs();
    let mut log = log.lock();
    for &(i, owner) in issues {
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
            action,
            issue: i.name.clone(),
            host: i.host.clone(),
            path: i.path.clone(),
            sev: i.sev.clone(),
            confidence: i.confidence.clone(),
            comment: String::new(),
            issue_id: i.id,
            insertion_point: i.insertion_point.clone(),
        });
    }
    // After the change and under the log's lock: a reader that sees the new
    // revision then waits for the lock and reads the new rows (#1675).
    bump(shared);
    drop(log);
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
    bump(shared);
}

/// Set the "Comment" of row `n` (Burp's Add comment on an Audit log
/// item). False when no row has that number (it was evicted).
pub fn audit_log_set_comment(shared: &Shared, n: u64, comment: &str) -> bool {
    let log: AuditLog = shared.tool_state.get_or_insert();
    let mut log = log.lock();
    match log.iter_mut().find(|e| e.n == n) {
        Some(e) => {
            e.comment = comment.trim().to_string();
            bump(shared);
            true
        }
        None => false,
    }
}

/// Forget the record (the issue list was replaced by another project's).
pub fn audit_log_clear(shared: &Shared) {
    let log: AuditLog = shared.tool_state.get_or_insert();
    let mut log = log.lock();
    log.clear();
    bump(shared);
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

    /// #1411: an active check's issue names its insertion point, and the
    /// Audit log row carries it.
    #[test]
    fn a_point_issue_carries_its_insertion_point_to_the_audit_log() {
        let shared = Shared::in_memory();
        let ip = webprobe_support::insertion::InsertionPoint::new(
            webprobe_support::insertion::IpKind::Query,
            "q",
            "1",
        );
        let i = crate::scan::mk_point(
            "SQL injection",
            "high",
            "Firm",
            &crate::net::HistEntry::default(),
            &ip,
            "d",
        );
        assert_eq!(i.insertion_point, ip.describe_short(false));
        assert!(i.insertion_point.contains('q'), "{}", i.insertion_point);
        audit_log_note_found(&shared, std::slice::from_ref(&i), None);
        assert_eq!(
            audit_log_rows(&shared)[0].insertion_point,
            i.insertion_point
        );
        // A passive issue has none.
        assert!(issue("XSS", false).insertion_point.is_empty());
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
        assert_eq!(
            rows.iter().map(|r| r.issue_id).collect::<Vec<_>>(),
            [issues[0].id, issues[1].id],
            "each row keeps its issue (#1336 item 2)"
        );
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

    #[test]
    fn a_comment_is_kept_on_its_row() {
        let shared = Shared::in_memory();
        audit_log_note_found(&shared, &[issue("XSS", false)], None);
        assert!(audit_log_set_comment(&shared, 1, "  checked by hand \n"));
        assert_eq!(audit_log_rows(&shared)[0].comment, "checked by hand");
        assert!(!audit_log_set_comment(&shared, 99, "no such row"));
        assert!(audit_log_set_comment(&shared, 1, ""));
        assert_eq!(audit_log_rows(&shared)[0].comment, "");
    }

    #[test]
    fn deleted_and_updated_issues_carry_burps_labels_and_their_scan() {
        let shared = Shared::in_memory();
        let mut a = issue("SQL injection", false);
        a.id = 7;
        let mut b = issue("XSS", false);
        b.id = 8;
        crate::scan::record_issue_owner(&shared, &[7], 4);
        audit_log_note_deleted(&shared, &[a.clone(), issue("Mine", true)]);
        audit_log_note_evidence(&shared, &[b]);
        let rows = audit_log_rows(&shared);
        assert_eq!(rows.len(), 2, "manual issues are not logged");
        assert_eq!(rows[0].action.label(), "Issue deleted");
        assert_eq!(rows[0].task, Some(4), "the scan that reported it");
        assert_eq!(rows[1].action.label(), "Evidence added");
        assert_eq!(rows[1].task, None, "no scan recorded for it");
        for a in [
            AuditLogAction::FoundIssue,
            AuditLogAction::IssueDeleted,
            AuditLogAction::EvidenceAdded,
        ] {
            assert_eq!(AuditLogAction::from_label(a.label()), Some(a));
        }
        assert_eq!(
            AuditLogAction::label(AuditLogAction::FoundIssue),
            "Issue found"
        );
        assert_eq!(
            AuditLogAction::from_label("Found issue"),
            Some(AuditLogAction::FoundIssue),
            "the label older builds wrote still loads"
        );
    }
}
