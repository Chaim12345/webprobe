//! The Dashboard and scanner tab: tasks, search, new scan dialog, scan library and tables.
//! Owned as one value of `App`.

use crate::*;

/// The selected Dashboard card. The fixed live cards are named
/// variants; a queued task's card carries its engine task id as-is -
/// no offset encoding, so no task id can ever alias a fixed card at
/// any id magnitude (reviewer, #1373 r1: the old `1000 + id` encoding
/// collided once a session's task ids passed the offset).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DashCard {
    /// The live passive crawl.
    Crawl,
    /// The live passive audit.
    Audit,
    /// A direct active scan.
    Direct,
    /// A queued task (any kind), by its engine task id.
    Task(u64),
}

/// The Audit log tab's rows: entry, Source, Severity.
pub type AuditRows = Vec<(scan::AuditLogEntry, String, String)>;

/// What the Audit log tab's rows were built from.
#[derive(Clone, PartialEq)]
pub struct AuditKey {
    pub revision: u64,
    pub card: DashCard,
    pub severities: [bool; 4],
    pub filter: String,
    pub sort: (usize, bool),
    /// The task names the Source column shows, by task id.
    pub names: Vec<(u64, String)>,
}

/// What the issue view's rows were built from.
#[derive(Clone, PartialEq)]
pub struct IssueKey {
    pub revision: u64,
    /// The issues the view is limited to, in order.
    pub only: Option<Vec<u64>>,
    pub issue_filter: issue_view::IssueFilter,
    pub filter: String,
    pub sort: (usize, bool),
}

/// The rows that were grouped, and by what.
pub type GroupsKey = (
    crate::row_cache::Same<Vec<scan::ScanIssue>>,
    issue_view::Grouping,
);

/// What the Audit items rows were built from.
#[derive(Clone, PartialEq)]
pub struct ItemsKey {
    /// The history's (row count, newest id).
    pub stamp: (usize, u64),
    pub shown_edits: u64,
    pub card: DashCard,
    /// Whether the selected task is still there.
    pub listed: bool,
    /// The audit records' revision, while a phase column sorts the rows.
    pub phases: Option<u64>,
    pub sort: (usize, bool),
}

pub struct DashView {
    /// Dashboard: selected card (a DashCard), task sub-tab, task
    /// search, New scan dialog, crawl capture switch.
    pub task: DashCard,
    pub sub: usize,
    pub search: String,
    pub items_table: table::TableState,
    /// The proxied traffic counted so far, for the Dashboard and the
    /// first-steps list.
    pub traffic: std::cell::RefCell<crate::traffic_counts::TrafficCounts>,
    /// The Audit items rows as last filtered and sorted, with their key.
    pub items_rows: RowCache<ItemsKey, Vec<crate::net::HistRow>>,
    /// #1031: the Audit items row whose base request, base response and
    /// insertion points show below the table.
    pub items_sel: Option<u64>,
    /// The "Rename task" dialog: the task and the name typed so far.
    pub rename: Option<(u64, String)>,
    /// #1336 item 4: the Audit log row whose comment is being edited ("#"
    /// and the text so far), the Add comment dialog's state.
    pub audit_comment: Option<(u64, String)>,
    /// #1336 item 2: the Audit log table (search, sort, columns), the
    /// selected row ("#") and the severity filter (High, Medium, Low,
    /// Information).
    pub audit_table: table::TableState,
    /// The Audit log tab's rows.
    pub audit_rows: RowCache<AuditKey, AuditRows>,
    /// Whether the card had any rows before the severity filter, when
    /// `audit_rows` was built.
    pub audit_any: bool,
    pub audit_sel: Option<u64>,
    pub audit_sev: [bool; 4],
    /// The selected task's Event log tab (#1336 items 1 and 2).
    pub events: crate::event_log_view::EventLogView,
    pub new_scan_open: bool,
    pub new_scan_urls: String,
    /// New scan > Scan scope: excluded URL prefixes, one per line (#1027).
    pub new_scan_exclude: String,
    /// New scan > Application login (#1154): username and password.
    pub new_scan_login_user: String,
    pub new_scan_login_pass: String,
    /// New scan > Session cookies, "name=value; other=value" (#1665).
    pub new_scan_cookies: String,
    /// New scan type: 0 Crawl and audit (Burp's default), 1 Audit selected
    /// items, 2 Crawl (#1153), 3 API-only scan (R-16).
    pub new_scan_type: usize,
    /// API-only scan: the definition file and an optional base URL that
    /// replaces the definition's server.
    pub new_scan_api_path: String,
    pub new_scan_api_base: String,
    /// API-only scan: variables, auth, bulk parameters, scripts and the
    /// operations to include (Postman style).
    pub api: crate::api_workbench_ui::ApiWorkbenchView,
    /// New scan > Protocol settings (#1027): true is Burp's default "Scan
    /// using HTTP & HTTPS", false "Scan using my specified protocols".
    pub new_scan_both_protocols: bool,
    /// New scan > Resource pool (#1027): whether to make a new pool, that
    /// pool, and otherwise the chosen named one (None: the default pool).
    pub new_scan_new_pool: bool,
    pub new_scan_pool: webprobe_core::resource_pool::NewPool,
    pub new_scan_existing_pool: Option<String>,
    /// R-11: the scan configuration library and the New scan selection.
    pub scan_lib: scan_library_ui::LibraryState,
    /// Shared table state for the scanner issue list.
    pub scan_table: table::TableState,
    /// The issue view's table rows, and the issues they were filtered from
    /// (see `ui::scanner::issue_rows`).
    pub scan_rows: RowCache<IssueKey, Vec<scan::ScanIssue>>,
    pub scan_issues: std::sync::Arc<Vec<scan::ScanIssue>>,
    /// `scan_rows` in the groups of the "Group by" choice.
    pub scan_groups: RowCache<GroupsKey, Vec<(String, Vec<scan::ScanIssue>)>>,
    pub scan_sel: Option<u64>,
    /// #1028: the New live task dialog: open, its task, URL scope choice
    /// (0 everything, 1 suite, 2 custom) and custom prefixes.
    pub new_live_open: bool,
    pub new_live: webprobe_core::net::LiveTask,
    pub new_live_scope: usize,
    pub new_live_custom: webprobe_core::net::ScopeRules,
    /// New live task > Resource pool: the pool to create; None uses the
    /// named one below, or the default one.
    pub new_live_pool: Option<webprobe_core::resource_pool::NewPool>,
    pub new_live_existing: Option<String>,
    /// #1253: the Intruder attack history the Dashboard lists, with the
    /// close-window settings and dialog.
    pub attacks: crate::intruder_history::AttackHistory,
    /// F-22: the New agent task dialog (open, goal, scope origins one per
    /// line) and the card's steering input draft.
    pub new_agent_open: bool,
    pub new_agent_goal: String,
    pub new_agent_scope: String,
    pub agent_draft: String,
    /// F-22 D2: the selected agent card's parsed journal, re-read only
    /// when the file's mtime changes - the card repaints every frame
    /// (reviewer, #1373 r1).
    #[cfg(feature = "agent")]
    pub agent_journal: crate::agent_card::JournalCache,
}

impl Default for DashView {
    fn default() -> Self {
        DashView {
            task: DashCard::Audit,
            sub: 0,
            search: String::new(),
            items_table: table::TableState::sorted(),
            traffic: Default::default(),
            items_rows: Default::default(),
            items_sel: None,
            rename: None,
            audit_comment: None,
            audit_table: table::TableState::sorted(),
            audit_rows: Default::default(),
            audit_any: false,
            audit_sel: None,
            audit_sev: [true; 4],
            events: crate::event_log_view::EventLogView::default(),
            new_scan_open: false,
            new_scan_urls: String::new(),
            new_scan_exclude: String::new(),
            new_scan_login_user: String::new(),
            new_scan_login_pass: String::new(),
            new_scan_cookies: String::new(),
            new_scan_type: 0,
            new_scan_api_path: String::new(),
            new_scan_api_base: String::new(),
            api: Default::default(),
            new_scan_both_protocols: true,
            new_scan_new_pool: false,
            new_scan_pool: crate::pool_ui::blank_pool(""),
            new_scan_existing_pool: None,
            scan_lib: Default::default(),
            scan_table: table::TableState::sorted(),
            scan_rows: Default::default(),
            scan_groups: Default::default(),
            scan_issues: Default::default(),
            scan_sel: None,
            new_live_open: false,
            new_live: crate::live_task_ui::draft(),
            new_live_scope: 0,
            new_live_custom: Default::default(),
            new_live_pool: None,
            new_live_existing: None,
            attacks: Default::default(),
            new_agent_open: false,
            new_agent_goal: String::new(),
            new_agent_scope: String::new(),
            agent_draft: String::new(),
            #[cfg(feature = "agent")]
            agent_journal: Default::default(),
        }
    }
}

/// The Task configuration card for the selected Dashboard task.
pub struct TaskConfiguration {
    pub task_type: &'static str,
    pub scope: String,
    pub configuration: String,
    /// The live proxy tasks share the Capturing switch. A queued scan does not.
    pub show_capturing: bool,
}

/// `config` is the scan configuration name recorded on the task
/// (`ScanTask::config_name`, kept in the project file since #830), if any.
pub fn task_configuration(
    card: DashCard,
    task: Option<&crate::tasks::ScanTask>,
    config: Option<&str>,
) -> TaskConfiguration {
    match card {
        DashCard::Crawl => TaskConfiguration {
            task_type: "Live passive crawl",
            scope: "Proxy (all traffic)".into(),
            configuration: "Add links. Add item itself, same domain and URLs in suite scope."
                .into(),
            show_capturing: true,
        },
        DashCard::Direct => TaskConfiguration {
            task_type: "Active scan",
            scope: "Requests sent directly to the scanner".into(),
            configuration: "Audit checks - active".into(),
            show_capturing: false,
        },
        DashCard::Task(_) => match task.map(|t| &t.kind) {
            Some(crate::tasks::TaskKind::CrawlAudit { urls, audit_only }) => TaskConfiguration {
                task_type: if *audit_only {
                    "Audit selected items"
                } else {
                    "Crawl and audit"
                },
                scope: match urls.as_slice() {
                    [] => "No URLs".into(),
                    [one] => one.clone(),
                    [first, rest @ ..] => format!("{first} and {} more", rest.len()),
                },
                configuration: config.unwrap_or("Not recorded for this task").to_string(),
                show_capturing: false,
            },
            Some(crate::tasks::TaskKind::Crawl { urls }) => TaskConfiguration {
                task_type: "Crawl",
                scope: match urls.as_slice() {
                    [] => "No URLs".into(),
                    [one] => one.clone(),
                    [first, rest @ ..] => format!("{first} and {} more", rest.len()),
                },
                configuration: config.unwrap_or("Not recorded for this task").to_string(),
                show_capturing: false,
            },
            Some(crate::tasks::TaskKind::Audit(items)) => TaskConfiguration {
                task_type: "Audit",
                scope: format!(
                    "{} item{}",
                    items.len(),
                    if items.len() == 1 { "" } else { "s" }
                ),
                configuration: "Audit checks - active".into(),
                show_capturing: false,
            },
            Some(crate::tasks::TaskKind::Send(first)) => TaskConfiguration {
                task_type: "API scan",
                scope: webprobe_core::util::plurals(format!("{} operation(s)", first.count)),
                configuration: config.unwrap_or("Not recorded for this task").to_string(),
                show_capturing: false,
            },
            Some(crate::tasks::TaskKind::Single { .. }) => TaskConfiguration {
                task_type: "Audit",
                scope: "One request".into(),
                configuration: "Audit checks - active".into(),
                show_capturing: false,
            },
            Some(crate::tasks::TaskKind::Agent(spec)) => TaskConfiguration {
                task_type: "Agent task",
                scope: spec.scope_origins.join(", "),
                configuration: format!("Agent (model: {})", spec.model_name),
                show_capturing: false,
            },
            None => live_audit(),
        },
        DashCard::Audit => live_audit(),
    }
}

fn live_audit() -> TaskConfiguration {
    TaskConfiguration {
        task_type: "Live audit",
        scope: "Proxy (all traffic)".into(),
        configuration: "Audit checks - passive".into(),
        show_capturing: true,
    }
}

/// The sub-tabs every auditing Dashboard task has.
const TASK_TABS: [&str; 6] = [
    "Summary",
    "Audit items",
    "Issues",
    "Event log",
    "Logger",
    "Audit log",
];

/// The sub-tabs of the selected task. Burp's live passive crawl task has
/// one sub-tab (Summary, with the crawl's own panels); the live audit and
/// scan tasks have the six above (live Burp 2026.7.3, 2026-12-09; #1324).
pub fn task_tabs(card: DashCard) -> Vec<&'static str> {
    match card {
        DashCard::Crawl => vec!["Summary"],
        // #1665: a scan task also has the crawl browser's live view. It is
        // WebProbe's own tab, so it comes after Burp's six.
        DashCard::Task(_) => {
            let mut tabs = TASK_TABS.to_vec();
            tabs.push("Live view");
            tabs
        }
        _ => TASK_TABS.to_vec(),
    }
}

/// The sub-tab to show for `card`: a tab index the card does not have (a
/// stale selection left over from another card) falls back to Summary.
pub fn task_sub(card: DashCard, sub: usize) -> usize {
    if sub < task_tabs(card).len() { sub } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UI-DB-03 / #1324: Burp's live passive crawl task has one sub-tab
    /// (Summary); the audit tasks have six. A stale sub-tab index falls
    /// back to Summary.
    #[test]
    fn the_live_crawl_card_has_only_the_summary_tab() {
        assert_eq!(task_tabs(DashCard::Crawl), vec!["Summary"]);
        assert_eq!(task_tabs(DashCard::Audit).len(), 6);
        assert_eq!(task_tabs(DashCard::Task(1004)).len(), 7);
        assert_eq!(task_tabs(DashCard::Task(1004))[6], "Live view");
        assert_eq!(task_sub(DashCard::Crawl, 0), 0);
        assert_eq!(
            task_sub(DashCard::Crawl, 1),
            0,
            "the crawl card has no second tab"
        );
        assert_eq!(task_sub(DashCard::Audit, 5), 5);
        assert_eq!(
            task_sub(DashCard::Audit, 6),
            0,
            "a stale index shows Summary"
        );
        assert_eq!(task_sub(DashCard::Task(1004), 3), 3);
    }

    #[test]
    fn the_selected_card_describes_itself() {
        let live = task_configuration(DashCard::Audit, None, None);
        assert_eq!(live.task_type, "Live audit");
        assert!(live.show_capturing);
        let crawl = task_configuration(DashCard::Crawl, None, None);
        assert_eq!(crawl.task_type, "Live passive crawl");
        let direct = task_configuration(DashCard::Direct, None, None);
        assert_eq!(direct.task_type, "Active scan");
        assert!(!direct.show_capturing);

        let queued = crate::tasks::ScanTask {
            config_name: None,
            id: 4,
            name: "Crawl and audit of http://app.test".into(),
            kind: crate::tasks::TaskKind::CrawlAudit {
                urls: vec!["http://app.test".into(), "http://app.test/a".into()],
                audit_only: false,
            },
            state: crate::tasks::TaskState::Queued,
            done: 0,
            total: None,
            issues_found: 0,
            errors: 0,
            created: 0,
            finished: None,
        };
        let cfg = task_configuration(DashCard::Task(4), Some(&queued), None);
        assert_eq!(cfg.configuration, "Not recorded for this task");
        let named = task_configuration(
            DashCard::Task(4),
            Some(&queued),
            Some("Crawl strategy - fastest"),
        );
        assert_eq!(named.configuration, "Crawl strategy - fastest");
        assert_eq!(cfg.task_type, "Crawl and audit");
        assert_eq!(cfg.scope, "http://app.test and 1 more");
        assert!(!cfg.show_capturing);
    }
}
