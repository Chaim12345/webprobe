//! The Dashboard and scanner tab: tasks, search, new scan dialog, scan library and tables.
//! Owned as one value of `App`.

use crate::*;

pub struct DashView {
    /// Dashboard: selected task (0 crawl, 1 live audit, 2 active scan), task
    /// sub-tab, task search, New scan dialog, crawl capture switch.
    pub task: usize,
    pub sub: usize,
    pub search: String,
    pub items_table: table::TableState,
    /// #1031: the Audit items row whose base request, base response and
    /// insertion points show below the table.
    pub items_sel: Option<u64>,
    pub new_scan_open: bool,
    pub new_scan_urls: String,
    /// New scan > Scan scope: excluded URL prefixes, one per line (#1027).
    pub new_scan_exclude: String,
    /// New scan > Application login (#1154): username and password.
    pub new_scan_login_user: String,
    pub new_scan_login_pass: String,
    /// New scan type: 0 Crawl and audit (Burp's default), 1 Audit selected
    /// items, 2 Crawl (#1153).
    pub new_scan_type: usize,
    /// New scan > Protocol settings (#1027): true is Burp's default "Scan
    /// using HTTP & HTTPS", false "Scan using my specified protocols".
    pub new_scan_both_protocols: bool,
    /// New scan > Resource pool (#1027): a new pool for this scan and its
    /// maximum concurrent requests; otherwise the default pool's setting.
    pub new_scan_new_pool: bool,
    pub new_scan_pool_concurrency: usize,
    /// R-11: the scan configuration library and the New scan selection.
    pub scan_lib: scan_library_ui::LibraryState,
    /// Shared table state for the scanner issue list.
    pub scan_table: table::TableState,
    pub scan_sel: Option<u64>,
    /// #1028: the New live task dialog: open, its task, URL scope choice
    /// (0 everything, 1 suite, 2 custom) and custom prefixes.
    pub new_live_open: bool,
    pub new_live: webprobe_core::net::LiveTask,
    pub new_live_scope: usize,
    pub new_live_custom: String,
    /// #1253: the Intruder attack history the Dashboard lists, with the
    /// close-window settings and dialog.
    pub attacks: crate::intruder_history::AttackHistory,
    /// F-22: the New agent task dialog (open, goal, scope origins one per
    /// line) and the card's steering input draft.
    pub new_agent_open: bool,
    pub new_agent_goal: String,
    pub new_agent_scope: String,
    pub agent_draft: String,
}

impl Default for DashView {
    fn default() -> Self {
        DashView {
            task: 1,
            sub: 0,
            search: String::new(),
            items_table: table::TableState::sorted(),
            items_sel: None,
            new_scan_open: false,
            new_scan_urls: String::new(),
            new_scan_exclude: String::new(),
            new_scan_login_user: String::new(),
            new_scan_login_pass: String::new(),
            new_scan_type: 0,
            new_scan_both_protocols: true,
            new_scan_new_pool: false,
            new_scan_pool_concurrency: webprobe_core::net::DEFAULT_SCAN_CONCURRENCY,
            scan_lib: Default::default(),
            scan_table: table::TableState::sorted(),
            scan_sel: None,
            new_live_open: false,
            new_live: crate::live_task_ui::draft(),
            new_live_scope: 0,
            new_live_custom: String::new(),
            attacks: Default::default(),
            new_agent_open: false,
            new_agent_goal: String::new(),
            new_agent_scope: String::new(),
            agent_draft: String::new(),
        }
    }
}

/// The Task configuration card for the selected Dashboard task.
/// Card 0 is the live crawl, 1 the live passive audit, 2 a direct active
/// scan, and 1000 + id a queued scan task.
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
    card: usize,
    task: Option<&crate::tasks::ScanTask>,
    config: Option<&str>,
) -> TaskConfiguration {
    match card {
        0 => TaskConfiguration {
            task_type: "Live passive crawl",
            scope: "Proxy (all traffic)".into(),
            configuration: "Add links. Add item itself, same domain and URLs in suite scope."
                .into(),
            show_capturing: true,
        },
        2 => TaskConfiguration {
            task_type: "Active scan",
            scope: "Requests sent directly to the scanner".into(),
            configuration: "Audit checks - active".into(),
            show_capturing: false,
        },
        n if n >= 1000 => match task.map(|t| &t.kind) {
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
        _ => live_audit(),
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
pub fn task_tabs(card: usize) -> Vec<&'static str> {
    if card == 0 {
        vec!["Summary"]
    } else {
        TASK_TABS.to_vec()
    }
}

/// The sub-tab to show for `card`: a tab index the card does not have (a
/// stale selection left over from another card) falls back to Summary.
pub fn task_sub(card: usize, sub: usize) -> usize {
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
        assert_eq!(task_tabs(0), vec!["Summary"]);
        assert_eq!(task_tabs(1).len(), 6);
        assert_eq!(task_tabs(1004).len(), 6);
        assert_eq!(task_sub(0, 0), 0);
        assert_eq!(task_sub(0, 1), 0, "the crawl card has no second tab");
        assert_eq!(task_sub(1, 5), 5);
        assert_eq!(task_sub(1, 6), 0, "a stale index shows Summary");
        assert_eq!(task_sub(1004, 3), 3);
    }

    #[test]
    fn the_selected_card_describes_itself() {
        let live = task_configuration(1, None, None);
        assert_eq!(live.task_type, "Live audit");
        assert!(live.show_capturing);
        let crawl = task_configuration(0, None, None);
        assert_eq!(crawl.task_type, "Live passive crawl");
        let direct = task_configuration(2, None, None);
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
        let cfg = task_configuration(1004, Some(&queued), None);
        assert_eq!(cfg.configuration, "Not recorded for this task");
        let named = task_configuration(1004, Some(&queued), Some("Crawl strategy - fastest"));
        assert_eq!(named.configuration, "Crawl strategy - fastest");
        assert_eq!(cfg.task_type, "Crawl and audit");
        assert_eq!(cfg.scope, "http://app.test and 1 more");
        assert!(!cfg.show_capturing);
    }
}
