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
    pub new_scan_open: bool,
    pub new_scan_urls: String,
    /// New scan type: 0 Crawl and audit (Burp's default), 1 Audit selected items.
    pub new_scan_type: usize,
    /// R-11: the scan configuration library and the New scan selection.
    pub scan_lib: scan_library_ui::LibraryState,
    /// Shared table state for the scanner issue list.
    pub scan_table: table::TableState,
    pub scan_sel: Option<u64>,
}

impl Default for DashView {
    fn default() -> Self {
        DashView {
            task: 1,
            sub: 0,
            search: String::new(),
            items_table: table::TableState::sorted(),
            new_scan_open: false,
            new_scan_urls: String::new(),
            new_scan_type: 0,
            scan_lib: Default::default(),
            scan_table: table::TableState::sorted(),
            scan_sel: None,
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

pub fn task_configuration(card: usize, task: Option<&crate::tasks::ScanTask>) -> TaskConfiguration {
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
                configuration: "The scan configuration selected for this task".into(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_selected_card_describes_itself() {
        let live = task_configuration(1, None);
        assert_eq!(live.task_type, "Live audit");
        assert!(live.show_capturing);
        let crawl = task_configuration(0, None);
        assert_eq!(crawl.task_type, "Live passive crawl");
        let direct = task_configuration(2, None);
        assert_eq!(direct.task_type, "Active scan");
        assert!(!direct.show_capturing);

        let queued = crate::tasks::ScanTask {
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
        let cfg = task_configuration(1004, Some(&queued));
        assert_eq!(cfg.task_type, "Crawl and audit");
        assert_eq!(cfg.scope, "http://app.test and 1 more");
        assert!(!cfg.show_capturing);
    }
}
