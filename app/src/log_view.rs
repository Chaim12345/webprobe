//! The Logger tab: the mirrored log, its filter, selection and panes.
//! Owned as one value of `App`.

use crate::*;

pub struct LogView {
    /// The engine's Logger: its rows, capture filter and "Logging on".
    pub store: net::LogStore,
    /// Filter driving the Logger view.
    pub filter: logger::LogQuery,
    /// Selected Logger row.
    pub sel: Option<u64>,
    /// Ctrl and Shift click: the rows the row menu acts on.
    pub multi: table::MultiSelect,
    pub table: table::TableState,
    pub req_pane: msgpane::PaneState,
    pub resp_pane: msgpane::PaneState,
    /// The note being typed in a row's menu, set when its field closes.
    pub note_draft: Option<(u64, String)>,
    /// The ids of the rows the table shows, keyed by what they were built from.
    pub rows_cache: RowCache<RowsKey, Vec<u64>>,
    /// The Logger's `next_id` when they were: rows from there on are new.
    pub(crate) read_to: u64,
    /// The filter expression, highlight rules and regex columns (NX-14).
    pub(crate) rules_ui: crate::logger_rules_ui::RulesUi,
}

/// What a Logger table's rows were built from.
#[derive(Clone, PartialEq)]
pub struct RowsKey {
    pub revision: u64,
    pub filter: logger::LogQuery,
    /// The scope, when only its rows show.
    pub scope: Option<net::ScopeRules>,
    pub task: Option<u64>,
    pub bambda: u64,
    pub sort: (usize, bool),
    /// The expression, highlight rules and columns in force.
    pub rules: std::sync::Arc<webprobe_core::log_expr::LoggerRules>,
}

impl RowsKey {
    pub fn in_scope(&self, e: &logger::LogEntry) -> bool {
        in_scope(self.scope.as_ref(), e)
    }
}

/// Whether a row is in `scope`; every row is when there is none.
pub fn in_scope(scope: Option<&net::ScopeRules>, e: &logger::LogEntry) -> bool {
    scope.is_none_or(|scope| scope.in_scope_exchange(e.https, &e.host, e.port, &e.path))
}

impl LogView {
    /// The scope that narrows the rows, if it does.
    pub fn scope(&self, shared: &net::Shared) -> Option<net::ScopeRules> {
        (self.filter.ticks.in_scope_only).then(|| shared.scope.lock().clone())
    }

    /// The Logger tab over the Logger of `shared`.
    pub fn new(shared: &net::Shared) -> Self {
        let store = net::log_store(shared);
        {
            // Burp's default memory limit follows its heap ceiling, which
            // its launcher sets to half the machine's RAM.
            let mut sys = sysinfo::System::new();
            sys.refresh_memory();
            store.lock().logger.memory_limit = logger::burp_memory_limit(sys.total_memory() / 2);
        }
        LogView {
            store,
            filter: logger::LogQuery::default(),
            sel: None,
            multi: table::MultiSelect::default(),
            table: table::TableState::sorted(),
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
            note_draft: None,
            rows_cache: Default::default(),
            read_to: 0,
            rules_ui: Default::default(),
        }
    }
}
