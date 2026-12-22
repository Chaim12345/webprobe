//! The Logger tab: the mirrored log, its filter, selection and panes.
//! Owned as one value of `App`.

use crate::*;

pub struct LogView {
    /// Cross-tool HTTP Logger, mirrored from proxy history every frame.
    pub logger: logger::Logger,
    /// Filter driving the Logger view.
    pub filter: logger::LogQuery,
    /// Highest proxy history id already mirrored into `logger`.
    pub seen: u64,
    /// Logger mirror cursor into proxy history (row count, and the id of the
    /// row before it), for the incremental [`App::sync_logger`].
    pub cursor: usize,
    pub cursor_id: u64,
    /// Selected Logger row.
    pub sel: Option<u64>,
    /// Logger / Organizer (Burp layouts).
    pub on: bool,
    pub table: table::TableState,
    pub req_pane: msgpane::PaneState,
    pub resp_pane: msgpane::PaneState,
    /// The rows the table shows, keyed by what they were built from.
    pub rows_cache: Option<(String, std::sync::Arc<Vec<logger::LogEntry>>)>,
}

impl Default for LogView {
    fn default() -> Self {
        LogView {
            logger: {
                // Burp's default memory limit follows its heap ceiling, which
                // its launcher sets to half the machine's RAM.
                let mut l = logger::Logger::new(5000);
                let mut sys = sysinfo::System::new();
                sys.refresh_memory();
                l.memory_limit = logger::burp_memory_limit(sys.total_memory() / 2);
                l
            },
            filter: logger::LogQuery::default(),
            seen: 0,
            cursor: 0,
            cursor_id: 0,
            sel: None,
            on: true,
            table: table::TableState::sorted(),
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
            rows_cache: None,
        }
    }
}
