//! The state of one Event log view (the status bar's window, or a
//! Dashboard task's tab): its table, the type filter and the selected row.
//! Drawn by `ui::event_log_table`.

use crate::table;

#[derive(Clone)]
pub struct EventLogView {
    pub table: table::TableState,
    /// Shown types, in [`crate::net::EventType::ALL`] order.
    pub types: [bool; 4],
    pub sel: Option<u64>,
}

impl Default for EventLogView {
    fn default() -> Self {
        EventLogView {
            table: table::TableState::sorted(),
            types: [true; 4],
            sel: None,
        }
    }
}
