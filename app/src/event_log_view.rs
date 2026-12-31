//! The state of one Event log view (the status bar's window, or a
//! Dashboard task's tab): its table, the type filter and the selected row.
//! Drawn by `ui::event_log_table`.

use crate::net::EventRecord;
use crate::table;

/// What the rows kept between frames were made for: the newest event, the
/// card, the types, the search text and the sort order.
pub type ShownFor = (u64, eframe::egui::Id, [bool; 4], String, usize, bool);

#[derive(Clone)]
pub struct EventLogView {
    pub table: table::TableState,
    /// Shown types, in [`crate::net::EventType::ALL`] order.
    pub types: [bool; 4],
    pub sel: Option<u64>,
    /// The rows shown, made again when what they are for changes.
    pub rows: std::sync::Arc<Vec<EventRecord>>,
    pub rows_for: Option<ShownFor>,
    /// Whether the card has events at all, filtered out or not.
    pub any: bool,
}

impl Default for EventLogView {
    fn default() -> Self {
        EventLogView {
            table: table::TableState::sorted(),
            // Debug is what the proxy says of all traffic: shown when asked.
            types: [true, true, true, false],
            sel: None,
            rows: Default::default(),
            rows_for: None,
            any: false,
        }
    }
}
