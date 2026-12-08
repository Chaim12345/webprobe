//! Proxy history: table, filter, cache, selection and the history window.
//! Owned as one value of `App`.

use crate::*;

pub struct HistView {
    /// Shared table state for proxy history (sort, filter, columns).
    pub table: table::TableState,
    /// Proxy HTTP history filter bar (B-01).
    pub filter: history_filter::HistoryFilter,
    /// Cached filtered/sorted view of the history (N-02): recomputing it every
    /// frame is a full scan of every entry, so it is keyed on the inputs.
    pub cache: Arc<Vec<net::HistEntry>>,
    pub cache_len: usize,
    /// The highest row id in `cache`: rows are numbered in capture order, so a
    /// row newer than the cache has a higher id, and the dedup of new rows
    /// against the cache needs only this number (#1063).
    pub cache_max_id: u64,
    pub cache_key: String,
    pub cache_truncated: bool,
    pub window_open: bool,
    pub window_filter: String,
    pub window_table: table::TableState,
    pub sel: Option<u64>,
    /// Rows selected with Ctrl/Shift in Proxy > HTTP history.
    pub multi: table::MultiSelect,
}

impl Default for HistView {
    fn default() -> Self {
        HistView {
            table: table::TableState {
                sort_col: 0,
                sort_asc: false,
                sortable: true,
                ..Default::default()
            },
            filter: history_filter::HistoryFilter::default(),
            cache: Arc::new(Vec::new()),
            cache_len: 0,
            cache_max_id: 0,
            cache_key: String::new(),
            cache_truncated: false,
            window_open: false,
            window_filter: String::new(),
            window_table: table::TableState::default(),
            sel: std::env::var("WEBPROBE_SELECT_ID")
                .ok()
                .and_then(|v| v.trim().parse().ok()),
            multi: table::MultiSelect::default(),
        }
    }
}
