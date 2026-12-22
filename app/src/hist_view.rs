//! Proxy history: table, filter, cache, selection and the history window.
//! Owned as one value of `App`.

use crate::*;

pub struct HistView {
    /// History context-menu dialogs: the browser URL (title, url) and the CSRF PoC page.
    pub browser_url: Option<(String, String)>,
    pub csrf_poc: Option<String>,
    /// Shared table state for proxy history (sort, filter, columns).
    pub table: table::TableState,
    /// Proxy HTTP history filter bar (B-01).
    pub filter: history_filter::HistoryFilter,
    /// Cached filtered/sorted view of the history (N-02): recomputing it every
    /// frame is a full scan of every entry, so it is keyed on the inputs.
    pub cache: Arc<Vec<net::HistRow>>,
    pub cache_len: usize,
    /// The ids of the rows in `cache`, kept across updates so the dedup of new
    /// rows against the cache costs the size of the new rows (#1063). Not a
    /// "highest id" mark: a row is numbered when its exchange starts but
    /// appended when it ends, so a lower id can arrive after a higher one.
    pub cache_ids: std::collections::HashSet<u64>,
    /// The same ids in table order.
    pub cache_order: Arc<Vec<u64>>,
    pub cache_key: String,
    /// The view being built for a long history, and the rows given a note
    /// or a highlight since that build read them.
    pub build: crate::background_view::Build<BuiltHistory>,
    pub patched: Vec<u64>,
    pub cache_truncated: bool,
    pub window_open: bool,
    pub window_filter: String,
    pub window_table: table::TableState,
    pub sel: Option<u64>,
    /// Rows selected with Ctrl/Shift in Proxy > HTTP history.
    pub multi: table::MultiSelect,
    /// The Proxy tab's selected sub-tab.
    pub proxy_sub: usize,
}

/// The filtered and sorted history, and how many rows it was made from.
pub struct BuiltHistory {
    pub rows: Vec<net::HistRow>,
    pub order: Vec<u64>,
    pub ids: std::collections::HashSet<u64>,
    pub truncated: bool,
    pub scanned: usize,
}

impl HistView {
    /// Another project's history: nothing of the view stays on screen while
    /// the new one is built.
    pub fn start_over(&mut self) {
        self.build.cancel();
        self.cache = Default::default();
        self.cache_order = Default::default();
        self.cache_ids.clear();
        self.cache_len = 0;
        self.cache_key.clear();
        self.sel = None;
    }
}

impl Default for HistView {
    fn default() -> Self {
        HistView {
            browser_url: None,
            csrf_poc: None,
            table: table::TableState {
                sort_col: 0,
                sort_asc: false,
                sortable: true,
                ..Default::default()
            },
            filter: history_filter::HistoryFilter::default(),
            cache: Arc::new(Vec::new()),
            cache_len: 0,
            cache_ids: std::collections::HashSet::new(),
            cache_order: Default::default(),
            build: Default::default(),
            patched: Vec::new(),
            cache_key: String::new(),
            cache_truncated: false,
            window_open: false,
            window_filter: String::new(),
            window_table: table::TableState::default(),
            sel: std::env::var("WEBPROBE_SELECT_ID")
                .ok()
                .and_then(|v| v.trim().parse().ok()),
            multi: table::MultiSelect::default(),
            proxy_sub: std::env::var("WEBPROBE_PROXY_SUB")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .map(|v| v.min(4))
                // Burp opens Proxy on Intercept (#1204); a project that saved
                // another sub-tab restores it in project_io.
                .unwrap_or(0),
        }
    }
}
