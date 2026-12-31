//! Proxy history: table, filter, cache, selection and the history window.
//! Owned as one value of `App`.

use crate::*;
use webprobe_core::history::Cursor;

/// What the history view was built from, besides the rows themselves: new
/// rows are merged into the view. It holds their ids (DL-6): what a row shows
/// is looked up as it is drawn, so an edit is seen at once.
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryKey {
    pub filter: String,
    pub sort_col: usize,
    pub sort_asc: bool,
    pub filter_version: u64,
    pub column_version: u64,
    /// Empty unless "in scope only" is on.
    pub scope: String,
    /// See [`annotations_seen`].
    pub annotations: Option<(u64, bool)>,
}

/// For a filter by annotations, which an edit of a row can change: how many
/// edits there were, and whether the notes of an opened project are still
/// being read. `None` for any other filter, whose view an edit leaves alone.
pub fn annotations_seen(
    filter: &crate::history_filter::HistoryFilter,
    history: &webprobe_core::history::ProxyHistory,
) -> Option<(u64, bool)> {
    let wanted = filter.enabled && (filter.only_commented || filter.only_highlighted);
    wanted.then(|| {
        (
            history.shown_edits(),
            webprobe_core::project::db::loading().is_some(),
        )
    })
}

pub struct HistView {
    /// History context-menu dialogs: the browser URL (title, url) and the CSRF PoC window.
    pub browser_url: Option<(String, String)>,
    pub csrf_poc: Option<CsrfPocWindow>,
    /// Shared table state for proxy history (sort, filter, columns).
    pub table: table::TableState,
    /// Proxy HTTP history filter bar (B-01).
    pub filter: history_filter::HistoryFilter,
    /// Cached filtered/sorted view of the history (N-02): recomputing it every
    /// frame is a full scan of every entry, so it is keyed on the inputs.
    pub cache: RowCache<HistoryKey, Vec<u64>>,
    /// How far into the history `cache` was made from.
    pub cache_at: Cursor,
    /// The ids of the rows in `cache`, kept across updates so the dedup of new
    /// rows against the cache costs the size of the new rows (#1063). Not a
    /// "highest id" mark: a row is numbered when its exchange starts but
    /// appended when it ends, so a lower id can arrive after a higher one.
    pub cache_ids: std::collections::HashSet<u64>,
    /// The view being built for a long history.
    pub build: crate::background_view::Build<BuiltHistory>,
    /// The new rows being searched, when their messages are long: the ones the
    /// filter keeps (`None`: rows before them are gone), and where the history
    /// was read to.
    pub fresh_build: crate::background_view::Build<(Option<Vec<u64>>, Cursor)>,
    pub cache_truncated: bool,
    pub window_open: bool,
    pub window_filter: String,
    pub window_table: table::TableState,
    /// The history window's rows, by (row count, newest id, search text).
    pub window_rows: RowCache<(usize, u64, String), Vec<u64>>,
    pub sel: Option<u64>,
    /// Rows selected with Ctrl/Shift in Proxy > HTTP history.
    pub multi: table::MultiSelect,
    /// The Proxy tab's selected sub-tab.
    pub proxy_sub: usize,
    /// Row menu commands whose items are being read.
    pub commands: crate::item_commands::Commands,
}

/// The filtered and sorted history, and where the history was read to.
pub struct BuiltHistory {
    pub rows: Vec<u64>,
    pub ids: std::collections::HashSet<u64>,
    pub truncated: bool,
    pub read_to: Cursor,
}

/// Engagement tools > Generate CSRF PoC: the request as the window edits it,
/// the options, and the page made from them last.
pub struct CsrfPocWindow {
    /// The request, editable. A body that is not text comes back from
    /// [`webprobe_core::util::restore_binary_body`] when the page is made.
    pub request: String,
    /// The origin the request's target is sent to, from the item it came from.
    pub origin: String,
    pub technique: webprobe_core::csrf_poc::Technique,
    pub auto_submit: bool,
    pub page: String,
    pub warnings: Vec<String>,
}

impl CsrfPocWindow {
    pub fn new(request: String, origin: String) -> CsrfPocWindow {
        let mut window = CsrfPocWindow {
            request,
            origin,
            technique: webprobe_core::csrf_poc::Technique::default(),
            auto_submit: true,
            page: String::new(),
            warnings: Vec::new(),
        };
        window.generate();
        window
    }

    /// The page again, from the request as the editor now holds it.
    pub fn generate(&mut self) {
        let request = webprobe_core::util::restore_binary_body(self.request.as_bytes());
        let poc = webprobe_core::csrf_poc::generate(
            &request,
            &self.origin,
            &webprobe_core::csrf_poc::Options {
                technique: self.technique,
                auto_submit: self.auto_submit,
            },
        );
        self.page = poc.page;
        self.warnings = poc.warnings;
    }
}

impl HistView {
    /// Another project's history: nothing of the view stays on screen while
    /// the new one is built.
    pub fn start_over(&mut self) {
        self.build.cancel();
        self.fresh_build.cancel();
        self.cache = Default::default();
        self.cache_ids.clear();
        self.cache_at = Cursor::default();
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
            cache: Default::default(),
            cache_at: Cursor::default(),
            cache_ids: std::collections::HashSet::new(),
            build: Default::default(),
            fresh_build: Default::default(),
            cache_truncated: false,
            window_open: false,
            window_filter: String::new(),
            window_table: table::TableState::default(),
            window_rows: Default::default(),
            sel: std::env::var("WEBPROBE_SELECT_ID")
                .ok()
                .and_then(|v| v.trim().parse().ok()),
            multi: table::MultiSelect::default(),
            commands: Default::default(),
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

/// "Burp #" in the history table: it shows by itself when it says something
/// that "#" does not.
pub const BURP_NUMBER_COLUMN: usize = 21;

pub fn has_other_burp_numbers(shared: &net::Shared) -> bool {
    webprobe_core::burp_project::with_origin(shared, |o| o.is_some_and(|o| o.is_renumbered()))
}

impl HistView {
    /// Show or hide "Burp #" for the project that has just been put in force.
    pub fn update_burp_number_column(&mut self, shared: &net::Shared) {
        if let Some(column) = self.table.hidden.get_mut(BURP_NUMBER_COLUMN) {
            *column = has_other_burp_numbers(shared);
        }
    }
}

#[cfg(test)]
mod annotation_tests {
    use super::annotations_seen;

    #[test]
    fn a_note_makes_a_view_of_annotated_items_anew() {
        let shared = crate::net::Shared::in_memory();
        shared.history.push(crate::net::HistEntry {
            id: 1,
            ..Default::default()
        });
        let mut filter = crate::history_filter::HistoryFilter::default();
        let seen = |f: &crate::history_filter::HistoryFilter| {
            annotations_seen(f, &shared.history).map(|(edits, _)| edits)
        };
        assert_eq!(seen(&filter), None, "no other view is made again");
        filter.only_commented = true;
        let before = seen(&filter);
        assert!(before.is_some());
        (shared.history).update(1, |e| e.note = Some("look".into()));
        assert_ne!(seen(&filter), before);
        filter.enabled = false;
        assert_eq!(seen(&filter), None);
    }
}
