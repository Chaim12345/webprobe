//! The Target tab: host list, site map tree and cache, selection and panes.
//! Owned as one value of `App`.

use crate::*;

/// What the site map's contents were built from, besides the rows they
/// follow.
#[derive(Clone, Debug, PartialEq)]
pub struct SiteKey {
    /// The shown-edit counts of the history and of the crawl's items.
    pub edits: (u64, u64),
    pub bambda: u64,
    pub filter: site_map::SiteFilter,
    pub scope: String,
}

/// Issue markers of the site map.
pub type IssueMarks = Arc<Vec<site_map::IssueMark>>;

pub struct TargetView {
    /// Site map filter, and the filtered contents with their tree. The key
    /// is what else they depend on; new traffic is added to them.
    pub site_filter: site_map::SiteFilter,
    pub site_cache: RowCache<SiteKey, site_map::SiteContents>,
    /// The contents being built for a long history.
    pub site_build: crate::background_view::Build<site_map::SiteContents>,
    /// The site map's issue markers (host, path, severity rank), as of a
    /// revision of the issue list.
    pub issue_marks: (u64, IssueMarks),
    /// The selected node's Contents rows, and those being made for a long
    /// history.
    pub site_rows: Arc<site_rows::SiteRows>,
    pub site_rows_build: crate::background_view::Build<site_rows::SiteRows>,
    pub site_req_pane: msgpane::PaneState,
    pub site_resp_pane: msgpane::PaneState,
    /// #956: the read-only Inspector beside the site map's Request and
    /// Response, as in Burp, and whether it is expanded.
    pub site_insp: msgpane::InspectorState,
    pub site_insp_open: bool,
    /// Target: sub-tab, URL/Crawl paths view, selected tree node and entry, panes.
    pub sub: usize,
    /// Target > Issues (#955): the definitions filter and the selected
    /// definition's type index.
    pub defs_filter: String,
    pub defs_sel: Option<u64>,
    pub view: usize,
    pub node: Option<(String, String)>,
    /// Selected site map row as (is_crawl, id).
    pub entry: Option<(bool, u64)>,
    /// #1335: the Contents table's multi-row selection (Ctrl and Shift
    /// click), keyed by `site_rows::site_key`; the row menu's commands act on it.
    pub site_multi: table::MultiSelect,
    pub host_sel: Option<String>,
    pub hosts: Vec<String>,
    pub items: Vec<(String, String, String, u64)>, // host, method, path, hist id
    /// Shared table state for the target site map request list.
    pub table: table::TableState,
    /// Site map tree's share of the Target width.
    pub map_split: f32,
    pub map_cache_len: usize,
}

impl TargetView {
    /// Another project's site map: nothing of this one stays on screen.
    pub fn start_over(&mut self) {
        self.site_build.cancel();
        self.site_rows_build.cancel();
        self.site_rows = Default::default();
        let old = self.site_cache.version;
        self.site_cache = RowCache::holding(site_map::SiteContents::in_place_of(old));
    }
}

impl Default for TargetView {
    fn default() -> Self {
        TargetView {
            site_filter: site_map::SiteFilter::default(),
            site_cache: Default::default(),
            site_build: Default::default(),
            issue_marks: (u64::MAX, std::sync::Arc::default()),
            site_rows: Default::default(),
            site_rows_build: Default::default(),
            site_req_pane: msgpane::PaneState::default(),
            site_resp_pane: msgpane::PaneState::default(),
            site_insp: msgpane::InspectorState::default(),
            // Settings > Appearance: the Inspector may start closed.
            site_insp_open: crate::ui_prefs::with(|p| p.layout.target_inspector_open),
            sub: 0,
            defs_filter: String::new(),
            defs_sel: None,
            view: 0,
            node: None,
            entry: None,
            site_multi: table::MultiSelect::default(),
            host_sel: None,
            hosts: Vec::new(),
            items: Vec::new(),
            table: table::TableState::sorted(),
            map_split: 0.24,
            map_cache_len: usize::MAX,
        }
    }
}
