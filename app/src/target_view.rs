//! The Target tab: host list, site map tree and cache, selection and panes.
//! Owned as one value of `App`.

use crate::*;

/// Issue markers of the site map: (host, path, severity rank).
pub type IssueMarks = std::sync::Arc<Vec<(String, String, usize)>>;

pub struct TargetView {
    /// The site map tree built from `site_cache`, keyed by `site_tree_key`.
    pub(crate) site_tree: Arc<std::collections::BTreeMap<String, ui::MapNode>>,
    /// Site map filter, and the filtered contents with the inputs they were
    /// built from.
    pub site_filter: site_map::SiteFilter,
    pub site_cache: Arc<SiteCache>,
    pub site_cache_key: String,
    /// The site map's issue markers (host, path, severity rank), as of a
    /// revision of the issue list.
    pub issue_marks: (u64, IssueMarks),
    pub site_tree_key: String,
    /// Indices into `site_cache` for the selected site map node.
    pub site_rows: Arc<Vec<usize>>,
    pub site_rows_key: String,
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
    /// click), keyed by `ui::site_key`; the row menu's commands act on it.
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

impl Default for TargetView {
    fn default() -> Self {
        TargetView {
            site_tree: Default::default(),
            site_filter: site_map::SiteFilter::default(),
            site_cache: Arc::new((Vec::new(), Vec::new(), Vec::new())),
            site_cache_key: String::new(),
            issue_marks: (u64::MAX, std::sync::Arc::default()),
            site_tree_key: String::new(),
            site_rows: Default::default(),
            site_rows_key: String::new(),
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
