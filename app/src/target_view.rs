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
    /// The definitions the filter leaves, by the filter.
    pub defs_rows: crate::row_cache::RowCache<String, Vec<crate::issue_view::DefinitionRow>>,
    pub defs_sel: Option<u64>,
    pub view: usize,
    pub node: Option<(String, String)>,
    /// Selected site map row as (is_crawl, id).
    pub entry: Option<(bool, u64)>,
    /// What was found under the node but never requested.
    pub links: crate::site_links::LinkList,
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
    /// View > Tab view (kept in the project layout): the Contents table and
    /// the messages are in tabs, and which of the two is shown.
    pub site_tabs: bool,
    pub site_tab: usize,
    /// "Show new site map window", while it is open.
    pub window: Option<Box<SiteWindow>>,
    /// Contents menu > "Add notes", while its window is open.
    pub note_edit: Option<NoteEdit>,
    /// While a node's menu is open: the item "Record an issue" is for.
    pub menu_latest: RowCache<NodeMenuKey, Option<net::HistRow>>,
    pub map_cache_len: usize,
    /// The "Page" tab of a row that is a crawled page (#2099).
    pub page: crate::crawled_page_ui::PageView,
    /// Target > Authorization.
    pub authz: crate::authz_view::AuthzView,
}

impl TargetView {
    /// Another project's site map: nothing of this one stays on screen.
    pub fn start_over(&mut self) {
        self.site_build.cancel();
        self.site_rows_build.cancel();
        self.site_rows = Default::default();
        let old = self.site_cache.version;
        self.site_cache = RowCache::holding(site_map::SiteContents::in_place_of(old));
        // Its selection is the other project's.
        if self.window.is_some() {
            self.window = Some(Default::default());
        }
        self.note_edit = None;
        self.links = Default::default();
        self.authz = Default::default();
    }

    /// Test `items` in the Authorization sub-tab, and show it.
    pub fn test_access(
        &mut self,
        shared: &std::sync::Arc<net::Shared>,
        items: Vec<net::HistEntry>,
    ) {
        self.sub = crate::authz_view::SUB_TAB;
        crate::authz_view::run_items(shared, items);
    }

    /// Open the second site map window; an open one stays as it is.
    pub fn open_window(&mut self) {
        self.window.get_or_insert_with(Default::default);
    }
}

/// What [`TargetView::menu_latest`] was looked up for.
#[derive(Clone, Debug, PartialEq)]
pub struct NodeMenuKey {
    pub origin: String,
    pub branch: String,
    /// The history's and the crawl items' (row count, newest id) and edits.
    pub stamps: [(usize, u64); 2],
    pub edits: [u64; 2],
}

/// The second site map window: its own node, filter and selection over the
/// main site map's cached contents ([`TargetView::site_cache`]).
pub struct SiteWindow {
    pub node: Option<(String, String)>,
    /// Text a Contents row's URL must hold.
    pub filter: String,
    pub table: table::TableState,
    pub entry: Option<(bool, u64)>,
    pub links: crate::site_links::LinkList,
    pub multi: table::MultiSelect,
    /// The selected node's rows, and those being made for a long history.
    pub rows: Arc<site_rows::SiteRows>,
    pub rows_build: crate::background_view::Build<site_rows::SiteRows>,
    /// The rows that pass `filter`, and what they were made from.
    pub filtered: Option<FilteredRows>,
    /// The tree of what passes `filter`, and what it was made from.
    pub filtered_tree: Option<FilteredTree>,
    pub req_pane: msgpane::PaneState,
    pub resp_pane: msgpane::PaneState,
    /// The shown tab of View > Tab view.
    pub tab: usize,
}

pub struct FilteredTree {
    /// The contents' [`site_map::SiteContents::version`].
    pub version: u64,
    /// Their [`site_map::SiteContents::marked`]: issue dots and scope change
    /// without a new version.
    pub marked: String,
    pub filter: String,
    pub nodes: Arc<std::collections::BTreeMap<String, site_map::MapNode>>,
}

pub struct FilteredRows {
    /// The contents' [`site_map::SiteContents::version`]: an item that stands
    /// for an older one leaves as many rows as there were.
    pub version: u64,
    /// Which rows (their address and number) and which filter text.
    pub from: (usize, usize, String),
    pub rows: Vec<site_rows::SiteRow>,
    pub keys: Vec<u64>,
}

impl Default for SiteWindow {
    fn default() -> Self {
        SiteWindow {
            node: None,
            filter: String::new(),
            table: table::TableState::sorted(),
            entry: None,
            links: Default::default(),
            multi: table::MultiSelect::default(),
            rows: Default::default(),
            rows_build: Default::default(),
            filtered: None,
            filtered_tree: None,
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
            tab: 0,
        }
    }
}

/// The note being written for Contents rows: their keys
/// (`site_rows::site_key`) and the text.
pub struct NoteEdit {
    pub keys: Vec<u64>,
    pub text: String,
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
            site_insp_open: crate::ui_prefs::with(|p| {
                p.layout.target_inspector_open && !p.side_panel.always_collapsed
            }),
            sub: 0,
            defs_filter: String::new(),
            defs_rows: Default::default(),
            defs_sel: None,
            view: 0,
            node: None,
            entry: None,
            links: Default::default(),
            site_multi: table::MultiSelect::default(),
            host_sel: None,
            hosts: Vec::new(),
            items: Vec::new(),
            table: table::TableState::sorted(),
            map_split: 0.24,
            site_tabs: false,
            site_tab: 0,
            window: None,
            note_edit: None,
            menu_latest: Default::default(),
            map_cache_len: usize::MAX,
            page: Default::default(),
            authz: Default::default(),
        }
    }
}
