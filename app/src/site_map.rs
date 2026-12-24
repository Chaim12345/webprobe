//! Target > Site map without its drawing: the filter, the contents and
//! their tree, and the issue markers.

use crate::net::{HistRow, Listed, Shared};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use webprobe_core::history::{Cursor, Row, Shot, index_of};

/// Burp's site map filter (the subset WebProbe offers).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SiteFilter {
    /// Kept when the host or path contains it (case-insensitive).
    pub text: String,
    pub in_scope_only: bool,
    pub hide_unrequested: bool,
    /// Burp's settings-mode rules (status, MIME type, extension, request
    /// type), with Burp's defaults.
    pub rules: webprobe_core::project::SiteFilterRules,
}

impl SiteFilter {
    /// Whether an item at `origin` + `path` is shown. `in_scope` is only
    /// asked when the scope matters.
    pub fn keeps(&self, origin: &str, path: &str, in_scope: impl FnOnce() -> bool) -> bool {
        let t = self.text.trim().to_lowercase();
        if !t.is_empty() && !origin.to_lowercase().contains(&t) && !path.to_lowercase().contains(&t)
        {
            return false;
        }
        !self.in_scope_only || in_scope()
    }

    /// Whether a requested item also passes the settings-mode rules.
    pub fn keeps_entry(&self, e: &impl Listed) -> bool {
        if self.rules.only_commented && e.note().is_none_or(|n| n.trim().is_empty()) {
            return false;
        }
        if self.rules.only_highlighted && e.highlight().is_none() {
            return false;
        }
        self.rules.keeps(
            crate::net::burp_mime_of(e),
            e.status(),
            e.extension(),
            e.params(),
        )
    }
}

/// Burp's `target.filter` in project options (shape and defaults from
/// Burp 2026.11.3's `ProjectDefaults.json`).
impl SiteFilter {
    /// The filter as Burp writes it. Settings WebProbe does not offer are
    /// written with Burp's defaults.
    pub fn to_burp_options(&self) -> serde_json::Value {
        use serde_json::json;
        let r = &self.rules;
        let hide: Vec<String> = r
            .hide_items
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        json!({
            "by_annotation": {
                "show_only_commented_items": r.only_commented,
                "show_only_highlighted_items": r.only_highlighted
            },
            "by_file_extension": {
                "hide_items": hide,
                "hide_specific": r.hide_specific,
                "show_items": ["asp", "aspx", "jsp", "php"],
                "show_only_specific": false
            },
            "by_folders": { "hide_empty_folders": r.hide_empty_folders },
            "by_mime_type": {
                "show_css": r.show_css,
                "show_flash": r.show_flash,
                "show_html": r.show_html,
                "show_images": r.show_images,
                "show_other_binary": r.show_other_binary,
                "show_other_text": r.show_other_text,
                "show_script": r.show_script,
                "show_xml": r.show_xml
            },
            "by_request_type": {
                "hide_not_found_items": r.hide_not_found,
                "show_only_in_scope_items": self.in_scope_only,
                "show_only_parameterized_requests": r.only_parameterized,
                "show_only_requested_items": self.hide_unrequested
            },
            "by_search": {
                "case_sensitive": false,
                "negative_search": false,
                "regex": false,
                "term": self.text
            },
            "by_status_code": {
                "show_2xx": r.show_status[0],
                "show_3xx": r.show_status[1],
                "show_4xx": r.show_status[2],
                "show_5xx": r.show_status[3]
            },
            "filter_mode": "SETTINGS"
        })
    }

    /// Takes the settings a Burp options file holds. Absent keys keep their
    /// value; settings WebProbe does not offer, when switched on, are
    /// reported in `notes` and ignored.
    pub fn apply_burp_options(&mut self, v: &serde_json::Value, notes: &mut Vec<String>) {
        let flag = |path: &str| v.pointer(path).and_then(serde_json::Value::as_bool);
        let set = |slot: &mut bool, path: &str| {
            if let Some(b) = flag(path) {
                *slot = b;
            }
        };
        let r = &mut self.rules;
        set(
            &mut r.only_commented,
            "/by_annotation/show_only_commented_items",
        );
        set(
            &mut r.only_highlighted,
            "/by_annotation/show_only_highlighted_items",
        );
        set(&mut r.hide_specific, "/by_file_extension/hide_specific");
        if let Some(items) = v
            .pointer("/by_file_extension/hide_items")
            .and_then(serde_json::Value::as_array)
        {
            r.hide_items = items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
                .join(",");
        }
        set(&mut r.hide_empty_folders, "/by_folders/hide_empty_folders");
        set(&mut r.show_css, "/by_mime_type/show_css");
        set(&mut r.show_flash, "/by_mime_type/show_flash");
        set(&mut r.show_html, "/by_mime_type/show_html");
        set(&mut r.show_images, "/by_mime_type/show_images");
        set(&mut r.show_other_binary, "/by_mime_type/show_other_binary");
        set(&mut r.show_other_text, "/by_mime_type/show_other_text");
        set(&mut r.show_script, "/by_mime_type/show_script");
        set(&mut r.show_xml, "/by_mime_type/show_xml");
        set(
            &mut r.hide_not_found,
            "/by_request_type/hide_not_found_items",
        );
        set(
            &mut r.only_parameterized,
            "/by_request_type/show_only_parameterized_requests",
        );
        for (i, code) in ["2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
            set(
                &mut r.show_status[i],
                &format!("/by_status_code/show_{code}"),
            );
        }
        set(
            &mut self.in_scope_only,
            "/by_request_type/show_only_in_scope_items",
        );
        set(
            &mut self.hide_unrequested,
            "/by_request_type/show_only_requested_items",
        );
        if let Some(t) = v
            .pointer("/by_search/term")
            .and_then(serde_json::Value::as_str)
        {
            self.text = t.to_string();
        }
        // WebProbe's search box is a case-insensitive substring match on
        // the host and path.
        let unsupported = [
            "/by_file_extension/show_only_specific",
            "/by_search/case_sensitive",
            "/by_search/negative_search",
            "/by_search/regex",
        ];
        for path in unsupported {
            if flag(path) == Some(true) {
                notes.push(format!(
                    "target.filter{} is not supported; ignored",
                    path.replace('/', ".")
                ));
            }
        }
        if v.pointer("/filter_mode")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m != "SETTINGS")
        {
            notes.push(
                "target.filter.filter_mode other than SETTINGS is not imported; the settings filter is used"
                    .to_string(),
            );
        }
    }
}

/// Whether a request path belongs under the site map node `node` (its
/// path from the root): a folder holds everything below it; a file holds
/// itself with any query, but not a longer name (`/app` is not `/apple`).
pub fn node_holds(path: &str, node: &str) -> bool {
    if node.is_empty() || node.ends_with('/') {
        return path.starts_with(node);
    }
    path.strip_prefix(node)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['?', '#']))
}

/// An issue as the site map marks it: (host, path, severity rank; 0 = High).
pub type IssueMark = (String, String, usize);

/// One node of the site map tree.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MapNode {
    pub children: BTreeMap<String, MapNode>,
    /// It or something below it was requested.
    pub requested: bool,
    /// The most severe issue at or under it.
    pub worst: Option<usize>,
    /// Whether a host node is in scope (as of the last marking).
    pub in_scope: bool,
}

impl MapNode {
    fn insert(&mut self, path: &str, requested: bool) {
        self.requested |= requested;
        let mut node = self;
        for seg in path_segments(path) {
            node = node.children.entry(seg).or_default();
            node.requested |= requested;
        }
    }

    fn clear_marks(&mut self) {
        self.worst = None;
        self.children.values_mut().for_each(MapNode::clear_marks);
    }

    /// Mark the nodes an issue at `path` is at or under, this host node
    /// first.
    fn mark(&mut self, path: &str, rank: usize) {
        let mut node = self;
        let mut full = String::from("/");
        let mut segs = path_segments(path).into_iter();
        while node_holds(path, &full) {
            node.worst = Some(node.worst.map_or(rank, |w| w.min(rank)));
            let Some(seg) = segs.next() else { break };
            let Some(child) = node.children.get_mut(&seg) else {
                break;
            };
            full.push_str(&seg);
            node = child;
        }
    }
}

/// The most levels the tree has under a host. The tree is walked and drawn
/// one call per level, so its depth is not the server's to choose.
const MAX_LEVELS: usize = 32;

/// The site map tree nodes for a path: its folders (with their trailing
/// slash) and the file. The query is left out, so every query variant of
/// a path sits under one node and shows as a Contents row (#951, as Burp).
/// What is deeper than [`MAX_LEVELS`] is one node, named by the rest of the
/// path.
pub fn path_segments(path: &str) -> Vec<String> {
    let p = path.split(['?', '#']).next().unwrap_or(path);
    let mut segments: Vec<String> = Vec::new();
    // Folders keep their trailing slash, as Burp's tree shows them.
    for segment in p.split_inclusive('/').filter(|s| *s != "/") {
        let full = segments.len() == MAX_LEVELS;
        match segments.last_mut() {
            Some(rest) if full => rest.push_str(segment),
            _ => segments.push(segment.to_string()),
        }
    }
    segments
}

/// An item of the site map: whether it is the crawler's, and its id. Proxy
/// history and crawler items number independently.
pub type ItemKey = (bool, u64);

/// The items of the site map as they are at one moment: for the length of a
/// frame, or of a worker's build, since the contents keep only ids (DL-6).
pub struct Items {
    history: Shot,
    crawl: Shot,
}

impl Items {
    pub fn of(shared: &Shared) -> Self {
        Items {
            history: shared.history.shot(),
            crawl: shared.crawl.items.shot(),
        }
    }

    /// What tables show of an item; `None` when it was deleted.
    pub fn row(&self, (crawled, id): ItemKey) -> Option<Row> {
        let shot = if crawled { &self.crawl } else { &self.history };
        shot.row(id)
    }

    /// The whole item.
    pub fn entry(&self, key: ItemKey) -> Option<HistRow> {
        self.row(key).map(|row| row.entry())
    }
}

/// What Target > Site map shows: the items and links that pass the filter,
/// and their tree. Follows the history and the crawl: new rows are filtered
/// and added on their own, so traffic does not make it go through the whole
/// history again.
#[derive(Clone, Default)]
pub struct SiteContents {
    /// The ids of the items, oldest first.
    history: Vec<u64>,
    crawl: Vec<u64>,
    /// Unrequested items (origin, path): the passive crawl's links, then
    /// the folders in `emptied`.
    pub links: Vec<(String, String)>,
    /// Folders of items the rules hide, with "Hide empty folders" off.
    emptied: BTreeSet<(String, String)>,
    pub tree: BTreeMap<String, MapNode>,
    /// Changes with the contents, for caches made from them.
    pub version: u64,
    /// The version these contents started at. While it stays the same, items
    /// are only added.
    pub made: u64,
    history_at: Cursor,
    crawl_at: Cursor,
    /// The crawl's links and the folders `links` was made from, counted.
    links_from: Option<(usize, usize)>,
    marked: String,
}

impl SiteContents {
    /// Take in what was recorded since the last call. `keeps_row` is the
    /// Bambda filter's verdict on a row id (`SITE_MAP_CRAWL_ID` marks the
    /// crawler's). When the filter, the scope or a row already taken in
    /// changed, follow with new contents ([`Self::in_place_of`]).
    pub fn follow(
        &mut self,
        shared: &Shared,
        filter: &SiteFilter,
        keeps_row: &dyn Fn(u64) -> bool,
    ) {
        let links_len = shared.crawl.links.lock().len();
        // Links are only ever added, but for a deleted branch.
        let deleted = self.links_from.is_some_and(|(n, _)| links_len < n);
        if deleted {
            self.start_over();
        }
        let (mut new, mut crawled) = self.read(shared);
        if new.is_none() || crawled.is_none() {
            self.start_over();
            (new, crawled) = self.read(shared);
        }
        let before = (self.history.len(), self.crawl.len());
        for e in new.unwrap_or_default() {
            if self.take_in(shared, filter, keeps_row, &e, false) {
                self.history.push(e.id);
            }
        }
        for e in crawled.unwrap_or_default() {
            if self.take_in(shared, filter, keeps_row, &e, true) {
                self.crawl.push(e.id);
            }
        }
        let from = (links_len, self.emptied.len());
        if self.links_from != Some(from) {
            self.links_from = Some(from);
            self.collect_links(shared, filter);
            self.version += 1;
        } else if before != (self.history.len(), self.crawl.len()) {
            self.version += 1;
        }
    }

    /// How many recorded items [`Self::follow`] has yet to take in; `None`
    /// when it has to start over.
    pub fn unread(&self, shared: &Shared) -> Option<usize> {
        let links = shared.crawl.links.lock().len();
        if self.links_from.is_some_and(|(n, _)| links < n) {
            return None;
        }
        let history = shared.history.unread(&self.history_at)?;
        Some(history + shared.crawl.items.unread(&self.crawl_at)?)
    }

    /// Empty contents to follow the history anew, in place of `old`.
    pub fn in_place_of(old: u64) -> Self {
        SiteContents {
            version: old + 1,
            made: old + 1,
            ..Default::default()
        }
    }

    fn start_over(&mut self) {
        *self = Self::in_place_of(self.version);
    }

    fn read(&mut self, shared: &Shared) -> (Option<Vec<Row>>, Option<Vec<Row>>) {
        // Proxied rows: a scan's requests listed in history (#1666) are not
        // site map contents. The crawler's are, from their own store (Burp
        // keeps them out of Proxy history but in the site map).
        let history = &shared.history;
        let items = &shared.crawl.items;
        (
            history.read_new(&mut self.history_at, |e| {
                e.source.is_proxy().then(|| e.clone())
            }),
            items.read_new(&mut self.crawl_at, |e| Some(e.clone())),
        )
    }

    /// Whether `e` is shown; its node is then in the tree.
    fn take_in(
        &mut self,
        shared: &Shared,
        filter: &SiteFilter,
        keeps_row: &dyn Fn(u64) -> bool,
        e: &Row,
        crawled: bool,
    ) -> bool {
        let origin = crate::net::history_host(e);
        let url = || format!("{origin}{}", e.path());
        if !filter.keeps(&origin, e.path(), || crate::net::in_scope(shared, &url())) {
            return false;
        }
        let row = if crawled {
            e.id | webprobe_core::bambda_rows::SITE_MAP_CRAWL_ID
        } else {
            e.id
        };
        if filter.keeps_entry(e) && keeps_row(row) {
            self.tree.entry(origin).or_default().insert(e.path(), true);
            return true;
        }
        if !filter.rules.hide_empty_folders
            && let Some(folder) = folder_of(e.path())
        {
            self.emptied.insert((origin, folder));
        }
        false
    }

    fn collect_links(&mut self, shared: &Shared, filter: &SiteFilter) {
        self.links.clear();
        if !filter.hide_unrequested {
            // Copied first: the scope is not asked under the links' lock.
            let all: Vec<_> = shared.crawl.links.lock().iter().cloned().collect();
            self.links.extend(all.into_iter().filter(|(o, p)| {
                filter.keeps(o, p, || crate::net::in_scope(shared, &format!("{o}{p}")))
            }));
        }
        let listed: std::collections::HashSet<_> = self.links.iter().cloned().collect();
        self.links.extend(
            self.emptied
                .iter()
                .filter(|f| !listed.contains(*f))
                .cloned(),
        );
        for (origin, path) in &self.links {
            self.tree
                .entry(origin.clone())
                .or_default()
                .insert(path, false);
        }
    }

    /// What the tree's markers were last made from ([`Self::mark`]).
    pub fn marked(&self) -> &str {
        &self.marked
    }

    /// Put the issue markers and the hosts' scope on the tree. Does nothing
    /// while the tree and `key`, which stands for both inputs, are the same.
    pub fn mark(&mut self, issues: &[IssueMark], key: &str, in_scope: &dyn Fn(&str) -> bool) {
        let key = format!("{}|{key}", self.version);
        if self.marked == key {
            return;
        }
        self.marked = key;
        let mut by_host: HashMap<&str, Vec<&IssueMark>> = HashMap::new();
        for i in issues {
            by_host.entry(&i.0).or_default().push(i);
        }
        for (origin, node) in &mut self.tree {
            node.clear_marks();
            node.in_scope = in_scope(origin);
            for (_, path, rank) in by_host.get(origin_host(origin)).into_iter().flatten() {
                node.mark(path, *rank);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.history.len() + self.crawl.len()
    }

    /// The items: the history's, then the crawler's, each oldest first.
    pub fn items(&self) -> impl Iterator<Item = ItemKey> {
        let history = self.history.iter().map(|id| (false, *id));
        history.chain(self.crawl.iter().map(|id| (true, *id)))
    }

    /// How many items there are, of the history and of the crawler.
    pub fn counts(&self) -> (usize, usize) {
        (self.history.len(), self.crawl.len())
    }

    /// The items after the first `from` ([`Self::counts`]) in the order of
    /// [`Self::items`], each with its place among its kind.
    pub fn after(&self, from: (usize, usize)) -> impl Iterator<Item = (usize, ItemKey)> {
        let of = |rows: &[u64], from: usize| from.min(rows.len());
        let (h, c) = (of(&self.history, from.0), of(&self.crawl, from.1));
        let history = self.history[h..].iter().enumerate();
        let crawl = self.crawl[c..].iter().enumerate();
        history
            .map(move |(i, id)| (h + i, (false, *id)))
            .chain(crawl.map(move |(i, id)| (c + i, (true, *id))))
    }

    /// [`Self::find`] for a frame: not while a project just opened has yet to
    /// read the item.
    pub fn find_shown(&self, shared: &Shared, key: ItemKey) -> Option<HistRow> {
        let row = Items::of(shared).row(key)?;
        row.is_in().then(|| self.find(shared, key)).flatten()
    }

    /// The item a selection points at, while it is among these.
    pub fn find(&self, shared: &Shared, key: ItemKey) -> Option<HistRow> {
        let (crawled, id) = key;
        let (ids, store) = if crawled {
            (&self.crawl, &shared.crawl.items)
        } else {
            (&self.history, &shared.history)
        };
        index_of(ids, id).and_then(|_| store.entry(id))
    }
}

/// Host of an origin such as `http://app.test:8080` as issues record it
/// (no scheme, no port).
pub fn origin_host(origin: &str) -> &str {
    let rest = origin.split_once("://").map(|(_, r)| r).unwrap_or(origin);
    match rest.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => rest,
    }
}

/// The folder a request path is in, with its trailing slash, or `None`
/// for an item at the root: `/a/b/c.php?x=1` is in `/a/b/`.
pub fn folder_of(path: &str) -> Option<String> {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let end = path.rfind('/')?;
    (end > 0).then(|| path[..=end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::HistEntry;

    /// Burp 2026.11.3's default `target.filter`, read into a fresh filter
    /// and written again, gives the same object.
    #[test]
    fn burp_default_target_filter_round_trips() {
        let burp = serde_json::json!({
            "by_annotation": {"show_only_commented_items": false, "show_only_highlighted_items": false},
            "by_file_extension": {
                "hide_items": ["js","gif","jpg","png","ico","css","woff","woff2","ttf","svg"],
                "hide_specific": false,
                "show_items": ["asp","aspx","jsp","php"],
                "show_only_specific": false
            },
            "by_folders": {"hide_empty_folders": true},
            "by_mime_type": {
                "show_css": false, "show_flash": true, "show_html": true, "show_images": false,
                "show_other_binary": false, "show_other_text": true, "show_script": true, "show_xml": true
            },
            "by_request_type": {
                "hide_not_found_items": true, "show_only_in_scope_items": false,
                "show_only_parameterized_requests": false, "show_only_requested_items": false
            },
            "by_search": {"case_sensitive": false, "negative_search": false, "regex": false, "term": ""},
            "by_status_code": {"show_2xx": true, "show_3xx": true, "show_4xx": false, "show_5xx": true},
            "filter_mode": "SETTINGS"
        });
        let mut f = SiteFilter {
            rules: webprobe_core::project::SiteFilterRules::show_all(),
            ..Default::default()
        };
        let mut notes = Vec::new();
        f.apply_burp_options(&burp, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(f.rules, webprobe_core::project::SiteFilterRules::default());
        assert_eq!(f.to_burp_options(), burp);
    }

    #[test]
    fn a_changed_target_filter_is_applied_and_unsupported_switches_are_named() {
        let burp = serde_json::json!({
            "by_annotation": {"show_only_commented_items": true},
            "by_file_extension": {"hide_items": ["map"], "hide_specific": true, "show_only_specific": true},
            "by_folders": {"hide_empty_folders": false},
            "by_request_type": {"show_only_in_scope_items": true, "show_only_requested_items": true},
            "by_search": {"term": "shop", "regex": true},
            "by_status_code": {"show_4xx": true},
            "filter_mode": "BAMBDA"
        });
        let mut f = SiteFilter::default();
        let mut notes = Vec::new();
        f.apply_burp_options(&burp, &mut notes);
        assert!(f.rules.only_commented && f.rules.hide_specific && f.rules.show_status[2]);
        assert!(!f.rules.hide_empty_folders);
        assert_eq!(f.rules.hide_items, "map");
        assert!(f.in_scope_only && f.hide_unrequested);
        assert_eq!(f.text, "shop");
        // An absent key keeps its value.
        assert!(!f.rules.show_css);
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(notes[0].contains("by_file_extension.show_only_specific"));
        assert!(notes[1].contains("by_search.regex"));
        assert!(notes[2].contains("filter_mode"));
    }

    #[test]
    fn the_folder_of_a_path() {
        assert_eq!(folder_of("/a/b/c.php?x=/y/"), Some("/a/b/".into()));
        assert_eq!(folder_of("/a/"), Some("/a/".into()));
        assert_eq!(folder_of("/index.html"), None);
        assert_eq!(folder_of("/"), None);
        assert_eq!(folder_of(""), None);
    }

    #[test]
    fn empty_folders_are_hidden_by_default_and_older_projects_load() {
        assert!(webprobe_core::project::SiteFilterRules::default().hide_empty_folders);
        let old: webprobe_core::project::SiteFilterRules =
            serde_json::from_str(r#"{"only_commented":true}"#).unwrap();
        assert!(old.hide_empty_folders && old.only_commented);
    }

    #[test]
    fn filter_matches_text_and_scope() {
        let mut f = SiteFilter::default();
        assert!(f.keeps("http://a.test", "/x", || false));
        f.text = "ADMIN".into();
        assert!(f.keeps("http://a.test", "/admin/users", || false));
        assert!(f.keeps("http://admin.test", "/", || false));
        assert!(!f.keeps("http://a.test", "/public", || true));
        f.text.clear();
        f.in_scope_only = true;
        assert!(f.keeps("http://a.test", "/", || true));
        assert!(!f.keeps("http://a.test", "/", || false));
        // The scope is not consulted when the text already rules an item out.
        f.text = "zzz".into();
        assert!(!f.keeps("http://a.test", "/", || panic!("scope must not be asked")));
    }

    /// Burp's defaults (`target.filter` in ProjectDefaults.json): 4xx,
    /// not-found, CSS, images and other binary items are hidden.
    #[test]
    fn the_default_rules_hide_what_burps_defaults_hide() {
        let r = webprobe_core::project::SiteFilterRules::default();
        assert!(r.keeps("HTML", "200", "", false));
        assert!(
            r.keeps("script", "302", "js", false),
            "extensions are not hidden by default"
        );
        assert!(r.keeps("JSON", "500", "", true));
        assert!(
            r.keeps("", "", "", false),
            "an item without a response stays"
        );
        assert!(!r.keeps("HTML", "404", "", false));
        assert!(!r.keeps("HTML", "403", "", false));
        assert!(!r.keeps("CSS", "200", "css", false));
        assert!(!r.keeps("PNG", "200", "png", false));
        assert!(!r.keeps("app", "200", "", false));
        let all = webprobe_core::project::SiteFilterRules::show_all();
        for (m, st) in [
            ("HTML", "404"),
            ("CSS", "200"),
            ("PNG", "200"),
            ("app", "403"),
        ] {
            assert!(all.keeps(m, st, "", false), "{m} {st}");
        }
        let mut r = all;
        r.hide_specific = true;
        assert!(!r.keeps("script", "200", ".JS", false));
        r.only_parameterized = true;
        assert!(!r.keeps("HTML", "200", "", false) && r.keeps("HTML", "200", "", true));
        r = webprobe_core::project::SiteFilterRules::show_all();
        r.hide_not_found = true;
        assert!(!r.keeps("HTML", "404", "", false) && r.keeps("HTML", "403", "", false));
    }

    /// A project saved before the rules existed loads with Burp's defaults.
    #[test]
    fn an_older_project_site_filter_gets_the_default_rules() {
        let f: webprobe_core::project::ProjectSiteFilter =
            serde_json::from_str(r#"{"text":"x","in_scope_only":true}"#).unwrap();
        assert_eq!(f.rules, Default::default());
        assert!(f.in_scope_only && f.text == "x");
    }

    /// The most severe issue (lowest severity index: 0 = High) located at or
    /// under the node `prefix` on `host`, or `None`. A file node takes only
    /// its own issues (any query), not a longer sibling's (#951 review).
    /// The rule `MapNode::mark` applies to the whole tree at once.
    fn worst_issue(issues: &[IssueMark], host: &str, prefix: &str) -> Option<usize> {
        let prefix = if prefix.is_empty() { "/" } else { prefix };
        issues
            .iter()
            .filter(|(h, p, _)| h == host && node_holds(p, prefix))
            .map(|(_, _, rank)| *rank)
            .min()
    }

    #[test]
    fn worst_issue_takes_the_most_severe_under_a_node() {
        let issues = vec![
            ("a.test".to_string(), "/shop/cart".to_string(), 2),
            ("a.test".to_string(), "/shop/pay".to_string(), 0),
            ("a.test".to_string(), "/blog".to_string(), 3),
            ("b.test".to_string(), "/shop".to_string(), 1),
        ];
        assert_eq!(worst_issue(&issues, "a.test", "/"), Some(0));
        assert_eq!(worst_issue(&issues, "a.test", "/shop/cart"), Some(2));
        assert_eq!(worst_issue(&issues, "a.test", "/blog"), Some(3));
        assert_eq!(worst_issue(&issues, "a.test", "/none"), None);
        assert_eq!(worst_issue(&issues, "b.test", ""), Some(1));
        // A file node is not marked by a longer sibling or a child path.
        let more = vec![
            ("a.test".to_string(), "/apple".to_string(), 0),
            ("a.test".to_string(), "/app/child".to_string(), 1),
            ("a.test".to_string(), "/app?x=1".to_string(), 2),
        ];
        assert_eq!(worst_issue(&more, "a.test", "/app"), Some(2));
        assert_eq!(worst_issue(&more, "a.test", "/app/"), Some(1));
    }

    fn entry(id: u64, path: &str, status: &str) -> HistEntry {
        HistEntry {
            id,
            host: ["a.test", "b.test"][id as usize % 2].into(),
            port: 80,
            path: path.into(),
            status: status.into(),
            ..Default::default()
        }
    }

    const PATHS: [&str; 9] = [
        "/",
        "/app",
        "/app?x=/y/",
        "/apple",
        "/app/child",
        "/app//twice",
        "/app/deep/er/x.php?q#f",
        "/blog/",
        "",
    ];

    /// The contents as a fresh reader builds them.
    fn anew(shared: &Shared, filter: &SiteFilter, keeps: &dyn Fn(u64) -> bool) -> SiteContents {
        let mut c = SiteContents::default();
        c.follow(shared, filter, keeps);
        c
    }

    fn assert_same(a: &SiteContents, b: &SiteContents, what: &str) {
        let rows = |c: &SiteContents| -> Vec<ItemKey> { c.items().collect() };
        assert_eq!(rows(a), rows(b), "{what}: rows");
        assert_eq!(a.links, b.links, "{what}: links");
        assert_eq!(a.tree, b.tree, "{what}: tree");
        assert_eq!(a.len(), rows(a).len());
    }

    #[test]
    fn contents_that_follow_the_history_equal_a_fresh_build() {
        let mut filter = SiteFilter::default();
        filter.rules.hide_empty_folders = false;
        // The Bambda filter drops one history row and one crawler row.
        let crawl_bit = webprobe_core::bambda_rows::SITE_MAP_CRAWL_ID;
        let keeps = move |row: u64| row != 7 && row != (3 | crawl_bit);
        let shared = Shared::in_memory();
        let mut c = SiteContents::default();
        let mut id = 0;
        for round in 0..6 {
            for (k, path) in PATHS.iter().enumerate() {
                id += 1;
                // 404s are hidden by the default rules; their folder stays.
                let status = if k % 4 == 3 { "404" } else { "200" };
                shared.history.push(entry(id, path, status));
                if k % 3 == 0 {
                    shared.crawl.items.push(entry(id, path, status));
                }
            }
            let link = format!("/link{round}/x");
            shared
                .crawl
                .links
                .lock()
                .insert(("http://a.test".into(), link));
            let before = c.version;
            c.follow(&shared, &filter, &keeps);
            assert!(c.version > before);
            assert_same(&c, &anew(&shared, &filter, &keeps), "new rows");
        }
        // Nothing new: nothing changes.
        let version = c.version;
        c.follow(&shared, &filter, &keeps);
        assert_eq!(c.version, version);
        // A tool's row is not site map contents.
        shared.history.push(HistEntry {
            source: crate::net::HistSource::Scanner,
            ..entry(id + 1, "/scanned", "200")
        });
        c.follow(&shared, &filter, &keeps);
        assert_eq!(c.version, version);
        // Rows deleted without a word, as many added: noticed all the same.
        shared.history.retain(|e| e.id != 2);
        shared.history.push(entry(id + 2, "/late", "200"));
        c.follow(&shared, &filter, &keeps);
        assert_same(&c, &anew(&shared, &filter, &keeps), "a removed row");
        // Links of a deleted branch leave the tree.
        shared
            .crawl
            .links
            .lock()
            .retain(|(_, p)| !p.starts_with("/link1/"));
        c.follow(&shared, &filter, &keeps);
        assert_same(&c, &anew(&shared, &filter, &keeps), "removed links");
        assert!(!c.tree["http://a.test"].children.contains_key("link1/"));
        for key in c.items() {
            assert_eq!(c.find(&shared, key).unwrap().id, key.1);
        }
        assert!(c.find(&shared, (false, 2)).is_none(), "a removed row");
        assert!(c.find(&shared, (true, 2)).is_none(), "not the crawler's");
        // An edited row or a changed filter: the caller asks for a rebuild.
        filter.rules.only_commented = true;
        shared.history.update(3, |e| e.note = Some("n".into()));
        c = SiteContents::in_place_of(c.version);
        c.follow(&shared, &filter, &keeps);
        assert_same(&c, &anew(&shared, &filter, &keeps), "another filter");
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn a_very_deep_path_ends_in_one_node() {
        let path = format!("/{}end", "a/".repeat(50_000));
        let segments = path_segments(&path);
        assert_eq!(segments.len(), MAX_LEVELS);
        assert_eq!(format!("/{}", segments.concat()), path);
        assert_eq!(path_segments("//a//b/"), ["a/", "b/"]);

        let shared = Shared::in_memory();
        shared.history.push(entry(2, &path, "200"));
        let mut c = anew(&shared, &SiteFilter::default(), &|_| true);
        c.mark(&[("a.test".into(), path, 0)], "1", &|_| true);
        let (mut levels, mut node) = (0, c.tree.values().next().unwrap());
        while let Some(next) = node.children.values().next() {
            assert_eq!(next.worst, Some(0));
            (levels, node) = (levels + 1, next);
        }
        assert_eq!(levels, MAX_LEVELS);
    }

    #[test]
    fn marking_the_tree_equals_asking_each_node() {
        let shared = Shared::in_memory();
        let mut id = 0;
        for path in PATHS {
            for _ in 0..2 {
                id += 1;
                shared.history.push(entry(id, path, "200"));
            }
        }
        // Another port of a host carries the host's issues too.
        shared.history.push(HistEntry {
            port: 8080,
            ..entry(id + 2, "/app/child", "200")
        });
        let mut c = anew(&shared, &SiteFilter::default(), &|_| true);
        fn check(node: &MapNode, issues: &[IssueMark], host: &str, full: &str) -> usize {
            assert_eq!(node.worst, worst_issue(issues, host, full), "{host} {full}");
            let below = |(name, n)| check(n, issues, host, &format!("{full}{name}"));
            1 + node.children.iter().map(below).sum::<usize>()
        }
        let mut issues: Vec<IssueMark> = Vec::new();
        for (k, path) in PATHS.iter().chain(&["/none/x", "/app/deep/"]).enumerate() {
            issues.push((["a.test", "b.test"][k % 2].into(), path.to_string(), k % 4));
            c.mark(&issues, &format!("{k}"), &|o| o.contains("b.test"));
            let mut nodes = 0;
            for (origin, node) in &c.tree {
                nodes += check(node, &issues, origin_host(origin), "/");
                assert_eq!(node.in_scope, origin.contains("b.test"));
            }
            assert!(nodes > 15 && c.tree.len() == 3, "{nodes}");
        }
        // The same key: nothing is redone. An issue gone: its marks go.
        c.mark(&[], "10", &|_| false);
        assert!(c.tree.values().all(|n| n.worst.is_some()));
        c.mark(&[], "11", &|_| false);
        assert!(c.tree.values().all(|n| n.worst.is_none() && !n.in_scope));
    }
}
