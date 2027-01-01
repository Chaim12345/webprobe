//! Target > Site map without its drawing: the filter, the contents and
//! their tree, and the issue markers.

use crate::background_view::Stop;
use crate::net::{HistRow, Listed, Shared};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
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
        self.rules.by_method.shows(e.method())
            && self.rules.keeps(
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
        let list = |items: &str| -> Vec<String> {
            let items = items.split(',').map(|s| s.trim().to_string());
            items.filter(|s| !s.is_empty()).collect()
        };
        // Burp has one search, which finds an address in the requests too.
        let term = if r.search.is_on() {
            &r.search.term
        } else {
            &self.text
        };
        json!({
            "by_annotation": {
                "show_only_commented_items": r.only_commented,
                "show_only_highlighted_items": r.only_highlighted
            },
            "by_file_extension": {
                "hide_items": list(&r.hide_items),
                "hide_specific": r.hide_specific,
                "show_items": list(&r.show_items),
                "show_only_specific": r.show_specific
            },
            "by_folders": { "hide_empty_folders": r.hide_empty_folders },
            "by_method": r.by_method.to_burp_options(),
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
                "case_sensitive": r.search.case_sensitive,
                "negative_search": r.search.negative,
                "regex": r.search.regex,
                "term": term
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
        set(
            &mut r.show_specific,
            "/by_file_extension/show_only_specific",
        );
        for (slot, name) in [
            (&mut r.hide_items, "hide_items"),
            (&mut r.show_items, "show_items"),
        ] {
            let items = v.pointer(&format!("/by_file_extension/{name}"));
            if let Some(items) = items.and_then(serde_json::Value::as_array) {
                let items: Vec<_> = items.iter().filter_map(serde_json::Value::as_str).collect();
                *slot = items.join(",");
            }
        }
        set(&mut r.hide_empty_folders, "/by_folders/hide_empty_folders");
        r.by_method.apply_burp_options(v);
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
        let search = &mut self.rules.search;
        set(&mut search.regex, "/by_search/regex");
        set(&mut search.case_sensitive, "/by_search/case_sensitive");
        set(&mut search.negative, "/by_search/negative_search");
        let term = v.pointer("/by_search/term");
        if let Some(term) = term.and_then(serde_json::Value::as_str) {
            search.term = term.to_string();
            self.text.clear();
        }
        crate::history_filter::note_extensions("target.filter", v, notes);
    }
}

pub use crate::site_nodes::{MapNode, node_holds, path_segments};

/// An issue as the site map marks it.
#[derive(Clone, Debug)]
pub struct IssueMark {
    pub host: String,
    pub path: String,
    /// Its severity; 0 = High.
    pub rank: usize,
    pub place: Place,
}

/// What an issue says of the port and protocol it was found on. It keeps only
/// the name of its host.
#[derive(Clone, Copy, Debug, Default)]
pub struct Place {
    /// By the URL an extension gave: whether it is https, and the port.
    service: Option<(bool, u16)>,
    /// The port that its request names.
    port: Option<u16>,
}

impl Place {
    pub fn of(issue: &crate::scan::ScanIssue) -> Self {
        let service = issue.base_url.as_deref().and_then(service_of);
        let named = |e: &crate::scan::ScanEvidence| named_port(&e.request, &issue.host);
        let port = match service {
            Some(_) => None,
            None => issue.evidence.iter().find_map(named),
        };
        Place { service, port }
    }

    /// Whether the issue may be on an origin with this service
    /// ([`service_of`]) of its host.
    pub fn may_be(self, origin: Option<(bool, u16)>) -> bool {
        if self.service.is_some() {
            return self.service == origin;
        }
        !matches!((self.port, origin), (Some(named), Some((_, port))) if named != port)
    }

    /// Whether [`Self::may_be`] is all there is to ask.
    pub fn is_certain(self) -> bool {
        self.service.is_some()
    }
}

/// Whether a URL or an origin is https, and its port.
pub fn service_of(url: &str) -> Option<(bool, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let https = scheme.eq_ignore_ascii_case("https");
    if !https && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let port = match authority[origin_host(authority).len()..].strip_prefix(':') {
        Some(port) => port.parse().ok()?,
        None if https => 443,
        None => 80,
    };
    Some((https, port))
}

/// The port the Host header of `request` names for `host`.
fn named_port(request: &[u8], host: &str) -> Option<u16> {
    let end = webprobe_core::util::find_head_end(request).unwrap_or(request.len());
    let head = String::from_utf8_lossy(&request[..end.min(16 * 1024)]);
    let authority = head
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("host"))?
        .1
        .trim();
    let name = origin_host(authority);
    if !name.eq_ignore_ascii_case(host) {
        return None;
    }
    authority[name.len()..].strip_prefix(':')?.parse().ok()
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
    /// Unrequested items: the passive crawl's links and forms, then the
    /// folders in `emptied`.
    pub links: Vec<Found>,
    /// How many of `links` are the passive crawl's.
    found: usize,
    /// Every URL that was requested, shown or not, by its hash.
    requested: HashSet<u64>,
    /// Of requests that say the same ([`repeat_key`]) the newest item, and
    /// whether the user marked it.
    latest: HashMap<u64, (u64, bool)>,
    /// The items a newer one stands for, in the order they were replaced.
    replaced: Vec<ItemKey>,
    replaced_set: HashSet<ItemKey>,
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
    /// The crawl's links and forms and the folders `links` was made from,
    /// counted.
    links_from: Option<(usize, (usize, u64), usize)>,
    marked: String,
}

/// The filter's search through the messages, ready to use.
struct Search {
    /// `None` when there is none, or its expression is not valid.
    term: Option<regex::bytes::Regex>,
    negative: bool,
    pass: crate::message_search::Pass,
}

impl Search {
    fn of(filter: &SiteFilter, stop: &Stop) -> Self {
        let s = &filter.rules.search;
        let term = (s.is_on())
            .then(|| crate::message_search::term(s.term.trim(), s.regex, s.case_sensitive))
            .flatten();
        Search {
            term,
            negative: s.negative,
            pass: crate::message_search::Pass::until(stop),
        }
    }

    fn keeps(&self, item: &Row) -> bool {
        let found = self.term.as_ref().map(|term| self.pass.finds(term, item));
        found.is_none_or(|found| found != self.negative)
    }
}

/// What was found and nobody has requested: a link, or a POST form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub origin: String,
    pub path: String,
    /// For a form, the request that submits it.
    pub form: Option<Arc<str>>,
}

impl Found {
    pub fn link(origin: &str, path: &str) -> Self {
        Found {
            origin: origin.into(),
            path: path.into(),
            form: None,
        }
    }

    fn form(form: &crate::net::FoundForm) -> Self {
        Found {
            form: Some(form.request.as_str().into()),
            ..Self::link(&form.origin, &form.path)
        }
    }

    pub fn method(&self) -> &'static str {
        if self.form.is_some() { "POST" } else { "GET" }
    }

    pub fn url(&self) -> String {
        format!("{}{}", self.origin, self.path)
    }

    /// What `SiteContents::requested` has once it was requested. For a link
    /// any method counts, as it did before there were forms.
    fn request_hash(&self) -> u64 {
        match self.form {
            Some(_) => hash_of(("POST", &self.origin, &self.path)),
            None => hash_of((&self.origin, &self.path)),
        }
    }
}

fn forms_state(shared: &Shared) -> (usize, u64) {
    shared.crawl.forms.lock().state()
}

/// Whether forms were taken out between two states of them.
fn lost_forms(then: (usize, u64), now: (usize, u64)) -> bool {
    now.0 < then.0 || now.1 != then.1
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
        self.follow_until(shared, filter, keeps_row, &Stop::default());
    }

    /// [`Self::follow`], where a search of a whole project file ends when
    /// `stop` is set.
    pub fn follow_until(
        &mut self,
        shared: &Shared,
        filter: &SiteFilter,
        keeps_row: &dyn Fn(u64) -> bool,
        stop: &Stop,
    ) {
        let search = Search::of(filter, stop);
        let keeps_row = |row: u64, e: &Row| keeps_row(row) && search.keeps(e);
        let links_len = shared.crawl.links.lock().len();
        let forms = forms_state(shared);
        // They are only ever added, but for a deleted branch.
        let fewer = |(links, then, _)| links_len < links || lost_forms(then, forms);
        if self.links_from.is_some_and(fewer) {
            self.start_over();
        }
        let (mut new, mut crawled) = self.read(shared);
        if new.is_none() || crawled.is_none() {
            self.start_over();
            (new, crawled) = self.read(shared);
        }
        let before = (self.history.len(), self.crawl.len());
        for e in new.unwrap_or_default() {
            if self.take_in(shared, filter, &keeps_row, &e, false) {
                self.history.push(e.id);
                self.stand_for_older(&e, false);
            }
        }
        for e in crawled.unwrap_or_default() {
            if self.take_in(shared, filter, &keeps_row, &e, true) {
                self.crawl.push(e.id);
                self.stand_for_older(&e, true);
            }
        }
        let from = (links_len, forms, self.emptied.len());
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
        let fewer = |(l, then, _)| links < l || lost_forms(then, forms_state(shared));
        if self.links_from.is_some_and(fewer) {
            return None;
        }
        let history = shared.history.unread(&self.history_at)?;
        Some(history + shared.crawl.items.unread(&self.crawl_at)?)
    }

    /// Whether the messages of the items not taken in yet are too much to
    /// search within a frame.
    pub fn is_long_to_search(&self, shared: &Shared) -> bool {
        crate::message_search::is_long(&shared.history, &self.history_at)
            || crate::message_search::is_long(&shared.crawl.items, &self.crawl_at)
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

    /// As in Burp, a page that was fetched again is one item, the newest: only
    /// where nothing but the time tells them apart ([`repeat_key`]), and never
    /// in place of an item with a note or a highlight.
    fn stand_for_older(&mut self, e: &Row, crawled: bool) {
        let Some(key) = repeat_key(e, crawled) else {
            return;
        };
        let marked = e.has_note || e.highlight().is_some();
        if let Some((old, false)) = self.latest.insert(key, (e.id, marked)) {
            self.replaced.push((crawled, old));
            self.replaced_set.insert((crawled, old));
        }
    }

    /// The items a newer one stands for, those after the first `from`.
    pub fn replaced_after(&self, from: usize) -> &[ItemKey] {
        self.replaced.get(from..).unwrap_or_default()
    }

    /// The links under `node` of `origin` that nobody requested, as places in
    /// `links`.
    pub fn unrequested(&self, origin: &str, node: &str) -> Vec<usize> {
        let links = self.links.iter().take(self.found).enumerate();
        links
            .filter(|(_, item)| {
                item.origin == origin
                    && node_holds(&item.path, node)
                    && !self.requested.contains(&item.request_hash())
            })
            .map(|(place, _)| place)
            .collect()
    }

    /// Whether `e` is shown; its node is then in the tree.
    fn take_in(
        &mut self,
        shared: &Shared,
        filter: &SiteFilter,
        keeps_row: &dyn Fn(u64, &Row) -> bool,
        e: &Row,
        crawled: bool,
    ) -> bool {
        let origin = crate::net::history_host(e);
        self.requested.insert(hash_of((&origin, e.path())));
        if e.method() == "POST" {
            self.requested.insert(hash_of(("POST", &origin, e.path())));
        }
        let url = || format!("{origin}{}", e.path());
        if !filter.keeps(&origin, e.path(), || crate::net::in_scope(shared, &url())) {
            return false;
        }
        let row = if crawled {
            e.id | webprobe_core::bambda_rows::SITE_MAP_CRAWL_ID
        } else {
            e.id
        };
        if filter.keeps_entry(e) && keeps_row(row, e) {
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
        // What nobody requested has no messages to search.
        if !filter.hide_unrequested && !filter.rules.search.is_on() {
            // Copied first: the scope is not asked under the links' lock.
            let links: Vec<_> = (shared.crawl.links.lock().iter())
                .map(|(origin, path)| Found::link(origin, path))
                .collect();
            let forms: Vec<_> = (shared.crawl.forms.lock().iter())
                .map(Found::form)
                .collect();
            self.links
                .extend(links.into_iter().chain(forms).filter(|item| {
                    let in_scope = || crate::net::in_scope(shared, &item.url());
                    filter.keeps(&item.origin, &item.path, in_scope)
                }));
        }
        self.found = self.links.len();
        let listed: HashSet<_> = (self.links.iter())
            .map(|item| (item.origin.clone(), item.path.clone()))
            .collect();
        self.links.extend(
            self.emptied
                .iter()
                .filter(|f| !listed.contains(*f))
                .map(|(origin, path)| Found::link(origin, path)),
        );
        for item in &self.links {
            self.tree
                .entry(item.origin.clone())
                .or_default()
                .insert(&item.path, false);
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
        let mut by_host: HashMap<&str, Vec<_>> = HashMap::new();
        for (origin, node) in &mut self.tree {
            node.clear_marks();
            node.in_scope = in_scope(origin);
            let of_host = by_host.entry(origin_host(origin)).or_default();
            of_host.push((service_of(origin), node));
        }
        for issue in issues {
            let Some(origins) = by_host.get_mut(issue.host.as_str()) else {
                continue;
            };
            // On the origins that have its path; on all it may be on when none
            // of them has it, so that no issue goes without a mark.
            let place = issue.place;
            let mut on: Vec<&mut MapNode> = (origins.iter_mut())
                .filter(|(service, _)| place.may_be(*service))
                .map(|(_, node)| &mut **node)
                .collect();
            if !place.is_certain() && on.iter().any(|node| node.has(&issue.path)) {
                on.retain(|node| node.has(&issue.path));
            }
            for node in on {
                node.mark(&issue.path, issue.rank.min(3) as u8);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.history.len() + self.crawl.len() - self.replaced.len()
    }

    /// The items: the history's, then the crawler's, each oldest first.
    pub fn items(&self) -> impl Iterator<Item = ItemKey> {
        let history = self.history.iter().map(|id| (false, *id));
        (history.chain(self.crawl.iter().map(|id| (true, *id))))
            .filter(|key| !self.replaced_set.contains(key))
    }

    /// How many items there are, of the history and of the crawler, those that
    /// a newer one stands for included.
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
            .filter(|(_, key)| !self.replaced_set.contains(key))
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

fn hash_of(of: impl std::hash::Hash) -> u64 {
    use std::hash::{DefaultHasher, Hasher};
    let mut hasher = DefaultHasher::new();
    of.hash(&mut hasher);
    hasher.finish()
}

/// What two requests share when the site map shows one item for both: the
/// method, the URL and the status. `None` for a method that sends a body,
/// since the bodies may differ.
fn repeat_key(e: &Row, crawled: bool) -> Option<u64> {
    let bodiless = matches!(e.method(), "GET" | "HEAD" | "OPTIONS");
    let place = (crawled, e.https(), e.host(), e.port());
    bodiless.then(|| hash_of((place, e.method(), e.path(), e.status())))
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

/// What keeps traffic from the browser out of an empty site map. It shows what
/// is in Proxy history, also while the live tasks are paused.
pub(crate) fn why_empty(shared: &std::sync::Arc<Shared>) -> Vec<&'static str> {
    use crate::net;
    let mut why = Vec::new();
    if !net::listener_status(shared).iter().any(|(_, on, _)| *on) {
        why.push("No proxy listener is running. Start one in the settings, under Proxy.");
    }
    let edits = net::incoming_request_edits(shared);
    if edits.disable_logging {
        why.push("Proxy traffic is not logged. Change this in the settings, under Proxy.");
    } else if edits.disable_out_of_scope_logging {
        why.push(
            "Proxy traffic out of scope is not logged. Change this in the settings, under Proxy.",
        );
    }
    why
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_site_map_says_what_keeps_traffic_out() {
        let shared = Shared::in_memory();
        assert!(why_empty(&shared)[0].starts_with("No proxy listener"));
        let running = &shared.listen.running;
        running.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(why_empty(&shared).is_empty());
        let mut edits = crate::net::incoming_request_edits(&shared);
        edits.disable_out_of_scope_logging = true;
        crate::net::set_incoming_request_edits(&shared, edits);
        assert!(why_empty(&shared)[0].contains("out of scope"));
        edits.disable_logging = true;
        crate::net::set_incoming_request_edits(&shared, edits);
        assert_eq!(why_empty(&shared).len(), 1);
    }
    use crate::net::HistEntry;
    use crate::site_nodes::MAX_LEVELS;

    /// #2104: the methods that are not ticked are not in the map.
    #[test]
    fn methods_that_are_not_ticked_are_hidden() {
        let row = |method: &str| HistEntry {
            method: method.into(),
            ..Default::default()
        };
        let mut f = SiteFilter::default();
        assert!(f.keeps_entry(&row("OPTIONS")) && f.keeps_entry(&row("PROPFIND")));
        f.rules.by_method.show_options = false;
        assert!(!f.keeps_entry(&row("OPTIONS")));
        assert!(f.keeps_entry(&row("GET")) && f.keeps_entry(&row("PROPFIND")));
        f.rules.by_method.show_other = false;
        assert!(!f.keeps_entry(&row("PROPFIND")));
        f.rules = webprobe_core::project::SiteFilterRules::show_all();
        assert!(f.keeps_entry(&row("OPTIONS")));
    }

    /// Burp's default `target.filter` (2026.11.3, with the methods of
    /// 2026.12.4), read into a fresh filter and written again, gives the
    /// same object.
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
            "by_method": {
                "show_get": true, "show_post": true, "show_put": true, "show_patch": true,
                "show_delete": true, "show_head": true, "show_options": true, "show_other": true
            },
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
            "by_status_code": {"show_4xx": true}
        });
        let mut f = SiteFilter::default();
        let mut notes = Vec::new();
        f.apply_burp_options(&burp, &mut notes);
        assert!(f.rules.only_commented && f.rules.hide_specific && f.rules.show_status[2]);
        assert!(!f.rules.hide_empty_folders);
        assert_eq!(f.rules.hide_items, "map");
        assert!(f.in_scope_only && f.hide_unrequested);
        assert!(f.rules.search.term == "shop" && f.rules.search.regex);
        assert!(f.rules.show_specific && f.text.is_empty());
        // An absent key keeps its value.
        assert!(!f.rules.show_css);
        assert!(notes.is_empty(), "{notes:?}");
        // The text for the address is written where Burp has its only search.
        f.rules.search = Default::default();
        f.text = "/cart".into();
        assert_eq!(f.to_burp_options()["by_search"]["term"], "/cart");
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
            .filter(|i| i.host == host && node_holds(&i.path, prefix))
            .map(|i| i.rank)
            .min()
    }

    fn mark(host: &str, path: &str, rank: usize) -> IssueMark {
        IssueMark {
            host: host.into(),
            path: path.into(),
            rank,
            place: Place::default(),
        }
    }

    #[test]
    fn worst_issue_takes_the_most_severe_under_a_node() {
        let issues = vec![
            mark("a.test", "/shop/cart", 2),
            mark("a.test", "/shop/pay", 0),
            mark("a.test", "/blog", 3),
            mark("b.test", "/shop", 1),
        ];
        assert_eq!(worst_issue(&issues, "a.test", "/"), Some(0));
        assert_eq!(worst_issue(&issues, "a.test", "/shop/cart"), Some(2));
        assert_eq!(worst_issue(&issues, "a.test", "/blog"), Some(3));
        assert_eq!(worst_issue(&issues, "a.test", "/none"), None);
        assert_eq!(worst_issue(&issues, "b.test", ""), Some(1));
        // A file node is not marked by a longer sibling or a child path.
        let more = vec![
            mark("a.test", "/apple", 0),
            mark("a.test", "/app/child", 1),
            mark("a.test", "/app?x=1", 2),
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

    /// #2422: the search looks inside the messages, also in a compressed page,
    /// and an item that nobody requested has none.
    #[test]
    fn the_search_looks_inside_the_messages() {
        use std::io::Write as _;
        let shared = Shared::in_memory();
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gzip.write_all(b"the Secret is packed").unwrap();
        let packed = [
            &b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"[..],
            &gzip.finish().unwrap(),
        ]
        .concat();
        let plain = |body: &str| format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes();
        for (id, path, request, response) in [
            (1, "/packed", "", packed),
            (2, "/sent", "x=secret", plain("no")),
            (3, "/none", "", plain("nothing here")),
        ] {
            shared.history.push(HistEntry {
                id,
                host: "a.test".into(),
                port: 80,
                method: "POST".into(),
                path: path.into(),
                status: "200".into(),
                req_raw: format!("POST {path} HTTP/1.1\r\nHost: a.test\r\n\r\n{request}")
                    .into_bytes()
                    .into(),
                resp_raw: Some(response.into()),
                ..Default::default()
            });
        }
        let link = ("http://a.test".to_string(), "/secret".to_string());
        shared.crawl.links.lock().insert(link);
        let shown = |search: webprobe_core::project::MessageSearch| {
            let mut filter = SiteFilter::default();
            filter.rules.search = search;
            let c = anew(&shared, &filter, &|_| true);
            let ids: Vec<u64> = c.items().map(|key| key.1).collect();
            (ids, c.found)
        };
        let search = webprobe_core::project::MessageSearch {
            term: "secret".into(),
            ..Default::default()
        };
        assert_eq!(shown(search.clone()), (vec![1, 2], 0));
        let cased = webprobe_core::project::MessageSearch {
            case_sensitive: true,
            ..search.clone()
        };
        assert_eq!(shown(cased), (vec![2], 0));
        let without = webprobe_core::project::MessageSearch {
            negative: true,
            ..search.clone()
        };
        assert_eq!(shown(without), (vec![3], 0));
        let expression = |term: &str| webprobe_core::project::MessageSearch {
            term: term.into(),
            regex: true,
            ..Default::default()
        };
        assert_eq!(shown(expression("x=s.+t$")).0, [2]);
        // An expression that is not finished hides nothing.
        assert_eq!(shown(expression("(")).0, [1, 2, 3]);
        assert_eq!(shown(Default::default()), (vec![1, 2, 3], 1));
    }

    #[test]
    fn only_the_extensions_that_are_asked_for_are_shown() {
        let mut r = webprobe_core::project::SiteFilterRules::show_all();
        let shown = |r: &webprobe_core::project::SiteFilterRules| {
            ["php", ".ASP", "js", ""].map(|e| r.keeps("", "200", e, false))
        };
        assert_eq!(shown(&r), [true; 4]);
        r.show_specific = true;
        assert_eq!(shown(&r), [true, true, false, false]);
        (r.hide_specific, r.hide_items) = (true, "php".into());
        assert_eq!(shown(&r), [false, true, false, false]);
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

    /// A page fetched again is one item, the newest; what tells two apart, or
    /// what the user marked, stays.
    #[test]
    fn a_repeated_request_is_one_item() {
        let shared = Shared::in_memory();
        let add = |id: u64, method: &str, path: &str, status: &str| {
            shared.history.push(HistEntry {
                id,
                host: "a.test".into(),
                port: 80,
                method: method.into(),
                path: path.into(),
                status: status.into(),
                note: (id == 3).then(|| "look at this".into()),
                ..Default::default()
            });
        };
        let shown = |c: &SiteContents| c.items().map(|key| key.1).collect::<Vec<_>>();
        let mut c = SiteContents::default();
        add(1, "GET", "/a", "200");
        add(2, "GET", "/a?x=1", "200");
        add(3, "GET", "/marked", "200");
        add(4, "POST", "/login", "200");
        c.follow(&shared, &SiteFilter::default(), &|_| true);
        assert_eq!(shown(&c), [1, 2, 3, 4]);
        add(5, "GET", "/a", "200");
        add(6, "GET", "/a", "302");
        add(7, "GET", "/marked", "200");
        add(8, "POST", "/login", "200");
        add(9, "GET", "/a", "200");
        c.follow(&shared, &SiteFilter::default(), &|_| true);
        assert_eq!(shown(&c), [2, 3, 4, 6, 7, 8, 9]);
        assert_same(
            &c,
            &anew(&shared, &SiteFilter::default(), &|_| true),
            "repeats",
        );
        assert!(
            c.find(&shared, (false, 1)).is_some(),
            "a selected one stays"
        );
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
        assert!(c.tree["http://a.test"].children.get("link1/").is_none());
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
        c.mark(&[mark("a.test", &path, 0)], "1", &|_| true);
        let (mut levels, mut node) = (0, c.tree.values().next().unwrap());
        while let Some(next) = node.children.values().next() {
            assert_eq!(next.worst, Some(0));
            (levels, node) = (levels + 1, next);
        }
        assert_eq!(levels, MAX_LEVELS);
    }

    /// An issue is marked on the port and protocol it was found on, not on
    /// every one its host has.
    #[test]
    fn an_issue_is_marked_on_the_origin_it_was_found_on() {
        let shared = Shared::in_memory();
        let origins = [(false, 80), (true, 443), (false, 8080)];
        for (n, (https, port)) in origins.into_iter().enumerate() {
            for (k, path) in ["/shared", ["/only80", "/only443", "/only8080"][n]]
                .into_iter()
                .enumerate()
            {
                let entry = entry((n * 2 + k + 1) as u64, path, "200");
                shared.history.push(HistEntry {
                    host: "a.test".into(),
                    https,
                    port,
                    ..entry
                });
            }
        }
        let mut c = anew(&shared, &SiteFilter::default(), &|_| true);
        let mut marked = |path: &str, base_url: Option<&str>, request: &str| -> Vec<bool> {
            let issue = crate::scan::ScanIssue {
                host: "a.test".into(),
                path: path.into(),
                base_url: base_url.map(Into::into),
                evidence: vec![crate::scan::ScanEvidence::new(request.as_bytes(), None)],
                ..Default::default()
            };
            let issue = IssueMark {
                place: Place::of(&issue),
                ..mark("a.test", path, 0)
            };
            c.mark(&[issue], &format!("{path}{base_url:?}{request}"), &|_| true);
            (["http://a.test", "https://a.test", "http://a.test:8080"].iter())
                .map(|origin| c.tree[*origin].worst.is_some())
                .collect()
        };
        let plain = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let on_8080 = "GET / HTTP/1.1\r\nHost: a.test:8080\r\n\r\n";
        // By its URL, by the port its request names, by its path.
        let url = Some("https://a.test/");
        assert_eq!(marked("/shared", url, on_8080), [false, true, false]);
        assert_eq!(marked("/shared", None, on_8080), [false, false, true]);
        assert_eq!(marked("/only443?x=1", None, plain), [false, true, false]);
        // Nothing says where: on all of them.
        assert_eq!(marked("/shared", None, plain), [true; 3]);
        assert_eq!(marked("/nowhere", None, plain), [true; 3]);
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
        // Another port of a host, with one of the paths.
        shared.history.push(HistEntry {
            port: 8080,
            ..entry(id + 2, "/app/child", "200")
        });
        let mut c = anew(&shared, &SiteFilter::default(), &|_| true);
        fn check(node: &MapNode, issues: &[IssueMark], host: &str, full: &str) -> usize {
            let worst = node.worst.map(usize::from);
            assert_eq!(worst, worst_issue(issues, host, full), "{host} {full}");
            let below = |(name, n)| check(n, issues, host, &format!("{full}{name}"));
            1 + node.children.iter().map(below).sum::<usize>()
        }
        let mut issues: Vec<IssueMark> = Vec::new();
        for (k, path) in PATHS.iter().chain(&["/none/x", "/app/deep/"]).enumerate() {
            issues.push(mark(["a.test", "b.test"][k % 2], path, k % 4));
            c.mark(&issues, &format!("{k}"), &|o| o.contains("b.test"));
            let mut nodes = 0;
            for (origin, node) in &c.tree {
                let elsewhere = |i: &IssueMark| {
                    let mut of_host = c.tree.iter().filter(|(o, _)| origin_host(o) == i.host);
                    !node.has(&i.path) && of_host.any(|(_, node)| node.has(&i.path))
                };
                let mut here = issues.clone();
                here.retain(|i| !elsewhere(i));
                nodes += check(node, &here, origin_host(origin), "/");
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
