//! Search across the tools (Burp's Locator), without a user interface: for
//! text, comments, scripts, references to an address and parameters.
//!
//! One engine for every entry point: the desktop's Locator tab runs it on a
//! worker ([`start`]), the agent/API/MCP/CLI `history_search` tool calls it
//! directly ([`search`]). It matches over bytes, never copies a history
//! (rows are visited a small batch at a time and the history lock is not
//! held while matching), reports progress and can be cancelled. A finished
//! search can go on with what is new since ([`watch`]).

mod address;
mod find;
mod params;
pub mod watch;

#[cfg(test)]
mod kind_tests;

pub use address::Address;
pub use params::ParamPlace;

use crate::net::{HistEntry, Listed, ScopeRules, Shared};
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use webprobe_session::history::{Cursor, ProxyHistory, Row, Which};
use webprobe_session::ws_history::WsCursor;
use webprobe_support::body::{Body, BodyHash};
use webprobe_support::hist::HistSource;
use webprobe_support::sync::Mutex;

/// A tool whose items Search looks in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SearchSource {
    Proxy,
    Repeater,
    Organizer,
    Scanner,
    WebSockets,
    /// The pages a crawl found and the items added to the site map.
    SiteMap,
}

impl SearchSource {
    pub const ALL: [SearchSource; 6] = [
        SearchSource::Proxy,
        SearchSource::SiteMap,
        SearchSource::Repeater,
        SearchSource::Organizer,
        SearchSource::Scanner,
        SearchSource::WebSockets,
    ];

    /// The tool's name as the Search window shows it.
    pub fn label(self) -> &'static str {
        match self {
            SearchSource::Proxy => "Proxy",
            SearchSource::Repeater => "Repeater",
            SearchSource::Organizer => "Organizer",
            SearchSource::Scanner => "Scanner",
            SearchSource::WebSockets => "WebSockets",
            SearchSource::SiteMap => "Site map",
        }
    }

    /// The tool named `name` (case-insensitive; "issues" and "websocket"
    /// are accepted for callers that use those words).
    pub fn parse(name: &str) -> Option<SearchSource> {
        match name.trim().to_ascii_lowercase().as_str() {
            "proxy" => Some(SearchSource::Proxy),
            "repeater" => Some(SearchSource::Repeater),
            "organizer" => Some(SearchSource::Organizer),
            "scanner" | "issues" => Some(SearchSource::Scanner),
            "websockets" | "websocket" | "ws" => Some(SearchSource::WebSockets),
            "sitemap" | "site map" | "site_map" => Some(SearchSource::SiteMap),
            _ => None,
        }
    }
}

/// Which tools to search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchTools {
    pub proxy: bool,
    pub repeater: bool,
    pub organizer: bool,
    pub scanner: bool,
    pub websockets: bool,
    pub site_map: bool,
}

impl Default for SearchTools {
    fn default() -> Self {
        SearchTools::all()
    }
}

impl SearchTools {
    pub fn all() -> Self {
        SearchTools {
            proxy: true,
            repeater: true,
            organizer: true,
            scanner: true,
            websockets: true,
            site_map: true,
        }
    }

    pub fn none() -> Self {
        SearchTools {
            proxy: false,
            repeater: false,
            organizer: false,
            scanner: false,
            websockets: false,
            site_map: false,
        }
    }

    pub fn only(source: SearchSource) -> Self {
        let mut t = SearchTools::none();
        *t.slot(source) = true;
        t
    }

    pub fn has(&self, source: SearchSource) -> bool {
        match source {
            SearchSource::Proxy => self.proxy,
            SearchSource::Repeater => self.repeater,
            SearchSource::Organizer => self.organizer,
            SearchSource::Scanner => self.scanner,
            SearchSource::WebSockets => self.websockets,
            SearchSource::SiteMap => self.site_map,
        }
    }

    pub fn slot(&mut self, source: SearchSource) -> &mut bool {
        match source {
            SearchSource::Proxy => &mut self.proxy,
            SearchSource::Repeater => &mut self.repeater,
            SearchSource::Organizer => &mut self.organizer,
            SearchSource::Scanner => &mut self.scanner,
            SearchSource::WebSockets => &mut self.websockets,
            SearchSource::SiteMap => &mut self.site_map,
        }
    }
}

/// What a search looks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SearchKind {
    /// The term, anywhere in the chosen parts of a message.
    #[default]
    Text,
    /// HTML and script comments; with a term, those that have it.
    Comments,
    /// Script references and inline scripts; with a term, those that have it.
    Scripts,
    /// Responses that refer to the address that is the term.
    References,
    /// Request parameters with the term in their name or value.
    Parameters,
}

impl SearchKind {
    pub const ALL: [SearchKind; 5] = [
        SearchKind::Text,
        SearchKind::Comments,
        SearchKind::Scripts,
        SearchKind::References,
        SearchKind::Parameters,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SearchKind::Text => "Text",
            SearchKind::Comments => "Comments",
            SearchKind::Scripts => "Scripts",
            SearchKind::References => "References",
            SearchKind::Parameters => "Parameters",
        }
    }

    pub fn parse(name: &str) -> Option<SearchKind> {
        let named = |kind: &SearchKind| kind.label().eq_ignore_ascii_case(name.trim());
        SearchKind::ALL.into_iter().find(named)
    }

    /// Whether it looks in this tool's items. Only text is in all of them.
    pub fn looks_in(self, source: SearchSource) -> bool {
        self == SearchKind::Text
            || matches!(
                source,
                SearchSource::Proxy
                    | SearchSource::Repeater
                    | SearchSource::Organizer
                    | SearchSource::SiteMap
            )
    }

    /// Whether it lists everything when no term is given.
    pub fn lists_all(self) -> bool {
        matches!(self, SearchKind::Comments | SearchKind::Scripts)
    }
}

/// What to search for and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchOptions {
    pub kind: SearchKind,
    /// Search only what is at this address or below it.
    pub below: Option<Address>,
    /// A parameter search: whether names and values are looked at.
    pub in_names: bool,
    pub in_values: bool,
    /// The search term: literal text, or a regular expression with `regex`.
    pub text: String,
    pub regex: bool,
    pub case_sensitive: bool,
    /// Report the items that do NOT match (in any chosen location).
    pub negative_match: bool,
    pub in_request_headers: bool,
    pub in_request_body: bool,
    pub in_response_headers: bool,
    pub in_response_body: bool,
    pub tools: SearchTools,
    /// Only items the scope rules include.
    pub in_scope_only: bool,
    /// Stop after this many hits (0: no limit).
    pub max_hits: usize,
    /// #1666: of HTTP history, search only the rows from this source
    /// (`None`: every row, whatever sent it).
    pub history_source: Option<webprobe_support::hist::HistSource>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions {
            kind: SearchKind::Text,
            below: None,
            in_names: true,
            in_values: true,
            text: String::new(),
            regex: false,
            case_sensitive: false,
            negative_match: false,
            in_request_headers: true,
            in_request_body: true,
            in_response_headers: true,
            in_response_body: true,
            tools: SearchTools::all(),
            in_scope_only: false,
            max_hits: 0,
            history_source: None,
        }
    }
}

impl SearchOptions {
    pub fn text(text: impl Into<String>) -> Self {
        SearchOptions {
            text: text.into(),
            ..Default::default()
        }
    }

    fn any_location(&self) -> bool {
        match self.kind {
            SearchKind::Text => {}
            SearchKind::Parameters => return self.in_names || self.in_values,
            _ => return true,
        }
        self.in_request_headers
            || self.in_request_body
            || self.in_response_headers
            || self.in_response_body
    }
}

/// Where in an item the term was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MatchLocation {
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
    ResponseBody,
    /// An issue's name, location or detail text.
    IssueText,
    /// An Organizer item's name or note.
    Note,
    Comment,
    Script,
    Reference,
    Parameter(ParamPlace),
}

impl MatchLocation {
    pub fn label(self) -> &'static str {
        match self {
            MatchLocation::RequestHeaders => "Request headers",
            MatchLocation::RequestBody => "Request body",
            MatchLocation::ResponseHeaders => "Response headers",
            MatchLocation::ResponseBody => "Response body",
            MatchLocation::IssueText => "Issue",
            MatchLocation::Note => "Note",
            MatchLocation::Comment => "Comment",
            MatchLocation::Script => "Script",
            MatchLocation::Reference => "Reference",
            MatchLocation::Parameter(place) => place.label(),
        }
    }
}

/// One item that matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub source: SearchSource,
    /// The item's id in its tool (history row, Repeater tab, issue,
    /// WebSocket message).
    pub id: u64,
    /// For an issue: which of its evidence exchanges matched.
    pub evidence: usize,
    /// What the item is beyond its URL: a Repeater tab's name, an issue's
    /// name, a WebSocket message's direction.
    pub label: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
    pub method: String,
    /// The request target as the item holds it (a history row's path).
    pub path: String,
    pub url: String,
    pub status: String,
    /// Response length in bytes (the payload length for a WebSocket
    /// message).
    pub length: usize,
    /// Where the term was found; `None` for a negative match.
    pub location: Option<MatchLocation>,
    /// The match with a little of the text around it; empty for a negative
    /// match.
    pub excerpt: String,
    /// For an HTTP history row: the tool it came from (#1666).
    pub history_source: Option<webprobe_support::hist::HistSource>,
}

/// A search's shared counters: how far it is, and the flag that stops it.
#[derive(Default)]
pub struct SearchProgress {
    searched: AtomicUsize,
    total: AtomicUsize,
    cancel: AtomicBool,
    /// One more than the percentage of the project file that was read, 0 while
    /// it is not read.
    file: AtomicUsize,
}

impl SearchProgress {
    /// Items looked at so far.
    pub fn searched(&self) -> usize {
        self.searched.load(Ordering::SeqCst)
    }

    /// Items the search will look at (counted when it starts).
    pub fn total(&self) -> usize {
        self.total.load(Ordering::SeqCst)
    }

    /// While the messages of an opened project are read from its file, all of
    /// them before the next item: how much of it is done, in percent.
    pub fn reading_file(&self) -> Option<usize> {
        self.file.load(Ordering::SeqCst).checked_sub(1)
    }

    /// Ask the search to stop; it returns at the next item or message.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

/// How a search ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchSummary {
    pub searched: usize,
    pub hits: usize,
    pub cancelled: bool,
    /// The search stopped at `SearchOptions::max_hits`.
    pub truncated: bool,
}

/// Why a search did not run. The text is the user's to read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SearchError {
    #[error("Enter a search term")]
    EmptyTerm,
    #[error("Choose at least one location to search")]
    NoLocation,
    #[error("Enter an address, such as https://host/path or /path")]
    NoAddress,
    #[error("Invalid regular expression: {0}")]
    BadRegex(String),
}

/// The compiled search term.
pub struct Matcher {
    re: regex::bytes::Regex,
}

impl Matcher {
    /// Compile the term of `opts`. Errors are the user's to read: an empty
    /// term, or a regular expression that does not parse.
    pub fn new(opts: &SearchOptions) -> Result<Matcher, SearchError> {
        // An empty term is in every comment and script.
        if opts.text.is_empty() && !opts.kind.lists_all() {
            return Err(SearchError::EmptyTerm);
        }
        let pattern = if opts.regex {
            opts.text.clone()
        } else {
            regex::escape(&opts.text)
        };
        regex::bytes::RegexBuilder::new(&pattern)
            .case_insensitive(!opts.case_sensitive)
            .build()
            .map(|re| Matcher { re })
            .map_err(|e| SearchError::BadRegex(e.to_string()))
    }

    /// The first match in `hay`, as a byte range.
    pub fn find(&self, hay: &[u8]) -> Option<(usize, usize)> {
        self.re.find(hay).map(|m| (m.start(), m.end()))
    }
}

/// A message split where its head ends: (headers, body). A message with no
/// blank line is all headers.
pub fn split_message(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return (&raw[..i + 2], &raw[i + 4..]);
    }
    if let Some(i) = raw.windows(2).position(|w| w == b"\n\n") {
        return (&raw[..i + 1], &raw[i + 2..]);
    }
    (raw, &[])
}

/// Bytes of context kept on each side of a match in the excerpt.
const EXCERPT_CONTEXT: usize = 40;
/// Longest stretch of the match itself kept in the excerpt.
const EXCERPT_MATCH: usize = 120;

fn excerpt(hay: &[u8], start: usize, end: usize) -> String {
    let from = start.saturating_sub(EXCERPT_CONTEXT);
    let shown_end = end.min(start + EXCERPT_MATCH);
    let to = (shown_end + EXCERPT_CONTEXT).min(hay.len());
    let mut out = String::new();
    if from > 0 {
        out.push('\u{2026}');
    }
    for ch in String::from_utf8_lossy(&hay[from..to]).chars() {
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    if to < hay.len() {
        out.push('\u{2026}');
    }
    out
}

/// The first match of `m` in the chosen locations of one exchange.
/// `None` when nothing matches; for a negative match the caller inverts.
fn find_in_exchange(
    m: &Matcher,
    opts: &SearchOptions,
    request: &[u8],
    response: Option<&[u8]>,
) -> Option<(MatchLocation, String)> {
    let look = |on: bool, hay: &[u8], loc: MatchLocation| {
        if !on || hay.is_empty() {
            return None;
        }
        m.find(hay).map(|(s, e)| (loc, excerpt(hay, s, e)))
    };
    if opts.in_request_headers || opts.in_request_body {
        let (head, body) = split_message(request);
        if let Some(hit) = look(opts.in_request_headers, head, MatchLocation::RequestHeaders)
            .or_else(|| look(opts.in_request_body, body, MatchLocation::RequestBody))
        {
            return Some(hit);
        }
    }
    if let Some(response) = response
        && (opts.in_response_headers || opts.in_response_body)
    {
        let (head, body) = split_message(response);
        return look(
            opts.in_response_headers,
            head,
            MatchLocation::ResponseHeaders,
        )
        .or_else(|| look(opts.in_response_body, body, MatchLocation::ResponseBody));
    }
    None
}

/// Positive or negative verdict for one item: `Some` when it is a hit.
fn verdict(
    opts: &SearchOptions,
    found: Option<(MatchLocation, String)>,
) -> Option<(Option<MatchLocation>, String)> {
    match (found, opts.negative_match) {
        (Some((loc, text)), false) => Some((Some(loc), text)),
        (None, true) => Some((None, String::new())),
        _ => None,
    }
}

fn history_url(e: &impl Listed) -> String {
    format!("{}{}", crate::net::history_host(e), e.path())
}

/// Burp's name of a service: `scheme://host`, with the port when it is not the
/// scheme's own.
fn origin_of(https: bool, host: &str, port: u16) -> String {
    crate::net::history_host(&HistEntry {
        host: host.to_string(),
        port,
        https,
        ..Default::default()
    })
}

/// A search that can be run: its options checked and its term compiled.
struct Query {
    opts: SearchOptions,
    matcher: Matcher,
    /// What a reference must lead to.
    target: Option<Address>,
}

/// What was found in one item: where, and the text around it or the finding.
type Found = (Option<MatchLocation>, String);

impl Query {
    fn new(opts: SearchOptions) -> Result<Query, SearchError> {
        let matcher = match opts.kind {
            // The term is an address, whatever the options say.
            SearchKind::References => Matcher::new(&SearchOptions::text(&opts.text)),
            _ => Matcher::new(&opts),
        }?;
        if !opts.any_location() {
            return Err(SearchError::NoLocation);
        }
        let target = match opts.kind {
            SearchKind::References => {
                Some(Address::parse(&opts.text).ok_or(SearchError::NoAddress)?)
            }
            _ => None,
        };
        Ok(Query {
            opts,
            matcher,
            target,
        })
    }

    fn looks_in(&self, source: SearchSource) -> bool {
        self.opts.tools.has(source) && self.opts.kind.looks_in(source)
    }

    /// What an exchange has of it. Text is reported once for each item.
    fn found_in(
        &self,
        service: (bool, &str, u16),
        path: &str,
        request: &[u8],
        response: Option<&[u8]>,
    ) -> Vec<Found> {
        let listed = |place: MatchLocation, all: Vec<String>| -> Vec<Found> {
            all.into_iter()
                .filter(|text| self.matcher.find(text.as_bytes()).is_some())
                .map(|text| (Some(place), find::kept(&text)))
                .collect()
        };
        let read = || response.map(find::response_text);
        match self.opts.kind {
            SearchKind::Text => {
                let found = find_in_exchange(&self.matcher, &self.opts, request, response);
                verdict(&self.opts, found).into_iter().collect()
            }
            SearchKind::Comments => read().map_or_else(Vec::new, |(ct, body)| {
                listed(
                    MatchLocation::Comment,
                    find::find_comments(&ct, path, &body),
                )
            }),
            SearchKind::Scripts => read().map_or_else(Vec::new, |(ct, body)| {
                listed(MatchLocation::Script, find::find_scripts(&ct, path, &body))
            }),
            SearchKind::References => (self.target.as_ref())
                .zip(response)
                .and_then(|(target, response)| find::reference_in(target, service, path, response))
                .map(|found| (Some(MatchLocation::Reference), found))
                .into_iter()
                .collect(),
            SearchKind::Parameters => (params::params_of(request).into_iter())
                .filter(|param| self.has_param(param))
                .map(|param| {
                    let text = find::kept(&format!("{}={}", param.name, param.value));
                    (Some(MatchLocation::Parameter(param.place)), text)
                })
                .collect(),
        }
    }

    fn has_param(&self, param: &params::Param) -> bool {
        let (names, values) = (param.readings(&param.name), param.readings(&param.value));
        let is = |text: &str| self.matcher.find(text.as_bytes()).is_some();
        (self.opts.in_names && names.iter().any(|name| is(name)))
            || (self.opts.in_values && values.iter().any(|value| is(value)))
            // "id=7" is looked for as it is written.
            || (self.opts.in_names
                && self.opts.in_values
                && names.iter().any(|name| values.iter().any(|v| is(&format!("{name}={v}")))))
    }
}

/// Method and target of a raw request's first line.
fn request_line(request: &[u8]) -> (String, String) {
    let line = request.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let mut parts = line.split_whitespace();
    (
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
    )
}

/// Method and path of an Organizer item, the path without the origin that a
/// request to a proxy has before it.
fn organizer_target(item: &webprobe_support::organizer::OrganizerItem) -> (String, String) {
    let (method, target) = request_line(item.request_bytes());
    let path = match target.split_once("://") {
        Some((scheme, rest)) if !scheme.contains(['/', '?']) => {
            match rest.find(['/', '?']).map(|at| &rest[at..]) {
                Some(path) if path.starts_with('/') => path.to_string(),
                Some(query) => format!("/{query}"),
                None => "/".to_string(),
            }
        }
        _ => target,
    };
    (method, path)
}

/// The status code of a raw response's first line.
fn status_of(response: &[u8]) -> String {
    let line = response.split(|b| *b == b'\n').next().unwrap_or_default();
    String::from_utf8_lossy(line)
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string()
}

/// Rows taken from a history per lock: bodies are shared
/// handles, so a batch is small, and proxy threads never wait behind a
/// match.
const BATCH: usize = 64;
/// How many history rows have their messages read one by one from a project
/// file before the file is read as a whole.
pub const READ_ONE_BY_ONE: usize = 2048;

/// What the search passes to its caller; return `false` to stop.
type OnHit<'a> = &'a mut dyn FnMut(SearchHit) -> bool;

struct Run<'a> {
    query: &'a Query,
    scope: &'a ScopeRules,
    progress: &'a SearchProgress,
    on_hit: OnHit<'a>,
    summary: SearchSummary,
    /// What was listed before, by this run or the ones it goes on from.
    seen: &'a mut Seen,
}

/// The findings a search has listed, so that one that comes again is not
/// listed again. A key for each hit, so no more of them than hits.
#[derive(Default)]
struct Seen {
    keys: std::collections::HashMap<u64, FirstItem>,
    hits: std::collections::HashMap<SearchSource, usize>,
}

/// Where a finding was listed from.
struct FirstItem {
    source: SearchSource,
    id: u64,
    /// The same finding is in another item, which was left out for this one.
    others: bool,
}

impl Seen {
    /// Whether `hit` is to be listed.
    ///
    /// A page of a crawl is in the history as the crawl's request and in the
    /// site map: the same finding from the other list is left out. What is
    /// not a search for text lists a URL's finding once, however often the
    /// page was loaded.
    fn is_new(&mut self, kind: SearchKind, hit: &SearchHit) -> bool {
        use std::hash::{Hash, Hasher};
        let listed_twice = matches!(hit.source, SearchSource::Proxy | SearchSource::SiteMap);
        if kind != SearchKind::Text || listed_twice {
            let mut key = std::hash::DefaultHasher::new();
            let url = match kind {
                SearchKind::Parameters => hit.url.split('?').next().unwrap_or_default(),
                _ => &hit.url,
            };
            (url, hit.location, &hit.excerpt).hash(&mut key);
            match kind {
                SearchKind::Text => (&hit.method, &hit.status, hit.length).hash(&mut key),
                SearchKind::Parameters => hit.method.hash(&mut key),
                _ => {}
            }
            match self.keys.entry(key.finish()) {
                std::collections::hash_map::Entry::Occupied(mut first) => {
                    let first = first.get_mut();
                    if kind != SearchKind::Text || first.source != hit.source {
                        first.others = true;
                        return false;
                    }
                }
                std::collections::hash_map::Entry::Vacant(place) => {
                    place.insert(FirstItem {
                        source: hit.source,
                        id: hit.id,
                        others: false,
                    });
                }
            }
        }
        *self.hits.entry(hit.source).or_default() += 1;
        true
    }

    /// The items of `source` are gone, and with them what was found in them.
    /// Whether another item, left out for one of them, may have it still.
    fn forget(&mut self, source: SearchSource) -> bool {
        self.hits.remove(&source);
        self.drop_first(|first| first.source == source)
    }

    /// The same for the items `ids` of `source`. Their hits stay listed.
    fn forget_items(&mut self, source: SearchSource, ids: &HashSet<u64>) -> bool {
        self.drop_first(|first| first.source == source && ids.contains(&first.id))
    }

    fn drop_first(&mut self, gone: impl Fn(&FirstItem) -> bool) -> bool {
        let mut others = false;
        self.keys.retain(|_, first| {
            let gone = gone(first);
            others |= gone && first.others;
            !gone
        });
        others
    }

    /// The items of `source` that a finding is listed from.
    fn items(&self, source: SearchSource) -> HashSet<u64> {
        let first = self.keys.values().filter(|first| first.source == source);
        first.map(|first| first.id).collect()
    }

    fn hits(&self) -> usize {
        self.hits.values().sum()
    }
}

impl Run<'_> {
    /// Whether the search goes on after counting one more searched item.
    fn step(&mut self) -> bool {
        self.summary.searched += 1;
        self.progress.searched.fetch_add(1, Ordering::SeqCst);
        !self.stopped()
    }

    fn stopped(&mut self) -> bool {
        if self.progress.is_cancelled() {
            self.summary.cancelled = true;
        }
        self.summary.cancelled || self.summary.truncated
    }

    fn emit(&mut self, hit: SearchHit) {
        if self.stopped() || !self.seen.is_new(self.query.opts.kind, &hit) {
            return;
        }
        self.summary.hits += 1;
        if !(self.on_hit)(hit) {
            self.summary.cancelled = true;
        }
        let most = self.query.opts.max_hits;
        if most != 0 && self.seen.hits() >= most {
            self.summary.truncated = true;
        }
    }

    /// `hit` for each of `found`, which has their place and text.
    fn emit_all(&mut self, hit: SearchHit, found: Vec<Found>) {
        for (location, excerpt) in found {
            self.emit(SearchHit {
                location,
                excerpt,
                ..hit.clone()
            });
        }
    }

    /// Whether an item is among those to search.
    fn wanted(&self, https: bool, host: &str, port: u16, path: &str) -> bool {
        let opts = &self.query.opts;
        (!opts.in_scope_only || self.scope.in_scope_exchange(https, host, port, path))
            && (opts.below.as_ref()).is_none_or(|below| below.covers(https, host, port, path))
    }

    /// Whether the term may be in one of the messages. Of one that is still
    /// in the project file `found` knows, once it was asked for.
    fn worth_reading(
        &self,
        messages: [Option<&Body>; 2],
        found: &mut Option<HashSet<BodyHash>>,
    ) -> bool {
        let filed = |body: &&Body| body.filed_as().is_some();
        let Some(body) = messages.iter().flatten().copied().find(filed) else {
            return true;
        };
        if found.is_none()
            && let Some((_, bodies)) = body.filed_as()
        {
            let (opts, matcher) = (&self.query.opts, &self.query.matcher);
            let progress = self.progress;
            let in_head = opts.in_request_headers || opts.in_response_headers;
            let in_body = opts.in_request_body || opts.in_response_body;
            let test = |message: &[u8]| {
                let (head, body) = split_message(message);
                (in_head && matcher.find(head).is_some())
                    || (in_body && matcher.find(body).is_some())
            };
            let read = |share: f64| {
                let percent = (share * 100.0) as usize;
                progress.file.store(1 + percent.min(100), Ordering::SeqCst);
            };
            read(0.0);
            *found = bodies.matching(&test, &|| progress.is_cancelled(), &read);
            progress.file.store(0, Ordering::SeqCst);
        }
        // Read one by one when they could not be read together.
        let Some(found) = found else { return true };
        (messages.iter().flatten()).any(|body| match body.filed_as() {
            Some((named, _)) => found.contains(&named.hash),
            None => true,
        })
    }

    /// Search the rows of `list` after `place`, which moves to the end.
    fn exchanges(&mut self, list: &ProxyHistory, source: SearchSource, place: &mut Place) {
        // The messages of an opened project are in its file. The first rows are
        // read one by one, which is all that a search for a few hits needs;
        // for the rest the file is read once from end to end.
        let mut found = Filed::default();
        // Rows deleted while the search runs make it neither skip nor repeat
        // others: the walk sees to that.
        place.at = list.walk_by(BATCH, Which::All, |e| {
            place.recent.add(e.id);
            self.exchange(e, source, &mut found);
            if self.step() {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        });
    }

    fn exchange(&mut self, e: &Row, source: SearchSource, filed: &mut Filed) {
        let opts = &self.query.opts;
        // The Scanner's own requests are searched for text, or when asked
        // for: its payloads are no comments or parameters of the site.
        let of_site = opts.kind == SearchKind::Text || e.source != HistSource::Scanner;
        if !(opts.history_source).map_or(of_site, |wanted| wanted == e.source)
            || !self.wanted(e.https, e.host(), e.port, e.path())
        {
            return;
        }
        let (request, response) = (e.request(), e.response());
        let messages = [Some(&request), response.as_ref()];
        filed.read += 1;
        // The other kinds look at decoded messages, which the test for the
        // term on the file's bytes knows nothing of.
        let looked = opts.kind != SearchKind::Text
            || filed.read <= READ_ONE_BY_ONE
            || self.worth_reading(messages, &mut filed.found);
        let found = if looked {
            let service = (e.https, e.host(), e.port);
            (self.query).found_in(service, e.path(), &request, response.as_deref())
        } else {
            verdict(opts, None).into_iter().collect()
        };
        if found.is_empty() {
            return;
        }
        let hit = SearchHit {
            source,
            id: e.id,
            evidence: 0,
            label: String::new(),
            host: e.host().to_string(),
            port: e.port,
            https: e.https,
            method: e.method().to_string(),
            path: e.path().to_string(),
            url: history_url(e),
            status: e.status().to_string(),
            // Not asked of a message that was not read.
            length: if looked {
                response.as_deref().map_or(0, <[u8]>::len)
            } else {
                e.resp_len()
            },
            location: None,
            excerpt: String::new(),
            history_source: Some(e.source),
        };
        self.emit_all(hit, found);
    }

    fn repeater(&mut self, shared: &Shared) {
        let ids: Vec<u64> = shared.repeaters.lock().iter().map(|t| t.id).collect();
        for id in ids {
            // One tab at a time, so the lock is not held while matching.
            let tab = shared
                .repeaters
                .lock()
                .iter()
                .find(|t| t.id == id)
                .map(|t| {
                    (
                        t.name.clone(),
                        t.host.clone(),
                        t.port,
                        t.https,
                        t.request.clone(),
                        t.response.clone(),
                    )
                });
            if let Some((name, host, port, https, request, response)) = tab {
                let (method, path) = request_line(request.as_bytes());
                if self.wanted(https, &host, port, &path) {
                    let found = self.query.found_in(
                        (https, &host, port),
                        &path,
                        request.as_bytes(),
                        response.as_deref(),
                    );
                    if !found.is_empty() {
                        let entry = HistEntry {
                            host: host.clone(),
                            port,
                            https,
                            path,
                            ..Default::default()
                        };
                        let hit = SearchHit {
                            source: SearchSource::Repeater,
                            id,
                            evidence: 0,
                            label: name,
                            url: history_url(&entry),
                            path: entry.path,
                            host,
                            port,
                            https,
                            method,
                            status: response.as_deref().map(status_of).unwrap_or_default(),
                            length: response.as_deref().map_or(0, <[u8]>::len),
                            location: None,
                            excerpt: String::new(),
                            history_source: None,
                        };
                        self.emit_all(hit, found);
                    }
                }
            }
            if !self.step() {
                return;
            }
        }
    }

    fn organizer(&mut self, shared: &Shared) {
        let slot = shared.organizer();
        let ids: Vec<u64> = slot.lock().items.iter().map(|i| i.id).collect();
        for id in ids {
            // The messages are shared handles: the clone is cheap, and the
            // lock is not held while matching.
            let item = slot.lock().get(id).cloned();
            if let Some(item) = item {
                let (host, port, https) = item.http_service();
                let (method, path) = organizer_target(&item);
                if self.wanted(https, &host, port, &path) {
                    let (request, response) = (item.request_bytes(), item.response_bytes());
                    let response = (!response.is_empty()).then_some(response);
                    // The user's own words are searched whatever message
                    // locations are chosen, as an issue's are.
                    let text = format!("{}\n{}", item.name, item.note);
                    let noted = (self.query.opts.kind == SearchKind::Text)
                        .then(|| self.query.matcher.find(text.as_bytes()))
                        .flatten()
                        .map(|(s, e)| (MatchLocation::Note, excerpt(text.as_bytes(), s, e)));
                    let found = match noted {
                        Some(_) => verdict(&self.query.opts, noted).into_iter().collect(),
                        None => {
                            let service = (https, host.as_str(), port);
                            self.query.found_in(service, &path, request, response)
                        }
                    };
                    if !found.is_empty() {
                        let hit = SearchHit {
                            source: SearchSource::Organizer,
                            id,
                            evidence: 0,
                            url: format!("{}{path}", origin_of(https, &host, port)),
                            label: item.name.clone(),
                            path,
                            host,
                            port,
                            https,
                            method,
                            status: response.map(status_of).unwrap_or_default(),
                            length: response.map_or(0, <[u8]>::len),
                            location: None,
                            excerpt: String::new(),
                            history_source: None,
                        };
                        self.emit_all(hit, found);
                    }
                }
            }
            if !self.step() {
                return;
            }
        }
    }

    fn scanner(&mut self, shared: &Shared) {
        let ids: Vec<u64> = shared.issues.lock().iter().map(|i| i.id).collect();
        // Looked up in the traffic once for each host and Host header.
        let mut services = std::collections::HashMap::new();
        for id in ids {
            // Evidence bodies are shared handles: the clone is cheap.
            let issue = shared.issues.lock().iter().find(|i| i.id == id).cloned();
            if let Some(issue) = issue {
                let scope = &self.scope;
                let base = (issue.base_url.as_deref()).and_then(Address::parse);
                let below = self
                    .query
                    .opts
                    .below
                    .as_ref()
                    .is_none_or(|below| match &base {
                        Some(base) => below.covers_issue(base, &issue.path),
                        None => [true, false]
                            .iter()
                            .any(|https| below.covers(*https, &issue.host, 0, &issue.path)),
                    });
                let in_scope = !self.query.opts.in_scope_only
                    || match issue.base_url.as_deref().filter(|u| u.contains("://")) {
                        Some(base) => {
                            let origin = crate::crawl::origin_of(base).unwrap_or_default();
                            scope.in_scope(&format!("{origin}{}", issue.path))
                        }
                        None => scope.in_scope_on_some_port(&issue.host, &issue.path),
                    };
                if in_scope && below {
                    // An issue's own words are searched whatever message
                    // locations are chosen; its evidence follows them.
                    let text = format!(
                        "{}\n{} {}\n{}",
                        issue.name, issue.host, issue.path, issue.detail
                    );
                    let mut evidence = 0;
                    let mut found =
                        self.query.matcher.find(text.as_bytes()).map(|(s, e)| {
                            (MatchLocation::IssueText, excerpt(text.as_bytes(), s, e))
                        });
                    if found.is_none() {
                        for (i, ev) in issue.evidence.iter().enumerate() {
                            found = find_in_exchange(
                                &self.query.matcher,
                                &self.query.opts,
                                &ev.request,
                                ev.response.as_deref(),
                            );
                            if found.is_some() {
                                evidence = i;
                                break;
                            }
                        }
                    }
                    if let Some((location, excerpt)) = verdict(&self.query.opts, found) {
                        let ev = issue.evidence.get(evidence);
                        let request = ev.map_or(&[][..], |ev| &ev.request);
                        let (port, https) = match &issue.base_url {
                            Some(_) => evidence_service(shared, &issue, request),
                            None => *services
                                .entry((issue.host.clone(), host_header(request)))
                                .or_insert_with(|| evidence_service(shared, &issue, request)),
                        };
                        self.emit(SearchHit {
                            source: SearchSource::Scanner,
                            id,
                            evidence,
                            label: issue.name.clone(),
                            path: issue.path.clone(),
                            url: issue.base_url.clone().unwrap_or_else(|| {
                                let origin = origin_of(https, &issue.host, port);
                                format!("{origin}{}", issue.path)
                            }),
                            host: issue.host.clone(),
                            port,
                            https,
                            method: ev.map(|ev| request_line(&ev.request).0).unwrap_or_default(),
                            status: ev
                                .and_then(|ev| ev.response.as_deref())
                                .map(status_of)
                                .unwrap_or_default(),
                            length: ev
                                .and_then(|ev| ev.response.as_deref())
                                .map_or(0, <[u8]>::len),
                            location,
                            excerpt,
                            history_source: None,
                        });
                    }
                }
            }
            if !self.step() {
                return;
            }
        }
    }

    /// Search the messages after `at`, which moves to the end. False when
    /// another history was loaded: `at` is at its start.
    fn websockets(&mut self, shared: &Shared, at: &mut WsCursor) -> bool {
        let read = shared.ws.history.read_new(at, |w| {
            if self.stopped() {
                return None;
            }
            let opts = &self.query.opts;
            let matcher = &self.query.matcher;
            let in_scope = !opts.in_scope_only
                || self.scope.in_scope(&format!("http://{}/", w.host))
                || self.scope.in_scope(&format!("https://{}/", w.host));
            let below = opts.below.as_ref();
            if in_scope && below.is_none_or(|below| below.covers_host(&w.host)) {
                // A message has no head: what the client sent is
                // searched as a request body, what the server sent as a
                // response body, and the handshake by its opcode.
                let from_server = w.direction == "server -> client" || w.opcode == "response";
                let handshake = w.direction == "handshake";
                let found = if handshake && from_server {
                    find_in_exchange(matcher, opts, &[], Some(&w.payload))
                } else if handshake {
                    find_in_exchange(matcher, opts, &w.payload, None)
                } else {
                    let (on, loc) = if from_server {
                        (opts.in_response_body, MatchLocation::ResponseBody)
                    } else {
                        (opts.in_request_body, MatchLocation::RequestBody)
                    };
                    (on && !w.payload.is_empty())
                        .then(|| matcher.find(&w.payload))
                        .flatten()
                        .map(|(s, e)| (loc, excerpt(&w.payload, s, e)))
                };
                if let Some((location, excerpt)) = verdict(opts, found) {
                    self.emit(SearchHit {
                        source: SearchSource::WebSockets,
                        id: w.id,
                        evidence: 0,
                        label: format!("{} ({})", w.direction, w.opcode),
                        host: w.host.clone(),
                        port: 0,
                        https: false,
                        method: String::new(),
                        path: String::new(),
                        url: w.host.clone(),
                        status: String::new(),
                        length: w.payload.len(),
                        location,
                        excerpt,
                        history_source: None,
                    });
                }
            }
            self.step();
            None::<()>
        });
        read.is_some()
    }
}

/// What is known of the messages in a project file: see
/// [`Run::worth_reading`].
#[derive(Default)]
struct Filed {
    found: Option<HashSet<BodyHash>>,
    /// Rows whose messages were asked for.
    read: usize,
}

/// The ids last read from a list. A row is numbered when its exchange starts
/// and appended when it ends, so an id says whether a row was read before to
/// within a few neighbours, which are kept.
#[derive(Clone, Default)]
struct Recent {
    ids: HashSet<u64>,
    newest: u64,
}

impl Recent {
    const KEPT: u64 = 4_096;

    /// Whether `id` is new.
    fn add(&mut self, id: u64) -> bool {
        if id.saturating_add(Self::KEPT) < self.newest {
            return false;
        }
        self.newest = self.newest.max(id);
        let new = self.ids.insert(id);
        if self.ids.len() as u64 > 2 * Self::KEPT {
            let oldest = self.newest.saturating_sub(Self::KEPT);
            self.ids.retain(|id| *id >= oldest);
        }
        new
    }
}

/// How far a search has read one list of exchanges.
struct Place {
    at: Cursor,
    /// Which list it was: [`ProxyHistory::loads`].
    loads: u64,
    recent: Recent,
}

impl Place {
    fn start(list: &ProxyHistory) -> Place {
        Place {
            at: Cursor::default(),
            loads: list.loads(),
            recent: Recent::default(),
        }
    }
}

/// How far a search has read the lists that new items are added to.
struct Places {
    history: Place,
    site_map: Place,
    websockets: WsCursor,
}

impl Places {
    fn start(shared: &Shared) -> Places {
        Places {
            history: Place::start(&shared.history),
            site_map: Place::start(&shared.crawl.items),
            websockets: shared.ws.history.start(),
        }
    }
}

/// A search that has run, with what it takes to go on from there: see
/// [`watch`].
pub struct Kept {
    query: Query,
    places: Places,
    seen: Seen,
    /// It ended before the lists did, because it was told to.
    stopped: bool,
}

/// How many items a search with these tools will look at.
pub fn item_count(shared: &Shared, kind: SearchKind, tools: &SearchTools) -> usize {
    let mut tools = *tools;
    for source in SearchSource::ALL {
        *tools.slot(source) &= kind.looks_in(source);
    }
    let mut n = 0;
    if tools.proxy {
        n += shared.history.len();
    }
    if tools.site_map {
        n += shared.crawl.items.len();
    }
    if tools.repeater {
        n += shared.repeaters.lock().len();
    }
    if tools.organizer {
        n += shared.organizer().lock().items.len();
    }
    if tools.scanner {
        n += shared.issues.lock().len();
    }
    if tools.websockets {
        n += shared.ws.history.len();
    }
    n
}

/// Search the tools of `shared` on the calling thread, handing each hit to
/// `on_hit` (return `false` from it to stop). `scope` decides "in scope"
/// when `opts.in_scope_only` is set. Runs until done, until
/// `progress.cancel()`, or until `opts.max_hits` hits.
///
/// Callers with a user interface use [`start`] instead: a search reads
/// every body it looks at.
pub fn search(
    shared: &Shared,
    opts: &SearchOptions,
    scope: &ScopeRules,
    progress: &SearchProgress,
    on_hit: OnHit<'_>,
) -> Result<SearchSummary, SearchError> {
    let query = Query::new(opts.clone())?;
    Ok(run(shared, query, scope, progress, on_hit).0)
}

fn run(
    shared: &Shared,
    query: Query,
    scope: &ScopeRules,
    progress: &SearchProgress,
    on_hit: OnHit<'_>,
) -> (SearchSummary, Kept) {
    let total = item_count(shared, query.opts.kind, &query.opts.tools);
    progress.total.store(total, Ordering::SeqCst);
    // Taken before anything is read: what comes later is new to a watch.
    let mut places = Places::start(shared);
    let mut seen = Seen::default();
    let mut run = Run {
        query: &query,
        scope,
        progress,
        on_hit,
        summary: SearchSummary::default(),
        seen: &mut seen,
    };
    for source in SearchSource::ALL {
        if !query.looks_in(source) || run.stopped() {
            continue;
        }
        match source {
            SearchSource::Proxy => run.exchanges(&shared.history, source, &mut places.history),
            SearchSource::SiteMap => {
                run.exchanges(&shared.crawl.items, source, &mut places.site_map);
            }
            SearchSource::Repeater => run.repeater(shared),
            SearchSource::Organizer => run.organizer(shared),
            SearchSource::Scanner => run.scanner(shared),
            SearchSource::WebSockets => {
                run.websockets(shared, &mut places.websockets);
            }
        }
    }
    let summary = run.summary;
    let kept = Kept {
        query,
        places,
        seen,
        stopped: summary.cancelled,
    };
    (summary, kept)
}

/// [`search`] with the project's own scope rules, collecting the hits.
pub fn search_all(
    shared: &Shared,
    opts: &SearchOptions,
) -> Result<(Vec<SearchHit>, SearchSummary), SearchError> {
    let scope = shared.scope.lock().clone();
    let mut hits = Vec::new();
    let summary = search(shared, opts, &scope, &SearchProgress::default(), &mut |h| {
        hits.push(h);
        true
    })?;
    Ok((hits, summary))
}

/// The exchange `n` of an issue's evidence, for the tools a user sends it to.
/// Not under the issue list's lock.
pub fn evidence_entry(
    shared: &Shared,
    issue: &webprobe_support::issues::ScanIssue,
    n: usize,
) -> Option<HistEntry> {
    let ev = issue.evidence.get(n)?;
    let (method, path) = request_line(&ev.request);
    let (port, https) = evidence_service(shared, issue, &ev.request);
    Some(HistEntry {
        id: issue.id,
        ts: issue.ts,
        method,
        host: issue.host.clone(),
        port,
        https,
        path,
        status: ev.response.as_deref().map(status_of).unwrap_or_default(),
        resp_len: ev.response.as_deref().map_or(0, <[u8]>::len),
        req_raw: ev.request.to_vec().into(),
        resp_raw: ev.response.as_deref().map(|r| r.to_vec().into()),
        ..Default::default()
    })
}

fn host_header(request: &[u8]) -> Option<String> {
    webprobe_support::util::get_header(&webprobe_support::util::parse_http(request).headers, "Host")
}

/// Port and TLS of an issue's request. The issue keeps neither: the port is
/// that of the request's Host header, and the scheme that of the traffic seen
/// there.
fn evidence_service(
    shared: &Shared,
    issue: &webprobe_support::issues::ScanIssue,
    request: &[u8],
) -> (u16, bool) {
    let given = (issue.base_url.as_deref())
        .and_then(Address::parse)
        .and_then(|base| base.service());
    if let Some(service) = given {
        return service;
    }
    let authority = host_header(request);
    // A check may have put another host there.
    let named = authority.and_then(|a| {
        let (host, port) = crate::net::split_h_p(&a, 0);
        host.eq_ignore_ascii_case(&issue.host).then_some(port)
    });
    let seen = |wanted: &dyn Fn(u16, bool) -> bool| {
        [&shared.history, &shared.crawl.items]
            .into_iter()
            .find_map(|rows| {
                let row = rows.newest(webprobe_session::history::Which::All, 1, |e| {
                    e.host().eq_ignore_ascii_case(&issue.host) && wanted(e.port, e.https)
                });
                row.first().map(|e| (e.port, e.https))
            })
    };
    match named {
        Some(0) => seen(&|port, https| port == if https { 443 } else { 80 }),
        Some(named) => seen(&|port, _| port == named).or(Some((named, named == 443))),
        None => seen(&|_, _| true),
    }
    .unwrap_or((443, true))
}

/// The message behind a hit as a history entry (request and response
/// bytes, service, method, path, status), so the message panes and the
/// "Send to" commands of the other tools apply to it. `None` when the item
/// is gone or carries no message (an issue without evidence).
pub fn hit_entry(shared: &Shared, hit: &SearchHit) -> Option<HistEntry> {
    match hit.source {
        SearchSource::Proxy => shared.history.get(hit.id),
        SearchSource::SiteMap => shared.crawl.items.get(hit.id),
        SearchSource::Repeater => {
            let tabs = shared.repeaters.lock();
            let t = tabs.iter().find(|t| t.id == hit.id)?;
            let (method, path) = request_line(t.request.as_bytes());
            Some(HistEntry {
                id: t.id,
                method,
                host: t.host.clone(),
                port: t.port,
                https: t.https,
                path,
                status: t.response.as_deref().map(status_of).unwrap_or_default(),
                resp_len: t.response.as_deref().map_or(0, <[u8]>::len),
                req_raw: t.request.as_bytes().to_vec().into(),
                resp_raw: t.response.as_deref().map(Into::into),
                ..Default::default()
            })
        }
        SearchSource::Organizer => {
            let item = shared.organizer().lock().get(hit.id)?.clone();
            let (host, port, https) = item.http_service();
            let (method, path) = organizer_target(&item);
            let response = item.response_bytes();
            Some(HistEntry {
                id: item.id,
                ts: item.created,
                method,
                host,
                port,
                https,
                path,
                status: status_of(response),
                resp_len: response.len(),
                req_raw: item.request_bytes().to_vec().into(),
                resp_raw: (!response.is_empty()).then(|| response.to_vec().into()),
                ..Default::default()
            })
        }
        SearchSource::Scanner => {
            let issues = shared.issues.lock();
            let issue = issues.iter().find(|i| i.id == hit.id)?.clone();
            drop(issues);
            evidence_entry(shared, &issue, hit.evidence)
        }
        SearchSource::WebSockets => {
            let w = shared.ws.history.row(hit.id)?;
            let from_server = w.direction == "server -> client" || w.opcode == "response";
            Some(HistEntry {
                id: w.id,
                ts: w.ts,
                host: w.host.clone(),
                resp_len: if from_server { w.payload.len() } else { 0 },
                req_raw: if from_server {
                    Default::default()
                } else {
                    w.payload.clone()
                },
                resp_raw: from_server.then(|| w.payload.clone()),
                ..Default::default()
            })
        }
    }
}

/// What a running search has found so far.
#[derive(Default)]
struct JobState {
    /// Hits not yet taken by the owner.
    fresh: Vec<SearchHit>,
    /// The search as it stands, until a watch takes it.
    kept: Option<Kept>,
    /// Set when the worker has returned.
    outcome: Option<Result<SearchSummary, SearchError>>,
    /// The thread that ran the search.
    thread: Option<std::thread::ThreadId>,
}

/// A search running on a worker thread. Dropping it cancels the search.
pub struct SearchJob {
    progress: Arc<SearchProgress>,
    state: Arc<Mutex<JobState>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

/// Hits the worker gathers before it publishes them and wakes the front
/// end, so a search with many hits does not ask for a repaint per hit.
const PUBLISH_EVERY: usize = 256;

/// Start a search on a worker thread and return at once. The term is
/// compiled here, so a bad regular expression is reported to the caller
/// and no thread starts. The front end is woken ([`Shared::wake`]) when
/// hits arrive and when the search ends.
pub fn start(shared: &Arc<Shared>, opts: SearchOptions) -> Result<SearchJob, SearchError> {
    let query = Query::new(opts)?;
    let progress = Arc::new(SearchProgress::default());
    let state = Arc::new(Mutex::new(JobState::default()));
    let worker = {
        let shared = shared.clone();
        let progress = progress.clone();
        let state = state.clone();
        webprobe_support::util::spawn_contained("search", move || {
            state.lock().thread = Some(std::thread::current().id());
            let scope = shared.scope.lock().clone();
            let mut pending: Vec<SearchHit> = Vec::new();
            let (summary, kept) = run(&shared, query, &scope, &progress, &mut |hit| {
                pending.push(hit);
                if pending.len() >= PUBLISH_EVERY {
                    state.lock().fresh.append(&mut pending);
                    shared.wake();
                }
                true
            });
            {
                let mut st = state.lock();
                st.fresh.append(&mut pending);
                st.kept = Some(kept);
                st.outcome = Some(Ok(summary));
            }
            shared.wake();
        })
    };
    Ok(SearchJob {
        progress,
        state,
        worker: Some(worker),
    })
}

impl SearchJob {
    pub fn progress(&self) -> &SearchProgress {
        &self.progress
    }

    /// Ask the search to stop. It ends at the next item; hits found so far
    /// stay.
    pub fn cancel(&self) {
        self.progress.cancel();
    }

    /// The hits found since the last call.
    pub fn take_hits(&self) -> Vec<SearchHit> {
        std::mem::take(&mut self.state.lock().fresh)
    }

    /// The search as it ended, for [`watch`] to go on with; once.
    pub fn take_kept(&self) -> Option<Kept> {
        self.state.lock().kept.take()
    }

    /// How the search ended, once it has.
    pub fn outcome(&self) -> Option<Result<SearchSummary, SearchError>> {
        self.state.lock().outcome.clone()
    }

    pub fn is_finished(&self) -> bool {
        self.state.lock().outcome.is_some()
    }

    /// The thread the search ran on, once it has started.
    pub fn thread(&self) -> Option<std::thread::ThreadId> {
        self.state.lock().thread
    }

    /// Block until the worker has returned (tests and headless callers; a
    /// user interface polls [`Self::outcome`] instead).
    pub fn wait(&mut self) -> Option<Result<SearchSummary, SearchError>> {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.outcome()
    }
}

impl Drop for SearchJob {
    fn drop(&mut self) {
        self.progress.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::WsEntry;
    use webprobe_support::issues::{ScanEvidence, ScanIssue};

    fn entry(id: u64, host: &str, path: &str, req_body: &str, resp_body: &str) -> HistEntry {
        HistEntry {
            id,
            method: "POST".into(),
            host: host.into(),
            port: 443,
            https: true,
            path: path.into(),
            status: "200".into(),
            req_raw: format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Req-Marker: reqhead{id}\r\n\r\n{req_body}"
            )
            .into_bytes()
            .into(),
            resp_raw: Some(
                format!("HTTP/1.1 200 OK\r\nX-Resp-Marker: resphead{id}\r\n\r\n{resp_body}")
                    .into_bytes()
                    .into(),
            ),
            ..Default::default()
        }
    }

    fn seeded() -> Arc<Shared> {
        let shared = Shared::in_memory();
        shared
            .history
            .push(entry(1, "a.example", "/one", "alpha=1", "Welcome Home"));
        shared
            .history
            .push(entry(2, "b.example", "/two", "beta=2", "token=abc123"));
        shared
            .history
            .push(entry(3, "a.example", "/three", "gamma=3", "nothing"));
        shared
    }

    fn proxy_ids(shared: &Shared, opts: &SearchOptions) -> Vec<u64> {
        let mut opts = opts.clone();
        opts.tools = SearchTools::only(SearchSource::Proxy);
        search_all(shared, &opts)
            .unwrap()
            .0
            .iter()
            .map(|h| h.id)
            .collect()
    }

    #[test]
    fn literal_search_is_case_insensitive_unless_asked() {
        let shared = seeded();
        let mut opts = SearchOptions::text("welcome home");
        assert_eq!(proxy_ids(&shared, &opts), [1]);
        opts.case_sensitive = true;
        assert!(proxy_ids(&shared, &opts).is_empty());
        opts.text = "Welcome Home".into();
        assert_eq!(proxy_ids(&shared, &opts), [1]);
    }

    #[test]
    fn a_literal_term_is_not_read_as_a_regex() {
        let shared = seeded();
        shared
            .history
            .push(entry(4, "c.example", "/four", "", "price: $1.50 (net)"));
        assert_eq!(proxy_ids(&shared, &SearchOptions::text("$1.50 (net)")), [4]);
        // As a literal, "abc.23" has a dot the text does not.
        assert!(proxy_ids(&shared, &SearchOptions::text("abc.23")).is_empty());
    }

    #[test]
    fn regex_search_matches_and_reports_a_bad_pattern() {
        let shared = seeded();
        let mut opts = SearchOptions::text(r"token=[a-z]+\d{3}");
        opts.regex = true;
        assert_eq!(proxy_ids(&shared, &opts), [2]);
        opts.text = "abc.23".into();
        assert_eq!(proxy_ids(&shared, &opts), [2]);
        opts.text = "(unclosed".into();
        let err = search_all(&shared, &opts).unwrap_err();
        assert!(matches!(err, SearchError::BadRegex(_)), "{err}");
        assert!(err.to_string().starts_with("Invalid regular expression"));
        assert!(start(&shared, opts).is_err());
        assert!(search_all(&shared, &SearchOptions::default()).is_err());
    }

    #[test]
    fn negative_match_returns_the_items_without_the_term() {
        let shared = seeded();
        let mut opts = SearchOptions::text("a.example");
        assert_eq!(proxy_ids(&shared, &opts), [1, 3]);
        opts.negative_match = true;
        assert_eq!(proxy_ids(&shared, &opts), [2]);
        let (hits, _) = search_all(&shared, &opts).unwrap();
        assert!(hits[0].location.is_none() && hits[0].excerpt.is_empty());
    }

    #[test]
    fn each_location_is_searched_only_when_chosen() {
        let shared = seeded();
        let none = SearchOptions {
            in_request_headers: false,
            in_request_body: false,
            in_response_headers: false,
            in_response_body: false,
            ..Default::default()
        };
        type Enable = fn(&mut SearchOptions);
        let cases: [(&str, MatchLocation, Enable); 4] = [
            ("reqhead2", MatchLocation::RequestHeaders, |o| {
                o.in_request_headers = true
            }),
            ("beta=2", MatchLocation::RequestBody, |o| {
                o.in_request_body = true
            }),
            ("resphead2", MatchLocation::ResponseHeaders, |o| {
                o.in_response_headers = true
            }),
            ("token=abc123", MatchLocation::ResponseBody, |o| {
                o.in_response_body = true
            }),
        ];
        for (i, (term, location, _)) in cases.iter().enumerate() {
            for (j, (_, _, enable)) in cases.iter().enumerate() {
                let mut opts = none.clone();
                opts.text = (*term).into();
                opts.tools = SearchTools::only(SearchSource::Proxy);
                enable(&mut opts);
                let (hits, _) = search_all(&shared, &opts).unwrap();
                if i == j {
                    assert_eq!(hits.len(), 1, "{term} in its own location");
                    assert_eq!(hits[0].id, 2);
                    assert_eq!(hits[0].location, Some(*location));
                    assert!(hits[0].excerpt.contains(term), "{}", hits[0].excerpt);
                } else {
                    assert!(hits.is_empty(), "{term} found in location {j}");
                }
            }
        }
        let mut opts = none;
        opts.text = "x".into();
        assert!(search_all(&shared, &opts).is_err(), "no location chosen");
    }

    #[test]
    fn in_scope_only_follows_the_scope_rules() {
        let shared = seeded();
        shared.scope.lock().add_origin(true, "b.example", 443);
        let mut opts = SearchOptions::text("HTTP/1.1");
        assert_eq!(proxy_ids(&shared, &opts), [1, 2, 3]);
        opts.in_scope_only = true;
        assert_eq!(proxy_ids(&shared, &opts), [2]);
        // The caller's scope decides, not the project's.
        let mut other = ScopeRules::default();
        other.add_origin(true, "a.example", 443);
        let mut ids = Vec::new();
        search(
            &shared,
            &opts,
            &other,
            &SearchProgress::default(),
            &mut |h| {
                ids.push(h.id);
                true
            },
        )
        .unwrap();
        assert_eq!(ids, [1, 3]);
    }

    /// An issue keeps its host only: it is listed at the port and the
    /// scheme its request went to.
    #[test]
    fn an_issue_is_listed_at_the_service_it_was_found_on() {
        let shared = Shared::in_memory();
        shared.history.push(HistEntry {
            id: 1,
            host: "shop.test".into(),
            port: 9005,
            path: "/".into(),
            ..Default::default()
        });
        let request = b"GET /a HTTP/1.1\r\nHost: shop.test:9005\r\n\r\n";
        let issue = |id: u64, evidence: Vec<ScanEvidence>| ScanIssue {
            id,
            name: "Weak thing".into(),
            host: "shop.test".into(),
            path: "/a".into(),
            evidence,
            ..Default::default()
        };
        shared.issues.lock().extend([
            issue(1, vec![ScanEvidence::new(request, None)]),
            issue(2, Vec::new()),
            ScanIssue {
                base_url: Some("https://shop.test:8443/a".into()),
                ..issue(3, Vec::new())
            },
        ]);
        let (hits, _) = search_all(&shared, &SearchOptions::text("Weak thing")).unwrap();
        let listed: Vec<_> = (hits.iter())
            .map(|h| (h.url.as_str(), h.port, h.https))
            .collect();
        assert_eq!(
            listed,
            [
                ("http://shop.test:9005/a", 9005, false),
                ("http://shop.test:9005/a", 9005, false),
                ("https://shop.test:8443/a", 8443, true),
            ]
        );
    }

    /// An issue without a base URL does not say which port it was on: one of
    /// a site on port 3000 is found when the scope names that port (#1825).
    #[test]
    fn an_issue_without_a_port_is_looked_for_on_the_scopes_ports() {
        let shared = seeded();
        shared.issues.lock().push(ScanIssue {
            id: 9,
            name: "Portless finding".into(),
            host: "app.example".into(),
            path: "/issue".into(),
            ..Default::default()
        });
        let mut opts = SearchOptions::text("Portless finding");
        opts.in_scope_only = true;
        let found = |site: &str, port| {
            let mut scope = ScopeRules::default();
            scope.add_origin(false, site, port);
            let mut n = 0;
            let progress = SearchProgress::default();
            search(&shared, &opts, &scope, &progress, &mut |_| {
                n += 1;
                true
            })
            .unwrap();
            n
        };
        assert_eq!(found("app.example", 3000), 1);
        assert_eq!(found("app.example", 80), 1);
        assert_eq!(found("other.example", 3000), 0);
    }

    #[test]
    fn every_tool_is_searched_and_can_be_left_out() {
        let shared = seeded();
        {
            // A new session has one empty Repeater tab.
            let mut tabs = shared.repeaters.lock();
            let tab = &mut tabs[0];
            tab.id = 7;
            tab.name = "login".into();
            tab.host = "r.example".into();
            tab.port = 8443;
            tab.https = true;
            tab.request = "GET /rep HTTP/1.1\r\nHost: r.example\r\n\r\n".into();
            tab.response = Some(
                b"HTTP/1.1 302 Found\r\n\r\nneedle in repeater"
                    .to_vec()
                    .into(),
            );
        }
        shared.organizer().lock().add_exchange(
            "Kept",
            "",
            b"GET http://o.example:8080/kept?a=1 HTTP/1.1\r\nHost: o.example:8080\r\n\r\n",
            b"HTTP/1.1 201 Created\r\n\r\nneedle in the organizer",
            0,
            ("o.example", 8080, false),
        );
        shared.issues.lock().push(ScanIssue {
            id: 9,
            name: "Reflected needle".into(),
            host: "i.example".into(),
            path: "/issue".into(),
            detail: "plain detail".into(),
            evidence: vec![ScanEvidence {
                request: b"GET /issue HTTP/1.1\r\n\r\n".as_slice().into(),
                response: Some(b"HTTP/1.1 500 Oops\r\n\r\nevidence-only".as_slice().into()),
                request_marks: Vec::new(),
                response_marks: Vec::new(),
            }],
            ..Default::default()
        });
        shared.ws.history.push(WsEntry {
            id: 0,
            ts: 0,
            host: "w.example".into(),
            direction: "server -> client".into(),
            opcode: "text".into(),
            payload: b"{\"msg\":\"needle over ws\"}".as_slice().into(),
            socket: 1,
        });
        shared
            .history
            .push(entry(4, "p.example", "/p", "", "needle in proxy"));
        let crawled = entry(5, "c.example", "/c", "", "needle in a crawled page");
        shared.crawl.items.push(crawled);

        let (hits, summary) = search_all(&shared, &SearchOptions::text("NEEDLE")).unwrap();
        let sources: Vec<SearchSource> = hits.iter().map(|h| h.source).collect();
        assert_eq!(sources, SearchSource::ALL);
        assert_eq!(summary.searched, 4 + 1 + 1 + 1 + 1 + 1);
        assert_eq!(summary.hits, 6);
        let rep = &hits[2];
        assert_eq!(
            (rep.label.as_str(), rep.method.as_str(), rep.status.as_str()),
            ("login", "GET", "302")
        );
        assert_eq!(rep.url, "https://r.example:8443/rep");
        let kept = &hits[3];
        assert_eq!(kept.url, "http://o.example:8080/kept?a=1");
        assert_eq!((kept.label.as_str(), kept.status.as_str()), ("Kept", "201"));
        assert_eq!(hits[4].location, Some(MatchLocation::IssueText));
        assert_eq!(hits[5].location, Some(MatchLocation::ResponseBody));

        // An issue is also found by its evidence, and the hit names it.
        let (hits, _) = search_all(&shared, &SearchOptions::text("evidence-only")).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].status, "500");
        let e = hit_entry(&shared, &hits[0]).unwrap();
        assert!(e.resp_raw.unwrap().ends_with(b"evidence-only"));

        // A server message is a response body: not searched as a request.
        let mut opts = SearchOptions::text("needle");
        opts.in_response_body = false;
        let (hits, _) = search_all(&shared, &opts).unwrap();
        assert_eq!(
            hits.iter().map(|h| h.source).collect::<Vec<_>>(),
            [SearchSource::Scanner]
        );

        for source in SearchSource::ALL {
            let mut opts = SearchOptions::text("needle");
            opts.tools = SearchTools::only(source);
            let (hits, _) = search_all(&shared, &opts).unwrap();
            assert_eq!(hits.len(), 1, "{source:?}");
            assert_eq!(hits[0].source, source);
            let e = hit_entry(&shared, &hits[0]).expect("the hit's message");
            let both = [&e.req_raw[..], e.resp_raw.as_deref().unwrap_or_default()].concat();
            assert!(!both.is_empty(), "{source:?}");
        }
    }

    /// An Organizer item is found by its note too, listed beside the history
    /// row it is a copy of, and kept to the scope and the place searched.
    #[test]
    fn organizer_items_are_found_by_message_and_note() {
        let shared = Shared::in_memory();
        shared
            .history
            .push(entry(1, "p.example", "/p", "", "same body"));
        let raw = b"GET /p HTTP/1.1\r\nHost: p.example\r\n\r\n";
        let binary = b"HTTP/1.1 200 OK\r\n\r\nsame body \xff\xfe";
        let id = shared.organizer().lock().add_exchange(
            "p.example/p",
            "ask Dana about this token",
            raw,
            binary,
            5,
            ("p.example", 443, true),
        );
        let found = |opts: &SearchOptions| {
            let (hits, _) = search_all(&shared, opts).unwrap();
            hits.iter().map(|h| h.source).collect::<Vec<_>>()
        };
        let both = [SearchSource::Proxy, SearchSource::Organizer];
        assert_eq!(found(&SearchOptions::text("same body")), both);

        let mut noted = SearchOptions::text("DANA");
        noted.in_response_body = false;
        let (hits, _) = search_all(&shared, &noted).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location, Some(MatchLocation::Note));
        let e = hit_entry(&shared, &hits[0]).unwrap();
        assert_eq!((e.id, e.port, e.https), (id, 443, true));
        assert_eq!(e.resp_raw.as_deref(), Some(&binary[..]));

        noted.in_scope_only = true;
        assert!(found(&noted).is_empty());
        shared.scope.lock().add_origin(true, "p.example", 443);
        assert_eq!(found(&noted), [SearchSource::Organizer]);
        noted.below = Address::parse("https://p.example/other");
        assert!(found(&noted).is_empty());

        // A parameter is no note, and an item that was deleted has nothing.
        let mut params = SearchOptions::text("Dana");
        params.kind = SearchKind::Parameters;
        assert!(found(&params).is_empty());
        shared.organizer().lock().items.clear();
        assert!(hit_entry(&shared, &hits[0]).is_none());
    }

    #[test]
    fn binary_bodies_are_searched_as_bytes() {
        let shared = Shared::in_memory();
        let mut e = entry(1, "bin.example", "/b", "", "");
        let mut resp = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        resp.extend_from_slice(&[0xff, 0xfe, 0x00, b'M', b'A', b'G', b'I', b'C', 0x80]);
        e.resp_raw = Some(resp.into());
        shared.history.push(e);
        let (hits, _) = search_all(&shared, &SearchOptions::text("magic")).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].excerpt.contains("MAGIC"));
        let mut opts = SearchOptions::text(r"(?-u)\xff\xfe\x00MAGIC");
        opts.regex = true;
        assert_eq!(search_all(&shared, &opts).unwrap().0.len(), 1);
    }

    #[test]
    fn max_hits_stops_the_search_and_progress_counts_items() {
        let shared = Shared::in_memory();
        shared
            .history
            .extend((1..=500u64).map(|i| entry(i, "many.example", "/m", "", "same")));
        let mut opts = SearchOptions::text("same");
        opts.max_hits = 10;
        let (hits, summary) = search_all(&shared, &opts).unwrap();
        assert_eq!(hits.len(), 10);
        assert!(summary.truncated && !summary.cancelled);

        opts.max_hits = 0;
        opts.tools = SearchTools::only(SearchSource::Proxy);
        let progress = SearchProgress::default();
        let scope = ScopeRules::default();
        let mut n = 0;
        let summary = search(&shared, &opts, &scope, &progress, &mut |_| {
            n += 1;
            true
        })
        .unwrap();
        assert_eq!((n, summary.searched), (500, 500));
        assert_eq!((progress.searched(), progress.total()), (500, 500));

        // A cancel from the hit callback's side stops at that item.
        let progress = SearchProgress::default();
        let mut n = 0;
        let summary = search(&shared, &opts, &scope, &progress, &mut |_| {
            n += 1;
            if n == 70 {
                progress.cancel();
            }
            true
        })
        .unwrap();
        assert!(summary.cancelled);
        assert_eq!((n, progress.searched()), (70, 70));
    }

    #[test]
    fn rows_deleted_during_a_search_are_neither_skipped_nor_repeated() {
        let shared = Shared::in_memory();
        shared
            .history
            .extend((1..=300u64).map(|i| entry(i, "d.example", "/d", "", "same")));
        let mut ids = Vec::new();
        let mut removed = false;
        let opts = SearchOptions {
            tools: SearchTools::only(SearchSource::Proxy),
            ..SearchOptions::text("same")
        };
        search(
            &shared,
            &opts,
            &ScopeRules::default(),
            &SearchProgress::default(),
            &mut |h| {
                ids.push(h.id);
                if h.id == 10 && !removed {
                    removed = true;
                    // Rows before, inside and after the batch in hand.
                    shared
                        .history
                        .retain(|e| ![3, 40, 64, 65, 200].contains(&e.id));
                }
                true
            },
        )
        .unwrap();
        let want: Vec<u64> = (1..=300).filter(|i| ![65, 200].contains(i)).collect();
        assert_eq!(ids, want);
    }

    /// The search runs on its own thread: `start` returns while the worker
    /// cannot have looked at a single row (this thread holds the history
    /// lock), and a cancel given then ends it with nothing searched. No
    /// sleeps: the lock orders the two threads.
    #[test]
    fn start_returns_before_the_search_runs_and_cancel_stops_it() {
        let shared = Shared::in_memory();
        shared
            .history
            .extend((1..=20_000u64).map(|i| entry(i, "big.example", "/big", "", "same")));
        let mut started = None;
        // An edit of a row runs with the lock held.
        shared.history.update(1, |_| {
            let job = start(&shared, SearchOptions::text("same")).unwrap();
            assert!(!job.is_finished(), "start returned before the search ran");
            assert_eq!(job.progress().searched(), 0);
            job.cancel();
            started = Some(job);
        });
        let mut job = started.expect("the history has row 1");
        let summary = job.wait().unwrap().unwrap();
        assert!(summary.cancelled);
        assert!(summary.searched <= 1, "{summary:?}");
        assert!(job.take_hits().len() <= 1);
        assert_ne!(job.thread(), Some(std::thread::current().id()));
        assert!(job.thread().is_some());
    }

    #[test]
    fn a_worker_search_delivers_every_hit_and_wakes_the_front_end() {
        let shared = Shared::in_memory();
        shared
            .history
            .extend((1..=1000u64).map(|i| entry(i, "w.example", "/w", "", "same")));
        let wakes = Arc::new(AtomicUsize::new(0));
        let w = wakes.clone();
        shared.set_waker(Arc::new(move || {
            w.fetch_add(1, Ordering::SeqCst);
        }));
        let opts = SearchOptions {
            tools: SearchTools::only(SearchSource::Proxy),
            ..SearchOptions::text("same")
        };
        let mut job = start(&shared, opts).unwrap();
        let summary = job.wait().unwrap().unwrap();
        assert_eq!((summary.hits, summary.searched), (1000, 1000));
        assert!(!summary.cancelled && !summary.truncated);
        assert_eq!(job.take_hits().len(), 1000);
        assert!(job.take_hits().is_empty());
        assert!(wakes.load(Ordering::SeqCst) >= 1);
        assert_eq!(job.progress().total(), 1000);
    }
}
