//! Burp-style Logger: a bounded, newest-first list of HTTP tool traffic.
//!
//! Every entry records one request/response pair with the tool that produced
//! it (`Proxy`, `Repeater`, `Scanner`, ...). The store is a ring buffer capped
//! at `cap` entries; pushing past the cap evicts the oldest entry. Ids are
//! monotonic and are never reused, even after `clear`.
//!
//! A row for traffic that is in the HTTP history keeps the number of its item
//! there and reads the exchange from it ([`Items`], #1696). Only when the item
//! leaves the history does the row get a copy of what it showed
//! ([`Logger::detach`]), and handles to the item's two messages in the on-disk
//! store (#2044). Any other row keeps its exchange itself, with the
//! texts that rows share (tool, method, host, status, MIME type) kept once.

use crate::body::Body;
use crate::hist::Timing;
use std::collections::VecDeque;

/// Default number of entries retained before the oldest is dropped.
pub const DEFAULT_CAP: usize = 5000;

/// Burp's default Logger memory limit for captured messages when its JVM may
/// use at most 1GB (live Burp 2026.7.3 capture filter: "Logger memory limit
/// set to 50MB", #1206). See [`burp_memory_limit`].
pub const DEFAULT_MEMORY_LIMIT: usize = 50 * 1024 * 1024;

/// Burp's default Logger memory limit for a JVM heap ceiling of `max_heap`
/// bytes (burp.Zxu3: 100MB above 1GB, else 50MB; `ProjectDefaults.json`
/// holds 100). Burp's launcher gives the JVM half the machine's RAM
/// (`-XX:MaxRAMPercentage=50` in BurpSuite.vmoptions), so the desktop app
/// passes half of its total memory.
pub fn burp_memory_limit(max_heap: u64) -> usize {
    if max_heap > 1024 * 1024 * 1024 {
        100 * 1024 * 1024
    } else {
        DEFAULT_MEMORY_LIMIT
    }
}

/// "1MB", "512KB", "100B" (Burp's `limit_request_response_size` values) as
/// bytes; None for anything else.
pub fn parse_size_label(s: &str) -> Option<usize> {
    let s = s.trim();
    let (num, mult) = if let Some(n) = s.strip_suffix("MB") {
        (n, 1024 * 1024)
    } else if let Some(n) = s.strip_suffix("KB") {
        (n, 1024)
    } else {
        (s.strip_suffix('B')?, 1)
    };
    num.trim().parse::<usize>().ok()?.checked_mul(mult)
}

/// Burp captures requests and responses up to 1MB each by default; a longer
/// message is stored cut at the cap and marked truncated (#1206).
pub const DEFAULT_MESSAGE_CAP: usize = 1024 * 1024;

/// One captured request/response pair, as the Logger's readers get it and as
/// a tool hands its send in. The Logger keeps less: see [`Logger`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct LogEntry {
    pub id: u64,
    pub ts: u64,
    pub tool: String,
    pub method: String,
    pub host: String,
    pub port: u16,
    /// Whether the request went over TLS (tool rows; proxy rows read it from history).
    pub https: bool,
    pub path: String,
    pub status: String,
    /// 0 for a proxy row whose request was still in the project file when the
    /// row was made: it is then the length of the history item's.
    pub req_len: usize,
    pub resp_len: usize,
    pub mime: String,
    pub source: String,
    /// The proxy history item this row mirrors; its messages are read from
    /// there. `None` for rows sent by a tool.
    pub hist_id: Option<u64>,
    /// The messages of a tool row (Repeater, Intruder, Scanner, ...). Each is
    /// cut at the capture cap, and the oldest rows drop them once the stored
    /// messages pass the memory limit.
    pub request: Option<Body>,
    pub response: Option<Body>,
    /// The user's note on this row (Burp's "Notes" column). Empty for none.
    pub note: String,
    /// The user's row highlight, an index into Burp's nine highlight colours.
    pub highlight: Option<u8>,
    /// The stored request or response was cut at the capture cap.
    pub truncated: bool,
    /// F-26 (#1317): stable identity for the team-server design (decision
    /// D1). One exchange has one identity: a row mirrored from proxy
    /// history (`hist_id = Some`) arrives carrying the history item's uuid
    /// and keeps it; a tool row (`hist_id = None`) gets its own at push
    /// under the `f26` feature, and a row with none gains one on first
    /// annotation. Never an ordering signal.
    pub item_uuid: Option<String>,
    /// When the request went out and how long the response took (Burp's
    /// `timingData()` on a Logger item). Tool rows carry their own; rows
    /// mirrored from Proxy history read the history item's.
    pub timing: Option<crate::hist::Timing>,
    /// The server's address, of a proxied row; a tool's row has that of its
    /// connection (see [`LogEntry::address`]).
    pub ip: String,
    /// How many parameters the request has (Burp's "Param count"). `None`
    /// when it was not counted: it was not at hand, or is very long.
    pub param_count: Option<u32>,
    /// The scan task whose Scanner sent this row, 0 for none: a task's
    /// own Logger on the Dashboard shows only its rows, as Burp's does.
    pub task: u64,
}

impl LogEntry {
    /// The connection the request went over; `None` when it is not known.
    pub fn connection(&self) -> Option<u32> {
        self.timing.map(|t| t.connection).filter(|n| *n != 0)
    }

    /// The address the request went to; empty when it is not known.
    pub fn address(&self) -> String {
        let peer = || crate::connections::peer(self.connection()?);
        match peer() {
            Some(ip) => ip.to_string(),
            None => self.ip.clone(),
        }
    }
}

fn yes() -> bool {
    true
}

/// The Logger's capture filter: which exchanges become rows at all (Burp's
/// `logger.capture_filter`, in its key names). What is not captured is not
/// stored, unlike the view filter, which only hides rows.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureFilter {
    /// Off: everything is captured, whatever the rules below say.
    #[serde(default = "yes")]
    pub capture_enabled: bool,
    #[serde(default)]
    pub by_mime_type: CaptureMime,
    #[serde(default)]
    pub by_status_code: CaptureStatus,
    #[serde(default)]
    pub by_request_type: CaptureRequestType,
    #[serde(default)]
    pub by_tool: CaptureTool,
    #[serde(default)]
    pub by_search: CaptureSearch,
}

impl Default for CaptureFilter {
    fn default() -> Self {
        CaptureFilter {
            capture_enabled: true,
            by_mime_type: CaptureMime::default(),
            by_status_code: CaptureStatus::default(),
            by_request_type: CaptureRequestType::default(),
            by_tool: CaptureTool::default(),
            by_search: CaptureSearch::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureMime {
    #[serde(default = "yes")]
    pub capture_html: bool,
    #[serde(default = "yes")]
    pub capture_script: bool,
    #[serde(default = "yes")]
    pub capture_xml: bool,
    #[serde(default = "yes")]
    pub capture_css: bool,
    #[serde(default = "yes")]
    pub capture_other_text: bool,
    #[serde(default = "yes")]
    pub capture_images: bool,
    #[serde(default = "yes")]
    pub capture_flash: bool,
    #[serde(default = "yes")]
    pub capture_other_binary: bool,
}

impl Default for CaptureMime {
    fn default() -> Self {
        CaptureMime {
            capture_html: true,
            capture_script: true,
            capture_xml: true,
            capture_css: true,
            capture_other_text: true,
            capture_images: true,
            capture_flash: true,
            capture_other_binary: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureStatus {
    #[serde(default = "yes")]
    pub capture_2xx: bool,
    #[serde(default = "yes")]
    pub capture_3xx: bool,
    #[serde(default = "yes")]
    pub capture_4xx: bool,
    #[serde(default = "yes")]
    pub capture_5xx: bool,
}

impl Default for CaptureStatus {
    fn default() -> Self {
        CaptureStatus {
            capture_2xx: true,
            capture_3xx: true,
            capture_4xx: true,
            capture_5xx: true,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureRequestType {
    #[serde(default)]
    pub capture_only_in_scope_items: bool,
    #[serde(default)]
    pub discard_items_without_responses: bool,
    #[serde(default)]
    pub capture_only_parameterized_requests: bool,
}

/// Tools whose traffic is not captured, by name (compared without case).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureTool {
    #[serde(default)]
    pub dropped: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureSearch {
    #[serde(default)]
    pub term: String,
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default)]
    pub negative_search: bool,
}

impl CaptureSearch {
    /// The term as a regular expression; None when it is not one. The last
    /// one is kept, since a filter asks for it with every message (#1793).
    fn compiled(&self) -> Option<regex::bytes::Regex> {
        type Last = Option<(String, bool, Option<regex::bytes::Regex>)>;
        static LAST: crate::sync::Mutex<Last> = crate::sync::Mutex::new(None);
        let mut last = LAST.lock();
        if let Some((term, case_sensitive, re)) = &*last
            && *term == self.term
            && *case_sensitive == self.case_sensitive
        {
            return re.clone();
        }
        let re = regex::bytes::RegexBuilder::new(&self.term)
            .case_insensitive(!self.case_sensitive)
            .dot_matches_new_line(true)
            .build()
            .ok();
        *last = Some((self.term.clone(), self.case_sensitive, re.clone()));
        re
    }
}

/// What the capture filter looks at in one exchange.
#[derive(Clone, Copy, Debug, Default)]
pub struct CaptureRow<'a> {
    pub tool: &'a str,
    /// Status code text; empty when no response arrived.
    pub status: &'a str,
    /// The response's `type/subtype`, or a URL extension; empty if unknown.
    pub mime: &'a str,
    pub in_scope: bool,
    pub parameterized: bool,
    pub request: &'a [u8],
    pub response: &'a [u8],
}

impl CaptureFilter {
    /// True when the filter captures everything (Burp's defaults).
    pub fn is_default(&self) -> bool {
        *self == CaptureFilter::default()
    }

    /// Whether an exchange becomes a Logger row.
    pub fn accepts(&self, row: &CaptureRow) -> bool {
        !self.capture_enabled || (self.accepts_listed(row) && self.search_ok(row))
    }

    /// [`Self::accepts`] by everything but the search term, which alone looks
    /// at the messages.
    pub fn accepts_listed(&self, row: &CaptureRow) -> bool {
        if !self.capture_enabled {
            return true;
        }
        if self
            .by_tool
            .dropped
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case(row.tool))
        {
            return false;
        }
        let t = &self.by_request_type;
        if (t.capture_only_in_scope_items && !row.in_scope)
            || (t.capture_only_parameterized_requests && !row.parameterized)
            || (t.discard_items_without_responses && row.status.is_empty())
        {
            return false;
        }
        let s = &self.by_status_code;
        let status_ok = match row.status.as_bytes().first() {
            Some(b'2') => s.capture_2xx,
            Some(b'3') => s.capture_3xx,
            Some(b'4') => s.capture_4xx,
            Some(b'5') => s.capture_5xx,
            _ => true,
        };
        status_ok && self.mime_ok(row.mime)
    }

    fn mime_ok(&self, mime: &str) -> bool {
        let m = &self.by_mime_type;
        let mime = mime.trim().trim_start_matches('.').to_ascii_lowercase();
        let has = |words: &[&str]| words.iter().any(|w| mime.contains(w));
        if mime.is_empty() {
            true
        } else if has(&["html"]) {
            m.capture_html
        } else if has(&["javascript", "ecmascript", "json"]) || mime == "js" {
            m.capture_script
        } else if has(&["xml"]) && !has(&["svg"]) {
            m.capture_xml
        } else if has(&["css"]) {
            m.capture_css
        } else if has(&["flash"]) || mime == "swf" {
            m.capture_flash
        } else if mime.starts_with("image/")
            || ["png", "gif", "jpg", "jpeg", "ico", "svg", "bmp", "webp"].contains(&mime.as_str())
        {
            m.capture_images
        } else if mime.starts_with("text/") || mime == "txt" {
            m.capture_other_text
        } else {
            m.capture_other_binary
        }
    }

    fn search_ok(&self, row: &CaptureRow) -> bool {
        let s = &self.by_search;
        if s.term.is_empty() {
            return true;
        }
        let found = if s.regex {
            // A term that is not a regex matches nothing rather than
            // everything: the filter stays as narrow as it was written.
            s.compiled()
                .is_some_and(|re| re.is_match(row.request) || re.is_match(row.response))
        } else {
            let needle = s.term.as_bytes();
            let contains = |hay: &[u8]| {
                hay.windows(needle.len()).any(|w| {
                    if s.case_sensitive {
                        w == needle
                    } else {
                        w.eq_ignore_ascii_case(needle)
                    }
                })
            };
            contains(row.request) || contains(row.response)
        };
        found != s.negative_search
    }

    /// The rules in force, for the line above the Logger table; empty for
    /// the defaults.
    pub fn summary(&self) -> String {
        if !self.capture_enabled || self.is_default() {
            return String::new();
        }
        let mut parts = Vec::new();
        let t = &self.by_request_type;
        if t.capture_only_in_scope_items {
            parts.push("in-scope items only".to_string());
        }
        if t.capture_only_parameterized_requests {
            parts.push("parameterized requests only".to_string());
        }
        if t.discard_items_without_responses {
            parts.push("discarding items without responses".to_string());
        }
        if self.by_mime_type != CaptureMime::default() {
            parts.push("some MIME types not captured".to_string());
        }
        if self.by_status_code != CaptureStatus::default() {
            parts.push("some status codes not captured".to_string());
        }
        if !self.by_tool.dropped.is_empty() {
            parts.push(format!("not capturing {}", self.by_tool.dropped.join(", ")));
        }
        if !self.by_search.term.is_empty() {
            parts.push(format!(
                "{} \"{}\"",
                if self.by_search.negative_search {
                    "not matching"
                } else {
                    "matching"
                },
                self.by_search.term
            ));
        }
        parts.join("; ")
    }
}

/// The view filter's ticks: Burp's "Filter by request type" and "Filter by
/// annotation". None is on at first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct LogTicks {
    /// The scope is the project's: who has it asks, see [`LogQuery::matches`].
    pub in_scope_only: bool,
    pub hide_without_response: bool,
    pub only_parameterized: bool,
    pub only_notes: bool,
    pub only_highlighted: bool,
}

impl LogTicks {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn matches(&self, e: &LogEntry) -> bool {
        let has_params = || e.param_count.is_some_and(|n| n > 0) || e.path.contains('?');
        !(self.hide_without_response && e.status.is_empty() && e.resp_len == 0)
            && (!self.only_parameterized || has_params())
            && (!self.only_notes || !e.note.is_empty())
            && (!self.only_highlighted || e.highlight.is_some())
    }
}

/// Filter applied to the log view. All set fields must match.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogQuery {
    /// Case-insensitive substring over host, path, method and status.
    pub text: String,
    /// Exact (case-insensitive) tool name, e.g. `Proxy`.
    pub tool: Option<String>,
    /// Status class, 1-5 (i.e. `4` matches 400-499).
    pub status_class: Option<u8>,
    /// Case-insensitive substring of the MIME type.
    pub mime: String,
    /// Burp's `by_method` ticks.
    pub methods: crate::method_filter::MethodFilter,
    pub ticks: LogTicks,
}

impl LogQuery {
    /// True when the query accepts every entry.
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
            && self.tool.as_deref().is_none_or(|t| t.trim().is_empty())
            && self.status_class.is_none()
            && self.mime.trim().is_empty()
            && self.methods.is_all()
            && self.ticks.is_empty()
    }

    /// Whether `e` passes, but for the scope, which is not known here.
    fn matches(&self, e: &LogEntry) -> bool {
        if !self.methods.shows(&e.method) || !self.ticks.matches(e) {
            return false;
        }
        let text = self.text.trim();
        if !text.is_empty() {
            let needle = text.to_lowercase();
            let hay = |s: &str| s.to_lowercase().contains(&needle);
            if !(hay(&e.host) || hay(&e.path) || hay(&e.method) || hay(&e.status)) {
                return false;
            }
        }
        if let Some(tool) = self
            .tool
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            && !e.tool.eq_ignore_ascii_case(tool)
        {
            return false;
        }
        if let Some(class) = self.status_class {
            let matches_class = e
                .status
                .chars()
                .next()
                .and_then(|c| c.to_digit(10))
                .map(|d| d == u32::from(class))
                .unwrap_or(false);
            if !matches_class {
                return false;
            }
        }
        let mime = self.mime.trim();
        !(!mime.is_empty() && !e.mime.to_lowercase().contains(&mime.to_lowercase()))
    }
}

/// Where the Logger reads the history items its proxied rows refer to
/// (#1696). A row for traffic that is in the HTTP history keeps the item's
/// number, not a copy of what the history already holds of it.
pub trait Items {
    /// Write what the history item `hist_id` says of its exchange into
    /// `row`: time, method, host, port, scheme, path, status, response
    /// length, MIME type and timing. False when there is no such item.
    fn fill(&self, hist_id: u64, row: &mut LogEntry) -> bool;

    /// The request and the response of the history item, as handles to
    /// where they are stored: for a row whose item leaves the history
    /// (#2044). Nothing is read for them.
    fn messages(&self, _hist_id: u64) -> (Option<Body>, Option<Body>) {
        (None, None)
    }
}

/// No history at hand: only what the Logger keeps itself is read.
impl Items for () {
    fn fill(&self, _: u64, _: &mut LogEntry) -> bool {
        false
    }
}

/// The few texts that the rows of the Logger's own have in common (tool,
/// method, host, status, MIME type, source), each kept once.
#[derive(Debug, Default)]
struct Names {
    texts: Vec<std::sync::Arc<str>>,
    numbers: std::collections::HashMap<std::sync::Arc<str>, u32>,
}

impl Names {
    fn number(&mut self, text: &str) -> u32 {
        if let Some(n) = self.numbers.get(text) {
            return *n;
        }
        let n = self.texts.len() as u32;
        let text: std::sync::Arc<str> = text.into();
        self.texts.push(text.clone());
        self.numbers.insert(text, n);
        n
    }

    fn get(&self, number: u32) -> &str {
        self.texts.get(number as usize).map_or("", |t| t)
    }
}

/// What a row keeps of an exchange the history does not hold, or no longer
/// does: a tool's send, a row read from a project, a proxied row whose item
/// left the history.
#[derive(Debug)]
struct Own {
    ts: u64,
    task: u64,
    resp_len: usize,
    /// `sent_ms`, `start_nanos` and `end_nanos` of the timing. Its connection
    /// stands with the small fields, where it takes no more room.
    timing: Option<(u64, Option<u64>, Option<u64>)>,
    path: Box<str>,
    request: Option<Body>,
    response: Option<Body>,
    /// Bytes of the two messages that count against the memory limit.
    held: usize,
    tool: u32,
    method: u32,
    host: u32,
    status: u32,
    mime: u32,
    source: u32,
    connection: u32,
    port: u16,
    https: bool,
}

impl Own {
    fn body_len(&self) -> usize {
        self.held
    }
}

/// What a message counts against the memory limit. One that would have to
/// be read from a project file counts nothing: the engine hands in none
/// (it would hold the file open), and none is read here.
fn held(msg: &Option<Body>) -> usize {
    (msg.as_ref().filter(|b| b.is_at_hand())).map_or(0, |b| b.len())
}

/// What few rows have: the user's note and the row's stable identity.
#[derive(Debug, Default)]
struct Extra {
    note: String,
    item_uuid: Option<String>,
}

/// `param_count` of a row whose parameters were not counted.
const NOT_COUNTED: u32 = u32::MAX;

/// A row as the Logger keeps it: 48 bytes. A proxied row has no more than
/// that while its item is in the history.
#[derive(Debug)]
struct Row {
    id: u64,
    /// The history item of a proxied row; 0 for none.
    hist_id: u64,
    req_len: u32,
    param_count: u32,
    highlight: Option<u8>,
    truncated: bool,
    /// `None`: the row is read from its history item.
    own: Option<Box<Own>>,
    extra: Option<Box<Extra>>,
}

impl Row {
    fn body_len(&self) -> usize {
        self.own.as_ref().map_or(0, |own| own.body_len())
    }

    fn extra(&mut self) -> &mut Extra {
        self.extra.get_or_insert_default()
    }
}

/// The user's marks on a row, for [`Logger::annotate`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    /// Burp's "Notes" column. Empty for none.
    pub note: String,
    /// An index into Burp's nine highlight colours.
    pub highlight: Option<u8>,
}

/// Bounded log store, oldest row first; [`Logger::snapshot`] reverses it.
#[derive(Debug)]
pub struct Logger {
    rows: VecDeque<Row>,
    names: Names,
    /// How many names there may be before those no row uses are dropped.
    names_limit: usize,
    pub next_id: u64,
    pub cap: usize,
    /// Messages kept across all rows, in bytes, before the oldest rows lose
    /// theirs (Burp's "Logger memory limit").
    pub memory_limit: usize,
    /// Longest request and response stored per row.
    pub request_cap: usize,
    pub response_cap: usize,
    /// Which exchanges are captured at all; consulted by whoever mirrors
    /// traffic into the Logger, before [`Logger::push`].
    pub capture: CaptureFilter,
    /// Ids of the rows that still hold message bytes, oldest first.
    with_bodies: VecDeque<u64>,
    /// Bytes of message held by the rows in `with_bodies`.
    body_bytes: usize,
    /// Bumped by every change but a new row, so a view can keep its filtered
    /// and sorted rows and add those from the `next_id` it knew (#1877).
    pub revision: u64,
}

/// `msg` cut to `cap` bytes; the flag says whether it was cut. A message in
/// the on-disk store is not copied for it, and one still in a project file
/// is left whole: it is not read for this.
fn capped(msg: Option<Body>, cap: usize) -> (Option<Body>, bool) {
    match msg {
        Some(b) if b.is_at_hand() && b.len() > cap => (Some(b.part(0, cap)), true),
        other => (other, false),
    }
}

/// "50MB", "1MB", "512KB": the capture filter's wording for a byte limit.
pub fn size_label(bytes: usize) -> String {
    const MB: usize = 1024 * 1024;
    if bytes >= MB && bytes.is_multiple_of(MB) {
        format!("{}MB", bytes / MB)
    } else if bytes >= 1024 {
        format!("{}KB", bytes / 1024)
    } else {
        format!("{bytes}B")
    }
}

/// The fewest names kept before the unused ones are looked for.
const NAMES_FLOOR: usize = 256;

impl Logger {
    /// New logger retaining at most `cap` entries; `0` means [`DEFAULT_CAP`].
    pub fn new(cap: usize) -> Self {
        Self {
            rows: VecDeque::new(),
            names: Names::default(),
            names_limit: NAMES_FLOOR,
            next_id: 1,
            cap: if cap == 0 { DEFAULT_CAP } else { cap },
            memory_limit: DEFAULT_MEMORY_LIMIT,
            request_cap: DEFAULT_MESSAGE_CAP,
            response_cap: DEFAULT_MESSAGE_CAP,
            capture: CaptureFilter::default(),
            with_bodies: VecDeque::new(),
            body_bytes: 0,
            revision: 0,
        }
    }

    /// The capture filter line Burp shows above the Logger table.
    pub fn capture_filter_text(&self) -> String {
        let rules = self.capture.summary();
        format!(
            "Logger memory limit set to {} | Capturing requests up to {}; capturing responses up to {}{}{}",
            size_label(self.memory_limit),
            size_label(self.request_cap),
            size_label(self.response_cap),
            if rules.is_empty() { "" } else { " | " },
            rules
        )
    }

    /// Append `entry` as a row of the Logger's own, assigning it a fresh id.
    /// Returns that id. The oldest row is evicted when the cap is exceeded.
    pub fn push(&mut self, entry: LogEntry) -> u64 {
        let id = self.next_id;
        self.put(id, entry);
        id
    }

    /// Append a row with the id `entry` has: for the rows of a saved project.
    /// The ids must rise. A row that says of its history item what `items`
    /// says of it is read from there again.
    pub fn push_saved(&mut self, entry: LogEntry, items: &impl Items) {
        let mut item = LogEntry {
            tool: PROXY_TOOL.to_string(),
            source: PROXY_SOURCE.to_string(),
            ..Default::default()
        };
        // The scheme is left out: rows saved before #1696 did not have it.
        let listed = |e: &LogEntry| {
            let texts = [&e.tool, &e.source, &e.method, &e.host, &e.path, &e.status];
            let texts = texts.map(String::clone);
            (texts, e.mime.clone(), e.ts, e.port, e.resp_len, e.timing)
        };
        let of_item = entry.request.is_none()
            && entry.response.is_none()
            && !entry.truncated
            && entry.task == 0
            && entry.hist_id.is_some_and(|id| items.fill(id, &mut item))
            && listed(&entry) == listed(&item);
        if !of_item {
            return self.put(entry.id, entry);
        }
        let id = self.push_item(
            entry.hist_id.unwrap_or(0),
            entry.req_len,
            entry.param_count,
            entry.item_uuid,
        );
        let last = self.rows.len() - 1;
        let row = &mut self.rows[last];
        row.id = entry.id;
        row.highlight = entry.highlight;
        if !entry.note.is_empty() {
            row.extra().note = entry.note;
        }
        self.next_id = id.max(entry.id).saturating_add(1);
    }

    fn put(&mut self, id: u64, mut entry: LogEntry) {
        self.next_id = self.next_id.max(id.saturating_add(1));
        // F-26 (#1317): stable identity at capture (design D1). A row
        // mirrored from proxy history arrives with the history item's uuid
        // and keeps it (one exchange, one identity); only a row with none
        // gets a fresh one. Without the `f26` feature the field stays
        // `None` and nothing changes.
        #[cfg(feature = "f26")]
        if entry.item_uuid.is_none() {
            entry.item_uuid = Some(crate::ids::new_item_uuid());
        }
        let (request, cut_req) = capped(entry.request.take(), self.request_cap);
        let (response, cut_resp) = capped(entry.response.take(), self.response_cap);
        entry.request = request;
        entry.response = response;
        entry.truncated |= cut_req || cut_resp;
        let row = self.kept(id, entry);
        let size = row.body_len();
        self.add(row);
        if size > 0 {
            self.with_bodies.push_back(id);
            self.body_bytes += size;
            self.shed_messages();
        }
        if self.names.texts.len() > self.names_limit {
            self.drop_unused_names();
        }
    }

    /// Past the memory limit the oldest rows stay listed but lose their
    /// messages, newest kept (Burp's memory limit, #1206).
    fn shed_messages(&mut self) {
        while self.body_bytes > self.memory_limit && self.with_bodies.len() > 1 {
            let Some(old) = self.with_bodies.pop_front() else {
                break;
            };
            if let Some(i) = self.place(old)
                && let Some(own) = &mut self.rows[i].own
            {
                self.body_bytes = self.body_bytes.saturating_sub(own.body_len());
                own.request = None;
                own.response = None;
                own.held = 0;
            }
        }
    }

    /// Append a row for the history item `hist_id`, which [`Items`] reads the
    /// exchange from: the Logger keeps the item's number and what the history
    /// does not say of it. Returns the row's id.
    pub fn push_item(
        &mut self,
        hist_id: u64,
        req_len: usize,
        param_count: Option<u32>,
        item_uuid: Option<String>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        #[cfg(feature = "f26")]
        let item_uuid = item_uuid.or_else(|| Some(crate::ids::new_item_uuid()));
        self.add(Row {
            id,
            hist_id,
            req_len: u32::try_from(req_len).unwrap_or(u32::MAX),
            param_count: param_count.map_or(NOT_COUNTED, |n| n.min(NOT_COUNTED - 1)),
            highlight: None,
            truncated: false,
            own: None,
            extra: item_uuid.map(|uuid| {
                Box::new(Extra {
                    note: String::new(),
                    item_uuid: Some(uuid),
                })
            }),
        });
        id
    }

    /// `entry` as a row of the Logger's own.
    fn kept(&mut self, id: u64, entry: LogEntry) -> Row {
        let names = &mut self.names;
        let own = Own {
            ts: entry.ts,
            task: entry.task,
            resp_len: entry.resp_len,
            timing: (entry.timing).map(|t| (t.sent_ms, t.start_nanos, t.end_nanos)),
            connection: entry.timing.map_or(0, |t| t.connection),
            path: entry.path.into(),
            held: held(&entry.request) + held(&entry.response),
            request: entry.request,
            response: entry.response,
            tool: names.number(&entry.tool),
            method: names.number(&entry.method),
            host: names.number(&entry.host),
            status: names.number(&entry.status),
            mime: names.number(&entry.mime),
            source: names.number(&entry.source),
            port: entry.port,
            https: entry.https,
        };
        let extra = (!entry.note.is_empty() || entry.item_uuid.is_some()).then(|| {
            Box::new(Extra {
                note: entry.note,
                item_uuid: entry.item_uuid,
            })
        });
        Row {
            id,
            hist_id: entry.hist_id.unwrap_or(0),
            req_len: u32::try_from(entry.req_len).unwrap_or(u32::MAX),
            param_count: (entry.param_count).map_or(NOT_COUNTED, |n| n.min(NOT_COUNTED - 1)),
            highlight: entry.highlight,
            truncated: entry.truncated,
            own: Some(Box::new(own)),
            extra,
        }
    }

    fn add(&mut self, row: Row) {
        self.rows.push_back(row);
        while self.rows.len() > self.cap {
            if let Some(gone) = self.rows.pop_front() {
                self.body_bytes = self.body_bytes.saturating_sub(gone.body_len());
                // Both lists are in the order of the ids.
                while self
                    .with_bodies
                    .front()
                    .is_some_and(|&held| held <= gone.id)
                {
                    self.with_bodies.pop_front();
                }
            }
        }
    }

    /// Keep only the names a row uses. A long run with ever new hosts would
    /// otherwise keep every one of them.
    fn drop_unused_names(&mut self) {
        let mut names = Names::default();
        let old = std::mem::take(&mut self.names);
        for own in self.rows.iter_mut().filter_map(|row| row.own.as_mut()) {
            for n in [
                &mut own.tool,
                &mut own.method,
                &mut own.host,
                &mut own.status,
                &mut own.mime,
                &mut own.source,
            ] {
                *n = names.number(old.get(*n));
            }
        }
        self.names_limit = NAMES_FLOOR.max(2 * names.texts.len());
        self.names = names;
    }

    /// Where the row with `id` is. Ids only grow, so the rows are sorted by id.
    fn place(&self, id: u64) -> Option<usize> {
        self.rows.binary_search_by_key(&id, |row| row.id).ok()
    }

    /// The row as its readers get it: a proxied row from its history item
    /// in `items`, any other from what the Logger keeps.
    fn entry(&self, row: &Row, items: &impl Items) -> LogEntry {
        let extra = row.extra.as_deref();
        let mut entry = LogEntry {
            id: row.id,
            req_len: row.req_len as usize,
            hist_id: (row.hist_id != 0).then_some(row.hist_id),
            note: extra.map_or_else(String::new, |x| x.note.clone()),
            highlight: row.highlight,
            truncated: row.truncated,
            item_uuid: extra.and_then(|x| x.item_uuid.clone()),
            param_count: (row.param_count != NOT_COUNTED).then_some(row.param_count),
            ..Default::default()
        };
        match &row.own {
            Some(own) => {
                let name = |n: u32| self.names.get(n).to_string();
                entry.ts = own.ts;
                entry.task = own.task;
                entry.resp_len = own.resp_len;
                entry.timing = (own.timing).map(|(sent_ms, start_nanos, end_nanos)| Timing {
                    sent_ms,
                    start_nanos,
                    end_nanos,
                    connection: own.connection,
                });
                entry.path = own.path.to_string();
                entry.request = own.request.clone();
                entry.response = own.response.clone();
                entry.tool = name(own.tool);
                entry.method = name(own.method);
                entry.host = name(own.host);
                entry.status = name(own.status);
                entry.mime = name(own.mime);
                entry.source = name(own.source);
                entry.port = own.port;
                entry.https = own.https;
            }
            None => {
                entry.tool = PROXY_TOOL.to_string();
                entry.source = PROXY_SOURCE.to_string();
                // An item that is not there leaves the row without its
                // exchange. Whoever removes items from a history detaches
                // the rows first ([`Self::detach`]).
                items.fill(row.hist_id, &mut entry);
            }
        }
        entry
    }

    /// The row with this id, if it is still retained.
    pub fn get(&self, id: u64, items: &impl Items) -> Option<LogEntry> {
        self.place(id).map(|i| self.entry(&self.rows[i], items))
    }

    /// The rows with an id in `ids`, oldest first.
    pub fn rows<'a, I: Items>(
        &'a self,
        ids: impl std::ops::RangeBounds<u64>,
        items: &'a I,
    ) -> impl DoubleEndedIterator<Item = LogEntry> + 'a {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let from = match ids.start_bound() {
            Included(id) => self.rows.partition_point(|row| row.id < *id),
            Excluded(id) => self.rows.partition_point(|row| row.id <= *id),
            Unbounded => 0,
        };
        let to = match ids.end_bound() {
            Included(id) => self.rows.partition_point(|row| row.id <= *id),
            Excluded(id) => self.rows.partition_point(|row| row.id < *id),
            Unbounded => self.rows.len(),
        };
        (self.rows.range(from..to.max(from))).map(move |row| self.entry(row, items))
    }

    /// The ids of the rows, oldest first.
    pub fn ids(&self) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.rows.iter().map(|row| row.id)
    }

    /// The id of the oldest row.
    pub fn oldest_id(&self) -> Option<u64> {
        self.rows.front().map(|row| row.id)
    }

    /// The tool of every row, oldest first, for a list of the tools there
    /// are. No history item is read for it.
    pub fn tools(&self) -> impl Iterator<Item = &str> + '_ {
        self.rows.iter().map(|row| match &row.own {
            Some(own) => self.names.get(own.tool),
            None => PROXY_TOOL,
        })
    }

    /// Whether any row is read from its history item.
    pub fn refers(&self) -> bool {
        self.rows.iter().any(|row| row.own.is_none())
    }

    /// Give the rows that are read from the history items `leaving` selects
    /// a copy of what `items` says of them, before those items go: the rows
    /// then show what they showed, as the Logger's own. Returns how many.
    pub fn detach(&mut self, items: &impl Items, mut leaving: impl FnMut(u64) -> bool) -> usize {
        let mut detached = 0;
        for i in 0..self.rows.len() {
            let row = &self.rows[i];
            if row.own.is_some() || !leaving(row.hist_id) {
                continue;
            }
            let mut entry = self.entry(row, items);
            // The messages too, where they are stored (#2044). The item is
            // gone, and its number may be given to another: the row no
            // longer has it.
            let (request, response) = items.messages(row.hist_id);
            let (request, cut_req) = capped(request, self.request_cap);
            let (response, cut_resp) = capped(response, self.response_cap);
            entry.request = request;
            entry.response = response;
            entry.truncated |= cut_req || cut_resp;
            entry.hist_id = None;
            let (id, extra) = (row.id, self.rows[i].extra.take());
            let mut kept = self.kept(id, entry);
            // The identity is the row's, with or without the feature.
            kept.extra = extra;
            self.rows[i] = kept;
            detached += 1;
        }
        if detached > 0 {
            // Rows in the middle of the list hold messages now: both lists
            // are in the order of the ids.
            let holding = self.rows.iter().filter(|row| row.body_len() > 0);
            self.with_bodies = holding.clone().map(|row| row.id).collect();
            self.body_bytes = holding.map(Row::body_len).sum();
            self.shed_messages();
        }
        if self.names.texts.len() > self.names_limit {
            self.drop_unused_names();
        }
        detached
    }

    /// Change the marks of row `id`. Returns false when the row is gone.
    pub fn annotate(&mut self, id: u64, change: impl FnOnce(&mut Marks)) -> bool {
        let Some(i) = self.place(id) else {
            return false;
        };
        let row = &mut self.rows[i];
        // F-26 (#1317): a row from before the feature existed gets
        // its stable identity on first annotation (design D1).
        #[cfg(feature = "f26")]
        if row.extra().item_uuid.is_none() {
            row.extra().item_uuid = Some(crate::ids::new_item_uuid());
        }
        let mut marks = Marks {
            note: row
                .extra
                .as_mut()
                .map(|x| std::mem::take(&mut x.note))
                .unwrap_or_default(),
            highlight: row.highlight,
        };
        change(&mut marks);
        row.highlight = marks.highlight;
        if !marks.note.is_empty() || row.extra.is_some() {
            row.extra().note = marks.note;
        }
        if (row.extra.as_deref()).is_some_and(|x| x.note.is_empty() && x.item_uuid.is_none()) {
            row.extra = None;
        }
        self.revision = self.revision.wrapping_add(1);
        true
    }

    /// Drop every entry. Ids keep counting from where they left off.
    pub fn clear(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.rows.clear();
        self.names = Names::default();
        self.names_limit = NAMES_FLOOR;
        self.with_bodies.clear();
        self.body_bytes = 0;
    }

    /// Entries matching `q`, oldest-first (same order as storage).
    pub fn filter(&self, q: &LogQuery, items: &impl Items) -> Vec<LogEntry> {
        self.filter_from(q, 0, items)
    }

    /// [`Self::filter`] over the entries with `first` or a later id.
    pub fn filter_from(&self, q: &LogQuery, first: u64, items: &impl Items) -> Vec<LogEntry> {
        self.rows(first.., items).filter(|e| q.matches(e)).collect()
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Owned copy of the log, newest entry first (what the UI table shows).
    pub fn snapshot(&self, items: &impl Items) -> Vec<LogEntry> {
        self.rows(.., items).rev().collect()
    }
}

/// The tool and the source of a row that mirrors a Proxy history item.
pub const PROXY_TOOL: &str = "Proxy";
pub const PROXY_SOURCE: &str = "proxy";

impl Default for Logger {
    fn default() -> Self {
        Self::new(DEFAULT_CAP)
    }
}

/// L-04: the Logger table's columns, in display order (ui::logger_view).
pub const CSV_COLUMNS: [&str; 10] = [
    "#",
    "Time",
    "Tool",
    "Method",
    "Host",
    "Path",
    "Status code",
    "Length",
    "MIME type",
    "Notes",
];

/// One CSV field (RFC 4180): quoted when it holds a comma, quote, CR or LF,
/// with embedded quotes doubled. A leading `=`, `+`, `-` or `@` is prefixed
/// with `'` so a spreadsheet does not evaluate traffic as a formula.
pub fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// The rows as CSV with a header line, CRLF-terminated, same columns and
/// order as the table. `time` formats the Time column like the table does.
pub fn to_csv(rows: &[LogEntry], time: impl Fn(u64) -> String) -> String {
    let mut out = CSV_COLUMNS.join(",");
    out.push_str("\r\n");
    for e in rows {
        let cells = [
            e.id.to_string(),
            time(e.ts),
            e.tool.clone(),
            e.method.clone(),
            e.host.clone(),
            e.path.clone(),
            e.status.clone(),
            e.resp_len.to_string(),
            e.mime.clone(),
            e.note.clone(),
        ];
        out.push_str(
            &cells
                .iter()
                .map(|c| csv_field(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capture_filter_decides_what_becomes_a_row() {
        let row = CaptureRow {
            tool: "Proxy",
            status: "200",
            mime: "text/html",
            in_scope: false,
            parameterized: false,
            request: b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n",
            response: b"HTTP/1.1 200 OK\r\n\r\n<p>Welcome</p>",
        };
        let all = CaptureFilter::default();
        assert!(all.is_default() && all.accepts(&row) && all.summary().is_empty());
        let with = |edit: &dyn Fn(&mut CaptureFilter)| {
            let mut f = CaptureFilter::default();
            edit(&mut f);
            f
        };
        assert!(!with(&|f| f.by_tool.dropped = vec!["proxy".into()]).accepts(&row));
        assert!(!with(&|f| f.by_mime_type.capture_html = false).accepts(&row));
        assert!(with(&|f| f.by_mime_type.capture_images = false).accepts(&row));
        assert!(!with(&|f| f.by_status_code.capture_2xx = false).accepts(&row));
        assert!(!with(&|f| f.by_request_type.capture_only_in_scope_items = true).accepts(&row));
        assert!(
            !with(&|f| f.by_request_type.capture_only_parameterized_requests = true).accepts(&row)
        );
        let no_response = CaptureRow { status: "", ..row };
        let discard = with(&|f| f.by_request_type.discard_items_without_responses = true);
        assert!(discard.accepts(&row) && !discard.accepts(&no_response));
        // Search: plain text without case, a regex, and the negative form.
        assert!(with(&|f| f.by_search.term = "welcome".into()).accepts(&row));
        assert!(
            !with(&|f| {
                f.by_search.term = "welcome".into();
                f.by_search.case_sensitive = true;
            })
            .accepts(&row)
        );
        assert!(
            with(&|f| {
                f.by_search.term = "wel.ome".into();
                f.by_search.regex = true;
            })
            .accepts(&row)
        );
        let negative = with(&|f| {
            f.by_search.term = "Welcome".into();
            f.by_search.negative_search = true;
        });
        assert!(!negative.accepts(&row));
        assert!(negative.summary().contains("not matching"));
        // Switched off, the rules do nothing.
        let off = with(&|f| {
            f.capture_enabled = false;
            f.by_status_code.capture_2xx = false;
        });
        assert!(off.accepts(&row));
        // Burp's key names; absent keys read as its defaults.
        let read: CaptureFilter = serde_json::from_value(serde_json::json!({
            "by_status_code": {"capture_4xx": false},
            "by_request_type": {"capture_only_in_scope_items": true}
        }))
        .unwrap();
        assert!(read.capture_enabled && !read.by_status_code.capture_4xx);
        assert!(read.by_status_code.capture_2xx && read.by_mime_type.capture_html);
        assert!(read.by_request_type.capture_only_in_scope_items);
    }

    fn entry(
        tool: &str,
        host: &str,
        path: &str,
        method: &str,
        status: &str,
        mime: &str,
    ) -> LogEntry {
        LogEntry {
            tool: tool.into(),
            host: host.into(),
            path: path.into(),
            method: method.into(),
            status: status.into(),
            mime: mime.into(),
            ..Default::default()
        }
    }

    /// A history for the tests: what each item says of its exchange.
    struct History(Vec<(u64, &'static str, &'static str)>);

    impl Items for History {
        fn fill(&self, hist_id: u64, row: &mut LogEntry) -> bool {
            let Some((id, path, status)) = self.0.iter().find(|item| item.0 == hist_id) else {
                return false;
            };
            row.ts = id * 10;
            row.method = "GET".into();
            row.host = "shop.example".into();
            row.port = 443;
            row.https = true;
            row.path = path.to_string();
            row.status = status.to_string();
            row.resp_len = 1200;
            row.mime = "text/html".into();
            true
        }

        fn messages(&self, hist_id: u64) -> (Option<Body>, Option<Body>) {
            let request = format!("GET /item/{hist_id} HTTP/1.1\r\n\r\n");
            (
                Some(request.into()),
                Some("HTTP/1.1 200 OK\r\n\r\nhello".into()),
            )
        }
    }

    /// #1696: a proxied row is read from its history item, and keeps what
    /// only the Logger knows of it.
    #[test]
    fn a_proxied_row_is_read_from_its_history_item() {
        let history = History(vec![(7, "/cart?x=1", "200"), (8, "/pay", "302")]);
        let mut log = Logger::new(10);
        let first = log.push_item(7, 310, Some(1), None);
        let tool = log.push(LogEntry {
            tool: "Repeater".into(),
            ..sample()
        });
        let second = log.push_item(8, 95, None, None);
        assert_eq!((first, tool, second), (1, 2, 3));
        assert!(log.annotate(first, |m| m.note = "look".into()));
        let row = log.get(first, &history).unwrap();
        assert_eq!((row.id, row.hist_id, row.ts), (1, Some(7), 70));
        assert_eq!((row.tool.as_str(), row.source.as_str()), ("Proxy", "proxy"));
        assert_eq!(
            (row.method.as_str(), row.host.as_str()),
            ("GET", "shop.example")
        );
        assert_eq!(
            (row.port, row.https, row.path.as_str()),
            (443, true, "/cart?x=1")
        );
        assert_eq!((row.status.as_str(), row.resp_len), ("200", 1200));
        assert_eq!((row.req_len, row.param_count), (310, Some(1)));
        assert_eq!(
            (row.mime.as_str(), row.note.as_str()),
            ("text/html", "look")
        );
        assert_eq!(log.get(second, &history).unwrap().param_count, None);
        // The filters and the list of tools see it as any other row.
        let q = LogQuery {
            text: "/pay".into(),
            status_class: Some(3),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &history).len(), 1);
        assert_eq!(
            log.tools().collect::<Vec<_>>(),
            ["Proxy", "Repeater", "Proxy"]
        );
        let paths: Vec<_> = log.rows(2.., &history).map(|e| e.path).collect();
        assert_eq!(paths, ["/index.html", "/pay"]);
        assert_eq!(log.rows(..2, &history).count(), 1);
        assert!(log.refers());
    }

    /// Clearing the history leaves the Logger's rows as they were: a row is
    /// given its copy before its item goes, and the others are left alone.
    #[test]
    fn a_row_keeps_what_it_showed_when_its_item_leaves_the_history() {
        let history = History(vec![(7, "/cart", "200"), (8, "/pay", "302")]);
        let mut log = Logger::new(10);
        let first = log.push_item(7, 310, Some(2), None);
        let second = log.push_item(8, 95, None, None);
        log.annotate(first, |m| {
            m.note = "look".into();
            m.highlight = Some(3);
        });
        let mut before = log.get(first, &history).unwrap();
        log.response_cap = 20;
        assert_eq!(log.detach(&history, |hist_id| hist_id == 7), 1);
        // #2044: the row has the item's messages now, cut at the capture
        // sizes, and no longer the item's number, which another may get.
        before.hist_id = None;
        before.request = Some("GET /item/7 HTTP/1.1\r\n\r\n".into());
        before.response = Some("HTTP/1.1 200 OK\r\n\r\nh".into());
        before.truncated = true;
        assert_eq!((log.with_bodies.len(), log.body_bytes), (1, 24 + 20));
        let gone = History(vec![(8, "/pay", "302")]);
        assert_eq!(log.get(first, &gone).unwrap(), before);
        assert_eq!(log.get(first, &()).unwrap(), before);
        // The other row still reads its item, and is detached only once.
        assert!(log.refers());
        assert_eq!(log.get(second, &gone).unwrap().path, "/pay");
        assert_eq!(log.get(second, &()).unwrap().path, "");
        assert_eq!(log.detach(&gone, |_| true), 1);
        assert_eq!(log.detach(&gone, |_| true), 0);
        assert!(!log.refers());
        assert_eq!(log.get(second, &()).unwrap().path, "/pay");
    }

    /// The texts rows share are kept once, and not for ever: a long run with
    /// ever new hosts keeps those of the rows that are left.
    #[test]
    fn the_names_of_rows_that_are_gone_are_dropped() {
        let mut log = Logger::new(4);
        for i in 0..5_000 {
            log.push(LogEntry {
                host: format!("host{i}.example"),
                ..sample()
            });
        }
        assert!(
            log.names.texts.len() <= 2 * NAMES_FLOOR + 8,
            "{}",
            log.names.texts.len()
        );
        let hosts: Vec<_> = log.rows(.., &()).map(|e| e.host).collect();
        assert_eq!(
            hosts,
            [
                "host4996.example",
                "host4997.example",
                "host4998.example",
                "host4999.example"
            ]
        );
        assert_eq!(log.get(5_000, &()).unwrap().mime, "text/html");
    }

    /// A row costs what its struct says, and a proxied row no more.
    #[test]
    fn a_row_is_small() {
        assert!(size_of::<Row>() <= 48, "{}", size_of::<Row>());
        assert!(size_of::<Own>() <= 168, "{}", size_of::<Own>());
    }

    #[test]
    fn annotations_are_set_by_id_and_exported() {
        let mut log = Logger::new(10);
        let id = log.push(sample());
        assert!(log.annotate(id, |m| {
            m.note = "check, \"later\"".into();
            m.highlight = Some(2);
        }));
        assert!(!log.annotate(id + 1, |m| m.note = "gone".into()));
        let row = log.get(id, &()).unwrap();
        assert_eq!(row.highlight, Some(2));
        let csv = to_csv(&[row], |t| t.to_string());
        assert!(
            csv.starts_with("#,Time,Tool,Method,Host,Path,Status code,Length,MIME type,Notes\r\n"),
            "{csv}"
        );
        assert!(csv.contains("\"check, \"\"later\"\"\""), "{csv}");
    }

    #[cfg(feature = "f26")]
    #[test]
    fn f26_push_assigns_and_annotate_backfills_item_uuid() {
        let mut log = Logger::new(10);
        let first = log.push(sample());
        let second = log.push(sample());
        let a = log.get(first, &()).unwrap().item_uuid.clone().unwrap();
        let b = log.get(second, &()).unwrap().item_uuid.clone().unwrap();
        assert_ne!(a, b, "each captured row gets its own identity");
        // A row from before the feature existed (no identity yet) gains one
        // on first annotation, and the identity survives the edit.
        let at = log.place(first).unwrap();
        log.rows[at].extra = None;
        assert!(log.annotate(first, |e| e.note = "x".into()));
        let backfilled = log.get(first, &()).unwrap().item_uuid.clone().unwrap();
        assert_ne!(backfilled, b);
    }

    fn sample() -> LogEntry {
        entry(
            "Proxy",
            "example.com",
            "/index.html",
            "GET",
            "200",
            "text/html",
        )
    }

    #[test]
    fn past_the_memory_limit_the_oldest_tool_rows_lose_their_messages() {
        let mut log = Logger::new(0);
        log.memory_limit = 100;
        let body = Body::from(&[b'x'; 30][..]);
        let proxy = log.push(LogEntry {
            hist_id: Some(9),
            ..sample()
        });
        let first = log.push(LogEntry {
            tool: "Scanner".into(),
            request: Some(body.clone()),
            response: Some(body.clone()),
            ..sample()
        });
        // 60 bytes held; two more 30-byte rows pass the 100-byte limit.
        let second = log.push(LogEntry {
            tool: "Scanner".into(),
            request: Some(body.clone()),
            ..sample()
        });
        let third = log.push(LogEntry {
            tool: "Scanner".into(),
            request: Some(body.clone()),
            ..sample()
        });
        // The oldest tool row is still listed, without its bytes.
        let old = log.get(first, &()).unwrap();
        assert!(old.request.is_none() && old.response.is_none());
        assert_eq!(old.tool, "Scanner");
        // Newer ones keep theirs; a proxy row points at history instead.
        assert!(log.get(second, &()).unwrap().request.is_some());
        assert!(log.get(third, &()).unwrap().request.is_some());
        assert_eq!(log.get(proxy, &()).unwrap().hist_id, Some(9));
        assert!(log.get(10_000, &()).is_none());
    }

    #[test]
    fn a_message_past_the_capture_cap_is_stored_cut_and_marked() {
        let mut log = Logger::new(0);
        let two_mb = Body::from(vec![b'a'; 2 * DEFAULT_MESSAGE_CAP]);
        let small = Body::from(&b"GET / HTTP/1.1\r\n\r\n"[..]);
        let id = log.push(LogEntry {
            tool: "Repeater".into(),
            request: Some(small.clone()),
            response: Some(two_mb),
            ..sample()
        });
        let e = log.get(id, &()).unwrap();
        assert_eq!(e.response.as_ref().unwrap().len(), DEFAULT_MESSAGE_CAP);
        assert_eq!(e.request.as_deref(), Some(&small[..]));
        assert!(e.truncated);
        let fits = log.push(LogEntry {
            tool: "Repeater".into(),
            request: Some(small),
            ..sample()
        });
        assert!(!log.get(fits, &()).unwrap().truncated);
    }

    #[test]
    fn memory_limit_and_size_labels_follow_burp() {
        // burp.Zxu3: above a 1GB heap ceiling 100MB, else 50MB.
        assert_eq!(super::burp_memory_limit(4 << 30), 100 << 20);
        assert_eq!(super::burp_memory_limit(1 << 30), 50 << 20);
        for (label, bytes) in [("1MB", 1 << 20), ("512KB", 512 << 10), ("100B", 100)] {
            assert_eq!(super::parse_size_label(label), Some(bytes));
            assert_eq!(super::size_label(bytes), label);
        }
        assert_eq!(super::parse_size_label("lots"), None);
    }

    #[test]
    fn the_capture_filter_reads_as_burp_writes_it() {
        assert_eq!(
            Logger::new(0).capture_filter_text(),
            "Logger memory limit set to 50MB | Capturing requests up to 1MB; capturing responses up to 1MB"
        );
        assert_eq!(size_label(512 * 1024), "512KB");
    }

    #[test]
    fn push_assigns_monotonic_ids() {
        let mut log = Logger::new(10);
        assert_eq!(log.push(sample()), 1);
        assert_eq!(log.push(sample()), 2);
        assert_eq!(log.next_id, 3);
        assert_eq!(log.len(), 2);
    }

    #[test]
    fn cap_evicts_oldest() {
        let mut log = Logger::new(3);
        for _ in 0..5 {
            log.push(sample());
        }
        assert_eq!(log.len(), 3);
        let ids: Vec<u64> = log.ids().collect();
        assert_eq!(ids, vec![3, 4, 5]);
    }

    /// #1793: a row that is gone is not kept in the list of messages either.
    #[test]
    fn evicted_rows_leave_the_list_of_messages() {
        let mut log = Logger::new(2);
        let body = Body::from(&b"x"[..]);
        for _ in 0..5 {
            log.push(LogEntry {
                request: Some(body.clone()),
                ..sample()
            });
        }
        assert_eq!(log.with_bodies, [4, 5]);
        assert_eq!(log.body_bytes, 2);
    }

    #[test]
    fn a_changed_search_term_is_compiled_again() {
        let finds = |term: &str, case_sensitive| {
            let mut f = CaptureFilter::default();
            f.by_search.term = term.into();
            f.by_search.regex = true;
            f.by_search.case_sensitive = case_sensitive;
            f.accepts(&CaptureRow {
                request: b"GET /Admin HTTP/1.1\r\n\r\n",
                ..Default::default()
            })
        };
        assert!(finds("/a.min", false));
        assert!(!finds("/a.min", true));
        assert!(finds("/A.min", true));
        assert!(!finds("(", true));
        assert!(finds("/a.min", false));
    }

    #[test]
    fn zero_cap_uses_default() {
        assert_eq!(Logger::new(0).cap, DEFAULT_CAP);
    }

    #[test]
    fn filter_by_text_is_case_insensitive_over_host_path_method_status() {
        let mut log = Logger::new(10);
        log.push(entry(
            "Proxy",
            "Example.COM",
            "/a",
            "GET",
            "200",
            "text/html",
        ));
        log.push(entry(
            "Proxy",
            "other.org",
            "/Admin/Login",
            "POST",
            "302",
            "text/html",
        ));
        log.push(entry(
            "Proxy",
            "third.net",
            "/x",
            "GET",
            "404",
            "application/json",
        ));

        let q = LogQuery {
            text: "example".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &()).len(), 1);

        let q = LogQuery {
            text: "ADMIN".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &())[0].path, "/Admin/Login");

        let q = LogQuery {
            text: "post".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &()).len(), 1);

        let q = LogQuery {
            text: "404".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &()).len(), 1);
    }

    #[test]
    fn filter_by_tool_status_class_and_mime() {
        let mut log = Logger::new(10);
        log.push(entry("Proxy", "a.com", "/1", "GET", "200", "text/html"));
        log.push(entry(
            "Repeater",
            "a.com",
            "/2",
            "GET",
            "404",
            "application/json",
        ));
        log.push(entry(
            "Scanner",
            "a.com",
            "/3",
            "GET",
            "500",
            "application/json",
        ));

        let q = LogQuery {
            tool: Some("repeater".into()),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &()).len(), 1);
        assert_eq!(log.filter(&q, &())[0].path, "/2");

        let q = LogQuery {
            status_class: Some(5),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &()).len(), 1);
        assert_eq!(log.filter(&q, &())[0].status, "500");

        let q = LogQuery {
            mime: "JSON".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &()).len(), 2);

        let q = LogQuery {
            tool: Some("Proxy".into()),
            status_class: Some(2),
            mime: "html".into(),
            text: "a.com".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q, &()).len(), 1);
    }

    /// #2104: a query of nothing but methods is a filter.
    #[test]
    fn a_method_that_is_not_ticked_is_hidden() {
        let mut log = Logger::new(10);
        for method in ["GET", "OPTIONS", "PROPFIND"] {
            log.push(LogEntry {
                method: method.into(),
                ..Default::default()
            });
        }
        let mut q = LogQuery::default();
        q.methods.show_options = false;
        assert!(!q.is_empty());
        let methods = |q: &LogQuery| -> Vec<String> {
            log.filter(q, &()).into_iter().map(|e| e.method).collect()
        };
        assert_eq!(methods(&q), ["GET", "PROPFIND"]);
        q.methods.show_other = false;
        assert_eq!(methods(&q), ["GET"]);
    }

    #[test]
    fn empty_query_matches_everything() {
        let mut log = Logger::new(10);
        log.push(sample());
        log.push(sample());
        let q = LogQuery::default();
        assert!(q.is_empty());
        assert_eq!(log.filter(&q, &()).len(), 2);
    }

    #[test]
    fn clear_empties_but_ids_continue() {
        let mut log = Logger::new(10);
        log.push(sample());
        log.push(sample());
        log.clear();
        assert_eq!(log.len(), 0);
        assert!(log.snapshot(&()).is_empty());
        assert_eq!(log.push(sample()), 3);
    }

    #[test]
    fn snapshot_is_newest_first() {
        let mut log = Logger::new(10);
        for i in 0..4 {
            log.push(LogEntry { ts: i, ..sample() });
        }
        let snap = log.snapshot(&());
        let ts: Vec<u64> = snap.iter().map(|e| e.ts).collect();
        assert_eq!(ts, vec![3, 2, 1, 0]);
        // Storage itself stays oldest-first.
        let stored: Vec<u64> = log.rows(.., &()).map(|e| e.ts).collect();
        assert_eq!(stored, vec![0, 1, 2, 3]);
    }

    #[test]
    fn csv_quotes_commas_quotes_and_line_breaks() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("l1\nl2"), "\"l1\nl2\"");
        assert_eq!(csv_field("cr\rhere"), "\"cr\rhere\"");
        assert_eq!(csv_field("=cmd()"), "'=cmd()");
        assert_eq!(csv_field("-1,2"), "\"'-1,2\"");
        assert_eq!(csv_field(""), "");
    }

    #[test]
    fn csv_has_table_columns_and_filtered_rows_in_view_order() {
        let mut log = Logger::new(10);
        log.push(LogEntry {
            ts: 7,
            req_len: 3,
            resp_len: 120,
            port: 443,
            ..entry("Proxy", "a.com", "/x?a=1,2", "GET", "200", "text/html")
        });
        log.push(entry(
            "Repeater", "b.com", "/q\"uote", "POST", "404", "JSON",
        ));
        log.push(entry("Proxy", "c.com", "/skip", "GET", "500", "HTML"));
        let q = LogQuery {
            status_class: Some(2),
            ..Default::default()
        };
        let mut rows: Vec<LogEntry> = log.filter(&q, &());
        rows.extend(log.filter(
            &LogQuery {
                tool: Some("Repeater".into()),
                ..Default::default()
            },
            &(),
        ));
        rows.reverse();
        let csv = to_csv(&rows, |ts| format!("t{ts}"));
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(
            lines[0],
            "#,Time,Tool,Method,Host,Path,Status code,Length,MIME type,Notes"
        );
        assert_eq!(
            lines[1],
            "2,t0,Repeater,POST,b.com,\"/q\"\"uote\",404,0,JSON,"
        );
        assert_eq!(
            lines[2],
            "1,t7,Proxy,GET,a.com,\"/x?a=1,2\",200,120,text/html,"
        );
        assert_eq!(lines[3], "");
        assert_eq!(lines.len(), 4);
    }
}
