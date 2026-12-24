//! Burp-style Logger: a bounded, newest-first list of HTTP tool traffic.
//!
//! Every entry records one request/response pair with the tool that produced
//! it (`Proxy`, `Repeater`, `Scanner`, ...). The store is a ring buffer capped
//! at `cap` entries; pushing past the cap evicts the oldest entry. Ids are
//! monotonic and are never reused, even after `clear`.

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

/// One captured request/response pair.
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
    pub request: Option<std::sync::Arc<[u8]>>,
    pub response: Option<std::sync::Arc<[u8]>>,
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
    /// How many parameters the request has (Burp's "Param count"). `None`
    /// when it was not counted: it was not at hand, or is very long.
    pub param_count: Option<u32>,
    /// The scan task whose Scanner sent this row, 0 for none: a task's
    /// own Logger on the Dashboard shows only its rows, as Burp's does.
    pub task: u64,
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
}

impl LogQuery {
    /// True when the query accepts every entry.
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
            && self.tool.as_deref().is_none_or(|t| t.trim().is_empty())
            && self.status_class.is_none()
            && self.mime.trim().is_empty()
    }

    fn matches(&self, e: &LogEntry) -> bool {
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

/// Bounded log store. `entries` is oldest-first; `snapshot` reverses it.
#[derive(Debug)]
pub struct Logger {
    pub entries: VecDeque<LogEntry>,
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

fn body_len(e: &LogEntry) -> usize {
    e.request.as_ref().map_or(0, |b| b.len()) + e.response.as_ref().map_or(0, |b| b.len())
}

/// `msg` cut to `cap` bytes; the flag says whether it was cut.
fn capped(msg: Option<std::sync::Arc<[u8]>>, cap: usize) -> (Option<std::sync::Arc<[u8]>>, bool) {
    match msg {
        Some(b) if b.len() > cap => (Some(std::sync::Arc::from(&b[..cap])), true),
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

impl Logger {
    /// New logger retaining at most `cap` entries; `0` means [`DEFAULT_CAP`].
    pub fn new(cap: usize) -> Self {
        Self {
            entries: VecDeque::new(),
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

    /// Append `entry`, assigning it a fresh id. Returns that id. The oldest
    /// entry is evicted when the cap is exceeded.
    pub fn push(&mut self, mut entry: LogEntry) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        entry.id = id;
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
        let size = body_len(&entry);
        self.entries.push_back(entry);
        while self.entries.len() > self.cap {
            if let Some(gone) = self.entries.pop_front() {
                self.body_bytes = self.body_bytes.saturating_sub(body_len(&gone));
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
        if size > 0 {
            self.with_bodies.push_back(id);
            self.body_bytes += size;
            // Past the memory limit the oldest rows stay listed but lose
            // their messages, newest kept (Burp's memory limit, #1206).
            while self.body_bytes > self.memory_limit && self.with_bodies.len() > 1 {
                let Some(old) = self.with_bodies.pop_front() else {
                    break;
                };
                // Ids only grow, so `entries` is sorted by id.
                if let Ok(i) = self.entries.binary_search_by_key(&old, |e| e.id) {
                    self.body_bytes = self.body_bytes.saturating_sub(body_len(&self.entries[i]));
                    self.entries[i].request = None;
                    self.entries[i].response = None;
                }
            }
        }
        id
    }

    /// The row with this id, if it is still retained.
    pub fn get(&self, id: u64) -> Option<&LogEntry> {
        self.entries
            .binary_search_by_key(&id, |e| e.id)
            .ok()
            .map(|i| &self.entries[i])
    }

    /// Change the annotations of row `id`. Returns false when the row is gone.
    pub fn annotate(&mut self, id: u64, change: impl FnOnce(&mut LogEntry)) -> bool {
        // Ids only grow, so `entries` is sorted by id.
        match self.entries.binary_search_by_key(&id, |e| e.id) {
            Ok(i) => {
                let entry = &mut self.entries[i];
                // F-26 (#1317): a row from before the feature existed gets
                // its stable identity on first annotation (design D1).
                #[cfg(feature = "f26")]
                if entry.item_uuid.is_none() {
                    entry.item_uuid = Some(crate::ids::new_item_uuid());
                }
                change(entry);
                self.revision = self.revision.wrapping_add(1);
                true
            }
            Err(_) => false,
        }
    }

    /// Drop every entry. Ids keep counting from where they left off.
    pub fn clear(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.entries.clear();
        self.with_bodies.clear();
        self.body_bytes = 0;
    }

    /// Entries matching `q`, oldest-first (same order as storage).
    pub fn filter(&self, q: &LogQuery) -> Vec<&LogEntry> {
        self.filter_from(q, 0)
    }

    /// [`Self::filter`] over the entries with `first` or a later id.
    pub fn filter_from(&self, q: &LogQuery, first: u64) -> Vec<&LogEntry> {
        // Ids only grow, so `entries` is sorted by id.
        let at = self.entries.partition_point(|e| e.id < first);
        self.entries.range(at..).filter(|e| q.matches(e)).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Owned copy of the log, newest entry first (what the UI table shows).
    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.entries.iter().rev().cloned().collect()
    }
}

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

    #[test]
    fn annotations_are_set_by_id_and_exported() {
        let mut log = Logger::new(10);
        let id = log.push(sample());
        assert!(log.annotate(id, |e| {
            e.note = "check, \"later\"".into();
            e.highlight = Some(2);
        }));
        assert!(!log.annotate(id + 1, |e| e.note = "gone".into()));
        let row = log.get(id).unwrap().clone();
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
        let a = log.get(first).unwrap().item_uuid.clone().unwrap();
        let b = log.get(second).unwrap().item_uuid.clone().unwrap();
        assert_ne!(a, b, "each captured row gets its own identity");
        // A row from before the feature existed (no identity yet) gains one
        // on first annotation, and the identity survives the edit.
        log.entries
            .iter_mut()
            .find(|e| e.id == first)
            .unwrap()
            .item_uuid = None;
        assert!(log.annotate(first, |e| e.note = "x".into()));
        let backfilled = log.get(first).unwrap().item_uuid.clone().unwrap();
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
        let body: std::sync::Arc<[u8]> = std::sync::Arc::from(&[b'x'; 30][..]);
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
        let old = log.get(first).unwrap();
        assert!(old.request.is_none() && old.response.is_none());
        assert_eq!(old.tool, "Scanner");
        // Newer ones keep theirs; a proxy row points at history instead.
        assert!(log.get(second).unwrap().request.is_some());
        assert!(log.get(third).unwrap().request.is_some());
        assert_eq!(log.get(proxy).unwrap().hist_id, Some(9));
        assert!(log.get(10_000).is_none());
    }

    #[test]
    fn a_message_past_the_capture_cap_is_stored_cut_and_marked() {
        let mut log = Logger::new(0);
        let two_mb: std::sync::Arc<[u8]> =
            std::sync::Arc::from(vec![b'a'; 2 * DEFAULT_MESSAGE_CAP]);
        let small: std::sync::Arc<[u8]> = std::sync::Arc::from(&b"GET / HTTP/1.1\r\n\r\n"[..]);
        let id = log.push(LogEntry {
            tool: "Repeater".into(),
            request: Some(small.clone()),
            response: Some(two_mb),
            ..sample()
        });
        let e = log.get(id).unwrap();
        assert_eq!(e.response.as_ref().unwrap().len(), DEFAULT_MESSAGE_CAP);
        assert_eq!(e.request.as_deref(), Some(&small[..]));
        assert!(e.truncated);
        let fits = log.push(LogEntry {
            tool: "Repeater".into(),
            request: Some(small),
            ..sample()
        });
        assert!(!log.get(fits).unwrap().truncated);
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
        let ids: Vec<u64> = log.entries.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![3, 4, 5]);
    }

    /// #1793: a row that is gone is not kept in the list of messages either.
    #[test]
    fn evicted_rows_leave_the_list_of_messages() {
        let mut log = Logger::new(2);
        let body: std::sync::Arc<[u8]> = std::sync::Arc::from(&b"x"[..]);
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
        assert_eq!(log.filter(&q).len(), 1);

        let q = LogQuery {
            text: "ADMIN".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q)[0].path, "/Admin/Login");

        let q = LogQuery {
            text: "post".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q).len(), 1);

        let q = LogQuery {
            text: "404".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q).len(), 1);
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
        assert_eq!(log.filter(&q).len(), 1);
        assert_eq!(log.filter(&q)[0].path, "/2");

        let q = LogQuery {
            status_class: Some(5),
            ..Default::default()
        };
        assert_eq!(log.filter(&q).len(), 1);
        assert_eq!(log.filter(&q)[0].status, "500");

        let q = LogQuery {
            mime: "JSON".into(),
            ..Default::default()
        };
        assert_eq!(log.filter(&q).len(), 2);

        let q = LogQuery {
            tool: Some("Proxy".into()),
            status_class: Some(2),
            mime: "html".into(),
            text: "a.com".into(),
        };
        assert_eq!(log.filter(&q).len(), 1);
    }

    #[test]
    fn empty_query_matches_everything() {
        let mut log = Logger::new(10);
        log.push(sample());
        log.push(sample());
        let q = LogQuery::default();
        assert!(q.is_empty());
        assert_eq!(log.filter(&q).len(), 2);
    }

    #[test]
    fn clear_empties_but_ids_continue() {
        let mut log = Logger::new(10);
        log.push(sample());
        log.push(sample());
        log.clear();
        assert_eq!(log.len(), 0);
        assert!(log.snapshot().is_empty());
        assert_eq!(log.push(sample()), 3);
    }

    #[test]
    fn snapshot_is_newest_first() {
        let mut log = Logger::new(10);
        for i in 0..4 {
            log.push(LogEntry { ts: i, ..sample() });
        }
        let snap = log.snapshot();
        let ts: Vec<u64> = snap.iter().map(|e| e.ts).collect();
        assert_eq!(ts, vec![3, 2, 1, 0]);
        // Storage itself stays oldest-first.
        let stored: Vec<u64> = log.entries.iter().map(|e| e.ts).collect();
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
        let mut rows: Vec<LogEntry> = log.filter(&q).into_iter().cloned().collect();
        rows.extend(
            log.filter(&LogQuery {
                tool: Some("Repeater".into()),
                ..Default::default()
            })
            .into_iter()
            .cloned(),
        );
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
