//! Burp's "Compare site maps" (Target > Site map context menu): match the
//! requests of two site maps and compare the responses of matched pairs, to
//! find access-control differences between sessions. GUI-free; the wizard
//! and results window live in the desktop crate.
//!
//! Matching (Burp docs, site-map/comparing): URL file path always, plus
//! optionally the HTTP method, the query string and the body (each either by
//! parameter names only or names and values, with parameters to ignore) and
//! the request headers. Requests that match are paired by likeness: the same
//! request first, then the same URL, then the order they came in. Responses are
//! compared after normalising them: response headers (all, or minus an ignore
//! list of ephemeral ones), form field values (all, or minus ignored fields),
//! whitespace-only variation, and without the content of non-text responses.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::net::HistEntry;
use crate::sync::Mutex;
use crate::util;
use webprobe_support::parameters;

/// How a query string or body takes part in matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamMatch {
    /// Match parameter names only (values may differ).
    pub names_only: bool,
    /// Parameters left out of the match (case-insensitive names).
    pub ignore: Vec<String>,
}

impl Default for ParamMatch {
    fn default() -> Self {
        Self {
            names_only: true,
            ignore: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchOptions {
    pub method: bool,
    pub query: Option<ParamMatch>,
    pub body: Option<ParamMatch>,
    pub headers: bool,
    /// Request headers left out of the match: those of the session by default.
    pub ignore_headers: Vec<String>,
}

/// Request headers that differ between two sessions, or between any two
/// requests.
pub const DEFAULT_IGNORED_REQUEST_HEADERS: &[&str] = &[
    "Cookie",
    "Authorization",
    "X-CSRF-Token",
    "X-XSRF-Token",
    "Referer",
    "User-Agent",
    "Content-Length",
    "If-None-Match",
    "If-Modified-Since",
    "Connection",
];

/// Fields that ASP.NET adds to a form by itself: whether they are there says
/// nothing about which page was asked for.
pub const DEFAULT_IGNORED_BODY_PARAMETERS: &[&str] = &[
    "__EVENTARGUMENT",
    "__EVENTTARGET",
    "__EVENTVALIDATION",
    "__VIEWSTATE",
    "__VIEWSTATEGENERATOR",
];

fn owned(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

impl Default for MatchOptions {
    fn default() -> Self {
        Self {
            method: true,
            query: Some(ParamMatch::default()),
            body: Some(ParamMatch {
                ignore: owned(DEFAULT_IGNORED_BODY_PARAMETERS),
                ..Default::default()
            }),
            headers: false,
            ignore_headers: owned(DEFAULT_IGNORED_REQUEST_HEADERS),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseOptions {
    /// Compare the response headers. Without it only those of `only_headers`.
    pub headers: bool,
    pub only_headers: Vec<String>,
    /// Headers left out of the comparison (ephemeral by default).
    pub ignore_headers: Vec<String>,
    /// Compare form field values. Without it only those of `only_fields`.
    pub form_values: bool,
    pub only_fields: Vec<String>,
    /// Form fields whose values are left out (tokens by default).
    pub ignore_fields: Vec<String>,
    pub ignore_whitespace: bool,
    /// Compare the content of text responses only (HTML, JSON, XML, script,
    /// CSS, plain); of others the status line and the headers.
    pub text_only: bool,
}

/// Response headers whose values change between any two requests.
pub const DEFAULT_IGNORED_HEADERS: &[&str] = &[
    "Date",
    "Expires",
    "Age",
    "ETag",
    "Last-Modified",
    "Content-Length",
    "Connection",
    "Keep-Alive",
    "Transfer-Encoding",
    "Server-Timing",
    "Via",
    "X-Request-Id",
    "X-Correlation-Id",
    "X-Amzn-Trace-Id",
    "X-Amz-Cf-Id",
    "CF-Ray",
    "Report-To",
    "NEL",
];

/// Form fields that carry per-request tokens.
pub const DEFAULT_IGNORED_FIELDS: &[&str] = &[
    "__VIEWSTATE",
    "__VIEWSTATEGENERATOR",
    "__EVENTVALIDATION",
    "__RequestVerificationToken",
    "csrf",
    "csrf_token",
    "_csrf",
    "csrfmiddlewaretoken",
    "authenticity_token",
    "nonce",
    "_token",
];

impl Default for ResponseOptions {
    fn default() -> Self {
        Self {
            headers: true,
            // Where a redirect leads tells a refusal from an answer.
            only_headers: owned(&["Location"]),
            ignore_headers: owned(DEFAULT_IGNORED_HEADERS),
            form_values: true,
            only_fields: Vec::new(),
            ignore_fields: owned(DEFAULT_IGNORED_FIELDS),
            ignore_whitespace: true,
            text_only: true,
        }
    }
}

/// One row of the results table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Only in site map 1.
    Deleted,
    /// Only in site map 2.
    Added,
    /// Matched; the responses differ in `differences` places.
    Modified { differences: usize },
    /// Matched and the compared responses are the same.
    Unmodified,
    /// Matched, and one of the two was not answered.
    NoResponse,
    /// Matched, but the content was not compared: neither was answered, or it
    /// is not text and all that comes before it is the same.
    NotCompared,
    /// In site map 1, and left out when it was requested again, because the
    /// request may change something.
    NotRequested,
}

impl Status {
    pub fn label(&self) -> String {
        match self {
            Status::Deleted => "Deleted".into(),
            Status::Added => "Added".into(),
            Status::Modified { differences } => format!("Modified ({differences})"),
            Status::Unmodified => "Unmodified".into(),
            Status::NoResponse => "No response".into(),
            Status::NotCompared => "Not compared".into(),
            Status::NotRequested => "Not requested".into(),
        }
    }
}

#[derive(Clone)]
pub struct Row {
    pub key: String,
    pub left: Option<HistEntry>,
    pub right: Option<HistEntry>,
    pub status: Status,
}

impl Row {
    pub fn any(&self) -> &HistEntry {
        self.left
            .as_ref()
            .or(self.right.as_ref())
            .expect("a row has at least one side")
    }
}

fn split_query(path: &str) -> (&str, &str) {
    path.split_once('?').unwrap_or((path, ""))
}

fn param_key(params: Vec<(String, String)>, m: &ParamMatch) -> String {
    let ignored = |name: &str| m.ignore.iter().any(|i| i.eq_ignore_ascii_case(name));
    let mut parts: Vec<String> = params
        .into_iter()
        .filter(|(name, _)| !ignored(name))
        .map(|(name, value)| {
            if m.names_only {
                name
            } else {
                format!("{name}={value}")
            }
        })
        .collect();
    parts.sort();
    // A list may have more or fewer entries and is the same parameter.
    if m.names_only {
        parts.dedup();
    }
    parts.join("&")
}

/// What follows the head of the request of `e`.
fn request_body(e: &HistEntry) -> &[u8] {
    let head_len = util::parse_http(&e.req_raw).head_len;
    e.req_raw.get(head_len..).unwrap_or_default()
}

/// The key two requests must share to be matched. Services on one host are
/// told apart by scheme and port (#1798).
pub fn match_key(e: &HistEntry, o: &MatchOptions) -> String {
    let path = util::target_path(&e.path);
    let (file, query) = split_query(&path);
    let scheme = if e.https { "https" } else { "http" };
    let host = e.host.to_ascii_lowercase();
    let mut key = format!("{host}:{} {scheme}|{file}", e.port);
    if o.method {
        key = format!("{} {key}", e.method.to_ascii_uppercase());
    }
    if let Some(m) = &o.query {
        key.push_str(&format!("?{}", param_key(parameters::pairs(query), m)));
    }
    let parts = util::parse_http(&e.req_raw);
    if let Some(m) = &o.body {
        let body = request_body(e);
        let kind = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
        let b = match parameters::body_values(body, &kind) {
            Some(params) => param_key(params, m),
            None if m.names_only => String::new(),
            None => String::from_utf8_lossy(body).into_owned(),
        };
        key.push_str(&format!("#{b}"));
    }
    if o.headers {
        let ignored = |name: &str| {
            let mut names = o.ignore_headers.iter();
            names.any(|i| i.eq_ignore_ascii_case(name))
        };
        let mut hs: Vec<String> = parts
            .headers
            .iter()
            .filter(|(k, _)| !ignored(k))
            .map(|(k, v)| format!("{}:{}", k.to_ascii_lowercase(), v.trim()))
            .collect();
        hs.sort();
        key.push_str(&format!("|{}", hs.join("\n")));
    }
    key
}

fn is_text(resp: &[u8]) -> bool {
    let p = util::parse_http(resp);
    let ct = util::get_header(&p.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ct.is_empty() {
        // No type: text when the body decodes and has no NULs.
        let body = &resp[p.head_len.min(resp.len())..];
        return std::str::from_utf8(body).is_ok() && !body.contains(&0);
    }
    [
        "text/",
        "json",
        "xml",
        "javascript",
        "ecmascript",
        "html",
        "x-www-form-urlencoded",
        "csv",
        "graphql",
    ]
    .iter()
    .any(|t| ct.contains(t))
}

/// The patterns that blank the values of ignored form fields
/// (`name="csrf" value="..."`), so per-request tokens do not count as
/// differences. Compiled once for a comparison, not for each response (#1798).
struct FieldMasks {
    patterns: Vec<regex::Regex>,
    /// Tags whose values stay.
    keep: Option<regex::Regex>,
}

impl FieldMasks {
    fn new(o: &ResponseOptions) -> Self {
        let value = r#"("[^"]*"|'[^']*')"#;
        let named = |fields: &[String]| {
            let names: Vec<String> = fields.iter().map(|f| regex::escape(f)).collect();
            format!(r#"\bname\s*=\s*["'](?:{})["']"#, names.join("|"))
        };
        let mut keep = None;
        let patterns = if !o.form_values {
            if !o.only_fields.is_empty() {
                keep = regex::Regex::new(&format!("(?i){}", named(&o.only_fields))).ok();
            }
            // Every value="..." in input tags.
            vec![format!(r"(?i)(<input\b[^>]*\bvalue\s*=\s*){value}([^>]*)")]
        } else if o.ignore_fields.is_empty() {
            Vec::new()
        } else {
            let named = named(&o.ignore_fields);
            vec![
                format!(r"(?i)(<input\b[^>]*{named}[^>]*\bvalue\s*=\s*){value}"),
                format!(r"(?i)(<input\b[^>]*\bvalue\s*=\s*){value}([^>]*{named})"),
                format!(r"(?i)(<meta\b[^>]*{named}[^>]*\bcontent\s*=\s*){value}"),
            ]
        };
        let patterns = patterns.iter();
        FieldMasks {
            patterns: patterns.filter_map(|p| regex::Regex::new(p).ok()).collect(),
            keep,
        }
    }

    fn apply(&self, body: String) -> String {
        self.patterns.iter().fold(body, |body, re| {
            let blank = |tag: &regex::Captures| {
                let part = |i| tag.get(i).map_or("", |m| m.as_str());
                if self.keep.as_ref().is_some_and(|k| k.is_match(part(0))) {
                    return part(0).to_string();
                }
                format!("{}\"\"{}", part(1), part(3))
            };
            re.replace_all(&body, blank).into_owned()
        })
    }
}

/// The text of a response as compared: status line, kept headers (sorted)
/// and, where the content is compared, the normalised body.
fn normalise(resp: &[u8], o: &ResponseOptions, masks: &FieldMasks) -> String {
    let p = util::parse_http(resp);
    let mut out = p.first.trim().to_string();
    out.push('\n');
    let compared = |name: &str| {
        let holds = |names: &[String]| names.iter().any(|n| n.eq_ignore_ascii_case(name));
        if o.headers {
            !holds(&o.ignore_headers)
        } else {
            holds(&o.only_headers)
        }
    };
    let headers = p.headers.iter().filter(|(k, _)| compared(k));
    let mut hs: Vec<String> = headers
        .map(|(k, v)| format!("{}: {}", k.to_ascii_lowercase(), v.trim()))
        .collect();
    hs.sort();
    for h in hs {
        out.push_str(&h);
        out.push('\n');
    }
    out.push('\n');
    if !content_compared(resp, o) {
        return out;
    }
    let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    let body = masks.apply(body);
    if o.ignore_whitespace {
        out.push_str(&body.split_whitespace().collect::<Vec<_>>().join(" "));
    } else {
        out.push_str(&body);
    }
    out
}

fn content_compared(resp: &[u8], o: &ResponseOptions) -> bool {
    !o.text_only || is_text(resp)
}

/// Compare two responses. Where the content is not compared, a different
/// status or header still is a difference: a file for one session and "403" for
/// the other.
fn compare_responses(
    a: Option<&[u8]>,
    b: Option<&[u8]>,
    o: &ResponseOptions,
    masks: &FieldMasks,
) -> Status {
    let (a, b) = match (a, b) {
        (Some(a), Some(b)) => (a, b),
        (None, None) => return Status::NotCompared,
        _ => return Status::NoResponse,
    };
    let (na, nb) = (normalise(a, o, masks), normalise(b, o, masks));
    // Whitespace-only variation (indentation, line breaks between tags) is
    // not a difference; the collapsed text is still what gets counted.
    let squeeze = |t: &str| t.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    if na == nb || (o.ignore_whitespace && squeeze(&na) == squeeze(&nb)) {
        return if content_compared(a, o) && content_compared(b, o) {
            Status::Unmodified
        } else {
            Status::NotCompared
        };
    }
    let c = crate::compare::compare(na.as_bytes(), nb.as_bytes(), crate::compare::Unit::Words);
    Status::Modified {
        differences: c.differences.max(1),
    }
}

/// The request of `e` without its headers, which name the session.
fn asked(e: &HistEntry) -> (&str, &str, &[u8]) {
    (&e.method, &e.path, request_body(e))
}

/// Pair the requests of one key: the same request first, then the same URL,
/// then in order. The result is in the order of `left`, with what is left of
/// `right` after it.
fn pairs<'a>(
    left: &[&'a HistEntry],
    right: &[&'a HistEntry],
) -> Vec<(Option<&'a HistEntry>, Option<&'a HistEntry>)> {
    let mut partner: Vec<Option<usize>> = vec![None; left.len()];
    let mut free: BTreeSet<usize> = (0..right.len()).collect();
    for whole in [true, false] {
        let like = |e: &'a HistEntry| {
            let (method, path, body) = asked(e);
            (method, path, if whole { body } else { &[] })
        };
        let mut waiting: HashMap<_, VecDeque<usize>> = HashMap::new();
        for &i in &free {
            waiting.entry(like(right[i])).or_default().push_back(i);
        }
        for (e, partner) in left.iter().zip(&mut partner) {
            if partner.is_none()
                && let Some(i) = waiting.get_mut(&like(e)).and_then(VecDeque::pop_front)
            {
                free.remove(&i);
                *partner = Some(i);
            }
        }
    }
    let mut out = Vec::with_capacity(left.len() + free.len());
    for (e, partner) in left.iter().zip(partner) {
        let partner = partner.or_else(|| free.pop_first());
        out.push((Some(*e), partner.map(|i| right[i])));
    }
    out.extend(free.into_iter().map(|i| (None, Some(right[i]))));
    out
}

/// Match the two site maps and compare matched responses. Rows are in key
/// order; within one key, items are paired by likeness and any extras are
/// Deleted/Added.
pub fn compare(
    left: &[HistEntry],
    right: &[HistEntry],
    m: &MatchOptions,
    r: &ResponseOptions,
) -> Vec<Row> {
    let mut groups: BTreeMap<String, (Vec<&HistEntry>, Vec<&HistEntry>)> = BTreeMap::new();
    for e in left {
        groups.entry(match_key(e, m)).or_default().0.push(e);
    }
    for e in right {
        groups.entry(match_key(e, m)).or_default().1.push(e);
    }
    let masks = FieldMasks::new(r);
    let mut rows = Vec::new();
    for (key, (l, rr)) in groups {
        for (a, b) in pairs(&l, &rr) {
            let status = match (a, b) {
                (Some(_), None) => Status::Deleted,
                (None, Some(_)) => Status::Added,
                (Some(a), Some(b)) => {
                    compare_responses(a.resp_raw.as_deref(), b.resp_raw.as_deref(), r, &masks)
                }
                (None, None) => continue,
            };
            rows.push(Row {
                key: key.clone(),
                left: a.cloned(),
                right: b.cloned(),
                status,
            });
        }
    }
    rows
}

/// How a site map is requested again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rerequest {
    /// Requests at once.
    pub threads: usize,
    /// How often a request is sent again that got no answer.
    pub retries: usize,
    /// The wait before each of those, in milliseconds.
    pub pause_ms: u64,
    /// Request what may change something, too ([`split_changing`]).
    pub changing: bool,
}

impl Default for Rerequest {
    fn default() -> Self {
        Self {
            threads: 5,
            retries: 3,
            pause_ms: 2000,
            changing: false,
        }
    }
}

/// The items whose request only reads, and those that may change something on
/// the server, by their method.
pub fn split_changing(items: Vec<HistEntry>) -> (Vec<HistEntry>, Vec<HistEntry>) {
    let reads = |e: &HistEntry| {
        let method = e.method.to_ascii_uppercase();
        matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
    };
    items.into_iter().partition(reads)
}

/// Rows for items of site map 1 that were not requested again.
pub fn not_requested(items: Vec<HistEntry>, m: &MatchOptions) -> impl Iterator<Item = Row> {
    items.into_iter().map(|e| Row {
        key: match_key(&e, m),
        left: Some(e),
        right: None,
        status: Status::NotRequested,
    })
}

/// Re-request `items` in the current session context (Burp's "request
/// site map in a different session context"): sent as the Target tool, so
/// session handling rules and the cookie jar scoped to Target apply. Stops
/// early when `stop` is set; `done` counts the items for progress. The result
/// has the first items in their order, all of them unless it was stopped.
pub fn rerequest(
    shared: &crate::net::Shared,
    items: &[HistEntry],
    how: Rerequest,
    stop: &AtomicBool,
    done: &AtomicUsize,
) -> Vec<HistEntry> {
    let next = AtomicUsize::new(0);
    let fresh: Vec<Mutex<Option<HistEntry>>> = items.iter().map(|_| Mutex::default()).collect();
    // Services that did not answer after all retries: what else goes there is
    // tried once, or a server that is down would hold up every item.
    let silent: Mutex<HashSet<(String, u16)>> = Mutex::default();
    let threads = how.threads.clamp(1, 50).min(items.len());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let _tool = crate::net::tool_scope("Target");
                while !stop.load(Ordering::SeqCst) {
                    let at = next.fetch_add(1, Ordering::SeqCst);
                    let Some(e) = items.get(at) else { break };
                    let service = (e.host.to_ascii_lowercase(), e.port);
                    let mut resp = send_again(shared, e);
                    for _ in 0..how.retries {
                        let given_up = silent.lock().contains(&service);
                        if resp.is_some() || given_up || !waited(how.pause_ms, stop) {
                            break;
                        }
                        resp = send_again(shared, e);
                    }
                    if resp.is_some() {
                        silent.lock().remove(&service);
                    } else {
                        silent.lock().insert(service);
                    }
                    *fresh[at].lock() = Some(answered(e, resp));
                    done.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    fresh.into_iter().map_while(Mutex::into_inner).collect()
}

/// Wait `ms`; false when `stop` was set meanwhile.
fn waited(ms: u64, stop: &AtomicBool) -> bool {
    let until = Instant::now() + Duration::from_millis(ms);
    while !stop.load(Ordering::SeqCst) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::park_timeout(left.min(Duration::from_millis(100)));
    }
    false
}

/// The response to the request of `e`, sent now. A server that hangs up leaves
/// an empty one, which is no answer.
fn send_again(shared: &crate::net::Shared, e: &HistEntry) -> Option<Vec<u8>> {
    let target = crate::net::SendTarget::new(&e.host, e.port, e.https);
    let context = crate::net::SendContext::capture();
    let sent = crate::net::send_to(shared, &context, target, &e.req_raw, None);
    sent.resp.filter(|resp| !resp.is_empty())
}

/// `e` with this response in place of its own.
fn answered(e: &HistEntry, resp: Option<Vec<u8>>) -> HistEntry {
    let mut n = e.clone();
    let head = resp.as_deref().map(util::parse_http);
    n.resp_len = (resp.as_deref().zip(head.as_ref()))
        .map_or(0, |(r, head)| r.len().saturating_sub(head.head_len));
    n.status = head.map(|head| head.status).unwrap_or_default();
    n.resp_raw = resp.map(Into::into);
    n.ts = util::now_secs();
    n
}

/// The results in a line: how many rows there are of each kind. The last two
/// are named only when there are any.
pub fn summary(rows: &[Row]) -> String {
    let count = |of: fn(&Status) -> bool| rows.iter().filter(|r| of(&r.status)).count();
    let mut out = format!(
        "{} deleted, {} added, {} modified, {} unmodified",
        count(|s| *s == Status::Deleted),
        count(|s| *s == Status::Added),
        count(|s| matches!(s, Status::Modified { .. })),
        count(|s| *s == Status::Unmodified),
    );
    for (n, what) in [
        (count(|s| *s == Status::NoResponse), "without a response"),
        (count(|s| *s == Status::NotCompared), "not compared"),
        (count(|s| *s == Status::NotRequested), "not requested"),
    ] {
        if n > 0 {
            out.push_str(&format!(", {n} {what}"));
        }
    }
    out
}

/// The rows the results table shows: all, or with "Hide unmodified
/// items" only those that differ or were answered once.
pub fn visible_rows(rows: &[Row], hide_unmodified: bool) -> Vec<usize> {
    (0..rows.len())
        .filter(|&i| {
            !(hide_unmodified && matches!(rows[i].status, Status::Unmodified | Status::NotCompared))
        })
        .collect()
}

/// A comma- or line-separated list from a wizard text field (ignored
/// parameters, headers, form fields), trimmed, blanks dropped.
pub fn parse_list(s: &str) -> Vec<String> {
    s.split([',', '\n'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

pub use crate::util::path_in_branch;

#[cfg(test)]
mod tests {
    use super::*;

    fn e(method: &str, path: &str, body: &str, resp: &str) -> HistEntry {
        let req = if body.is_empty() {
            format!("{method} {path} HTTP/1.1\r\nHost: app\r\n\r\n")
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: app\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        HistEntry {
            method: method.into(),
            host: "app".into(),
            port: 80,
            path: path.into(),
            req_raw: req.into_bytes().into(),
            resp_raw: Some(resp.as_bytes().to_vec().into()),
            ..Default::default()
        }
    }

    const OK: &str =
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: Mon\r\n\r\n<p>Welcome   admin</p>";

    #[test]
    fn matching_uses_path_method_and_parameter_names() {
        let m = MatchOptions::default();
        assert_eq!(
            match_key(&e("GET", "/a?id=1&x=2", "", OK), &m),
            match_key(&e("GET", "/a?x=9&id=7", "", OK), &m),
            "names only, any order"
        );
        assert_ne!(
            match_key(&e("GET", "/a?id=1", "", OK), &m),
            match_key(&e("POST", "/a?id=1", "", OK), &m)
        );
        assert_ne!(
            match_key(&e("GET", "/a?id=1", "", OK), &m),
            match_key(&e("GET", "/a?other=1", "", OK), &m)
        );
        let by_value = MatchOptions {
            query: Some(ParamMatch {
                names_only: false,
                ignore: vec!["ts".into()],
            }),
            ..m.clone()
        };
        assert_ne!(
            match_key(&e("GET", "/a?action=view", "", OK), &by_value),
            match_key(&e("GET", "/a?action=delete", "", OK), &by_value)
        );
        assert_eq!(
            match_key(&e("GET", "/a?action=view&ts=1", "", OK), &by_value),
            match_key(&e("GET", "/a?action=view&ts=2", "", OK), &by_value),
            "ignored parameter"
        );
        assert_eq!(
            match_key(&e("GET", "http://app/a?id=1", "", OK), &m),
            match_key(&e("GET", "/a?id=2", "", OK), &m),
            "absolute-form target"
        );
        assert_ne!(
            match_key(&e("POST", "/f", "a=1", OK), &m),
            match_key(&e("POST", "/f", "b=1", OK), &m),
            "body names"
        );
    }

    /// #1798: one host's services are different sites.
    #[test]
    fn services_on_different_ports_are_not_matched() {
        let plain = e("GET", "/a", "", OK);
        let mut other = plain.clone();
        other.port = 8080;
        let mut secure = plain.clone();
        secure.https = true;
        let statuses = |right: &HistEntry| -> Vec<Status> {
            compare(
                std::slice::from_ref(&plain),
                std::slice::from_ref(right),
                &MatchOptions::default(),
                &ResponseOptions::default(),
            )
            .into_iter()
            .map(|row| row.status)
            .collect()
        };
        assert_eq!(statuses(&plain), [Status::Unmodified]);
        for right in [&other, &secure] {
            let mut got = statuses(right);
            got.sort_by_key(Status::label);
            assert_eq!(got, [Status::Added, Status::Deleted]);
        }
    }

    #[test]
    fn values_of_ignored_fields_are_blank() {
        let page = r#"<input name="csrf" value="a"><input value='b' name='_TOKEN'>
            <meta name="nonce" content="c"><input name="q" value="d">"#;
        let mask = |o: &ResponseOptions| FieldMasks::new(o).apply(page.to_string());
        let mut o = ResponseOptions::default();
        assert_eq!(
            mask(&o),
            r#"<input name="csrf" value=""><input value="" name='_TOKEN'>
            <meta name="nonce" content=""><input name="q" value="d">"#
        );
        o.ignore_fields.clear();
        assert_eq!(mask(&o), page);
        o.form_values = false;
        assert_eq!(
            mask(&o),
            r#"<input name="csrf" value=""><input value="" name='_TOKEN'>
            <meta name="nonce" content="c"><input name="q" value="">"#
        );
    }

    #[test]
    fn responses_ignore_ephemeral_headers_tokens_and_whitespace() {
        let compare_responses = |a: Option<&[u8]>, b: Option<&[u8]>, o: &ResponseOptions| {
            super::compare_responses(a, b, o, &FieldMasks::new(o))
        };
        let r = ResponseOptions::default();
        let a = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: Mon\r\n\r\n<input name=\"csrf\" value=\"aaa\"><p>Hi</p>";
        let b = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nDate: Tue\r\n\r\n<input name=\"csrf\" value=\"bbb\">\n  <p>Hi</p>";
        assert_eq!(
            compare_responses(Some(a.as_bytes()), Some(b.as_bytes()), &r),
            Status::Unmodified
        );
        let c = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<p>Denied</p>";
        assert!(matches!(
            compare_responses(Some(a.as_bytes()), Some(c.as_bytes()), &r),
            Status::Modified { .. }
        ));
        let img = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\u{1}PNG";
        assert_eq!(
            compare_responses(Some(img.as_bytes()), Some(img.as_bytes()), &r),
            Status::NotCompared
        );
        let strict = ResponseOptions {
            ignore_whitespace: false,
            ..r.clone()
        };
        assert!(matches!(
            compare_responses(Some(a.as_bytes()), Some(b.as_bytes()), &strict),
            Status::Modified { .. }
        ));
    }

    #[test]
    fn rerequest_fetches_fresh_responses() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied");
            }
        });
        let shared = crate::net::Shared::new();
        let mut item = e("GET", "/admin", "", OK);
        item.host = "127.0.0.1".into();
        item.port = port;
        item.req_raw = format!("GET /admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into();
        let (stop, done) = (AtomicBool::new(false), AtomicUsize::new(0));
        let how = Rerequest::default();
        let fresh = rerequest(&shared, std::slice::from_ref(&item), how, &stop, &done);
        assert_eq!(fresh[0].status, "403");
        assert_eq!(done.load(Ordering::SeqCst), 1);
        let rows = compare(
            &[item],
            &fresh,
            &MatchOptions::default(),
            &ResponseOptions::default(),
        );
        assert!(
            matches!(rows[0].status, Status::Modified { .. }),
            "the privileged page is denied to the other session"
        );
    }

    #[test]
    fn site_maps_pair_up_and_report_added_deleted_modified() {
        let admin = vec![
            e("GET", "/home", "", OK),
            e("GET", "/admin/users", "", OK),
            e("GET", "/profile?id=1", "", OK),
        ];
        let denied = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\nno";
        let user = vec![
            e("GET", "/home", "", OK),
            e("GET", "/profile?id=2", "", denied),
            e("GET", "/help", "", OK),
        ];
        let rows = compare(
            &admin,
            &user,
            &MatchOptions::default(),
            &ResponseOptions::default(),
        );
        let by = |p: &str| {
            rows.iter()
                .find(|r| r.any().path.starts_with(p))
                .unwrap()
                .status
                .clone()
        };
        assert_eq!(by("/home"), Status::Unmodified);
        assert_eq!(by("/admin/users"), Status::Deleted);
        assert_eq!(by("/help"), Status::Added);
        assert!(matches!(by("/profile"), Status::Modified { .. }));
        assert_eq!(
            summary(&rows),
            "1 deleted, 1 added, 1 modified, 1 unmodified"
        );
    }

    fn compared(left: &[HistEntry], right: &[HistEntry]) -> Vec<Row> {
        let (m, r) = (MatchOptions::default(), ResponseOptions::default());
        compare(left, right, &m, &r)
    }

    /// The other session's page for one record is not held against another's.
    #[test]
    fn requests_that_match_are_paired_by_likeness() {
        let page = |id: u32| {
            let text = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nrecord {id}");
            e("GET", &format!("/record?id={id}"), "", &text)
        };
        let rows = compared(&[page(1), page(2), page(3)], &[page(3), page(9), page(2)]);
        let ids = |r: &Row| {
            let id = |e: &Option<HistEntry>| e.as_ref().map(|e| e.path.replace("/record?id=", ""));
            (id(&r.left).unwrap(), id(&r.right).unwrap())
        };
        let pairs: Vec<_> = rows.iter().map(ids).collect();
        let want = [("1", "9"), ("2", "2"), ("3", "3")];
        assert_eq!(pairs, want.map(|(a, b)| (a.to_string(), b.to_string())));
        assert_eq!(rows[1].status, Status::Unmodified);
        assert_eq!(rows[2].status, Status::Unmodified);

        // The same address asked with two bodies.
        let form = |body: &str| e("POST", "/f", body, OK);
        let rows = compared(&[form("a=1"), form("a=2")], &[form("a=2"), form("a=1")]);
        for row in &rows {
            let raw = |e: &Option<HistEntry>| e.as_ref().unwrap().req_raw.to_vec();
            assert_eq!(raw(&row.left), raw(&row.right));
        }
    }

    #[test]
    fn json_and_multipart_bodies_match_by_their_names() {
        let post = |kind: &str, body: &str| {
            let mut item = e("POST", "/api", "", OK);
            let head = format!("POST /api HTTP/1.1\r\nContent-Type: {kind}\r\n\r\n");
            item.req_raw = format!("{head}{body}").into_bytes().into();
            item
        };
        let names = MatchOptions::default();
        let values = MatchOptions {
            body: Some(ParamMatch {
                names_only: false,
                ignore: vec!["TS".into()],
            }),
            ..names.clone()
        };
        let same = |kind: &str, a: &str, b: &str, o: &MatchOptions| {
            match_key(&post(kind, a), o) == match_key(&post(kind, b), o)
        };
        let json = "application/json";
        let (one, two) = (r#"{"user":{"id":1},"ts":5}"#, r#"{"ts":6,"user":{"id":2}}"#);
        assert!(same(json, one, two, &names));
        assert!(!same(json, one, two, &values));
        assert!(same(json, one, &one.replace('5', "6"), &values), "ignored");
        assert!(!same(json, one, r#"{"role":"admin"}"#, &names));
        assert!(same(json, r#"{"ids":[1]}"#, r#"{"ids":[1,2]}"#, &names));
        let part = |name: &str| {
            format!("--X\r\nContent-Disposition: form-data; name={name}\r\n\r\n1\r\n--X--\r\n")
        };
        let multipart = "multipart/form-data; boundary=X";
        assert!(!same(multipart, &part("a"), &part("b"), &names));
        assert!(same("text/plain", "a", "b", &names));
        assert!(!same("text/plain", "a", "b", &values));
    }

    #[test]
    fn request_headers_match_without_those_of_the_session() {
        let with = |headers: &str| {
            let mut item = e("GET", "/a", "", OK);
            let raw = format!("GET /a HTTP/1.1\r\nHost: app\r\n{headers}\r\n");
            item.req_raw = raw.into_bytes().into();
            item
        };
        let o = MatchOptions {
            headers: true,
            ..Default::default()
        };
        let key = |headers: &str| match_key(&with(headers), &o);
        assert_eq!(
            key("Cookie: s=1\r\nX-Api: 2\r\n"),
            key("x-api: 2\r\ncookie: s=2\r\n")
        );
        assert_ne!(key("X-Api: 2\r\n"), key("X-Api: 3\r\n"));
    }

    #[test]
    fn a_refused_file_is_a_difference_and_so_is_no_answer() {
        let pdf = "HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n\r\n%PDF";
        let denied = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\nno";
        let file = |resp: &str| e("GET", "/invoice.pdf", "", resp);
        let mut unanswered = file("");
        unanswered.resp_raw = None;
        let status = |right: &HistEntry| {
            let rows = compared(&[file(pdf)], std::slice::from_ref(right));
            (rows[0].status.clone(), visible_rows(&rows, true).len())
        };
        assert!(matches!(
            status(&file(denied)),
            (Status::Modified { .. }, 1)
        ));
        assert_eq!(status(&unanswered), (Status::NoResponse, 1));
        // Nobody looked at the content, so this is not "unmodified".
        assert_eq!(status(&file(pdf)), (Status::NotCompared, 0));
        let rows = compared(&[file(pdf)], &[unanswered]);
        assert_eq!(
            summary(&rows),
            "0 deleted, 0 added, 0 modified, 0 unmodified, 1 without a response"
        );
    }

    /// A server that hangs up on the first `lost` requests; how many came.
    fn flaky(lost: usize) -> (u16, std::sync::Arc<AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = asked.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 || seen.fetch_add(1, Ordering::SeqCst) < lost {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = text.split(' ').nth(1).unwrap_or_default();
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close";
                let len = path.len();
                let _ = write!(s, "{head}\r\nContent-Length: {len}\r\n\r\n{path}");
            }
        });
        (port, asked)
    }

    fn items_at(port: u16, count: usize) -> Vec<HistEntry> {
        let item = |i: usize| {
            let mut item = e("GET", &format!("/{i}"), "", OK);
            item.host = "127.0.0.1".into();
            item.port = port;
            let raw = format!("GET /{i} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            item.req_raw = raw.into_bytes().into();
            item
        };
        (0..count).map(item).collect()
    }

    #[test]
    fn a_site_map_is_requested_again_in_order_and_over_lost_answers() {
        let (port, _) = flaky(3);
        let shared = crate::net::Shared::new();
        let how = Rerequest {
            pause_ms: 1,
            retries: 20,
            ..Default::default()
        };
        let (stop, done) = (AtomicBool::new(false), AtomicUsize::new(0));
        let items = items_at(port, 12);
        // One at a time first: the service is not known as silent then.
        let one = Rerequest { threads: 1, ..how };
        assert_eq!(
            rerequest(&shared, &items[..1], one, &stop, &done)[0].status,
            "200"
        );
        let fresh = rerequest(&shared, &items, how, &stop, &done);
        assert_eq!(fresh.len(), items.len());
        for (item, fresh) in items.iter().zip(&fresh) {
            let answer = fresh.resp_raw.as_deref().unwrap();
            assert!(answer.ends_with(format!("\n{}", item.path).as_bytes()));
        }
        assert_eq!(done.load(Ordering::SeqCst), 13);
        stop.store(true, Ordering::SeqCst);
        assert!(rerequest(&shared, &items, how, &stop, &done).is_empty());
    }

    #[test]
    fn a_silent_server_is_not_tried_again_for_every_item() {
        let (port, asked) = flaky(usize::MAX);
        let shared = crate::net::Shared::new();
        let how = Rerequest {
            threads: 1,
            retries: 2,
            pause_ms: 1,
            ..Default::default()
        };
        let (stop, done) = (AtomicBool::new(false), AtomicUsize::new(0));
        let fresh = rerequest(&shared, &items_at(port, 5), how, &stop, &done);
        assert!(fresh.iter().all(|e| e.resp_raw.is_none()));
        // Whatever one send costs, the first item has three and the others one.
        let all = asked.load(Ordering::SeqCst);
        assert_eq!(all % 7, 0, "{all} requests");
    }

    #[test]
    fn only_the_named_headers_and_fields_are_compared() {
        let page = |to: &str, id: &str, q: &str| {
            let head = "HTTP/1.1 302 Found\r\nContent-Type: text/html";
            let form = format!("<input value='{id}' name=\"id\"><input name=q value=\"{q}\">");
            format!("{head}\r\nX-Host: {id}\r\nLocation: {to}\r\n\r\n{form}")
        };
        let o = ResponseOptions {
            headers: false,
            form_values: false,
            only_fields: vec!["ID".into()],
            ..Default::default()
        };
        let same = |a: String, b: String| {
            let (a, b) = (e("GET", "/a", "", &a), e("GET", "/a", "", &b));
            compare(&[a], &[b], &MatchOptions::default(), &o)[0].status == Status::Unmodified
        };
        assert!(same(page("/home", "1", "x"), page("/home", "1", "y")));
        assert!(!same(page("/home", "1", "x"), page("/login", "1", "x")));
        assert!(!same(page("/home", "1", "x"), page("/home", "2", "x")));
        let other_host = page("/home", "1", "x").replace("X-Host: 1", "X-Host: 2");
        assert!(same(page("/home", "1", "x"), other_host));
    }

    #[test]
    fn fields_that_a_framework_adds_do_not_part_two_requests() {
        let m = MatchOptions::default();
        let plain = e("POST", "/a.aspx", "user=1", OK);
        let posted_back = e(
            "POST",
            "/a.aspx",
            "__VIEWSTATE=x&__EVENTTARGET=b&user=2",
            OK,
        );
        assert_eq!(match_key(&plain, &m), match_key(&posted_back, &m));
    }

    #[test]
    fn what_may_change_something_is_listed_and_not_requested() {
        let items = vec![
            e("GET", "/a", "", OK),
            e("post", "/b", "x=1", OK),
            e("DELETE", "/c", "", OK),
            e("HEAD", "/d", "", OK),
        ];
        let (reads, changing) = split_changing(items);
        let paths = |v: &[HistEntry]| v.iter().map(|e| e.path.clone()).collect::<Vec<_>>();
        assert_eq!(paths(&reads), ["/a", "/d"]);
        assert_eq!(paths(&changing), ["/b", "/c"]);
        let rows: Vec<Row> = not_requested(changing, &MatchOptions::default()).collect();
        assert_eq!(visible_rows(&rows, true).len(), 2);
        assert_eq!(
            summary(&rows),
            "0 deleted, 0 added, 0 modified, 0 unmodified, 2 not requested"
        );
    }

    #[test]
    fn branch_membership_and_option_lists() {
        assert!(path_in_branch("/api/users?id=1", "/api/"));
        assert!(path_in_branch("/anything", "/"));
        assert!(path_in_branch("/api", "/api"));
        assert!(path_in_branch("/api?x=1", "/api"));
        assert!(path_in_branch("/api/v1", "/api"));
        assert!(
            !path_in_branch("/apiv2/x", "/api"),
            "a sibling with the same prefix is not in the branch"
        );
        assert!(!path_in_branch("/other", "/api/"));
        assert_eq!(parse_list(" a, b\n\n c ,"), vec!["a", "b", "c"]);
        assert!(parse_list(" , \n").is_empty());
        let row = |status| Row {
            key: String::new(),
            left: None,
            right: None,
            status,
        };
        let rows = [
            row(Status::Deleted),
            row(Status::Unmodified),
            row(Status::Modified { differences: 2 }),
            row(Status::NotCompared),
            row(Status::Added),
            row(Status::NoResponse),
        ];
        assert_eq!(visible_rows(&rows, true), [0, 2, 4, 5]);
        assert_eq!(visible_rows(&rows, false).len(), 6);
    }
}
