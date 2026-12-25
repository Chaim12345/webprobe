//! Hidden parameter discovery, in the manner of x8 and Burp's Param Miner:
//! guessed names are added to a request in large batches with unique
//! values, a batch that changes the response is split in halves until the
//! names that change it are left, and a name whose value comes back in the
//! response is reported as reflected.
//!
//! Shared by `webprobe-headless params`, the `discover_params` agent tool
//! and the desktop app's "Guess parameters" action.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use webprobe_session::history::Which;

use crate::steady::{Budget, Control, Sender, Steady, status_of};

/// Where guessed parameters go.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamLocation {
    /// The URL query string.
    Query,
    /// A form-encoded body.
    Body,
    /// Keys of a JSON object body.
    Json,
    /// Request headers.
    Header,
    /// Cookies in the Cookie header.
    Cookie,
}

impl ParamLocation {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "query" | "url" | "get" => Some(Self::Query),
            "body" | "form" | "post" => Some(Self::Body),
            "json" => Some(Self::Json),
            "header" | "headers" => Some(Self::Header),
            "cookie" | "cookies" => Some(Self::Cookie),
            _ => None,
        }
    }

    /// Every location, in the order the desktop dialog shows them.
    pub const ALL: [Self; 5] = [
        Self::Query,
        Self::Body,
        Self::Json,
        Self::Header,
        Self::Cookie,
    ];

    /// The name a person reads.
    pub fn label(self) -> &'static str {
        match self {
            Self::Query => "Query",
            Self::Body => "Body",
            Self::Json => "JSON",
            Self::Header => "Headers",
            Self::Cookie => "Cookies",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Body => "body",
            Self::Json => "json",
            Self::Header => "header",
            Self::Cookie => "cookie",
        }
    }

    /// How many names one request carries by default (x8's defaults are
    /// of this size; headers are kept smaller because servers cap them).
    pub fn default_batch(self) -> usize {
        match self {
            Self::Query | Self::Body | Self::Json => 128,
            Self::Header => 32,
            // One header line carries them all.
            Self::Cookie => 64,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParamConfig {
    pub location: ParamLocation,
    pub words: Vec<String>,
    /// Names per request; 0 means the location's default.
    pub batch: usize,
    /// Batches in flight at once.
    pub threads: usize,
    /// Cap on requests; 0 means none.
    pub max_requests: usize,
    /// Add a fresh `wpcb` query parameter to every request, baselines
    /// included, so a cache in front of the page answers each one from the
    /// application (Param Miner's cache buster). On by default.
    pub cache_buster: bool,
}

impl Default for ParamConfig {
    fn default() -> Self {
        Self {
            location: ParamLocation::Query,
            words: Vec::new(),
            batch: 0,
            threads: 8,
            max_requests: 0,
            cache_buster: true,
        }
    }
}

/// One name found.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ParamHit {
    pub name: String,
    pub location: ParamLocation,
    /// What changed: "reflected", "status 200 -> 302", "body 120 -> 340 words".
    pub reason: String,
    #[serde(skip)]
    pub request: Vec<u8>,
    #[serde(skip)]
    pub response: Vec<u8>,
}

/// How a run finished.
#[derive(Clone, Debug)]
pub struct ParamRun {
    pub hits: Vec<ParamHit>,
    pub sent: usize,
    /// Requests that got no answer.
    pub failed: usize,
    pub stopped: Option<String>,
}

/// Why a run could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamError(pub String);

impl std::fmt::Display for ParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// SecLists' parameter names (MIT; see data/wordlists/README.md).
pub fn default_param_words() -> &'static [&'static str] {
    static WORDS: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| {
        include_str!("../data/wordlists/parameter-names.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    });
    &WORDS
}

/// Headers that change what servers and caches do, for `Header` runs
/// without a list of their own (WebProbe's own list).
pub const DEFAULT_HEADER_WORDS: &[&str] = &[
    "X-Forwarded-Host",
    "X-Forwarded-For",
    "X-Forwarded-Proto",
    "X-Forwarded-Port",
    "X-Forwarded-Scheme",
    "X-Forwarded-Server",
    "X-Forwarded-Prefix",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Original-Host",
    "X-Host",
    "X-HTTP-Host-Override",
    "Forwarded",
    "X-Real-IP",
    "X-Client-IP",
    "True-Client-IP",
    "CF-Connecting-IP",
    "X-Remote-IP",
    "X-Remote-Addr",
    "X-Originating-IP",
    "X-Cluster-Client-IP",
    "Client-IP",
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
    "X-Debug",
    "X-Debug-Mode",
    "Debug",
    "X-Api-Version",
    "Api-Version",
    "X-Version",
    "X-Env",
    "X-Environment",
    "X-Requested-With",
    "X-Custom-IP-Authorization",
    "X-Admin",
    "X-Internal",
    "X-Auth-Token",
    "X-Api-Key",
    "X-User",
    "X-User-Id",
    "X-Username",
    "X-Role",
    "X-Tenant",
    "X-Tenant-Id",
    "X-Account",
    "X-Wap-Profile",
    "X-Device",
    "X-Mobile",
    "X-Language",
    "Accept-Version",
    "X-Feature",
    "X-Features",
    "X-Beta",
    "X-Preview",
    "X-Test",
    "X-Cache-Key",
    "X-Request-Id",
    "X-Correlation-Id",
    "X-Trace",
    "X-Original-Method",
    "X-Override-URL",
    "Origin",
    "Referer",
];

/// Cookie names that switch behaviour on often enough to be tried before
/// the parameter names (WebProbe's own list).
pub const DEFAULT_COOKIE_WORDS: &[&str] = &[
    "debug",
    "admin",
    "is_admin",
    "isAdmin",
    "role",
    "user",
    "user_id",
    "uid",
    "session",
    "sessionid",
    "sid",
    "token",
    "auth",
    "test",
    "beta",
    "preview",
    "internal",
    "feature",
    "features",
    "lang",
    "locale",
    "theme",
    "redirect",
    "tenant",
    "tracking_id",
    "ab",
    "experiment",
    "staging",
    "env",
    "trace",
];

/// The most names one run takes from any list.
pub const MAX_WORDS: usize = 100_000;
/// The largest word list file that is read.
const MAX_WORD_FILE: u64 = 4 * 1024 * 1024;

/// Which names a run guesses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum WordList {
    /// The location's own list.
    #[default]
    Default,
    /// One of `support::payload_lists`' lists, by its menu name.
    BuiltIn(String),
    /// A file with one name per line.
    File(std::path::PathBuf),
}

impl WordList {
    /// The names, bounded to [`MAX_WORDS`].
    pub fn words(&self, loc: ParamLocation) -> Result<Vec<String>, ParamError> {
        let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mut words = match self {
            Self::Default => match loc {
                ParamLocation::Header => own(DEFAULT_HEADER_WORDS),
                ParamLocation::Cookie => {
                    let mut w = own(DEFAULT_COOKIE_WORDS);
                    w.extend(own(default_param_words()));
                    w
                }
                _ => own(default_param_words()),
            },
            Self::BuiltIn(name) => webprobe_support::payload_lists::built_in(name)
                .ok_or_else(|| ParamError(format!("there is no built-in list '{name}'")))?,
            Self::File(path) => read_word_file(path)?,
        };
        words.truncate(MAX_WORDS);
        Ok(words)
    }
}

fn read_word_file(path: &std::path::Path) -> Result<Vec<String>, ParamError> {
    use std::io::Read as _;
    let fail = |why: String| {
        ParamError(format!(
            "cannot read the word list {}: {why}",
            path.display()
        ))
    };
    let file = std::fs::File::open(path).map_err(|e| fail(e.to_string()))?;
    // A device or a pipe would never end.
    if !file.metadata().map_err(|e| fail(e.to_string()))?.is_file() {
        return Err(fail("it is not a file".into()));
    }
    let mut text = String::new();
    file.take(MAX_WORD_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| fail(e.to_string()))?;
    if text.len() as u64 > MAX_WORD_FILE {
        return Err(fail("it is larger than 4 MB".into()));
    }
    let words = crate::discovery::parse_wordlist(&text);
    if words.is_empty() {
        return Err(fail("it has no names".into()));
    }
    Ok(words)
}

/// The names to try on `host`: those its captured traffic already uses at
/// this kind of place, then `words`.
pub fn with_observed(
    shared: &crate::net::Shared,
    host: &str,
    loc: ParamLocation,
    words: Vec<String>,
) -> Vec<String> {
    let seen = || {
        let on_host = |e: &webprobe_session::history::Row| e.host().eq_ignore_ascii_case(host);
        shared.history.select(Which::All, on_host)
    };
    let mut out = match loc {
        ParamLocation::Header => Vec::new(),
        ParamLocation::Cookie => observed_cookie_names(&seen(), host),
        _ => observed_names(&seen(), host),
    };
    out.extend(words);
    out
}

/// Cookie names already seen on `host` in captured requests.
pub fn observed_cookie_names(
    entries: &[impl std::borrow::Borrow<crate::net::HistEntry>],
    host: &str,
) -> Vec<String> {
    let mut out = BTreeSet::new();
    let entries = entries.iter().map(|e| e.borrow());
    for e in entries.filter(|e| e.host.eq_ignore_ascii_case(host)) {
        out.extend(existing_names(&e.req_raw, ParamLocation::Cookie));
    }
    out.into_iter().filter(|n| plausible_name(n)).collect()
}

/// Why names cannot be added at `loc` without destroying the body `req`
/// already has.
fn unsuitable(req: &[u8], loc: ParamLocation) -> Option<&'static str> {
    let (head, body) = split_req(req);
    if body.is_empty() {
        return None;
    }
    let kind = head_lines(&head)
        .iter()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-type")
                .then(|| v.to_ascii_lowercase())
        })
        .unwrap_or_default();
    match loc {
        ParamLocation::Body
            if ["json", "xml", "multipart"]
                .iter()
                .any(|t| kind.contains(t)) =>
        {
            Some("the body is not URL-encoded form data, so form parameters cannot be added to it")
        }
        ParamLocation::Json
            if !serde_json::from_slice::<serde_json::Value>(&body).is_ok_and(|v| v.is_object()) =>
        {
            Some("the body is not a JSON object, so keys cannot be added to it")
        }
        _ => None,
    }
}

/// What a response is compared on. The injected values are removed from
/// the body first, so an echo of the request does not count as a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shape {
    status: u16,
    words: usize,
    lines: usize,
}

fn body(resp: &[u8]) -> String {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    String::from_utf8_lossy(&resp[head..]).into_owned()
}

fn shape(resp: &[u8], values: &[String]) -> Shape {
    let mut b = body(resp);
    for v in values {
        if b.contains(v.as_str()) {
            b = b.replace(v.as_str(), "");
        }
    }
    Shape {
        status: status_of(resp),
        words: b.split_whitespace().count(),
        lines: b.lines().count(),
    }
}

/// The baseline and how much it moves between two identical requests.
#[derive(Clone, Copy, Debug)]
struct Baseline {
    shape: Shape,
    word_slack: usize,
    line_slack: usize,
}

impl Baseline {
    fn differs(&self, s: Shape) -> Option<String> {
        if s.status != self.shape.status {
            return Some(format!("status {} -> {}", self.shape.status, s.status));
        }
        if s.words.abs_diff(self.shape.words) > self.word_slack {
            return Some(format!("body {} -> {} words", self.shape.words, s.words));
        }
        if s.lines.abs_diff(self.shape.lines) > self.line_slack {
            return Some(format!("body {} -> {} lines", self.shape.lines, s.lines));
        }
        None
    }
}

/// A value nothing else in a page is likely to contain.
fn value_for(i: usize, salt: u32) -> String {
    format!("wp{salt:05x}{i:05}z")
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn split_req(req: &[u8]) -> (String, Vec<u8>) {
    let head = webprobe_support::util::find_head_end(req).unwrap_or(req.len());
    (
        String::from_utf8_lossy(&req[..head]).into_owned(),
        req[head..].to_vec(),
    )
}

/// `head` without its trailing blank line, so headers can be added.
fn head_lines(head: &str) -> Vec<String> {
    head.trim_end_matches(['\r', '\n'])
        .split("\r\n")
        .flat_map(|l| l.split('\n'))
        .map(str::to_string)
        .collect()
}

fn join(lines: &[String], body: &[u8]) -> Vec<u8> {
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    webprobe_support::util::update_content_length(&out)
}

fn has_header(lines: &[String], name: &str) -> bool {
    lines.iter().skip(1).any(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
    })
}

/// Names the request already carries at `loc`, which are not guessed again.
pub fn existing_names(req: &[u8], loc: ParamLocation) -> BTreeSet<String> {
    let (head, body) = split_req(req);
    let lines = head_lines(&head);
    let pairs = |s: &str| -> BTreeSet<String> {
        s.split('&')
            .filter_map(|kv| kv.split('=').next())
            .filter(|k| !k.is_empty())
            .map(str::to_string)
            .collect()
    };
    match loc {
        ParamLocation::Query => {
            let target = lines
                .first()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            target
                .split_once('?')
                .map(|(_, q)| pairs(q))
                .unwrap_or_default()
        }
        ParamLocation::Body => pairs(&String::from_utf8_lossy(&body)),
        ParamLocation::Json => serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.as_object().map(|o| o.keys().cloned().collect()))
            .unwrap_or_default(),
        ParamLocation::Header => lines
            .iter()
            .skip(1)
            .filter_map(|l| {
                l.split_once(':')
                    .map(|(k, _)| k.trim().to_ascii_lowercase())
            })
            .collect(),
        ParamLocation::Cookie => lines
            .iter()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, v)| v.split(';'))
            .filter_map(|kv| kv.split('=').next())
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(str::to_string)
            .collect(),
    }
}

/// `req` with `names` added at `loc`, the `i`th taking `values[i]`.
pub fn inject(req: &[u8], loc: ParamLocation, names: &[&str], values: &[String]) -> Vec<u8> {
    let (head, body) = split_req(req);
    let mut lines = head_lines(&head);
    let enc = || {
        names
            .iter()
            .zip(values)
            .map(|(n, v)| format!("{}={}", url_encode(n), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&")
    };
    match loc {
        ParamLocation::Query => {
            if let Some(first) = lines.first_mut() {
                let mut parts: Vec<String> = first.split(' ').map(str::to_string).collect();
                if parts.len() >= 2 && !names.is_empty() {
                    let sep = if parts[1].contains('?') { "&" } else { "?" };
                    parts[1] = format!("{}{sep}{}", parts[1], enc());
                    *first = parts.join(" ");
                }
            }
            join(&lines, &body)
        }
        ParamLocation::Body => {
            let mut b = body.clone();
            if !names.is_empty() {
                if !b.is_empty() {
                    b.push(b'&');
                }
                b.extend_from_slice(enc().as_bytes());
            }
            if !has_header(&lines, "Content-Type") {
                lines.push("Content-Type: application/x-www-form-urlencoded".into());
            }
            if !has_header(&lines, "Content-Length") {
                lines.push("Content-Length: 0".into());
            }
            join(&lines, &b)
        }
        ParamLocation::Json => {
            let mut obj = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            for (n, v) in names.iter().zip(values) {
                obj.insert((*n).to_string(), serde_json::Value::String(v.clone()));
            }
            if !has_header(&lines, "Content-Type") {
                lines.push("Content-Type: application/json".into());
            }
            if !has_header(&lines, "Content-Length") {
                lines.push("Content-Length: 0".into());
            }
            let b = serde_json::to_vec(&serde_json::Value::Object(obj)).unwrap_or_default();
            join(&lines, &b)
        }
        ParamLocation::Header => {
            for (n, v) in names.iter().zip(values) {
                lines.push(format!("{n}: {v}"));
            }
            join(&lines, &body)
        }
        ParamLocation::Cookie => {
            if !names.is_empty() {
                let added = names
                    .iter()
                    .zip(values)
                    .map(|(n, v)| format!("{n}={}", url_encode(v)))
                    .collect::<Vec<_>>()
                    .join("; ");
                let cookie = lines.iter_mut().skip(1).find(|l| {
                    l.split_once(':')
                        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("cookie"))
                });
                match cookie {
                    Some(line) => {
                        let kept = line.trim_end().trim_end_matches(';').len();
                        line.truncate(kept);
                        let sep = if line.ends_with(':') { " " } else { "; " };
                        line.push_str(sep);
                        line.push_str(&added);
                    }
                    None => lines.push(format!("Cookie: {added}")),
                }
            }
            join(&lines, &body)
        }
    }
}

/// The name of the cache buster, which is never guessed.
pub const CACHE_BUSTER: &str = "wpcb";

static BUST: AtomicUsize = AtomicUsize::new(0);

/// `req` with a fresh cache-buster query parameter.
fn add_buster(req: &[u8]) -> Vec<u8> {
    let n = BUST.fetch_add(1, Ordering::Relaxed);
    inject(
        req,
        ParamLocation::Query,
        &[CACHE_BUSTER],
        &[format!("{n:x}")],
    )
}

/// `req` as it is sent.
fn busted(req: &[u8], cache_buster: bool) -> Vec<u8> {
    if cache_buster {
        add_buster(req)
    } else {
        req.to_vec()
    }
}

struct Ctx<'a> {
    base: &'a [u8],
    loc: ParamLocation,
    steady: Steady,
    baseline: Baseline,
    salt: u32,
    sent: AtomicUsize,
    max: usize,
    stop: &'a AtomicBool,
    cache_buster: bool,
    capped: AtomicBool,
}

struct Answer {
    req: Vec<u8>,
    resp: Vec<u8>,
    values: Vec<String>,
}

impl Ctx<'_> {
    fn bust(&self, req: &[u8]) -> Vec<u8> {
        busted(req, self.cache_buster)
    }

    fn send(&self, names: &[&str], offset: usize) -> Option<Answer> {
        self.send_as(names, offset, false)
    }

    /// The answer to a request with `names`. With `sure`, one that differs
    /// from the baseline is given only when the server still answers the
    /// plain request as at the start.
    fn send_as(&self, names: &[&str], offset: usize, sure: bool) -> Option<Answer> {
        if self.stop.load(Ordering::SeqCst) || self.steady.halted() {
            return None;
        }
        let on = Budget {
            stop: self.stop,
            sent: &self.sent,
            max: self.max,
        };
        if !on.take() {
            self.capped.store(true, Ordering::SeqCst);
            return None;
        }
        let values: Vec<String> = (0..names.len())
            .map(|i| value_for(offset + i, self.salt))
            .collect();
        let req = inject(self.base, self.loc, names, &values);
        let sent = self.bust(&req);
        let differs = |resp: &[u8]| self.baseline.differs(shape(resp, &values)).is_some();
        let answer = if sure {
            self.steady.sure(&sent, on, &differs)
        } else {
            self.steady.ask(&sent, on)
        }?;
        Some(Answer {
            req,
            resp: answer.resp,
            values,
        })
    }

    /// The names of `names` (numbered from `offset`) that change the
    /// response; `known` is an answer already in hand for exactly these.
    fn search(
        &self,
        names: &[&str],
        offset: usize,
        known: Option<Answer>,
        out: &mut Vec<ParamHit>,
    ) {
        if names.is_empty() {
            return;
        }
        let Some(a) = known.or_else(|| self.send(names, offset)) else {
            return;
        };
        // Headers count too: a value set into a header or a cookie is a
        // reflection as much as one printed in the page.
        let text = String::from_utf8_lossy(&a.resp);
        let reflected: Vec<usize> = a
            .values
            .iter()
            .enumerate()
            .filter(|(_, v)| text.contains(v.as_str()))
            .map(|(i, _)| i)
            .collect();
        // Most of a batch reflected is an echo of the whole request (a page
        // printing its URL), not a sign of any one name.
        let echo = names.len() > 2 && reflected.len() * 2 > names.len();
        if !echo {
            for &i in &reflected {
                out.push(ParamHit {
                    name: names[i].to_string(),
                    location: self.loc,
                    reason: "reflected".into(),
                    request: a.req.clone(),
                    response: a.resp.clone(),
                });
            }
        }
        let Some(why) = self.baseline.differs(shape(&a.resp, &a.values)) else {
            return;
        };
        let rest: Vec<(usize, &str)> = names
            .iter()
            .enumerate()
            .filter(|(i, _)| echo || !reflected.contains(i))
            .map(|(i, n)| (i, *n))
            .collect();
        if rest.is_empty() {
            return;
        }
        if names.len() == 1 {
            // Confirm a lone name once: a flaky page changes on its own, and
            // a server that started to refuse answers every name the same.
            let Some(again) = self.send_as(names, offset, true) else {
                return;
            };
            if self
                .baseline
                .differs(shape(&again.resp, &again.values))
                .is_some()
            {
                out.push(ParamHit {
                    name: names[0].to_string(),
                    location: self.loc,
                    reason: why,
                    request: a.req,
                    response: a.resp,
                });
            }
            return;
        }
        let (l, r) = names.split_at(names.len() / 2);
        self.search(l, offset, None, out);
        self.search(r, offset + l.len(), None, out);
    }
}

/// Whether `n` looks like a parameter name and not a line of something else.
pub fn plausible_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b))
}

/// The longest name looked for in a page.
const MAX_NAME: usize = 40;

/// Every `x` in `text` that follows `open` and runs up to one of `ends`
/// (ASCII), with the one it ran up to. Longer than a name can be, it is left
/// out.
fn spans<'t>(text: &'t str, open: &str, ends: &[u8]) -> Vec<(&'t str, u8)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(open) {
        rest = &rest[i + open.len()..];
        let mut near = rest.bytes().take(MAX_NAME + 1).enumerate();
        if let Some((end, b)) = near.find(|(_, b)| ends.contains(b)) {
            out.push((&rest[..end], b));
        }
    }
    out
}

/// Names a page itself suggests, as Param Miner and x8 read them: form
/// field names and ids, query keys in its links and JSON keys. They are
/// tried before the word list.
pub fn names_in_response(resp: &[u8]) -> Vec<String> {
    let text = body(resp);
    let mut out = BTreeSet::new();
    for q in *b"\"'" {
        for attr in ["name=", "id="] {
            let found = spans(&text, &format!("{attr}{}", char::from(q)), &[q]);
            out.extend(found.into_iter().map(|(n, _)| n));
        }
    }
    for open in ["?", "&amp;", "&"] {
        let found = spans(&text, open, b"=&\"' #<");
        out.extend(
            found
                .into_iter()
                .filter(|(_, end)| *end == b'=')
                .map(|(n, _)| n),
        );
    }
    // JSON keys: a quoted string followed by a colon.
    let mut rest = text.as_str();
    while let Some(i) = rest.find('"') {
        rest = &rest[i + 1..];
        let Some(end) = rest.find('"') else { break };
        if rest[end + 1..].trim_start().starts_with(':') {
            out.insert(&rest[..end]);
        }
        rest = &rest[end + 1..];
    }
    out.into_iter()
        .filter(|n| plausible_name(n))
        .map(str::to_string)
        .collect()
}

/// Parameter names already seen on `host` in captured traffic (query keys
/// and form fields), which Param Miner also tries first.
pub fn observed_names(
    entries: &[impl std::borrow::Borrow<crate::net::HistEntry>],
    host: &str,
) -> Vec<String> {
    let mut out = BTreeSet::new();
    let entries = entries.iter().map(|e| e.borrow());
    for e in entries.filter(|e| e.host.eq_ignore_ascii_case(host)) {
        out.extend(existing_names(&e.req_raw, ParamLocation::Query));
        let (head, _) = split_req(&e.req_raw);
        if head
            .to_ascii_lowercase()
            .contains("application/x-www-form-urlencoded")
        {
            out.extend(existing_names(&e.req_raw, ParamLocation::Body));
        }
        if head.to_ascii_lowercase().contains("application/json") {
            out.extend(existing_names(&e.req_raw, ParamLocation::Json));
        }
    }
    out.into_iter().filter(|n| plausible_name(n)).collect()
}

/// Guess the parameters `cfg.words` names on `base` (a raw request), after
/// the names the page itself suggests.
pub fn run(
    base: &[u8],
    cfg: &ParamConfig,
    send: &Sender,
    stop: &AtomicBool,
) -> Result<ParamRun, ParamError> {
    // #2156: names are added to the body, which must be in one piece for it.
    let plain = webprobe_codec::plain_body::plain_body(base);
    let base: &[u8] = &plain;
    if let Some(why) = unsuitable(base, cfg.location) {
        return Err(ParamError(why.to_string()));
    }
    let existing = existing_names(base, cfg.location);
    let mut seen = BTreeSet::new();
    let bust = |r: &[u8]| busted(r, cfg.cache_buster);
    let first =
        send(&bust(base)).map_err(|e| ParamError(format!("baseline request failed: {e}")))?;
    let mined = if cfg.location == ParamLocation::Header {
        Vec::new()
    } else {
        names_in_response(&first)
    };
    let words: Vec<&str> = mined
        .iter()
        .chain(cfg.words.iter())
        .map(|w| w.trim())
        .filter(|w| !w.is_empty())
        .filter(|w| {
            let key = if cfg.location == ParamLocation::Header {
                w.to_ascii_lowercase()
            } else {
                w.to_string()
            };
            key != CACHE_BUSTER && !existing.contains(&key) && seen.insert(key)
        })
        // Header and cookie names go into the head as they are.
        .filter(|w| {
            !matches!(cfg.location, ParamLocation::Header | ParamLocation::Cookie) || is_token(w)
        })
        .collect();
    let a = first;
    let b = send(&bust(base)).map_err(|e| ParamError(format!("baseline request failed: {e}")))?;
    let (sa, sb) = (shape(&a, &[]), shape(&b, &[]));
    if sa.status != sb.status {
        return Err(ParamError(format!(
            "the page is not stable: two identical requests answered {} and {}",
            sa.status, sb.status
        )));
    }
    if sa.status == 429 {
        return Err(ParamError(
            "the server refuses requests with status 429 from the start".into(),
        ));
    }
    let baseline = Baseline {
        shape: sa,
        word_slack: sa.words.abs_diff(sb.words) * 2,
        line_slack: sa.lines.abs_diff(sb.lines) * 2,
    };
    let salt = (webprobe_support::util::now_secs() as u32) & 0xfffff;
    let steady = Steady::new(send.clone(), &[]);
    let (plain, cache_buster) = (base.to_vec(), cfg.cache_buster);
    steady.set_control(Control {
        request: Box::new(move || busted(&plain, cache_buster)),
        status: sa.status,
        same: Box::new(move |resp| baseline.differs(shape(resp, &[])).is_none()),
    });
    let cx = Ctx {
        base,
        loc: cfg.location,
        steady,
        baseline,
        salt,
        sent: AtomicUsize::new(2),
        max: cfg.max_requests,
        stop,
        cache_buster: cfg.cache_buster,
        capped: AtomicBool::new(false),
    };
    let size = if cfg.batch == 0 {
        cfg.location.default_batch()
    } else {
        cfg.batch
    };
    let chunks: Vec<(usize, &[&str])> = words
        .chunks(size.max(1))
        .enumerate()
        .map(|(i, c)| (i * size.max(1), c))
        .collect();
    let next = AtomicUsize::new(0);
    let hits = webprobe_support::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..cfg.threads.clamp(1, 64).min(chunks.len().max(1)) {
            s.spawn(|| {
                let _tool = crate::net::tool_scope("Target");
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some((offset, names)) = chunks.get(i) else {
                        break;
                    };
                    let mut out = Vec::new();
                    cx.search(names, *offset, None, &mut out);
                    hits.lock().extend(out);
                }
            });
        }
    });
    let mut hits = hits.into_inner();
    hits.sort_by(|a, b| a.name.cmp(&b.name));
    hits.dedup_by(|a, b| a.name == b.name);
    let stopped = if cx.capped.load(Ordering::SeqCst) {
        Some(format!("Request cap of {} reached", cfg.max_requests))
    } else if let Some(why) = cx.steady.why() {
        Some(why)
    } else if stop.load(Ordering::SeqCst) {
        Some("Stopped".into())
    } else {
        None
    };
    Ok(ParamRun {
        hits,
        sent: cx.sent.load(Ordering::SeqCst),
        failed: cx.steady.failed(),
        stopped,
    })
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A GET request for `url` (`scheme://host[:port]/path?query`), with the
/// origin it goes to.
pub fn request_for_url(url: &str) -> Option<(String, Vec<u8>)> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0 (WebProbe)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    Some((format!("{scheme}://{authority}"), req.into_bytes()))
}

/// A request file saved with bare `\n` line ends, given `\r\n` in its
/// head (the body is left as it is).
pub fn crlf_head(raw: &[u8]) -> Vec<u8> {
    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
        return raw.to_vec();
    }
    let text = String::from_utf8_lossy(raw);
    let Some((head, body)) = text.split_once("\n\n") else {
        return format!("{}\r\n\r\n", text.trim_end().replace('\n', "\r\n")).into_bytes();
    };
    let mut out = head
        .replace("\r\n", "\n")
        .replace('\n', "\r\n")
        .into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body.as_bytes());
    out
}

/// The origin a raw request goes to, from its Host header.
pub fn origin_of_request(req: &[u8], https: bool) -> Option<String> {
    let (head, _) = split_req(req);
    let host = head_lines(&head).into_iter().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("host")
            .then(|| v.trim().to_string())
    })?;
    (!host.is_empty()).then(|| format!("{}://{host}", if https { "https" } else { "http" }))
}

/// Run against `origin` over the engine's upstream stack (proxy, TLS
/// settings, client certificates), for the command line and the agent API.
pub fn run_on(
    shared: std::sync::Arc<crate::net::Shared>,
    origin: &str,
    base: &[u8],
    cfg: &ParamConfig,
    stop: &AtomicBool,
) -> Result<ParamRun, ParamError> {
    let (https, host, port, _) = crate::discovery::parse_origin(origin)
        .ok_or_else(|| ParamError(format!("not an origin: {origin}")))?;
    let send = crate::discovery::sender_for(shared, https, host, port);
    run(base, cfg, &send, stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn page(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// #2156: the members of a chunked JSON body stay in every request.
    #[test]
    fn a_chunked_body_keeps_its_members() {
        let sent = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let seen = sent.clone();
        let send: Sender = Arc::new(move |raw: &[u8]| {
            seen.lock().push(raw.to_vec());
            Ok(page("same"))
        });
        let base = b"POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"id\r\n5\r\n\":42}\r\n0\r\n\r\n";
        let cfg = ParamConfig {
            words: vec!["debug".into()],
            location: ParamLocation::Json,
            ..Default::default()
        };
        run(base, &cfg, &send, &AtomicBool::new(false)).unwrap();
        let sent = sent.lock();
        assert!(sent.len() > 1);
        for raw in sent.iter() {
            let (head, body) = split_req(raw);
            assert!(!head.contains("Transfer-Encoding"), "{head}");
            let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
            assert_eq!(body["id"], 42, "{body}");
        }
    }

    fn query_of(req: &[u8]) -> Vec<(String, String)> {
        let line = String::from_utf8_lossy(req)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
        target
            .split_once('?')
            .map(|(_, q)| {
                q.split('&')
                    .filter_map(|kv| kv.split_once('='))
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A page with a hidden `debug` switch and a reflected `q`.
    fn app() -> (Sender, Arc<AtomicUsize>) {
        let n = Arc::new(AtomicUsize::new(0));
        let c = n.clone();
        let send: Sender = Arc::new(move |req: &[u8]| {
            c.fetch_add(1, Ordering::SeqCst);
            let q = query_of(req);
            let mut body = String::from("<html><body><p>Welcome to the shop</p>");
            if q.iter().any(|(k, _)| k == "debug") {
                body.push_str("<pre>debug mode on\nuser=admin\nsql=SELECT 1</pre>");
            }
            if let Some((_, v)) = q.iter().find(|(k, _)| k == "q") {
                body.push_str(&format!("<p>Results for {v}</p>"));
            }
            body.push_str("</body></html>");
            Ok(page(&body))
        });
        (send, n)
    }

    fn words(extra: &[&str]) -> Vec<String> {
        let mut w: Vec<String> = (0..500).map(|i| format!("name{i}")).collect();
        w.extend(extra.iter().map(|s| s.to_string()));
        w
    }

    #[test]
    fn finds_a_switch_and_a_reflected_name_in_few_requests() {
        let (send, n) = app();
        let cfg = ParamConfig {
            words: words(&["debug", "q"]),
            ..Default::default()
        };
        let base = b"GET /shop HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let got = run(base, &cfg, &send, &AtomicBool::new(false)).unwrap();
        let names: Vec<(&str, &str)> = got
            .hits
            .iter()
            .map(|h| (h.name.as_str(), h.reason.as_str()))
            .collect();
        assert!(names.iter().any(|(k, _)| *k == "debug"), "{names:?}");
        assert!(names.contains(&("q", "reflected")), "{names:?}");
        assert_eq!(names.len(), 2, "{names:?}");
        // 502 names in batches of 128 is 4 requests, plus the search.
        let sent = n.load(Ordering::SeqCst);
        assert!(sent < 40, "{sent} requests");
        assert_eq!(got.sent, sent);
    }

    /// [`app`] behind a limiter that answers `refusal` to the requests whose
    /// numbers `refuses` picks.
    fn limited(refusal: &'static str, refuses: fn(usize) -> bool) -> Sender {
        let (inner, count) = app();
        Arc::new(move |req: &[u8]| {
            if refuses(count.load(Ordering::SeqCst)) {
                count.fetch_add(1, Ordering::SeqCst);
                return Ok(format!("HTTP/1.1 {refusal}\r\n\r\nslow down").into_bytes());
            }
            inner(req)
        })
    }

    #[test]
    fn a_rate_limit_is_waited_out_or_ends_the_run_and_is_no_name() {
        let base = b"GET /shop HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let cfg = ParamConfig {
            words: words(&["debug"]),
            ..Default::default()
        };
        let refusal = "429 Too Many Requests\r\nRetry-After: 0";
        let found = |refuses| {
            let send = limited(refusal, refuses);
            let got = run(base, &cfg, &send, &AtomicBool::new(false)).unwrap();
            let names: Vec<String> = got.hits.iter().map(|h| h.name.clone()).collect();
            (names, got.stopped)
        };
        // Two refusals in between: the same result as without them.
        assert_eq!(
            found(|n| (5..7).contains(&n)),
            (vec!["debug".to_string()], None)
        );
        // Refused for good: no name is made up, and the reason is given.
        let (names, stopped) = found(|n| n >= 5);
        assert!(names.is_empty(), "{names:?}");
        assert!(stopped.unwrap().contains("429"));
    }

    #[test]
    fn a_page_that_echoes_its_url_reports_nothing() {
        let send: Sender = Arc::new(|req: &[u8]| {
            let line = String::from_utf8_lossy(req)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            Ok(page(&format!("<p>You asked for {line}</p>")))
        });
        let cfg = ParamConfig {
            words: words(&[]),
            ..Default::default()
        };
        let got = run(
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            &cfg,
            &send,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(got.hits.is_empty(), "{:?}", got.hits);
    }

    #[test]
    fn injects_into_each_location() {
        let v = vec!["v1".to_string(), "v 2".to_string()];
        let q = inject(
            b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\n\r\n",
            ParamLocation::Query,
            &["k", "m"],
            &v,
        );
        assert!(q.starts_with(b"GET /a?x=1&k=v1&m=v%202 HTTP/1.1\r\n"));
        let b = inject(
            b"POST /a HTTP/1.1\r\nHost: h\r\n\r\nx=1",
            ParamLocation::Body,
            &["k", "m"],
            &v,
        );
        let t = String::from_utf8_lossy(&b);
        assert!(t.ends_with("\r\n\r\nx=1&k=v1&m=v%202"), "{t}");
        assert!(t.contains("Content-Length: 16"), "{t}");
        let j = inject(
            b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"x\":1}",
            ParamLocation::Json,
            &["k"],
            &v,
        );
        assert!(String::from_utf8_lossy(&j).contains("\"k\":\"v1\""));
        let h = inject(
            b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
            ParamLocation::Header,
            &["X-Debug"],
            &v,
        );
        assert!(String::from_utf8_lossy(&h).contains("\r\nX-Debug: v1\r\n\r\n"));
        assert!(
            existing_names(
                b"GET /a?x=1&y=2 HTTP/1.1\r\nHost: h\r\n\r\n",
                ParamLocation::Query
            )
            .contains("y")
        );
    }

    #[test]
    fn the_request_cap_stops_the_run() {
        let (send, _) = app();
        let cfg = ParamConfig {
            words: words(&["debug"]),
            batch: 4,
            threads: 1,
            max_requests: 10,
            ..Default::default()
        };
        let got = run(
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            &cfg,
            &send,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(got.sent, 10);
        assert!(got.stopped.unwrap().contains("cap"));
    }

    #[test]
    fn names_come_from_forms_links_and_json() {
        let page = page(
            "<form><input name=\"csrf_token\"><select id='sort_col'></form>\
             <a href=\"/p?view=1&amp;lang=en\">x</a><script>var c={\"apiVersion\": 2}</script>",
        );
        let got = names_in_response(&page);
        for n in ["csrf_token", "sort_col", "view", "lang", "apiVersion"] {
            assert!(got.iter().any(|g| g == n), "{n} in {got:?}");
        }
        // A key has a value; a page of openers is read once.
        let started = std::time::Instant::now();
        let marks = names_in_response(&self::page(&format!("?a#?b=1 {}", "?".repeat(1_000_000))));
        assert_eq!(marks, ["b"]);
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    #[test]
    fn a_value_reflected_in_a_header_counts() {
        let send: Sender = Arc::new(|req: &[u8]| {
            let q = query_of(req);
            let echo = q
                .iter()
                .find(|(k, _)| k == "msg")
                .map(|(_, v)| format!("X-Echo: {v}\r\n"))
                .unwrap_or_default();
            Ok(format!("HTTP/1.1 200 OK\r\n{echo}Content-Length: 6\r\n\r\nechoed").into_bytes())
        });
        let cfg = ParamConfig {
            words: words(&["msg"]),
            ..Default::default()
        };
        let got = run(
            b"GET /echo HTTP/1.1\r\nHost: x\r\n\r\n",
            &cfg,
            &send,
            &AtomicBool::new(false),
        )
        .unwrap();
        let names: Vec<&str> = got.hits.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, vec!["msg"]);
    }

    #[test]
    fn request_files_with_bare_newlines_get_crlf_heads() {
        let r = crlf_head(b"POST /a HTTP/1.1\nHost: h:81\n\nx=1\n");
        assert_eq!(r, b"POST /a HTTP/1.1\r\nHost: h:81\r\n\r\nx=1\n");
        assert_eq!(origin_of_request(&r, true).as_deref(), Some("https://h:81"));
    }

    #[test]
    fn cookie_names_are_added_to_the_cookie_header() {
        let v = vec!["v1".to_string()];
        let had = inject(
            b"GET / HTTP/1.1\r\nHost: h.test\r\nCookie: a=1;\r\n\r\n",
            ParamLocation::Cookie,
            &["debug"],
            &v,
        );
        assert!(String::from_utf8_lossy(&had).contains("\r\nCookie: a=1; debug=v1\r\n"));
        let none = inject(
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
            ParamLocation::Cookie,
            &["debug"],
            &v,
        );
        assert!(String::from_utf8_lossy(&none).contains("\r\nCookie: debug=v1\r\n\r\n"));
        assert!(existing_names(&had, ParamLocation::Cookie).contains("debug"));
        assert_eq!(ParamLocation::parse("Cookies"), Some(ParamLocation::Cookie));
    }

    #[test]
    fn a_hidden_cookie_is_found() {
        let send: Sender = Arc::new(|req: &[u8]| {
            let on = existing_names(req, ParamLocation::Cookie).contains("debug");
            Ok(page(if on {
                "<p>shop</p><pre>debug on\nuser admin</pre>"
            } else {
                "<p>shop</p>"
            }))
        });
        let cfg = ParamConfig {
            location: ParamLocation::Cookie,
            words: words(&["debug"]),
            ..Default::default()
        };
        let got = run(
            b"GET / HTTP/1.1\r\nHost: h.test\r\nCookie: a=1\r\n\r\n",
            &cfg,
            &send,
            &AtomicBool::new(false),
        )
        .unwrap();
        let names: Vec<&str> = got.hits.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, vec!["debug"]);
    }

    #[test]
    fn a_body_the_names_would_destroy_is_refused_before_anything_is_sent() {
        let (send, n) = app();
        let base = b"POST /a HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/json\r\n\r\n[1]";
        for location in [ParamLocation::Body, ParamLocation::Json] {
            let cfg = ParamConfig {
                location,
                words: words(&[]),
                ..Default::default()
            };
            assert!(run(base, &cfg, &send, &AtomicBool::new(false)).is_err());
        }
        assert_eq!(n.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn word_lists_come_from_the_location_a_built_in_name_or_a_file() {
        let d = WordList::Default.words(ParamLocation::Cookie).unwrap();
        assert_eq!(d[0], "debug");
        let built = WordList::BuiltIn("Form field names - short".into());
        assert!(!built.words(ParamLocation::Query).unwrap().is_empty());
        assert!(
            WordList::BuiltIn("no such list".into())
                .words(ParamLocation::Query)
                .is_err()
        );
        let path = std::env::temp_dir().join(format!("wp-words-{}", std::process::id()));
        std::fs::write(&path, "# c\nalpha\n\nbeta\n").unwrap();
        let got = WordList::File(path.clone()).words(ParamLocation::Query);
        let _ = std::fs::remove_file(&path);
        assert_eq!(got.unwrap(), ["alpha", "beta"]);
    }

    #[test]
    fn bundled_names_load() {
        assert!(default_param_words().len() > 6000);
        assert!(default_param_words().contains(&"debug"));
        assert!(
            request_for_url("https://h:8443/p?a=1")
                .unwrap()
                .1
                .starts_with(b"GET /p?a=1 HTTP/1.1\r\nHost: h:8443\r\n")
        );
    }
}
