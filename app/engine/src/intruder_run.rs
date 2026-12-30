//! Intruder attack runner and result analysis (C-05, C-06, C-07).
//!
//! The pure parts (throttle delay, retry loop, Grep - Match / Extract /
//! Payloads, CSV and curl rendering, result sorting) are free functions with
//! unit tests; `start` submits the attack to the engine runtime (issue #42):
//! one dispatcher future pulls attacks and spawns each probe as a runtime
//! task bounded by a `tokio::sync::Semaphore` probe pool, results flow back
//! over a channel, and Stop aborts the queued probe tasks.
//!
//! Burp sources followed:
//! - resource pool delay: burp.Zf29.ZS (fixed / random x[0.5,1.5) / increment),
//!   defaults burp.ResourcePoolImpl (10 concurrent, no delay);
//! - retries: burp.Zrur (3 retries, 2000 ms pause, a fixed pause), limits
//!   burp.Zb33 (0..=20, 0..=600000);
//! - Grep - Match: burp.Zru_ (default list ZN, off, case-insensitive, exclude
//!   headers, simple string);
//! - Grep - Extract: burp.Zx92 (start after expression / at offset, end at
//!   delimiter / fixed length, or regex group 1 with DOTALL), burp.Zrum (max
//!   capture length 100), burp.Zh5c (\r \n \\ escapes in expressions);
//! - Grep - Payloads: burp.Zruj (off, case-insensitive, headers included,
//!   match pre-URL-encoded on).

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use std::time::{Duration, Instant};
use webprobe_support::sync::Mutex;
use webprobe_support::util::find_sub;

use crate::net;
use crate::redirect_follow::{self, FollowMode};
use crate::shared_pool::SharedPool;
use webprobe_intruder::byte_text;
use webprobe_intruder::intruder::Matrix;
use webprobe_intruder::intruder::{self, Attack, AttackType, RecursiveWalk, SetSpec, Template};

// ---------- settings ----------

/// Burp's resource pool: a pool of the project by its `name`, shared with the
/// scans and attacks in it, or else the attack's own, which the rest sets.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PoolConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub max_concurrent: usize,
    pub delay_enabled: bool,
    pub delay_ms: u64,
    /// "With random variations": the delay times a factor in [0.5, 1.5).
    pub random: bool,
    /// "Increase delay in increments of": request n waits `n * increment_ms` more.
    pub increment_enabled: bool,
    pub increment_ms: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            name: None,
            max_concurrent: 10,
            delay_enabled: false,
            delay_ms: 0,
            random: false,
            increment_enabled: false,
            increment_ms: 0,
        }
    }
}

/// Legacy retry settings, retained for project compatibility. Automatic
/// retries are disabled because transport errors have unknown outcomes.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RetryConfig {
    pub retries: u32,
    pub pause_ms: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            retries: 0,
            pause_ms: 2000,
        }
    }
}

/// Burp's Grep - Match default expressions (burp.Zru_.ZN): the simple-string
/// form and the regex form of each.
pub const DEFAULT_MATCH_ITEMS: [(&str, &str); 20] = [
    ("error", "error"),
    ("exception", "exception"),
    ("illegal", "illegal"),
    ("invalid", "invalid"),
    ("fail", "fail"),
    ("stack", "stack"),
    ("access", "access"),
    ("directory", "directory"),
    ("file", "file"),
    ("not found", "not found"),
    ("unknown", "unknown"),
    ("uid=", "uid="),
    ("c:\\", "c:\\\\"),
    ("varchar", "varchar"),
    ("ODBC", "ODBC"),
    ("SQL", "SQL"),
    ("quotation mark", "quotation mark"),
    ("syntax", "syntax"),
    ("ORA-", "ORA-"),
    ("111111", "111111"),
];

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct GrepMatch {
    pub enabled: bool,
    pub items: Vec<String>,
    pub regex: bool,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
}

impl Default for GrepMatch {
    fn default() -> Self {
        Self {
            enabled: false,
            items: DEFAULT_MATCH_ITEMS
                .iter()
                .map(|(s, _)| s.to_string())
                .collect(),
            regex: false,
            case_sensitive: false,
            exclude_headers: true,
        }
    }
}

/// Where an extract item starts.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ExtractStart {
    After(String),
    Offset(usize),
}

/// Where an extract item ends.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ExtractEnd {
    Delimiter(String),
    Length(usize),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ExtractItem {
    pub start: ExtractStart,
    pub end: ExtractEnd,
    /// "Extract from regex group": when set, `start`/`end` are ignored.
    pub regex: Option<String>,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
}

impl Default for ExtractItem {
    fn default() -> Self {
        Self {
            start: ExtractStart::After(String::new()),
            end: ExtractEnd::Delimiter(String::new()),
            regex: None,
            case_sensitive: false,
            exclude_headers: false,
        }
    }
}

impl ExtractItem {
    /// The label Burp shows for the item in lists and column headers.
    pub fn label(&self) -> String {
        match &self.regex {
            Some(r) => r.clone(),
            None => {
                let start = match &self.start {
                    ExtractStart::After(s) => s.clone(),
                    ExtractStart::Offset(o) => format!("[{o}]"),
                };
                let end = match &self.end {
                    ExtractEnd::Delimiter(s) => s.clone(),
                    ExtractEnd::Length(n) => format!("[{n}]"),
                };
                format!("{start}...{end}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct GrepExtract {
    pub enabled: bool,
    pub items: Vec<ExtractItem>,
    pub max_len: usize,
}

impl Default for GrepExtract {
    fn default() -> Self {
        Self {
            enabled: false,
            items: Vec::new(),
            max_len: 100,
        }
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct GrepPayloads {
    pub enabled: bool,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
    /// Grep for the payload as generated (true) or as URL-encoded into the
    /// request (false), see [`PayloadEncoding`].
    pub match_pre_encoded: bool,
}

impl Default for GrepPayloads {
    fn default() -> Self {
        Self {
            enabled: false,
            case_sensitive: false,
            exclude_headers: false,
            match_pre_encoded: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AttackSettings {
    pub pool: PoolConfig,
    pub retry: RetryConfig,
    pub grep_match: GrepMatch,
    pub grep_extract: GrepExtract,
    pub grep_payloads: GrepPayloads,
    pub encoding: PayloadEncoding,
    pub auto_pause: AutoPause,
    pub capture_filter: CaptureFilter,
    /// "Redirections".
    pub redirects: Redirects,
    /// "Make unmodified baseline request".
    pub baseline: Baseline,
    /// "Update Content-Length header" switched off: a request keeps the
    /// length the template has, right or wrong.
    pub keep_content_length: bool,
    /// Intruder > "Configure predefined payload lists": a directory of the
    /// user's own `*.pay` lists, offered in "Add from list" after the
    /// built-in ones (one with a built-in list's name takes its place).
    /// Empty for none.
    pub custom_lists_dir: String,
    /// The tags of this attack's template that came with the traffic, which
    /// are sent as text. A tab keeps its own; the start of an attack puts
    /// them here.
    #[serde(skip)]
    pub text_tags: crate::conversion_tags::traffic::Names,
}

/// Burp's Intruder settings "Follow redirections" and "Process cookies in
/// redirections".
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Redirects {
    pub follow: FollowMode,
    pub process_cookies: bool,
}

/// When an attack sends the request with its own values first, as request 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Baseline {
    /// GET and HEAD only: a request that may change something is not sent
    /// unless the user asks.
    #[default]
    SafeMethods,
    Always,
    Never,
}

impl Baseline {
    pub const ALL: [Baseline; 3] = [Baseline::SafeMethods, Baseline::Always, Baseline::Never];

    pub fn label(self) -> &'static str {
        match self {
            Baseline::SafeMethods => "For GET and HEAD",
            Baseline::Always => "Always",
            Baseline::Never => "Never",
        }
    }
}

/// Burp's Intruder capture filter (its "Apply capture filter" toggle and
/// the dialog behind it, build 51467): with the filter applied, only the
/// results that match it are kept in the attack's results. The others are
/// still sent and counted; they are just not stored, which keeps long
/// attacks small. Burp's annotation condition is not modelled: a result
/// has no annotation when it is captured.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CaptureFilter {
    /// "Apply capture filter".
    pub enabled: bool,
    /// "Capture by status code": 2xx, 3xx, 4xx, 5xx.
    pub status_2xx: bool,
    pub status_3xx: bool,
    pub status_4xx: bool,
    pub status_5xx: bool,
    /// "Capture by search term", over the request and the response.
    pub search: String,
    pub regex: bool,
    pub case_sensitive: bool,
    /// "Negative search": keep the results that do not contain the term.
    pub negative: bool,
    /// "Discard items without responses".
    pub discard_without_response: bool,
    /// "Capture by response type", Burp's MIME groups as in the history
    /// filter: HTML, Script, XML, CSS, Other text, Images, Flash, Other binary.
    pub mime_html: bool,
    pub mime_script: bool,
    pub mime_xml: bool,
    pub mime_css: bool,
    pub mime_other_text: bool,
    pub mime_images: bool,
    pub mime_flash: bool,
    pub mime_other_binary: bool,
}

impl Default for CaptureFilter {
    fn default() -> Self {
        Self {
            enabled: false,
            status_2xx: true,
            status_3xx: true,
            status_4xx: true,
            status_5xx: true,
            search: String::new(),
            regex: false,
            case_sensitive: false,
            negative: false,
            discard_without_response: false,
            mime_html: true,
            mime_script: true,
            mime_xml: true,
            mime_css: true,
            mime_other_text: true,
            mime_images: true,
            mime_flash: true,
            mime_other_binary: true,
        }
    }
}

impl CaptureFilter {
    /// The search term as a pattern; `Err` names why a regex does not
    /// compile (Burp's dialog says "Invalid regex").
    pub fn pattern(&self) -> Result<Option<regex::bytes::Regex>, regex::Error> {
        if self.search.is_empty() {
            return Ok(None);
        }
        let source = if self.regex {
            self.search.clone()
        } else {
            regex::escape(&self.search)
        };
        regex::bytes::RegexBuilder::new(&source)
            .case_insensitive(!self.case_sensitive)
            .size_limit(1 << 20)
            .build()
            .map(Some)
    }
}

/// [`CaptureFilter`] with its search term compiled once for an attack. A
/// term that does not compile filters nothing, so no result is lost to a
/// typo.
pub struct CompiledCapture {
    filter: CaptureFilter,
    term: Option<regex::bytes::Regex>,
}

impl CompiledCapture {
    pub fn new(filter: &CaptureFilter) -> Self {
        Self {
            filter: filter.clone(),
            term: filter.pattern().ok().flatten(),
        }
    }

    pub fn filter(&self) -> &CaptureFilter {
        &self.filter
    }

    /// Whether this result is kept in the attack's results.
    pub fn keeps(&self, row: &ResultRow) -> bool {
        let f = &self.filter;
        if !f.enabled {
            return true;
        }
        let Some(response) = row.response.as_deref() else {
            return !f.discard_without_response;
        };
        let code: u16 = row.status.trim().parse().unwrap_or_else(|_| {
            String::from_utf8_lossy(response.split(|b| *b == b' ').nth(1).unwrap_or_default())
                .trim()
                .parse()
                .unwrap_or(0)
        });
        let class_kept = match code / 100 {
            2 => f.status_2xx,
            3 => f.status_3xx,
            4 => f.status_4xx,
            5 => f.status_5xx,
            _ => true,
        };
        if !class_kept {
            return false;
        }
        let parts = webprobe_support::util::parse_http(response);
        let content_type =
            webprobe_support::util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
        let family = webprobe_support::mime::burp_mime(
            &content_type,
            &response[parts.head_len.min(response.len())..],
        );
        let type_kept = match family {
            "HTML" => f.mime_html,
            "script" => f.mime_script,
            "XML" => f.mime_xml,
            "CSS" => f.mime_css,
            // Burp files JSON under script (burp.Zsvz), and RTF with other text.
            "JSON" => f.mime_script,
            "text" | "RTF" => f.mime_other_text,
            "PNG" | "JPEG" | "GIF" | "BMP" | "TIFF" | "image" => f.mime_images,
            "flash" => f.mime_flash,
            "app" | "sound" | "video" | "woff" => f.mime_other_binary,
            _ => true,
        };
        if !type_kept {
            return false;
        }
        match &self.term {
            Some(re) => (re.is_match(&row.request) || re.is_match(response)) != f.negative,
            None => true,
        }
    }
}

/// Burp's "Auto-pause attack" (burp.Zru1): the attack pauses itself when a
/// response holds one of the expressions, or lacks one. After Resume it
/// pauses again on the next response that meets the condition.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AutoPause {
    /// "Enable auto-pause".
    pub enabled: bool,
    /// False: "Pause if an expression in the list appears in a response".
    /// True: "Pause if an expression in the list is missing from a response".
    pub when_missing: bool,
    pub items: Vec<String>,
    /// Match type: false "Simple string", true "Regex".
    pub regex: bool,
    /// "Case-sensitive match".
    pub case_sensitive: bool,
}

/// [`AutoPause`] with its expressions compiled once for an attack.
pub struct CompiledAutoPause {
    when_missing: bool,
    /// The expressions as a Grep - Match list over the whole response, so
    /// both features match text the same way.
    as_match: GrepMatch,
    regex: Vec<Option<regex::Regex>>,
}

impl CompiledAutoPause {
    pub fn new(cfg: &AutoPause) -> Self {
        let as_match = GrepMatch {
            enabled: cfg.enabled,
            items: cfg
                .items
                .iter()
                .filter(|item| !item.is_empty())
                .cloned()
                .collect(),
            regex: cfg.regex,
            case_sensitive: cfg.case_sensitive,
            exclude_headers: false,
        };
        Self {
            when_missing: cfg.when_missing,
            regex: compile_match(&as_match),
            as_match,
        }
    }

    /// The expression that makes this response pause the attack, if any:
    /// the first one found, or the first one missing. A regex that does not
    /// compile matches nothing.
    pub fn trigger(&self, response: &[u8]) -> Option<&str> {
        if !self.as_match.enabled || self.as_match.items.is_empty() {
            return None;
        }
        let found = grep_match_counts_with(&self.regex, &self.as_match, response);
        found
            .iter()
            .position(|times| (*times > 0) != self.when_missing)
            .map(|i| self.as_match.items[i].as_str())
    }
}

/// Burp's "Payload encoding": characters of this set in a payload are
/// URL-encoded before it is placed (burp.Zg3x / Zr71: on by default,
/// ` ./\=<>?+&*;:"{}|^`#`). Without it a payload with a space or `&` broke
/// the request line or split the parameter.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PayloadEncoding {
    pub enabled: bool,
    pub chars: String,
    /// AR-09: payloads are ASCII hex and their decoded bytes are sent
    /// (`00ff41` sends three bytes). A payload that is not valid hex is
    /// sent as text. Decoded bytes are not URL-encoded.
    pub hex: bool,
}

impl Default for PayloadEncoding {
    fn default() -> Self {
        Self {
            enabled: true,
            chars: " ./\\=<>?+&*;:\"{}|^`#".into(),
            hex: false,
        }
    }
}

impl PayloadEncoding {
    /// The bytes to place for `payload`: its decoded bytes when hex
    /// payloads are on and it is valid hex, else the URL-encoded text.
    pub fn bytes(&self, payload: &str) -> Vec<u8> {
        if self.hex
            && !payload.is_empty()
            && let Ok(raw) = webprobe_support::util::hex_decode(payload)
        {
            return raw;
        }
        byte_text::to_bytes(&self.apply(payload)).into_owned()
    }

    /// `payload` with every character of the set percent-encoded (each of
    /// its UTF-8 bytes, lowercase hex as Burp sends it, #894), the rest
    /// unchanged. A payload byte that is not text (`byte_text`) is matched as
    /// its Latin-1 character and encoded as the one byte.
    pub fn apply(&self, payload: &str) -> String {
        if !self.enabled {
            return payload.to_string();
        }
        let mut out = String::with_capacity(payload.len());
        for ch in payload.chars() {
            let byte = byte_text::byte_of(ch);
            if self.chars.contains(byte.map_or(ch, char::from)) {
                let mut buf = [0u8; 4];
                let text = ch.encode_utf8(&mut buf).as_bytes();
                for b in byte.as_ref().map_or(text, std::slice::from_ref) {
                    out.push_str(&format!("%{b:02x}"));
                }
            } else {
                out.push(ch);
            }
        }
        out
    }
}

// ---------- pure helpers ----------

/// burp.Zf29.ZS: the delay before request `n` (0-based), in ms. `rand01` is a
/// uniform sample in [0, 1). With increments, the delay is at least 1 ms.
pub fn throttle_delay_ms(pool: &PoolConfig, n: u64, rand01: f64) -> u64 {
    let mut delay = if pool.delay_enabled { pool.delay_ms } else { 0 };
    if pool.delay_enabled && pool.random {
        delay = (delay as f64 * (rand01 + 0.5)).round() as u64;
    }
    if pool.increment_enabled {
        delay = delay
            .saturating_add(n.saturating_mul(pool.increment_ms))
            .max(1);
    }
    delay
}

/// Make one attempt. A missing response is possibly-processed, not proof of
/// a pre-send failure. Legacy retry settings and callback arguments remain for
/// API/project compatibility but cannot authorize resending an unknown outcome.
pub fn send_with_retry(
    _retry: &RetryConfig,
    mut send: impl FnMut() -> Option<Vec<u8>>,
    _pause: impl FnMut(u64),
    _stopped: impl Fn() -> bool,
) -> (Option<Vec<u8>>, u32) {
    (send(), 1)
}

/// Offset of the response body (after the blank line), or the end.
fn body_offset(text: &str) -> usize {
    body_offset_in(text.as_bytes())
}

/// [`body_offset`] in the bytes of a response.
fn body_offset_in(bytes: &[u8]) -> usize {
    let after = |blank: &[u8]| find_sub(bytes, blank).map(|i| i + blank.len());
    after(b"\r\n\r\n")
        .or_else(|| after(b"\n\n"))
        .unwrap_or(bytes.len())
}

/// burp.Zh5c.ZW: `\n`, `\r` and `\\` escapes in extract expressions.
pub fn unescape_expression(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek() {
                Some('n') => {
                    chars.next();
                    out.push('\n');
                    continue;
                }
                Some('r') => {
                    chars.next();
                    out.push('\r');
                    continue;
                }
                Some('\\') => {
                    chars.next();
                    out.push('\\');
                    continue;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

/// Grep - Match and Grep - Extract patterns compiled once per attack: the
/// response path never builds a regex. Built from [`AttackSettings`] when
/// the attack starts.
#[derive(Clone, Default)]
pub struct CompiledGrep {
    match_regex: Vec<Option<regex::Regex>>,
    extract_regex: Vec<Option<regex::Regex>>,
}

impl CompiledGrep {
    pub fn new(grep_match: &GrepMatch, grep_extract: &GrepExtract) -> Self {
        Self {
            match_regex: compile_match(grep_match),
            extract_regex: compile_extract(grep_extract),
        }
    }

    pub fn grep_match_counts(&self, cfg: &GrepMatch, response: &[u8]) -> Vec<u32> {
        grep_match_counts_with(&self.match_regex, cfg, response)
    }

    pub fn extract_all(&self, cfg: &GrepExtract, response: &[u8]) -> Vec<Option<String>> {
        extract_all_with(&self.extract_regex, cfg, response)
    }
}

fn compile_match(cfg: &GrepMatch) -> Vec<Option<regex::Regex>> {
    cfg.items
        .iter()
        .map(|item| {
            if !cfg.regex || item.is_empty() {
                return None;
            }
            // A dot also matches a line break, as in Grep - Extract.
            let pattern = if cfg.case_sensitive {
                format!("(?s){item}")
            } else {
                format!("(?si){item}")
            };
            regex::Regex::new(&pattern).ok()
        })
        .collect()
}

fn compile_extract(cfg: &GrepExtract) -> Vec<Option<regex::Regex>> {
    cfg.items
        .iter()
        .map(|item| {
            item.regex.as_ref().and_then(|pattern| {
                let pattern = if item.case_sensitive {
                    format!("(?s){pattern}")
                } else {
                    format!("(?si){pattern}")
                };
                regex::Regex::new(&pattern).ok()
            })
        })
        .collect()
}

/// Grep - Match: how often each expression is found. Invalid regexes never match.
pub fn grep_match_counts(cfg: &GrepMatch, response: &[u8]) -> Vec<u32> {
    grep_match_counts_with(&compile_match(cfg), cfg, response)
}

fn grep_match_counts_with(
    compiled: &[Option<regex::Regex>],
    cfg: &GrepMatch,
    response: &[u8],
) -> Vec<u32> {
    let text = String::from_utf8_lossy(response);
    let hay = if cfg.exclude_headers {
        &text[body_offset(&text)..]
    } else {
        &text[..]
    };
    let lower = if cfg.case_sensitive || cfg.regex {
        String::new()
    } else {
        hay.to_lowercase()
    };
    cfg.items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            if item.is_empty() {
                return 0;
            }
            if cfg.regex {
                compiled
                    .get(i)
                    .and_then(|re| re.as_ref())
                    .map_or(0, |re| re.find_iter(hay).count() as u32)
            } else if cfg.case_sensitive {
                times_in(hay, item)
            } else {
                times_in(&lower, &item.to_lowercase())
            }
        })
        .collect()
}

/// One extract item against one response. Offsets and lengths count the bytes
/// of the response, and what is not text is kept as the bytes it is (see
/// [`byte_text`]).
pub fn extract_value(item: &ExtractItem, response: &[u8], max_len: usize) -> Option<String> {
    let compiled = item.regex.as_ref().and_then(|pattern| {
        let pattern = if item.case_sensitive {
            format!("(?s){pattern}")
        } else {
            format!("(?si){pattern}")
        };
        regex::Regex::new(&pattern).ok()
    });
    extract_value_with(item, compiled.as_ref(), response, max_len)
}

fn extract_value_with(
    item: &ExtractItem,
    compiled: Option<&regex::Regex>,
    response: &[u8],
    max_len: usize,
) -> Option<String> {
    let kept = |value: &str| -> String { value.chars().take(max_len.max(1)).collect() };
    if item.regex.is_some() {
        let text = byte_text::from_wire(response);
        let from = if item.exclude_headers {
            body_offset(&text)
        } else {
            0
        };
        let caps = compiled?.captures_at(&text, from)?;
        return Some(kept(caps.get(1)?.as_str()));
    }
    let from = if item.exclude_headers {
        body_offset_in(response)
    } else {
        0
    };
    let len = response.len();
    let (start, end) = {
        // Literal search; case-insensitive compares ASCII-lowered copies so
        // byte offsets stay valid.
        let hay = if item.case_sensitive {
            Cow::Borrowed(response)
        } else {
            Cow::Owned(response.to_ascii_lowercase())
        };
        let norm = |s: &str| {
            let s = unescape_expression(s);
            if item.case_sensitive {
                s
            } else {
                s.to_ascii_lowercase()
            }
        };
        let start = match &item.start {
            ExtractStart::After(expr) => {
                let expr = norm(expr);
                if expr.is_empty() {
                    from
                } else {
                    find_sub(hay.get(from..)?, expr.as_bytes())? + from + expr.len()
                }
            }
            ExtractStart::Offset(o) => *o,
        };
        if start < from || start > len {
            return None;
        }
        let end = match &item.end {
            ExtractEnd::Delimiter(delim) => {
                let delim = norm(delim);
                if delim.is_empty() {
                    len
                } else {
                    // Burp captures to the end when the delimiter is missing.
                    hay.get(start..)
                        .and_then(|h| find_sub(h, delim.as_bytes()))
                        .map(|i| i + start)
                        .unwrap_or(len)
                }
            }
            ExtractEnd::Length(n) => start.saturating_add(*n).min(len),
        };
        if end <= start || end > len || (start == from && end == len) {
            return None;
        }
        (start, end)
    };
    Some(kept(&byte_text::from_wire(response.get(start..end)?)))
}

/// Grep - Extract: one value per item (`None` = no match).
pub fn extract_all(cfg: &GrepExtract, response: &[u8]) -> Vec<Option<String>> {
    extract_all_with(&compile_extract(cfg), cfg, response)
}

fn extract_all_with(
    compiled: &[Option<regex::Regex>],
    cfg: &GrepExtract,
    response: &[u8],
) -> Vec<Option<String>> {
    cfg.items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            extract_value_with(
                item,
                compiled.get(i).and_then(|re| re.as_ref()),
                response,
                cfg.max_len,
            )
        })
        .collect()
}

/// A place is not looked for more often than this in one response.
const MAX_TIMES: u32 = 100_000;

/// How often `text` is in `hay`. Places that overlap count each: `aa` is in
/// `aaa` twice.
fn times_in(hay: &str, text: &str) -> u32 {
    let Some(first) = text.chars().next() else {
        return 0;
    };
    let (mut times, mut from) = (0, 0);
    while times < MAX_TIMES
        && let Some(at) = hay[from..].find(text)
    {
        times += 1;
        from += at + first.len_utf8();
    }
    times
}

/// Grep - Payloads: how often each non-empty payload is in the response.
pub fn payloads_echoed(
    cfg: &GrepPayloads,
    payloads: &[Option<String>],
    response: &[u8],
) -> Vec<u32> {
    let text = String::from_utf8_lossy(response);
    let hay = if cfg.exclude_headers {
        &text[body_offset(&text)..]
    } else {
        &text[..]
    };
    let lower = if cfg.case_sensitive {
        String::new()
    } else {
        hay.to_lowercase()
    };
    payloads
        .iter()
        .map(|p| match p {
            // Bytes that are not text have no place in the text view.
            Some(p) if byte_text::has_bytes(p) => {
                let body = if cfg.exclude_headers {
                    &response[webprobe_support::util::parse_http(response)
                        .head_len
                        .min(response.len())..]
                } else {
                    response
                };
                let p = byte_text::to_bytes(p);
                let found = body.windows(p.len()).filter(|w| {
                    if cfg.case_sensitive {
                        *w == &p[..]
                    } else {
                        w.eq_ignore_ascii_case(&p)
                    }
                });
                found.count() as u32
            }
            Some(p) if !p.is_empty() => {
                if cfg.case_sensitive {
                    times_in(hay, p)
                } else {
                    times_in(&lower, &p.to_lowercase())
                }
            }
            _ => 0,
        })
        .collect()
}

/// One CSV field, quoted as RFC 4180 asks, with the formula guard the
/// Logger and Organizer exports use: a payload or response value that
/// starts with `=`, `+`, `-` or `@` is prefixed with `'`, so opening the
/// results in a spreadsheet does not run it.
pub fn csv_field(s: &str) -> String {
    webprobe_support::logger::csv_field(s)
}

/// Bash single-quoting.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// "Copy as curl command (bash)" for a request sent to `scheme://host:port`.
pub fn curl_command(request: &[u8], https: bool, host: &str, port: u16) -> String {
    let parts = webprobe_support::util::parse_http(request);
    let target = parts.first.split_whitespace().nth(1).unwrap_or("/");
    let default = if https { 443 } else { 80 };
    let authority = if port == default {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else {
        format!(
            "{}://{authority}{target}",
            if https { "https" } else { "http" }
        )
    };
    let mut cmd = format!("curl -i -s -k -X {}", sh_quote(&parts.method));
    for (k, v) in &parts.headers {
        if k.eq_ignore_ascii_case("Content-Length") || k.eq_ignore_ascii_case("Connection") {
            continue;
        }
        cmd.push_str(&format!(" -H {}", sh_quote(&format!("{k}: {v}"))));
    }
    let body = request
        .get(parts.head_len.min(request.len())..)
        .unwrap_or(&[]);
    if !body.is_empty() {
        cmd.push_str(&format!(
            " --data-binary {}",
            sh_quote(&String::from_utf8_lossy(body))
        ));
    }
    cmd.push(' ');
    cmd.push_str(&sh_quote(&url));
    cmd
}

/// Parse an Intruder target ("https://host:port") into (host, port, https).
pub fn parse_target(target: &str) -> Option<(String, u16, bool)> {
    let t = target.trim();
    let (https, rest) = if let Some(r) = t.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = t.strip_prefix("http://") {
        (false, r)
    } else {
        (false, t)
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let (host, port) = net::split_h_p(authority, if https { 443 } else { 80 });
    Some((host, port, https))
}

// ---------- results ----------

/// One row of the attack results table.
#[derive(Debug, Clone, Default)]
pub struct ResultRow {
    /// 1-based request number in matrix order (column "Request").
    pub number: usize,
    /// The payload in each position (`None` = kept its original text).
    pub payloads: Vec<Option<String>>,
    pub status: String,
    pub length: usize,
    pub ms: u128,
    /// No response from the single send attempt; the origin may have processed it.
    pub error: bool,
    pub attempts: u32,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    /// How often each Grep - Match expression is in the response.
    pub matches: Vec<u32>,
    pub extracts: Vec<Option<String>>,
    /// How often each payload is in the response.
    pub reflected: Vec<u32>,
    /// Milliseconds until the response began, where the send measured it.
    pub first_byte_ms: Option<u64>,
    /// Why there is no response.
    pub why: String,
    /// The redirections followed: `request` was answered by the first one's
    /// `response`, and `response` answers the last one's `request`.
    pub redirects: Vec<Redirected>,
    /// The user's comment and highlight colour (0 to 8).
    pub comment: String,
    pub highlight: Option<u8>,
}

/// Where a request goes: host, port and TLS.
pub type Target = (String, u16, bool);

/// A request, where it went and its response.
pub type Exchange<'a> = (&'a Target, &'a [u8], Option<&'a [u8]>);

/// A redirection an attack followed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Redirected {
    /// The response that asked for it.
    pub response: Vec<u8>,
    /// Where it led.
    pub to: Target,
    pub request: Vec<u8>,
}

/// What the results table has columns for besides the settings: the payload
/// sets, and whether a row tells its payload position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub sets: usize,
    pub position: bool,
}

impl From<usize> for Shape {
    fn from(sets: usize) -> Self {
        Shape {
            sets,
            position: false,
        }
    }
}

impl ResultRow {
    /// Exchange `n` of the row, 0 for the attack's own request: where it
    /// went, the request and its response.
    pub fn exchange<'a>(&'a self, n: usize, target: &'a Target) -> Exchange<'a> {
        let n = n.min(self.redirects.len());
        let (to, request) = match n.checked_sub(1).map(|at| &self.redirects[at]) {
            Some(r) => (&r.to, &r.request[..]),
            None => (target, &self.request[..]),
        };
        let response = match self.redirects.get(n) {
            Some(next) => Some(&next.response[..]),
            None => self.response.as_deref(),
        };
        (to, request, response)
    }

    /// The number of the one position that has a payload, from 1.
    fn position(&self) -> Option<usize> {
        self.payloads
            .iter()
            .position(Option::is_some)
            .map(|at| at + 1)
    }

    /// The "Payload" column text: the non-original payloads joined.
    pub fn payload_text(&self) -> String {
        self.payloads
            .iter()
            .flatten()
            .map(|p| byte_text::shown(p))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Column values in table order (see `result_columns`).
    pub fn cells(&self, shape: impl Into<Shape>, cfg: &AttackSettings) -> Vec<String> {
        let Shape { sets, position } = shape.into();
        let mut out = vec![self.number.to_string()];
        if position {
            out.push(self.position().map_or_else(String::new, |n| n.to_string()));
        }
        if sets <= 1 {
            out.push(self.payload_text());
        } else {
            for i in 0..sets {
                let payload = self.payloads.get(i).and_then(Option::as_deref);
                out.push(byte_text::shown(payload.unwrap_or_default()).into_owned());
            }
        }
        out.push(self.status.clone());
        out.push(match self.first_byte_ms {
            Some(ms) => ms.to_string(),
            None if self.error => String::new(),
            None => self.ms.to_string(),
        });
        out.push(self.ms.to_string());
        out.push(match (self.error, self.why.is_empty()) {
            (false, _) => String::new(),
            (true, true) => "true".into(),
            (true, false) => self.why.clone(),
        });
        out.push(self.length.to_string());
        if cfg.redirects.follow != FollowMode::Never {
            out.push(self.redirects.len().to_string());
        }
        if cfg.grep_match.enabled {
            for (i, _) in cfg.grep_match.items.iter().enumerate() {
                out.push(times(self.matches.get(i)));
            }
        }
        if cfg.grep_extract.enabled {
            for (i, _) in cfg.grep_extract.items.iter().enumerate() {
                let value = self.extracts.get(i).and_then(Option::as_deref);
                out.push(byte_text::shown(value.unwrap_or_default()).into_owned());
            }
        }
        if cfg.grep_payloads.enabled {
            for i in 0..sets.max(1) {
                out.push(times(self.reflected.get(i)));
            }
        }
        out.push(self.comment.clone());
        out
    }
}

/// A count as its cell: empty for none.
fn times(count: Option<&u32>) -> String {
    count
        .filter(|n| **n > 0)
        .map_or_else(String::new, u32::to_string)
}

/// Column headers matching `ResultRow::cells`.
pub fn result_columns(shape: impl Into<Shape>, cfg: &AttackSettings) -> Vec<String> {
    let Shape { sets, position } = shape.into();
    let mut out = vec!["Request".to_string()];
    if position {
        out.push("Position".into());
    }
    if sets <= 1 {
        out.push("Payload".into());
    } else {
        for i in 0..sets {
            out.push(format!("Payload {}", i + 1));
        }
    }
    for c in [
        "Status code",
        "Response received",
        "Response completed",
        "Error",
        "Length",
    ] {
        out.push(c.into());
    }
    if cfg.redirects.follow != FollowMode::Never {
        out.push("Redirects followed".into());
    }
    if cfg.grep_match.enabled {
        out.extend(cfg.grep_match.items.iter().cloned());
    }
    if cfg.grep_extract.enabled {
        out.extend(cfg.grep_extract.items.iter().map(ExtractItem::label));
    }
    if cfg.grep_payloads.enabled {
        if sets <= 1 {
            out.push("Payload reflected".into());
        } else {
            for i in 0..sets {
                out.push(format!("Payload {} reflected", i + 1));
            }
        }
    }
    out.push("Comment".into());
    out
}

/// The results table as CSV (header line + one line per row, CRLF endings).
pub fn results_csv(
    rows: &[Arc<ResultRow>],
    shape: impl Into<Shape>,
    cfg: &AttackSettings,
) -> String {
    let shape = shape.into();
    let mut out = String::new();
    let header: Vec<String> = result_columns(shape, cfg)
        .iter()
        .map(|c| csv_field(c))
        .collect();
    out.push_str(&header.join(","));
    out.push_str("\r\n");
    for row in rows {
        let cells: Vec<String> = row.cells(shape, cfg).iter().map(|c| csv_field(c)).collect();
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    }
    out
}

/// The results table as XML: one `<item>` per row with the column values,
/// plus the request and response base64-encoded (Burp's saved items carry
/// the full messages the same way).
pub fn results_xml(
    rows: &[Arc<ResultRow>],
    shape: impl Into<Shape>,
    cfg: &AttackSettings,
) -> String {
    let shape = shape.into();
    use base64::Engine as _;
    let esc = |t: &str| {
        t.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let cols = result_columns(shape, cfg);
    let mut out = String::from("<?xml version=\"1.0\"?>\n<items>\n");
    for row in rows {
        out.push_str("  <item>\n");
        for (c, v) in cols.iter().zip(row.cells(shape, cfg)) {
            // One element type keyed by the column title: titles such as
            // "Request" / "Error" and grep expressions like "error" would
            // otherwise collide with each other and with <request>.
            out.push_str(&format!(
                "    <column name=\"{n}\">{v}</column>\n",
                n = esc(c),
                v = esc(&v)
            ));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        out.push_str(&format!(
            "    <request base64=\"true\">{}</request>\n",
            b64.encode(&row.request)
        ));
        // In the order they were on the wire; the last response is the one
        // the columns are of.
        for r in &row.redirects {
            out.push_str(&format!(
                "    <response base64=\"true\">{}</response>\n    <request base64=\"true\">{}</request>\n",
                b64.encode(&r.response),
                b64.encode(&r.request)
            ));
        }
        if let Some(r) = &row.response {
            out.push_str(&format!(
                "    <response base64=\"true\">{}</response>\n",
                b64.encode(r)
            ));
        }
        out.push_str("  </item>\n");
    }
    out.push_str("</items>\n");
    out
}

/// What a cell sorts by. One total order over all cells of a column (the
/// variants in this order, then their values), however they are mixed: a
/// comparison that is numeric for some pairs and textual for others can go
/// in circles, and `sort_by` may panic on one that does.
enum SortKey {
    Empty,
    Number(f64),
    Text(String),
}

impl SortKey {
    fn of(cell: String) -> SortKey {
        if cell.is_empty() {
            return SortKey::Empty;
        }
        // `parse` also takes "nan" and "inf", which are words in a payload.
        match cell.parse::<f64>() {
            Ok(n) if n.is_finite() => SortKey::Number(n),
            _ => SortKey::Text(cell),
        }
    }

    fn compare(&self, other: &SortKey) -> std::cmp::Ordering {
        let rank = |key: &SortKey| match key {
            SortKey::Empty => 0,
            SortKey::Number(_) => 1,
            SortKey::Text(_) => 2,
        };
        match (self, other) {
            (SortKey::Number(a), SortKey::Number(b)) => a.total_cmp(b),
            (SortKey::Text(a), SortKey::Text(b)) => a.cmp(b),
            _ => rank(self).cmp(&rank(other)),
        }
    }
}

/// Row order for a click-sorted column: empty cells, then numbers by value,
/// then text; equal cells by request number. Descending is the exact reverse.
pub fn sort_order(
    rows: &[Arc<ResultRow>],
    shape: impl Into<Shape>,
    cfg: &AttackSettings,
    col: usize,
    asc: bool,
) -> Vec<usize> {
    let shape = shape.into();
    let mut order: Vec<usize> = (0..rows.len()).collect();
    let keys: Vec<SortKey> = rows
        .iter()
        .map(|r| {
            let mut cells = r.cells(shape, cfg);
            SortKey::of(if col < cells.len() {
                cells.swap_remove(col)
            } else {
                String::new()
            })
        })
        .collect();
    order.sort_by(|&a, &b| {
        let ord = keys[a]
            .compare(&keys[b])
            .then(rows[a].number.cmp(&rows[b].number));
        if asc { ord } else { ord.reverse() }
    });
    order
}

// ---------- runner ----------

/// Shared state of one running (or finished) attack.
pub struct RunState {
    /// Dispatcher activity only; use is_running() to include blocking probes.
    pub running: AtomicBool,
    blocking: AtomicUsize,
    /// The starting thread's task timeouts (connect, normal; ms), which
    /// the attack's sends keep on the worker threads.
    task_timeouts: (Option<u64>, Option<u64>),
    pub paused: AtomicBool,
    pub stop: AtomicBool,
    pub done: AtomicUsize,
    /// Requests planned; `None` with recursive grep, or null payloads that
    /// continue until the attack is stopped.
    pub total: Option<usize>,
    pub rows: Mutex<Vec<Arc<ResultRow>>>,
    /// Probe tasks deliver their rows over this channel (issue #42);
    /// [`RunState::drain_rows`] moves them into `rows`.
    row_rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<Arc<ResultRow>>>>,
    pub settings: AttackSettings,
    /// The grep patterns from `settings`, compiled once for this attack.
    pub grep: CompiledGrep,
    /// "Auto-pause attack", compiled once for this attack.
    auto_pause: CompiledAutoPause,
    /// The capture filter, compiled once for this attack.
    capture: CompiledCapture,
    pub sets: usize,
    pub kind: AttackType,
    pub target: (String, u16, bool),
    pub error: Mutex<Option<String>>,
    /// The parsed request template: each request is rendered from it with
    /// the encoded payloads.
    pub template: Template,
}

impl RunState {
    /// Change the comment or the highlight of result `number`.
    pub fn annotate(&self, number: usize, change: impl FnOnce(&mut ResultRow)) {
        let mut rows = self.rows.lock();
        if let Some(row) = rows.iter_mut().find(|r| r.number == number) {
            change(Arc::make_mut(row));
        }
    }

    /// The columns this attack's results have.
    pub fn shape(&self) -> Shape {
        Shape {
            sets: self.sets,
            position: self.kind == AttackType::Sniper && self.template.positions() > 1,
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst) || self.blocking.load(Ordering::SeqCst) != 0
    }

    /// "Auto-pause attack": pause when this result's response meets the
    /// condition. Requests already on the wire still finish; no new one
    /// starts until Resume.
    fn auto_pause_on(&self, shared: &net::Shared, row: &ResultRow) {
        let Some(response) = row.response.as_deref() else {
            return;
        };
        let Some(expression) = self.auto_pause.trigger(response) else {
            return;
        };
        if !self.paused.swap(true, Ordering::SeqCst) {
            shared.log(&format!(
                "Intruder attack paused automatically: request {} {} the expression {expression:?}",
                row.number,
                if self.auto_pause.when_missing {
                    "does not contain"
                } else {
                    "contains"
                }
            ));
        }
    }

    /// UI status must not claim Stop interrupts in-flight blocking I/O.
    pub fn status_text(&self) -> String {
        let (done, total) = self.progress();
        match (self.is_running(), self.paused.load(Ordering::SeqCst), total) {
            (true, _, _) if self.stop.load(Ordering::SeqCst) => {
                format!("Stopping: {done} requests completed; waiting for in-flight work")
            }
            // The dispatcher ended on a processor failure, but a call that
            // timed out has not returned yet (#1121 review).
            (true, _, _) if self.error.lock().is_some() => format!(
                "Stopping: payload processor failed: {}; waiting for the call to return",
                self.error.lock().clone().unwrap_or_default()
            ),
            (true, true, _) => format!(
                "Paused: {done} of {}",
                total.map(|t| t.to_string()).unwrap_or_else(|| "?".into())
            ),
            (true, false, Some(t)) => format!("Attack running: {done} of {t}"),
            (true, false, None) => format!("Attack running: {done} requests"),
            (false, _, _) if self.error.lock().is_some() => format!(
                "Stopped: payload processor failed: {}",
                self.error.lock().clone().unwrap_or_default()
            ),
            (false, _, _) if self.stop.load(Ordering::SeqCst) => {
                format!("Stopped: {done} requests")
            }
            (false, _, _) => format!("Finished: {done} requests"),
        }
    }

    pub fn progress(&self) -> (usize, Option<usize>) {
        (self.done.load(Ordering::SeqCst), self.total)
    }

    /// Move the rows probe tasks delivered into `rows` (issue #42:
    /// results flow back over a channel; the egui side drains it once per
    /// frame, tests and headless callers drain on demand).
    pub fn drain_rows(&self) {
        let mut guard = self.row_rx.lock();
        let Some(rx) = guard.as_mut() else {
            return;
        };
        let mut rows = self.rows.lock();
        while let Ok(row) = rx.try_recv() {
            // The capture filter decides what is stored, not what is sent.
            if self.capture.keeps(&row) {
                rows.push(row);
            }
        }
    }

    /// The result rows, drained first.
    pub fn snapshot_rows(&self) -> Vec<Arc<ResultRow>> {
        self.drain_rows();
        self.rows.lock().clone()
    }

    /// A finished attack rebuilt from a project file's saved results
    /// (issue #508): not running, its rows are the saved ones, the status
    /// line reads "Finished". The caller parses the saved request template
    /// first and decides what to do when it no longer parses.
    pub fn restored(
        template: Template,
        kind: AttackType,
        target: (String, u16, bool),
        settings: AttackSettings,
        rows: Vec<ResultRow>,
    ) -> Arc<RunState> {
        let rows: Vec<Arc<ResultRow>> = rows.into_iter().map(Arc::new).collect();
        Arc::new(RunState {
            running: AtomicBool::new(false),
            blocking: AtomicUsize::new(0),
            task_timeouts: (None, None),
            paused: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            done: AtomicUsize::new(rows.len()),
            total: Some(rows.len()),
            rows: Mutex::new(rows),
            row_rx: Mutex::new(None),
            settings: settings.clone(),
            grep: CompiledGrep::new(&settings.grep_match, &settings.grep_extract),
            auto_pause: CompiledAutoPause::new(&settings.auto_pause),
            capture: CompiledCapture::new(&settings.capture_filter),
            sets: kind.sets_needed(template.positions()),
            kind,
            target,
            error: Mutex::new(None),
            template,
        })
    }
}

/// The attack's request source: a precomputed matrix or a recursive walk.
enum Source {
    Matrix {
        attacks: Matrix,
        next: AtomicUsize,
    },
    Recursive {
        template: Template,
        walk: Mutex<RecursiveWalk>,
        made: AtomicUsize,
        processor: Option<RecursiveProcessor>,
        /// How long a probe waits for `processor` (see
        /// [`RECURSIVE_PROCESSOR_TIMEOUT`]).
        processor_timeout: Duration,
    },
}

/// An extension payload processor for the recursive-grep set: gets the
/// payload the walk made and the position whose base value belongs to it,
/// and returns the payload to send. An `Err` ends the attack.
pub type RecursiveProcessor =
    Arc<dyn Fn(&str, usize) -> Result<String, intruder::PayloadProcessError> + Send + Sync>;

/// `processor` with the recursive-grep set's own processing rules (#891) run
/// first on each probe's payload. A skip rule does not apply: every probe
/// sends one payload. A "Replace placeholder with base value" rule resolves
/// `{base}` to the probe's position's base value from `bases` (#1118).
/// Unchanged when that set has no enabled rule.
pub fn with_processing_rules(
    processor: Option<RecursiveProcessor>,
    specs: &[SetSpec],
    rules: &[Vec<intruder::ProcessingRule>],
    bases: &[String],
) -> Option<RecursiveProcessor> {
    let own = specs
        .iter()
        .zip(rules)
        .find(|(spec, _)| matches!(spec, SetSpec::Recursive { .. }))
        .map(|(_, r)| intruder::enabled_rules(r))
        .filter(|r| !r.is_empty());
    let Some(own) = own else {
        return processor;
    };
    let bases = bases.to_vec();
    Some(Arc::new(move |payload, at| {
        let base = bases.get(at).map_or("", String::as_str);
        let payload = intruder::one_for_one_in(payload, &own, base);
        match &processor {
            Some(next) => next(&payload, at),
            None => Ok(payload),
        }
    }))
}

/// How long one recursive-grep probe waits for its payload processor. The
/// extension bridge has its own, longer-lived timeout; this one ends the
/// attack so the walk never hangs on a stuck extension.
pub const RECURSIVE_PROCESSOR_TIMEOUT: Duration = Duration::from_secs(20);

/// Cap on a recursive-grep attack (it has no natural end without a stop rule).
pub const RECURSIVE_LIMIT: usize = intruder::REQUEST_LIMIT;

fn analyse(row: &mut ResultRow, settings: &AttackSettings, grep: &CompiledGrep) {
    let Some(resp) = &row.response else { return };
    if settings.grep_match.enabled {
        row.matches = grep.grep_match_counts(&settings.grep_match, resp);
    }
    if settings.grep_extract.enabled {
        row.extracts = grep.extract_all(&settings.grep_extract, resp);
    }
    if settings.grep_payloads.enabled {
        // "Match against pre-URL-encoded payloads" off: look for the payload
        // as it was placed in the request.
        let placed: Vec<Option<String>> = if settings.grep_payloads.match_pre_encoded {
            row.payloads.clone()
        } else {
            row.payloads
                .iter()
                .map(|p| p.as_deref().map(|v| settings.encoding.apply(v)))
                .collect()
        };
        row.reflected = payloads_echoed(&settings.grep_payloads, &placed, resp);
    }
}

/// Replay safety (CTO ruling): the automatic unmodified-template baseline
/// runs only for safe methods. For POST/PUT/PATCH/DELETE and anything else
/// the baseline is skipped, so an attack never issues an effect the operator
/// did not ask for; attack rows keep their 1-based numbering either way.
///
/// "Make unmodified baseline request" lets the user decide otherwise.
fn baseline_allowed(template: &Template, setting: Baseline) -> bool {
    match setting {
        Baseline::Always => return true,
        Baseline::Never => return false,
        Baseline::SafeMethods => {}
    }
    let request = template.render(&vec![None; template.positions()]);
    let method = request.split_whitespace().next().unwrap_or("");
    matches!(method, "GET" | "HEAD")
}

/// Start an attack against `target` (host, port, https). `specs` come from
/// `intruder::resolve_specs`. Recursive grep runs one request at a time.
pub fn start(
    shared: Arc<net::Shared>,
    template_text: &str,
    kind: AttackType,
    specs: Vec<SetSpec>,
    target: (String, u16, bool),
    settings: AttackSettings,
) -> Result<Arc<RunState>, String> {
    start_with_processor(shared, template_text, kind, specs, target, settings, None)
        .map_err(|e| e.0)
}

/// Why an attack did not start (its text, as [`start`] reports it).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct StartError(pub String);

impl From<String> for StartError {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<intruder::IntruderError> for StartError {
    fn from(e: intruder::IntruderError) -> Self {
        Self(e.to_string())
    }
}

impl From<&str> for StartError {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

/// [`start`] with the payload processor chosen for a recursive-grep set,
/// called once per probe (see [`RecursiveProcessor`]). Without a recursive
/// set the processor is not used.
pub fn start_with_processor(
    shared: Arc<net::Shared>,
    template_text: &str,
    kind: AttackType,
    specs: Vec<SetSpec>,
    target: (String, u16, bool),
    settings: AttackSettings,
    processor: Option<RecursiveProcessor>,
) -> Result<Arc<RunState>, StartError> {
    start_with_processor_within(
        shared,
        template_text,
        kind,
        specs,
        target,
        settings,
        (processor, RECURSIVE_PROCESSOR_TIMEOUT),
    )
}

/// [`start_with_processor`] with the processor's per-probe timeout given
/// (tests use a short one).
pub(crate) fn start_with_processor_within(
    shared: Arc<net::Shared>,
    template_text: &str,
    kind: AttackType,
    specs: Vec<SetSpec>,
    target: (String, u16, bool),
    settings: AttackSettings,
    (processor, processor_timeout): (Option<RecursiveProcessor>, Duration),
) -> Result<Arc<RunState>, StartError> {
    let template = Template::for_attack(template_text)?;
    let positions = template.positions();
    crate::conversion_tags::check_template(&shared, &template, &settings.text_tags)
        .map_err(|e| e.to_string())?;
    // Without a position only null payloads work, which `Matrix::new` checks.
    let sets = kind.sets_needed(positions).max(1);
    if specs.len() < sets {
        return Err(format!("{} needs {sets} payload set(s)", kind.label()).into());
    }
    let state_template = template.clone();
    let (source, total, workers) = match RecursiveWalk::new(kind, &specs[..sets]) {
        Some(walk) => {
            if positions == 0 {
                return Err(intruder::IntruderError::NoPositions.into());
            }
            if !settings.grep_extract.enabled || settings.grep_extract.items.is_empty() {
                return Err(
                    "\"extract grep\" items must be defined to use recursive grep payloads.".into(),
                );
            }
            (
                Source::Recursive {
                    template,
                    walk: Mutex::new(walk),
                    made: AtomicUsize::new(0),
                    processor,
                    processor_timeout,
                },
                None,
                1,
            )
        }
        None => {
            // Only the sets are in memory; each request is made when it is
            // sent. The desktop asks first about more than `REQUEST_LIMIT`.
            let attacks = Matrix::new(&template, kind, &specs)?;
            let total = attacks.total();
            let workers = settings
                .pool
                .max_concurrent
                .clamp(1, 999)
                .min(total.unwrap_or(usize::MAX).max(1));
            (
                Source::Matrix {
                    attacks,
                    next: AtomicUsize::new(0),
                },
                // Requests planned, including the baseline (request 0) when
                // the template's method allows one.
                total.map(|n| n + usize::from(baseline_allowed(&template, settings.baseline))),
                workers,
            )
        }
    };
    let (row_tx, row_rx) = tokio::sync::mpsc::unbounded_channel();
    let grep = CompiledGrep::new(&settings.grep_match, &settings.grep_extract);
    let auto_pause = CompiledAutoPause::new(&settings.auto_pause);
    let capture = CompiledCapture::new(&settings.capture_filter);
    let state = Arc::new(RunState {
        running: AtomicBool::new(true),
        blocking: AtomicUsize::new(0),
        task_timeouts: net::task_timeouts(),
        paused: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        done: AtomicUsize::new(0),
        total,
        rows: Mutex::new(Vec::new()),
        row_rx: Mutex::new(Some(row_rx)),
        settings,
        grep,
        auto_pause,
        capture,
        sets,
        kind,
        target,
        error: Mutex::new(None),
        template: state_template,
    });
    shared.log(&format!(
        "Intruder attack started: {} x {} request(s), {workers} probe slot(s)",
        kind.label(),
        total
            .map(|t| t.to_string())
            .unwrap_or_else(|| "an open number of".into())
    ));
    let source = Arc::new(source);
    // Throttle: the next permitted request start time and the request count.
    let gate: Arc<Gate> = Arc::new(Mutex::new((Instant::now(), 0u64, rand_seed())));
    let places = match state.settings.pool.name.as_deref() {
        Some(name) => SharedPool::new(&shared, name).map(|pool| Places::Shared(Arc::new(pool))),
        None => None,
    };
    if let (Some(name), None) = (&state.settings.pool.name, &places) {
        shared.log(&format!(
            "Intruder attack: the project has no resource pool {name:?}; the attack uses its own"
        ));
    }
    // Async Phase 1 (issue #42): one dispatcher future on the engine
    // runtime pulls attacks and spawns each probe as a runtime task; the
    // probe pool's semaphore is the resource pool (`workers` slots).
    let places = places.unwrap_or_else(|| Places::Own(webprobe_rt::rt::probe_pool(workers), gate));
    let dispatcher = {
        let (shared, state, source) = (shared.clone(), state.clone(), source.clone());
        webprobe_rt::rt::engine().spawn(async move {
            Dispatch {
                shared: &shared,
                state: &state,
                places: &places,
                tx: &row_tx,
            }
            .run(&source)
            .await;
        })
    };
    // Contain-and-continue (panic policy, issue #32): the monitor ends the
    // attack however the dispatcher task ends, loudly on a panic.
    {
        let (shared, state) = (shared.clone(), state.clone());
        webprobe_rt::rt::engine().spawn(async move {
            if let Err(e) = dispatcher.await
                && e.is_panic()
            {
                webprobe_support::notice::toast(
                    webprobe_support::notice::Level::Warn,
                    "engine task 'intruder_run' panicked; the attack ended, the session continues",
                );
            }
            state.running.store(false, Ordering::SeqCst);
            // Aborting async probe wrappers does not stop their blocking
            // bodies. is_running() keeps the run claimed until they drain.
            while state.blocking.load(Ordering::SeqCst) != 0 {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            shared.log(if state.stop.load(Ordering::SeqCst) {
                "Intruder attack stopped after in-flight work finished"
            } else {
                "Intruder attack finished"
            });
        });
    }
    Ok(state)
}

fn rand_seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    nanos | 1
}

/// xorshift64: a uniform sample in [0, 1) for the random delay.
fn next_rand(seed: &mut u64) -> f64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    (*seed >> 11) as f64 / (1u64 << 53) as f64
}

/// Sleep in short slices so Stop takes effect promptly.
fn nap(state: &RunState, ms: u64) {
    let until = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < until && !state.stop.load(Ordering::SeqCst) {
        std::thread::sleep((until - Instant::now()).min(Duration::from_millis(25)));
    }
}

/// One probe: render the attack's request, send it with the configured
/// retries and build its result row. Blocking; runs in a `spawn_blocking`
/// closure, never on a runtime thread (issue #42).
fn execute_probe(
    shared: &net::Shared,
    state: &RunState,
    number: usize,
    attack: Attack,
) -> Arc<ResultRow> {
    let _timeouts = net::TaskTimeouts::enter(state.task_timeouts.0, state.task_timeouts.1);
    // Payloads URL-encoded per the encoding set, then Content-Length
    // restamped (Burp's "Update Content-Length header", on by default):
    // a body of another length made the server wait for missing bytes
    // or left bytes on a pooled connection.
    let encoded: Vec<Option<Vec<u8>>> = attack
        .payloads
        .iter()
        .map(|p| p.as_deref().map(|v| state.settings.encoding.bytes(v)))
        .collect();
    let request = crate::conversion_tags::place_payloads(
        shared,
        &state.template,
        &encoded.iter().map(|p| p.as_deref()).collect::<Vec<_>>(),
        &state.settings.text_tags,
    );
    let restored = webprobe_support::util::restore_binary_body(&request);
    // Conversion tags, after the payloads are in place. One that cannot be
    // converted (a payload its operation refuses) stops this request.
    let expansion = crate::conversion_tags::prepare(
        shared,
        crate::conversion_tags::TagTool::Intruder,
        &restored,
        false,
    )
    .map(crate::conversion_tags::changed);
    let (converted, expanded, refused) = match expansion {
        Ok(Some(out)) => (out, true, false),
        Ok(None) => (restored, false, false),
        Err(e) => {
            shared.log(&format!("Intruder request {number} not sent: {e}"));
            (restored, false, true)
        }
    };
    let bytes = if state.settings.keep_content_length {
        converted
    } else {
        webprobe_support::util::update_content_length(&converted)
    };
    let t0 = Instant::now();
    let send = |(host, port, https): &Target, bytes: &[u8], expanded: bool| {
        let ctx = net::SendContext::capture().with_expanded_tags(expanded);
        net::send_to(
            shared,
            &ctx,
            net::SendTarget::new(host, *port, *https),
            bytes,
            None,
        )
    };
    let (mut first_byte_ms, mut why) = (None, String::new());
    let (mut resp, attempts) = if refused {
        why = "the request's conversion tags cannot be converted".into();
        (None, 0)
    } else {
        send_with_retry(
            &state.settings.retry,
            || {
                let up = send(&state.target, &bytes, expanded);
                first_byte_ms = up.timing.and_then(|t| t.start_ms());
                why = up.error.unwrap_or_default();
                up.resp
            },
            |ms| nap(state, ms),
            || state.stop.load(Ordering::SeqCst),
        )
    };
    let redirects = follow_redirects(
        shared,
        state,
        &bytes,
        &mut resp,
        &mut why,
        &|to, request| send(to, request, false),
    );
    let ms = t0.elapsed().as_millis();
    let status = resp
        .as_ref()
        .map(|r| {
            webprobe_support::util::parse_http(r)
                .first
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string()
        })
        .unwrap_or_default();
    let mut row = ResultRow {
        number,
        payloads: attack.payloads.clone(),
        status,
        length: resp.as_ref().map_or(0, Vec::len),
        ms,
        error: resp.is_none(),
        attempts,
        request: bytes,
        response: resp,
        first_byte_ms,
        why,
        redirects,
        ..Default::default()
    };
    analyse(&mut row, &state.settings, &state.grep);
    Arc::new(row)
}

/// Go where `resp`, the answer to `request`, redirects, as far as the attack's
/// settings allow: `resp` is then the last response, and `why` tells why there
/// is none.
fn follow_redirects(
    shared: &net::Shared,
    state: &RunState,
    request: &[u8],
    resp: &mut Option<Vec<u8>>,
    why: &mut String,
    send: &dyn Fn(&Target, &[u8]) -> net::Upstream,
) -> Vec<Redirected> {
    let Redirects {
        follow,
        process_cookies,
    } = state.settings.redirects;
    let mut followed: Vec<Redirected> = Vec::new();
    if follow == FollowMode::Never {
        return followed;
    }
    let rules = net::redirections(shared);
    let (host, port, https) = &state.target;
    let first = webprobe_support::ext::HttpService::new(host, *port, *https);
    let mut at = first.clone();
    while !state.stop.load(Ordering::SeqCst) {
        let sent = followed.last().map_or(request, |r| &r.request);
        let asked = resp.as_deref().and_then(|answer| {
            redirect_follow::next_request(&rules, sent, &at, answer, process_cookies)
        });
        let Some((next, request)) = asked else { break };
        if !redirect_follow::follows(shared, follow, followed.len(), &first, &next, &request) {
            break;
        }
        let to = (next.host.clone(), next.port, next.secure);
        let up = send(&to, &request);
        *why = up.error.unwrap_or_default();
        followed.push(Redirected {
            response: std::mem::replace(resp, up.resp).unwrap_or_default(),
            to,
            request,
        });
        at = next;
    }
    followed
}

/// Count a submitted blocking body before it can be detached from its async
/// wrapper. The guard and pool permit live in that body, even after Stop.
struct BlockingProbe(Arc<RunState>);
impl BlockingProbe {
    fn new(state: Arc<RunState>) -> Self {
        state.blocking.fetch_add(1, Ordering::SeqCst);
        Self(state)
    }
}
impl Drop for BlockingProbe {
    fn drop(&mut self) {
        self.0.blocking.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn wait_for_capacity<T: Send + 'static>(
    probes: &mut tokio::task::JoinSet<T>,
    limit: usize,
    stop: &AtomicBool,
) {
    while probes.len() >= limit && !stop.load(Ordering::SeqCst) {
        tokio::select! {
            _ = probes.join_next() => {},
            _ = tokio::time::sleep(Duration::from_millis(25)) => {},
        }
    }
}

/// The resource pool's clock: when the latest request may start, how many
/// have been given a time, and the state of the random numbers.
type Gate = Mutex<(Instant, u64, u64)>;

/// Wait out a pause in short slices; true when Stop ended the wait.
async fn paused_out(state: &RunState) -> bool {
    while state.paused.load(Ordering::SeqCst) && !state.stop.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    state.stop.load(Ordering::SeqCst)
}

/// Sleep in short slices so Stop takes effect promptly; true when stopped.
async fn napped(state: &RunState, wait: Duration) -> bool {
    if wait.is_zero() {
        return false;
    }
    let until = Instant::now() + wait;
    while Instant::now() < until && !state.stop.load(Ordering::SeqCst) {
        let left = until.saturating_duration_since(Instant::now());
        tokio::time::sleep(left.min(Duration::from_millis(25))).await;
    }
    state.stop.load(Ordering::SeqCst)
}

/// The resource pool throttle: how long the next request waits for its start
/// (burp.Zf29.ZS). `again` gives a request that has had a time a new one. A
/// short critical section, never held across an `.await` (issue #42
/// constraint).
fn throttle_wait(state: &RunState, gate: &Gate, again: bool) -> Duration {
    let mut g = gate.lock();
    let now = Instant::now();
    let r = next_rand(&mut g.2);
    let n = if again { g.1.saturating_sub(1) } else { g.1 };
    if !again {
        g.1 += 1;
    }
    let delay = throttle_delay_ms(&state.settings.pool, n, r);
    let at = if n == 0 {
        now
    } else {
        (g.0 + Duration::from_millis(delay)).max(now)
    };
    g.0 = at;
    at.saturating_duration_since(now)
}

/// Hold a request that has its slot in the pool until it may start; true
/// when Stop ended the wait. The start time is taken with the slot in hand:
/// taken before, the requests waiting behind slow answers would all be due
/// when the slots come free, and go out together. A pause, by hand or by
/// auto-pause on the response before, holds the request here, and its start
/// time is taken anew after it for the same reason.
async fn held_to_start(state: &RunState, gate: &Gate) -> bool {
    let mut again = false;
    loop {
        if paused_out(state).await || napped(state, throttle_wait(state, gate, again)).await {
            return true;
        }
        if !state.paused.load(Ordering::SeqCst) {
            return state.stop.load(Ordering::SeqCst);
        }
        again = true;
    }
}

/// Where the requests of an attack get their place and their start time.
#[derive(Clone)]
enum Places {
    Own(webprobe_rt::rt::ProbePool, Arc<Gate>),
    Shared(Arc<SharedPool>),
}

/// The place of one request, given back on drop.
#[expect(dead_code, reason = "held for what their drop does")]
enum Place {
    Own(tokio::sync::OwnedSemaphorePermit),
    Shared(crate::resource_pool::ScanPermit),
}

impl Places {
    /// A place in the pool, once the request may start; None when Stop ended
    /// the wait.
    async fn place(&self, state: &Arc<RunState>) -> Option<Place> {
        let pool = match self {
            Self::Own(pool, gate) => {
                let permit = pool.acquire().await;
                return (!held_to_start(state, gate).await).then_some(Place::Own(permit));
            }
            Self::Shared(pool) => pool,
        };
        while !paused_out(state).await {
            let _first = pool.line.lock().await;
            let (pool, state) = (Arc::clone(pool), Arc::clone(state));
            // The other users of the pool do not wait for a paused attack.
            let gave_up =
                move || state.stop.load(Ordering::SeqCst) || state.paused.load(Ordering::SeqCst);
            let place = tokio::task::spawn_blocking(move || pool.place(gave_up));
            if let Some(permit) = place.await.ok()? {
                return Some(Place::Shared(permit));
            }
        }
        None
    }

    /// Tasks that may be queued at once.
    fn queue(&self) -> usize {
        match self {
            // Backpressure: twice the pool size.
            Self::Own(pool, _) => pool.limit() * 2,
            Self::Shared(pool) => pool.queue(),
        }
    }

    fn answered(&self, row: &ResultRow) {
        if let (Self::Shared(pool), Some(response)) = (self, row.response.as_deref()) {
            pool.answered(response);
        }
    }
}

/// The attack dispatcher (issue #42): one future on the engine runtime
/// pulls attacks from the source and submits each probe as a runtime task
/// bounded by the probe pool's `tokio::sync::Semaphore` — the semaphore
/// is the resource pool, replacing the per-attack worker threads.
struct Dispatch<'a> {
    shared: &'a Arc<net::Shared>,
    state: &'a Arc<RunState>,
    places: &'a Places,
    tx: &'a tokio::sync::mpsc::UnboundedSender<Arc<ResultRow>>,
}

impl Dispatch<'_> {
    async fn run(&self, source: &Source) {
        // Request 0 is the unmodified baseline: finish it before any payload
        // probe starts, so concurrent payloads cannot overtake it (#117).
        // Effectful methods skip it entirely (replay safety ruling).
        let baseline = self.state.settings.baseline;
        if !baseline_allowed(&self.state.template, baseline) {
            let request = self
                .state
                .template
                .render(&vec![None; self.state.template.positions()]);
            let method = request.split_whitespace().next().unwrap_or("").to_string();
            if baseline == Baseline::SafeMethods {
                self.shared.log(&format!(
                    "Intruder baseline skipped for {method}: effectful methods are not replayed"
                ));
            }
            match source {
                Source::Matrix { attacks, next } => self.matrix(attacks, next).await,
                Source::Recursive {
                    template,
                    walk,
                    made,
                    processor,
                    processor_timeout,
                } => {
                    self.recursive(template, walk, made, processor.as_ref(), *processor_timeout)
                        .await
                }
            }
            return;
        }
        // The baseline's permit is released before payload probes start;
        // holding it across the match would starve a size-1 pool.
        let Some(permit) = self.places.place(self.state).await else {
            return;
        };
        let positions = self.state.template.positions();
        let baseline = Attack {
            request: self.state.template.render(&vec![None; positions]),
            payloads: vec![None; positions],
        };
        let (shared, state, tx) = (self.shared.clone(), self.state.clone(), self.tx.clone());
        let places = self.places.clone();
        let mut handle = tokio::task::spawn_blocking(move || {
            let _tool = net::tool_scope("Intruder");
            // The guard keeps the run claimed while the baseline's blocking
            // I/O is in flight, even after Stop detaches the async wait.
            let _outstanding = BlockingProbe::new(state.clone());
            let row = execute_probe(&shared, &state, 0, baseline);
            places.answered(&row);
            state.auto_pause_on(&shared, &row);
            // Deliver inside the closure: aborting the wait never loses an
            // in-flight baseline's result (issue #42 contract).
            let _ = tx.send(row);
            state.done.fetch_add(1, Ordering::SeqCst);
        });
        // Request 0 finishes before any payload probe starts, but Stop
        // abandons the wait: queued payloads are aborted on Stop anyway.
        loop {
            if self.state.stop.load(Ordering::SeqCst) {
                return;
            }
            tokio::select! {
                r = &mut handle => {
                    if let Err(e) = r {
                        if e.is_panic() {
                            webprobe_support::notice::toast(
                                webprobe_support::notice::Level::Warn,
                                "engine task 'intruder baseline' panicked; the attack ended, the session continues",
                            );
                        }
                        return;
                    }
                    break;
                }
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
        drop(permit);
        match source {
            Source::Matrix { attacks, next } => self.matrix(attacks, next).await,
            Source::Recursive {
                template,
                walk,
                made,
                processor,
                processor_timeout,
            } => {
                self.recursive(template, walk, made, processor.as_ref(), *processor_timeout)
                    .await
            }
        }
    }

    async fn matrix(&self, attacks: &Matrix, next: &AtomicUsize) {
        let mut probes = tokio::task::JoinSet::new();
        loop {
            if paused_out(self.state).await {
                break;
            }
            wait_for_capacity(&mut probes, self.places.queue(), &self.state.stop).await;
            if self.state.stop.load(Ordering::SeqCst) {
                break;
            }
            let i = next.fetch_add(1, Ordering::SeqCst);
            let Some(attack) = attacks.attack(i) else {
                break;
            };
            let (shared, state, tx, places) = (
                self.shared.clone(),
                self.state.clone(),
                self.tx.clone(),
                self.places.clone(),
            );
            probes.spawn(async move {
                // The abort point: a probe still waiting on the pool is
                // cancelled before any side effect.
                let Some(permit) = places.place(&state).await else {
                    return;
                };
                let outstanding = BlockingProbe::new(state.clone());
                tokio::task::spawn_blocking(move || {
                    let (_permit, _outstanding) = (permit, outstanding);
                    if state.stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let _tool = net::tool_scope("Intruder");
                    let row = execute_probe(&shared, &state, i + 1, attack);
                    places.answered(&row);
                    state.auto_pause_on(&shared, &row);
                    // The closure delivers the row itself: aborting the
                    // probe task never loses an in-flight request's result.
                    let _ = tx.send(row);
                    state.done.fetch_add(1, Ordering::SeqCst);
                })
                .await
                .unwrap_or_else(|e| {
                    if e.is_panic() {
                        webprobe_support::notice::toast(
                            webprobe_support::notice::Level::Warn,
                            "engine task 'intruder probe' panicked; the attack continues",
                        );
                    }
                });
            });
        }
        // Abort-based cancellation (issue #42): on Stop the queued probe
        // tasks are aborted; in-flight probes deliver their rows from
        // inside their blocking closures, so nothing in flight is lost.
        if self.state.stop.load(Ordering::SeqCst) {
            probes.abort_all();
        }
        while probes.join_next().await.is_some() {}
    }

    /// The walk's next attack with the payload run through the extension
    /// processor, off the runtime thread and under
    /// [`RECURSIVE_PROCESSOR_TIMEOUT`]. The walk only moves on when the
    /// processor answered; a failure or a timeout leaves it where it was.
    async fn processed_attack(
        &self,
        template: &Template,
        walk: &Mutex<RecursiveWalk>,
        process: &RecursiveProcessor,
        timeout: Duration,
    ) -> Result<Option<Attack>, intruder::PayloadProcessError> {
        // A copy, so a failed call leaves the walk as it was; the specs in
        // it are shared, so the copy is a few fields (#708 item 6).
        let mut probe = walk.lock().clone();
        let (template, process) = (template.clone(), process.clone());
        // Counted until the call returns, not until the wait gives up: a
        // timed-out call still holds a blocking-pool thread, and the run
        // stays claimed (is_running) until it is back, so no new attack
        // can pile more stuck calls on the pool (#1121 review).
        let busy = BlockingProbe::new(self.state.clone());
        let job = tokio::task::spawn_blocking(move || {
            let _busy = busy;
            let made = probe.next_attack_with(&template, &mut |p, at| process(p, at));
            (probe, made)
        });
        // A job that times out cannot be cancelled (`spawn_blocking`): it
        // runs to its end on its own copy of the walk, and what it makes is
        // dropped, so the walk does not move and nothing more is sent
        // (#708 item 5).
        match tokio::time::timeout(timeout, job).await {
            Ok(Ok((probe, made))) => {
                let attack = made?;
                *walk.lock() = probe;
                Ok(attack)
            }
            Ok(Err(_)) => Err(intruder::PayloadProcessError(
                "the payload processor call panicked".to_string(),
            )),
            Err(_) => Err(intruder::PayloadProcessError(format!(
                "the payload processor did not answer within {}",
                if timeout >= Duration::from_secs(1) {
                    // 1.5 s stays 1.5 s; 2 s prints as 2 s.
                    format!("{} s", timeout.as_secs_f64())
                } else {
                    format!("{} ms", timeout.as_millis())
                }
            ))),
        }
    }

    /// Recursive grep runs one request at a time: the walk needs a
    /// response's extracts before it makes the next attack, so the probe
    /// is awaited inline (still inside the probe pool, still off the
    /// runtime thread).
    async fn recursive(
        &self,
        template: &Template,
        walk: &Mutex<RecursiveWalk>,
        made: &AtomicUsize,
        processor: Option<&RecursiveProcessor>,
        processor_timeout: Duration,
    ) {
        loop {
            if paused_out(self.state).await {
                return;
            }
            if made.load(Ordering::SeqCst) >= RECURSIVE_LIMIT {
                return;
            }
            let attack = match processor {
                // A short critical section, never held across an `.await`.
                None => walk.lock().next_attack(template),
                Some(process) => match self
                    .processed_attack(template, walk, process, processor_timeout)
                    .await
                {
                    Ok(attack) => attack,
                    Err(why) => {
                        // The attack ends here: the payload was not sent, and
                        // nothing after it is.
                        self.shared.log(&format!(
                            "Intruder attack stopped: the payload processor failed on request {}: {why}; no further request was sent",
                            made.load(Ordering::SeqCst) + 1
                        ));
                        *self.state.error.lock() = Some(why.to_string());
                        return;
                    }
                },
            };
            let Some(attack) = attack else {
                return;
            };
            let number = made.fetch_add(1, Ordering::SeqCst) + 1;
            // The processor call can take seconds: a Pause or Stop pressed
            // meanwhile holds this request too, not only the next one.
            let Some(_permit) = self.places.place(self.state).await else {
                return;
            };
            let (shared, state, state_done) =
                (self.shared.clone(), self.state.clone(), self.state.clone());
            let row = tokio::task::spawn_blocking(move || {
                let _tool = net::tool_scope("Intruder");
                execute_probe(&shared, &state, number, attack)
            })
            .await;
            let Ok(row) = row else {
                webprobe_support::notice::toast(
                    webprobe_support::notice::Level::Warn,
                    "engine task 'intruder probe' panicked; the attack ended, the session continues",
                );
                return;
            };
            self.places.answered(&row);
            self.state.auto_pause_on(self.shared, &row);
            let extracts = if row.extracts.is_empty() && row.response.is_some() {
                self.state.grep.extract_all(
                    &self.state.settings.grep_extract,
                    row.response.as_deref().unwrap_or(&[]),
                )
            } else {
                row.extracts.clone()
            };
            let _ = self.tx.send(row);
            state_done.done.fetch_add(1, Ordering::SeqCst);
            walk.lock().feed(&extracts);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_backpressure_observes_stop_without_a_probe_completion() {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (ended_tx, ended_rx) = std::sync::mpsc::channel();
        webprobe_rt::rt::engine().spawn(async move {
            let mut probes = tokio::task::JoinSet::<()>::new();
            for _ in 0..2 {
                let started = started_tx.clone();
                probes.spawn(async move {
                    started.send(()).unwrap();
                    std::future::pending::<()>().await;
                });
            }
            wait_for_capacity(&mut probes, 1, &flag).await;
            // Neither probe can finish. Stop must end the capacity wait.
            ended_tx.send(probes.len()).unwrap();
        });
        for _ in 0..2 {
            started_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("probe started");
        }
        stop.store(true, Ordering::SeqCst);
        assert_eq!(
            ended_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("Stop ended backpressure"),
            2
        );
    }

    #[test]
    fn stop_waits_for_started_blocking_probe_and_preserves_its_result() {
        use std::io::{Read, Write};
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        struct Release(Option<std::sync::mpsc::Sender<()>>);
        impl Drop for Release {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }
        let release = Release(Some(release_tx));
        let server = std::thread::spawn(move || {
            let (mut conn, _) = origin.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0; 4096];
            let received = conn.read(&mut buf).unwrap();
            assert!(received > 0, "request began");
            started_tx.send(()).unwrap();
            release_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("release response");
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            origin.set_nonblocking(true).unwrap();
            assert!(
                origin.accept().is_err(),
                "queued probe must not start after Stop"
            );
        });
        let text = format!("GET /?n=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let template = Template::parse(&text).unwrap();
        let specs = intruder::resolve_specs(
            &template,
            AttackType::Sniper,
            &[intruder::PayloadSource::SimpleList {
                items: (0..10).map(|i| i.to_string()).collect(),
            }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.pool.max_concurrent = 1;
        settings.retry = RetryConfig {
            retries: 0,
            pause_ms: 0,
        };
        let run = start(
            net::Shared::new(),
            &text,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("blocking request started");
        run.stop.store(true, Ordering::SeqCst);
        let dispatch_deadline = Instant::now() + Duration::from_secs(2);
        while run.running.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < dispatch_deadline,
                "Stop must end backpressure without waiting for the blocked response"
            );
            std::thread::yield_now();
        }
        assert!(
            run.is_running(),
            "in-flight blocking work still owns the run"
        );
        assert!(run.status_text().starts_with("Stopping:"));
        assert_eq!(run.progress().0, 0);
        drop(release);
        server.join().unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while run.is_running() {
            assert!(Instant::now() < until, "run drained");
            std::thread::yield_now();
        }
        assert_eq!(run.progress(), (1, Some(11)));
        assert_eq!(run.status_text(), "Stopped: 1 requests");
        let rows = run.snapshot_rows();
        assert_eq!(rows.len(), 1, "in-flight result retained");
        assert_eq!(rows[0].status, "200");
    }

    /// Second review, finding 4: payloads are URL-encoded with Burp's
    /// default set, and only those characters.
    #[test]
    fn hex_payloads_place_their_decoded_bytes_and_text_stays_text() {
        let enc = PayloadEncoding {
            hex: true,
            ..PayloadEncoding::default()
        };
        assert_eq!(enc.bytes("00ff41"), [0x00, 0xff, 0x41]);
        assert_eq!(enc.bytes("00 FF 41"), [0x00, 0xff, 0x41]);
        // Not hex: sent as text, URL-encoded as usual.
        assert_eq!(enc.bytes("x y"), b"x%20y");
        // An odd number of hex digits is not a byte string.
        assert_eq!(enc.bytes("abc"), b"abc");
        // Off by default: hex-looking text is text.
        assert_eq!(PayloadEncoding::default().bytes("00ff41"), b"00ff41");
        let template = Template::parse("POST / HTTP/1.1\r\nHost: h\r\n\r\nx=§v§&y=1").unwrap();
        let raw = template.render_bytes(&[Some(&enc.bytes("00ff")[..])]);
        assert!(raw.ends_with(&[b'x', b'=', 0x00, 0xff, b'&', b'y', b'=', b'1']));
        assert_eq!(
            template.render_bytes(&[None]),
            template.render(&[None]).into_bytes()
        );
    }

    #[test]
    fn payload_encoding_follows_burps_default_set() {
        let enc = PayloadEncoding::default();
        assert_eq!(enc.apply("a b&c=d/é"), "a%20b%26c%3dd%2fé");
        assert_eq!(enc.apply("ok-_~"), "ok-_~");
        assert_eq!(enc.apply("\"{}|^`#"), "%22%7b%7d%7c%5e%60%23");
        assert_eq!(
            PayloadEncoding {
                enabled: false,
                ..enc
            }
            .apply("a b"),
            "a b"
        );
    }

    #[test]
    fn throttle_follows_burps_fixed_random_and_increment_rules() {
        let mut pool = PoolConfig::default();
        assert_eq!((pool.max_concurrent, pool.delay_enabled), (10, false));
        assert_eq!(throttle_delay_ms(&pool, 5, 0.3), 0);
        pool.delay_enabled = true;
        pool.delay_ms = 1000;
        assert_eq!(throttle_delay_ms(&pool, 5, 0.3), 1000);
        pool.random = true;
        assert_eq!(throttle_delay_ms(&pool, 0, 0.0), 500);
        assert_eq!(throttle_delay_ms(&pool, 0, 0.25), 750);
        pool.random = false;
        pool.increment_enabled = true;
        pool.increment_ms = 100;
        assert_eq!(throttle_delay_ms(&pool, 3, 0.0), 1300);
        pool.delay_enabled = false;
        assert_eq!(
            throttle_delay_ms(&pool, 0, 0.0),
            1,
            "increments never wait 0"
        );
    }

    #[test]
    fn missing_response_never_retries_even_with_legacy_retry_settings() {
        assert_eq!(RetryConfig::default().retries, 0);
        let retry = RetryConfig {
            retries: 20,
            pause_ms: 0,
        };
        let mut calls = 0;
        let (resp, attempts) = send_with_retry(
            &retry,
            || {
                calls += 1;
                None
            },
            |_| panic!("unknown outcomes must not schedule another send"),
            || false,
        );
        assert_eq!((resp, attempts, calls), (None, 1, 1));
        let (resp, attempts) = send_with_retry(&retry, || Some(b"ok".to_vec()), |_| {}, || false);
        assert_eq!((resp.as_deref(), attempts), (Some(&b"ok"[..]), 1));
    }

    const RESP: &[u8] = b"HTTP/1.1 500 Internal Server Error\r\nX-Error: header-only\r\nSet-Cookie: s=1\r\n\r\n<p>SQL syntax Error near 'x'</p><input name=\"csrf\" value=\"tok123\">";

    #[test]
    fn compiled_grep_matches_the_free_helpers_and_freezes() {
        let mut cfg = GrepMatch {
            enabled: true,
            regex: true,
            case_sensitive: false,
            items: vec![r"tok\d+".into(), "(".into(), "ERROR".into()],
            ..Default::default()
        };
        let extract = GrepExtract {
            enabled: true,
            items: vec![ExtractItem {
                regex: Some(r#"VALUE="([^"]+)""#.into()),
                ..Default::default()
            }],
            max_len: 100,
        };
        let compiled = CompiledGrep::new(&cfg, &extract);
        assert_eq!(
            compiled.grep_match_counts(&cfg, RESP),
            grep_match_counts(&cfg, RESP)
        );
        assert_eq!(
            compiled.extract_all(&extract, RESP),
            extract_all(&extract, RESP)
        );
        assert_eq!(compiled.grep_match_counts(&cfg, RESP), [1, 0, 1]);

        // The compiled set is a snapshot: editing the config needs a rebuild.
        cfg.items[2] = "absent".into();
        assert_eq!(compiled.grep_match_counts(&cfg, RESP)[2], 1);
        let rebuilt = CompiledGrep::new(&cfg, &extract);
        assert_eq!(rebuilt.grep_match_counts(&cfg, RESP)[2], 0);
    }

    #[test]
    fn grep_match_counts_each_default_expression() {
        let mut cfg = GrepMatch {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(cfg.items.len(), 20);
        assert_eq!(cfg.items[12], "c:\\");
        let flags = grep_match_counts(&cfg, RESP);
        let hit: Vec<&str> = cfg
            .items
            .iter()
            .zip(&flags)
            .filter(|(_, times)| **times > 0)
            .map(|(i, _)| i.as_str())
            .collect();
        assert_eq!(hit, ["error", "SQL", "syntax"]);
        cfg.case_sensitive = true;
        let hit: Vec<u32> = grep_match_counts(&cfg, RESP);
        assert_eq!(hit[0], 0, "\"error\" is \"Error\" in the body");
        cfg.case_sensitive = false;
        cfg.exclude_headers = false;
        cfg.items = vec!["header-only".into()];
        assert_eq!(grep_match_counts(&cfg, RESP), [1]);
        cfg.exclude_headers = true;
        assert_eq!(grep_match_counts(&cfg, RESP), [0]);
        cfg.regex = true;
        cfg.items = vec![r"tok\d+".into(), "(".into()];
        assert_eq!(grep_match_counts(&cfg, RESP), [1, 0]);
    }

    #[test]
    fn grep_extract_follows_burps_delimiter_and_regex_rules() {
        let item = ExtractItem {
            start: ExtractStart::After("value=\"".into()),
            end: ExtractEnd::Delimiter("\"".into()),
            ..Default::default()
        };
        assert_eq!(extract_value(&item, RESP, 100).as_deref(), Some("tok123"));
        assert_eq!(
            extract_value(&item, RESP, 3).as_deref(),
            Some("tok"),
            "max capture length"
        );
        let missing_end = ExtractItem {
            end: ExtractEnd::Delimiter("@@".into()),
            ..item.clone()
        };
        assert_eq!(
            extract_value(&missing_end, RESP, 100).as_deref(),
            Some("tok123\">"),
            "no delimiter: to the end"
        );
        let fixed = ExtractItem {
            end: ExtractEnd::Length(3),
            ..item.clone()
        };
        assert_eq!(extract_value(&fixed, RESP, 100).as_deref(), Some("tok"));
        let absent = ExtractItem {
            start: ExtractStart::After("nope=".into()),
            ..item.clone()
        };
        assert_eq!(extract_value(&absent, RESP, 100), None);
        let caseless = ExtractItem {
            start: ExtractStart::After("VALUE=\"".into()),
            ..item.clone()
        };
        assert_eq!(
            extract_value(&caseless, RESP, 100).as_deref(),
            Some("tok123")
        );
        let cased = ExtractItem {
            case_sensitive: true,
            ..caseless
        };
        assert_eq!(extract_value(&cased, RESP, 100), None);
        let crlf = ExtractItem {
            start: ExtractStart::After("X-Error: ".into()),
            end: ExtractEnd::Delimiter("\\r\\n".into()),
            ..Default::default()
        };
        assert_eq!(
            extract_value(&crlf, RESP, 100).as_deref(),
            Some("header-only")
        );
        let body_only = ExtractItem {
            exclude_headers: true,
            ..crlf
        };
        assert_eq!(extract_value(&body_only, RESP, 100), None);
        let offset = ExtractItem {
            start: ExtractStart::Offset(9),
            end: ExtractEnd::Length(3),
            ..Default::default()
        };
        assert_eq!(extract_value(&offset, RESP, 100).as_deref(), Some("500"));
        let whole = ExtractItem::default();
        assert_eq!(
            extract_value(&whole, RESP, 100),
            None,
            "the whole response is not an extract"
        );
        let re = ExtractItem {
            regex: Some(r#"VALUE="([^"]+)""#.into()),
            ..Default::default()
        };
        assert_eq!(extract_value(&re, RESP, 100).as_deref(), Some("tok123"));
        let no_group = ExtractItem {
            regex: Some("value".into()),
            ..Default::default()
        };
        assert_eq!(extract_value(&no_group, RESP, 100), None);
        let cfg = GrepExtract {
            enabled: true,
            items: vec![item, absent],
            max_len: 100,
        };
        assert_eq!(extract_all(&cfg, RESP), [Some("tok123".to_string()), None]);
        assert_eq!(unescape_expression(r"a\r\nb\\c\t"), "a\r\nb\\c\\t");
    }

    /// A response that is not UTF-8, or has characters of several bytes: a
    /// place is that many bytes in, and the value the bytes that are there.
    #[test]
    fn grep_extract_counts_and_keeps_the_bytes_of_the_response() {
        let head = b"HTTP/1.1 200 OK\r\n\r\n";
        let at = |body: &[u8], item: &ExtractItem| {
            extract_value(item, &[&head[..], body].concat(), 100)
                .map(|value| byte_text::to_bytes(&value).into_owned())
        };
        let fixed = |offset, length| ExtractItem {
            start: ExtractStart::Offset(head.len() + offset),
            end: ExtractEnd::Length(length),
            ..Default::default()
        };
        // Two bytes that are no text stand before the value.
        assert_eq!(
            at(b"\xff\xfeid=42;", &fixed(5, 2)).as_deref(),
            Some(&b"42"[..])
        );
        // In the middle of a character.
        assert_eq!(
            at("\u{e9}t".as_bytes(), &fixed(1, 2)).as_deref(),
            Some(&b"\xa9t"[..])
        );
        assert_eq!(at(b"ab", &fixed(1, usize::MAX)).as_deref(), Some(&b"b"[..]));
        // The value itself, by its delimiters and by a regex.
        let between = ExtractItem {
            start: ExtractStart::After("KEY=".into()),
            end: ExtractEnd::Delimiter(";".into()),
            exclude_headers: true,
            ..Default::default()
        };
        let group = ExtractItem {
            regex: Some("key=([^;]+);".into()),
            exclude_headers: true,
            ..Default::default()
        };
        for item in [between, group] {
            assert_eq!(
                at(b"\xe9 key=a\xe9b;", &item).as_deref(),
                Some(&b"a\xe9b"[..])
            );
        }
    }

    #[test]
    fn grep_payloads_flags_reflections() {
        let mut cfg = GrepPayloads {
            enabled: true,
            ..Default::default()
        };
        assert!(!cfg.exclude_headers && !cfg.case_sensitive && cfg.match_pre_encoded);
        let p = vec![
            Some("TOK123".to_string()),
            None,
            Some("zzz".to_string()),
            Some(String::new()),
        ];
        assert_eq!(payloads_echoed(&cfg, &p, RESP), [1, 0, 0, 0]);
        cfg.case_sensitive = true;
        assert_eq!(payloads_echoed(&cfg, &p, RESP), [0, 0, 0, 0]);
        cfg.case_sensitive = false;
        cfg.exclude_headers = true;
        let h = vec![Some("header-only".to_string())];
        assert_eq!(payloads_echoed(&cfg, &h, RESP), [0]);
    }

    fn row(n: usize, payload: &str, status: &str, len: usize) -> Arc<ResultRow> {
        Arc::new(ResultRow {
            number: n,
            payloads: vec![Some(payload.into())],
            status: status.into(),
            length: len,
            ms: 7,
            ..Default::default()
        })
    }

    #[test]
    fn csv_quotes_and_lists_grep_columns() {
        let mut cfg = AttackSettings::default();
        cfg.grep_match.enabled = true;
        cfg.grep_match.items = vec!["error".into()];
        let mut r = (*row(1, "a,\"b\"\n", "200", 12)).clone();
        r.matches = vec![3];
        let csv = results_csv(&[Arc::new(r), row(2, "x", "404", 3)], 1, &cfg);
        assert_eq!(
            csv,
            "Request,Payload,Status code,Response received,Response completed,Error,Length,error,Comment\r\n1,\"a,\"\"b\"\"\n\",200,7,7,,12,3,\r\n2,x,404,7,7,,3,,\r\n"
        );
        assert_eq!(
            result_columns(2, &AttackSettings::default())[1..3],
            ["Payload 1".to_string(), "Payload 2".to_string()]
        );
    }

    #[test]
    fn xml_export_escapes_and_carries_messages() {
        let mut r = (*row(1, "<a&b>", "200", 12)).clone();
        r.request = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        r.response = Some(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec());
        let xml = results_xml(&[Arc::new(r)], 1, &AttackSettings::default());
        assert!(
            xml.contains("<column name=\"Payload\">&lt;a&amp;b&gt;</column>"),
            "{xml}"
        );
        assert!(
            xml.contains("<column name=\"Status code\">200</column>"),
            "{xml}"
        );
        assert_eq!(
            xml.matches("<request").count(),
            1,
            "only the message is a <request>"
        );
        assert!(
            xml.contains("<request base64=\"true\">R0VUIC8gSFRUUC8xLjENCg0K</request>"),
            "{xml}"
        );
        assert!(xml.contains("<response base64=\"true\">"));
    }

    #[test]
    fn sort_is_numeric_where_possible() {
        let rows = vec![
            row(1, "b", "200", 100),
            row(2, "a", "404", 9),
            row(3, "c", "200", 20),
        ];
        let cfg = AttackSettings::default();
        assert_eq!(
            sort_order(&rows, 1, &cfg, 6, true),
            [1, 2, 0],
            "length 9 < 20 < 100"
        );
        assert_eq!(
            sort_order(&rows, 1, &cfg, 1, false),
            [2, 0, 1],
            "payload descending"
        );
    }

    #[test]
    fn curl_reproduces_the_request() {
        let req = b"POST /login?x=1 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 9\r\nX-Q: it's\r\n\r\nuser=a&b";
        assert_eq!(
            curl_command(req, true, "example.test", 443),
            "curl -i -s -k -X 'POST' -H 'Host: example.test' -H 'X-Q: it'\\''s' --data-binary 'user=a&b' 'https://example.test/login?x=1'"
        );
        let get = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(
            curl_command(get, false, "127.0.0.1", 8000),
            "curl -i -s -k -X 'GET' -H 'Host: h' 'http://127.0.0.1:8000/'"
        );
        assert_eq!(
            parse_target("https://example.test"),
            Some(("example.test".into(), 443, true))
        );
        assert_eq!(
            parse_target("http://127.0.0.1:9000/"),
            Some(("127.0.0.1".into(), 9000, false))
        );
        assert_eq!(parse_target(""), None);
    }

    /// The runner end to end against a 127.0.0.1 origin: concurrency,
    /// Grep - Extract feeding a recursive grep walk, and Stop.
    /// Pause holds the attack (no requests while paused), Resume continues
    /// it, and Stop ends it early with the requests so far.
    #[test]
    fn attack_pauses_resumes_and_stops() {
        use std::io::{Read, Write};
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h2 = hits.clone();
        std::thread::spawn(move || {
            for conn in origin.incoming() {
                let Ok(mut s) = conn else { break };
                h2.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                std::thread::sleep(Duration::from_millis(30));
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let template = format!("GET /?n=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(&template).unwrap();
        let items: Vec<String> = (0..200).map(|i| i.to_string()).collect();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::SimpleList { items }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.pool.max_concurrent = 2;
        settings.retry = RetryConfig {
            retries: 0,
            pause_ms: 0,
        };
        let run = start(
            net::Shared::new(),
            &template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        while run.progress().0 < 5 {
            std::thread::sleep(Duration::from_millis(10));
        }
        run.paused.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(300)); // in-flight requests finish
        let held = hits.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            held,
            "no requests while paused"
        );
        assert!(run.is_running());
        run.paused.store(false, Ordering::SeqCst);
        let t0 = std::time::Instant::now();
        while hits.load(Ordering::SeqCst) < held + 5 {
            assert!(t0.elapsed() < Duration::from_secs(10), "resumed");
            std::thread::sleep(Duration::from_millis(10));
        }
        run.stop.store(true, Ordering::SeqCst);
        for _ in 0..500 {
            if !run.is_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!run.is_running(), "stopped");
        let (done, total) = run.progress();
        assert_eq!(total, Some(201));
        assert!(done < 201, "stopped early at {done}");
    }

    /// Three slots held by slow answers that all end at once: the requests
    /// behind them still go out one delay apart, not together.
    #[test]
    fn requests_behind_slow_answers_keep_the_delay_between_them() {
        use std::io::{Read, Write};
        const DELAY: Duration = Duration::from_millis(300);
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let arrived = Arc::new(Mutex::new(Vec::new()));
        let seen = arrived.clone();
        let slow = Arc::new(std::sync::Barrier::new(3));
        std::thread::spawn(move || {
            for (i, conn) in origin.incoming().enumerate() {
                let Ok(mut s) = conn else { break };
                seen.lock().push(Instant::now());
                let slow = slow.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf);
                    // The first is the baseline.
                    if (1..=3).contains(&i) {
                        slow.wait();
                        std::thread::sleep(DELAY * 4);
                    }
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        let template = format!("GET /?n=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(&template).unwrap();
        let items: Vec<String> = (0..6).map(|i| i.to_string()).collect();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::SimpleList { items }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.pool.max_concurrent = 3;
        settings.pool.delay_enabled = true;
        settings.pool.delay_ms = DELAY.as_millis() as u64;
        let run = start(
            net::Shared::in_memory(),
            &template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while run.is_running() {
            assert!(Instant::now() < until, "the attack ends");
            std::thread::sleep(Duration::from_millis(20));
        }
        let arrived = arrived.lock();
        assert_eq!(arrived.len(), 7, "the baseline and six payloads");
        let gaps: Vec<Duration> = arrived.windows(2).map(|w| w[1] - w[0]).collect();
        // Half the delay leaves room for a busy machine.
        assert!(gaps.iter().all(|g| *g >= DELAY / 2), "{gaps:?}");
    }

    /// Two attacks in one pool of the project send one request at a time
    /// between them, and pausing one leaves the place to the other.
    #[test]
    fn attacks_in_a_named_pool_share_its_limit() {
        use std::io::{Read, Write};
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (n, m) = (now.clone(), most.clone());
        std::thread::spawn(move || {
            for conn in origin.incoming() {
                let Ok(mut s) = conn else { break };
                let (n, m) = (n.clone(), m.clone());
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let got = s.read(&mut [0u8; 2048]).unwrap_or(0);
                    if got == 0 {
                        return;
                    }
                    m.fetch_max(n.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(15));
                    n.fetch_sub(1, Ordering::SeqCst);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        let shared = net::Shared::in_memory();
        crate::resource_pool::create_pool(
            &shared,
            crate::resource_pool::NewPool {
                name: "One".into(),
                limit: 1,
                options: Default::default(),
            },
        );
        let attack = || {
            let template = format!("GET /?n=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            let parsed = Template::parse(&template).unwrap();
            let items: Vec<String> = (0..12).map(|i| i.to_string()).collect();
            let list = [intruder::PayloadSource::SimpleList { items }];
            let specs = intruder::resolve_specs(&parsed, AttackType::Sniper, &list).unwrap();
            let mut settings = AttackSettings::default();
            settings.pool.name = Some("One".into());
            let target = ("127.0.0.1".into(), port, false);
            start(
                shared.clone(),
                &template,
                AttackType::Sniper,
                specs,
                target,
                settings,
            )
            .unwrap()
        };
        let (paused, other) = (attack(), attack());
        paused.paused.store(true, Ordering::SeqCst);
        let ends = |run: &RunState| {
            let until = Instant::now() + Duration::from_secs(30);
            while run.is_running() {
                assert!(Instant::now() < until, "the attack ends");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        ends(&other);
        assert!(paused.is_running() && other.progress() == (13, Some(13)));
        paused.paused.store(false, Ordering::SeqCst);
        ends(&paused);
        assert_eq!(paused.progress(), (13, Some(13)));
        assert_eq!(most.load(Ordering::SeqCst), 1, "one request at a time");
    }

    #[test]
    fn runner_walks_recursive_grep_against_a_local_origin() {
        use std::io::{Read, Write};
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for (i, conn) in origin.incoming().enumerate() {
                let Ok(mut s) = conn else { break };
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                seen2.lock().push(head);
                let next = if i == 0 {
                    "baseline-only".into()
                } else if i < 3 {
                    format!("tok{i}")
                } else {
                    "tok2".into()
                };
                let body = format!("<i value=\"{next}\">");
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let shared = net::Shared::new();
        let template = format!("GET /?t=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(&template).unwrap();
        let sources = [intruder::PayloadSource::RecursiveGrep {
            initial: "start".into(),
            extract_index: 0,
            stop_on_duplicate: true,
        }];
        let specs = intruder::resolve_specs(&parsed, AttackType::Sniper, &sources).unwrap();
        // No 3 x 2 s retries: a transient failure should fail fast, not time out.
        let mut settings = AttackSettings {
            retry: RetryConfig {
                retries: 0,
                pause_ms: 0,
            },
            ..Default::default()
        };
        assert!(
            start(
                shared.clone(),
                &template,
                AttackType::Sniper,
                specs.clone(),
                ("127.0.0.1".into(), port, false),
                settings.clone()
            )
            .is_err(),
            "needs an extract item"
        );
        settings.grep_extract.enabled = true;
        settings.grep_extract.items = vec![ExtractItem {
            start: ExtractStart::After("value=\"".into()),
            end: ExtractEnd::Delimiter("\"".into()),
            ..Default::default()
        }];
        let run = start(
            shared,
            &template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        for _ in 0..1500 {
            if !run.is_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!run.is_running());
        let rows = run.snapshot_rows();
        let payloads: Vec<String> = rows.iter().map(|r| r.payload_text()).collect();
        assert_eq!(
            payloads,
            ["", "start", "tok1", "tok2"],
            "tok2 repeats, so the walk stops"
        );
        assert_eq!(rows[0].extracts, [Some("baseline-only".to_string())]);
        assert_eq!(rows[2].extracts, [Some("tok2".to_string())]);
        assert_eq!(seen.lock()[0], "GET /?t=x HTTP/1.1");
        assert_eq!(seen.lock()[1], "GET /?t=start HTTP/1.1");
        assert_eq!(seen.lock()[2], "GET /?t=tok1 HTTP/1.1");
        assert_eq!(run.progress(), (4, None));
    }

    /// #891: rules are saved as data; an entry without `enabled` is on.
    #[test]
    fn processing_rules_round_trip_and_read_as_burp_labels() {
        let rules = vec![
            intruder::ProcessingRule::new(intruder::Processor::MatchReplace {
                regex: "(l+)".into(),
                replacement: "$1x".into(),
            }),
            intruder::ProcessingRule {
                enabled: false,
                rule: intruder::Processor::Substring { start: 1, end: -1 },
            },
        ];
        let text = serde_json::to_string(&rules).unwrap();
        let back: Vec<intruder::ProcessingRule> = serde_json::from_str(&text).unwrap();
        assert_eq!(back, rules);
        let bare: intruder::ProcessingRule = serde_json::from_str(r#"{"rule":"Md5"}"#).unwrap();
        assert!(bare.enabled);
        assert_eq!(rules[0].rule.label(), "Match/replace: (l+) -> $1x");
        assert_eq!(intruder::Processor::Sha256.label(), "Hash: SHA-256");
        assert_eq!(
            intruder::one_for_one(
                "x1",
                &[
                    intruder::Processor::SkipIfMatches { regex: "x".into() },
                    intruder::Processor::Uppercase
                ]
            ),
            "X1",
            "one for one: a skip rule does not apply"
        );
    }

    /// #891: a set's processing rules decide what goes on the wire.
    #[test]
    fn processing_rules_change_the_payloads_sent() {
        use std::io::{Read, Write};
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for conn in origin.incoming() {
                let Ok(mut s) = conn else { break };
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                seen2.lock().push(head);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let template = format!("GET /?t=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(&template).unwrap();
        let sources = [intruder::PayloadSource::SimpleList {
            items: vec!["7".into(), "skip-me".into(), "8".into()],
        }];
        let mut specs = intruder::resolve_specs(&parsed, AttackType::Sniper, &sources).unwrap();
        intruder::apply_processing_rules(
            &mut specs,
            &[vec![
                intruder::ProcessingRule::new(intruder::Processor::SkipIfMatches {
                    regex: "^skip".into(),
                }),
                intruder::ProcessingRule::new(intruder::Processor::AddPrefix("PRE-".into())),
                intruder::ProcessingRule::new(intruder::Processor::AddSuffix("-SUF".into())),
            ]],
        )
        .unwrap();
        let settings = AttackSettings {
            retry: RetryConfig {
                retries: 0,
                pause_ms: 0,
            },
            ..Default::default()
        };
        let run = start(
            net::Shared::new(),
            &template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        for _ in 0..1500 {
            if !run.is_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut sent = seen.lock().clone();
        sent.sort();
        assert_eq!(
            sent,
            [
                "GET /?t=PRE-7-SUF HTTP/1.1",
                "GET /?t=PRE-8-SUF HTTP/1.1",
                "GET /?t=x HTTP/1.1",
            ]
        );
    }

    /// #891: a recursive-grep set's rules run on each probe, before its
    /// extension processor; no rules leave the processor as it was.
    #[test]
    fn recursive_probes_run_their_rules_before_the_extension_processor() {
        let specs = vec![SetSpec::Recursive {
            initial: "start".into(),
            extract_index: 0,
            stop_on_duplicate: true,
        }];
        let rules = vec![vec![
            intruder::ProcessingRule::new(intruder::Processor::Uppercase),
            intruder::ProcessingRule::new(intruder::Processor::SkipIfMatches {
                regex: "TOK".into(),
            }),
        ]];
        // The extension adds lowercase text: had the rules run after it,
        // Uppercase would have changed it.
        let ext: RecursiveProcessor = Arc::new(|p, at| Ok(format!("{p}@x{at}")));
        let both = with_processing_rules(Some(ext.clone()), &specs, &rules, &[]).unwrap();
        assert_eq!(both("tok1", 0).unwrap(), "TOK1@x0");
        let own = with_processing_rules(None, &specs, &rules, &[]).unwrap();
        assert_eq!(own("tok1", 0).unwrap(), "TOK1");
        assert!(with_processing_rules(None, &specs, &[vec![]], &[]).is_none());
        let kept = with_processing_rules(Some(ext), &specs, &[], &[]).unwrap();
        assert_eq!(kept("a", 1).unwrap(), "a@x1");
    }

    /// #1118: a recursive probe's "Replace placeholder with base value"
    /// rule resolves `{base}` to the probe's position's base value.
    #[test]
    fn recursive_probes_base_value_rule_uses_the_probes_position() {
        let specs = vec![SetSpec::Recursive {
            initial: "start".into(),
            extract_index: 0,
            stop_on_duplicate: true,
        }];
        let rules = vec![vec![intruder::ProcessingRule::new(
            intruder::Processor::ReplaceBase,
        )]];
        let bases = ["first".to_string(), "second".to_string()];
        let probe = with_processing_rules(None, &specs, &rules, &bases).unwrap();
        assert_eq!(probe("{base}-x", 1).unwrap(), "second-x");
        assert_eq!(probe("{base}", 0).unwrap(), "first");
    }

    /// Issue #42: the probe pool bounds in-flight requests at
    /// `max_concurrent`, every delivered row drains through the channel,
    /// and Stop ends the attack early with the requests so far.
    #[test]
    fn probe_pool_bounds_concurrency_and_rows_drain() {
        use std::io::{Read, Write};
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        // Issue #173: the bound is measured on this attack's own probes
        // only. In the full suite another test can still be dialling a port
        // number it used to own after the kernel hands that number to this
        // listener; such a connection is not pool work. Strays are recorded
        // and reported, never counted.
        let marker = format!("wp-probe-{:016x}", rand_seed());
        let strays = Arc::new(Mutex::new(Vec::<String>::new()));
        let (i2, m2, marker2, strays2) = (
            in_flight.clone(),
            max_seen.clone(),
            marker.clone(),
            strays.clone(),
        );
        std::thread::spawn(move || {
            for conn in origin.incoming() {
                let Ok(mut s) = conn else { break };
                let (i3, m3, marker3, strays3) =
                    (i2.clone(), m2.clone(), marker2.clone(), strays2.clone());
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut seen = Vec::new();
                    let mut buf = [0u8; 2048];
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf) {
                            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                            _ => break,
                        }
                    }
                    let head = String::from_utf8_lossy(&seen);
                    if !head.contains(marker3.as_str()) {
                        strays3
                            .lock()
                            .push(head.lines().next().unwrap_or("<no bytes>").to_string());
                        return;
                    }
                    let n = i3.fetch_add(1, Ordering::SeqCst) + 1;
                    m3.fetch_max(n, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                    // Stop counting server work before making the complete response
                    // visible to the client. Once write_all succeeds, the client can
                    // release its probe permit and start another request before this
                    // server thread is scheduled again. Teardown is not in-flight work.
                    i3.fetch_sub(1, Ordering::SeqCst);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        let template =
            format!("GET /?n=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Probe: {marker}\r\n\r\n");
        let parsed = Template::parse(&template).unwrap();
        let items: Vec<String> = (0..60).map(|i| i.to_string()).collect();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::SimpleList { items }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.pool.max_concurrent = 3;
        settings.retry = RetryConfig {
            retries: 0,
            pause_ms: 0,
        };
        let run = start(
            net::Shared::new(),
            &template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        for _ in 0..1500 {
            if !run.is_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!run.is_running(), "attack finished");
        let (done, total) = run.progress();
        assert_eq!((done, total), (61, Some(61)));
        let strays = strays.lock().clone();
        if !strays.is_empty() {
            eprintln!("issue #173: foreign connections reached the lab: {strays:?}");
        }
        assert!(
            max_seen.load(Ordering::SeqCst) <= 3,
            "probe pool bound held: max in-flight {} (foreign connections: {strays:?})",
            max_seen.load(Ordering::SeqCst)
        );
        let rows = run.snapshot_rows();
        assert!(
            rows.iter().all(|r| !r.error),
            "every probe got its response (foreign connections: {strays:?})"
        );
        assert_eq!(rows.len(), 61, "every row drained through the channel");
        let mut numbers: Vec<usize> = rows.iter().map(|r| r.number).collect();
        numbers.sort_unstable();
        assert_eq!(numbers, (0..=60).collect::<Vec<_>>(), "no row lost");
    }

    /// An attack with a recursive-grep processor that blocks inside its call
    /// until the test releases it, against a closed port (a request that is
    /// sent still counts as a row). Returns the run, the flag set once the
    /// processor is in its call, the release gate, and a flag set when the
    /// processor has returned. No sleep decides the order: the test pauses or
    /// stops while the call is provably open.
    fn run_with_gated_processor() -> (
        Arc<RunState>,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
    ) {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let template = &format!("GET /?t=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(template).unwrap();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::RecursiveGrep {
                initial: "i0".into(),
                extract_index: 0,
                stop_on_duplicate: true,
            }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.grep_extract.enabled = true;
        settings.grep_extract.items = vec![Default::default()];
        let in_call = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let returned = Arc::new(AtomicBool::new(false));
        let (seen, gate, done) = (in_call.clone(), release.clone(), returned.clone());
        let processor: RecursiveProcessor = Arc::new(move |p, _| {
            seen.store(true, Ordering::SeqCst);
            let until = Instant::now() + Duration::from_secs(10);
            while !gate.load(Ordering::SeqCst) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(2));
            }
            done.store(true, Ordering::SeqCst);
            Ok(p.to_string())
        });
        let run = start_with_processor(
            net::Shared::in_memory(),
            template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
            Some(processor),
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while !in_call.load(Ordering::SeqCst) {
            assert!(Instant::now() < until, "the processor was called");
            std::thread::sleep(Duration::from_millis(2));
        }
        (run, in_call, release, returned)
    }

    /// Pause pressed while the processor call is open holds that request,
    /// and Resume sends it.
    /// burp.Zru1: the expression that pauses, when it appears or when it
    /// is missing, as a simple string or a regex.
    #[test]
    fn auto_pause_names_the_expression_that_triggers() {
        let resp = b"HTTP/1.1 200 OK\r\nX-Rate: Limited\r\n\r\nWelcome back, admin";
        let cfg = |when_missing, regex, case_sensitive, items: &[&str]| {
            CompiledAutoPause::new(&AutoPause {
                enabled: true,
                when_missing,
                items: items.iter().map(|s| s.to_string()).collect(),
                regex,
                case_sensitive,
            })
        };
        // Appears: the first expression found; headers count too.
        assert_eq!(
            cfg(false, false, false, &["nope", "welcome"]).trigger(resp),
            Some("welcome")
        );
        assert_eq!(
            cfg(false, false, true, &["welcome"]).trigger(resp),
            None,
            "case"
        );
        assert_eq!(
            cfg(false, false, false, &["x-rate: limited"]).trigger(resp),
            Some("x-rate: limited")
        );
        assert_eq!(
            cfg(false, true, true, &["adm[a-z]n$"]).trigger(resp),
            Some("adm[a-z]n$")
        );
        // Missing: the first expression that is not there.
        assert_eq!(
            cfg(true, false, false, &["welcome", "logout"]).trigger(resp),
            Some("logout")
        );
        assert_eq!(cfg(true, false, false, &["welcome"]).trigger(resp), None);
        // Off, an empty list, and empty items never pause.
        assert_eq!(cfg(false, false, false, &[]).trigger(resp), None);
        assert_eq!(cfg(true, false, false, &["", ""]).trigger(resp), None);
        let off = CompiledAutoPause::new(&AutoPause {
            items: vec!["welcome".into()],
            ..Default::default()
        });
        assert_eq!(off.trigger(resp), None);
    }

    /// The capture filter keeps the results that match: status classes, a
    /// search term over request and response (negative too), and results
    /// without a response.
    #[test]
    fn capture_filter_keeps_only_matching_results() {
        let with = |status: &str, resp: Option<&[u8]>| ResultRow {
            status: status.into(),
            request: b"GET /?q=needle HTTP/1.1\r\n\r\n".to_vec(),
            response: resp.map(<[u8]>::to_vec),
            ..Default::default()
        };
        let ok = with("200", Some(b"HTTP/1.1 200 OK\r\n\r\nWelcome"));
        let missing = with("404", Some(b"HTTP/1.1 404 Not Found\r\n\r\nnope"));
        let none = with("", None);
        let filter = |f: CaptureFilter| CompiledCapture::new(&CaptureFilter { enabled: true, ..f });
        // Off: everything is kept.
        let off = CompiledCapture::new(&CaptureFilter {
            status_4xx: false,
            ..Default::default()
        });
        assert!(off.keeps(&missing));
        // Status classes.
        let no4 = filter(CaptureFilter {
            status_4xx: false,
            ..Default::default()
        });
        assert!(no4.keeps(&ok) && !no4.keeps(&missing) && no4.keeps(&none));
        // Search term: the response, then the request; case-insensitive by default.
        let term = filter(CaptureFilter {
            search: "WELCOME".into(),
            ..Default::default()
        });
        assert!(term.keeps(&ok) && !term.keeps(&missing));
        let req_term = filter(CaptureFilter {
            search: "needle".into(),
            ..Default::default()
        });
        assert!(req_term.keeps(&missing), "the request is searched too");
        let cased = filter(CaptureFilter {
            search: "WELCOME".into(),
            case_sensitive: true,
            ..Default::default()
        });
        assert!(!cased.keeps(&ok));
        let neg = filter(CaptureFilter {
            search: "welcome".into(),
            negative: true,
            ..Default::default()
        });
        assert!(!neg.keeps(&ok) && neg.keeps(&missing));
        let re = filter(CaptureFilter {
            search: "Wel.ome$".into(),
            regex: true,
            ..Default::default()
        });
        assert!(re.keeps(&ok) && !re.keeps(&missing));
        // A regex that does not compile filters nothing.
        let bad = CaptureFilter {
            enabled: true,
            search: "(".into(),
            regex: true,
            ..Default::default()
        };
        assert!(bad.pattern().is_err() && CompiledCapture::new(&bad).keeps(&missing));
        // Response type: Burp's MIME groups.
        let html = with(
            "200",
            Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>"),
        );
        let json = with(
            "200",
            Some(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"),
        );
        let no_html = filter(CaptureFilter {
            mime_html: false,
            ..Default::default()
        });
        assert!(!no_html.keeps(&html) && no_html.keeps(&json));
        // Burp files JSON under script, not other text.
        let no_script = filter(CaptureFilter {
            mime_script: false,
            ..Default::default()
        });
        assert!(no_script.keeps(&html) && !no_script.keeps(&json));
        let no_text = filter(CaptureFilter {
            mime_other_text: false,
            ..Default::default()
        });
        assert!(no_text.keeps(&json));
        // Items without responses.
        let discard = filter(CaptureFilter {
            discard_without_response: true,
            ..Default::default()
        });
        assert!(!discard.keeps(&none) && discard.keeps(&ok));
    }

    /// An attack with the capture filter sends every request but keeps only
    /// the results that match.
    #[test]
    fn an_attack_stores_only_captured_results() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { return };
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut req = Vec::new();
                    let mut b = [0u8; 1];
                    while !req.ends_with(b"\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(1) => req.push(b[0]),
                            _ => return,
                        }
                    }
                    // Odd payloads are found, even ones are not.
                    let found = String::from_utf8_lossy(&req).contains("t=p1")
                        || String::from_utf8_lossy(&req).contains("t=p3");
                    let resp: &[u8] = if found {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    } else {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno"
                    };
                    let _ = s.write_all(resp);
                });
            }
        });
        let template = &format!("GET /x?t=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(template).unwrap();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::SimpleList {
                items: (0..4).map(|i| format!("p{i}")).collect(),
            }],
        )
        .unwrap();
        let settings = AttackSettings {
            capture_filter: CaptureFilter {
                enabled: true,
                status_4xx: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let shared = net::Shared::in_memory();
        let run = start(
            shared.clone(),
            template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while run.is_running() {
            assert!(Instant::now() < until, "the attack finished");
            std::thread::sleep(Duration::from_millis(5));
        }
        let rows = run.snapshot_rows();
        let mut kept: Vec<String> = rows.iter().map(|r| r.payload_text()).collect();
        kept.sort();
        assert_eq!(kept, ["p1", "p3"], "only the 200 results are stored");
        assert_eq!(
            run.progress().0,
            5,
            "the baseline and all four payloads were sent"
        );
    }

    /// The attack pauses itself on the first response that meets the
    /// condition, and again after Resume.
    #[test]
    fn an_attack_pauses_itself_when_the_expression_appears() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { return };
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut req = Vec::new();
                    let mut b = [0u8; 1];
                    while !req.ends_with(b"\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(1) => req.push(b[0]),
                            _ => return,
                        }
                    }
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nlocked",
                    );
                });
            }
        });
        let template = &format!("GET /?t=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(template).unwrap();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::SimpleList {
                items: (0..8).map(|i| format!("p{i}")).collect(),
            }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.pool.max_concurrent = 1;
        settings.auto_pause = AutoPause {
            enabled: true,
            items: vec!["locked".into()],
            ..Default::default()
        };
        let shared = net::Shared::in_memory();
        let run = start(
            shared.clone(),
            template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while !run.paused.load(Ordering::SeqCst) {
            assert!(Instant::now() < until, "the attack paused itself");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(400));
        let held = run.progress().0;
        // One slot: the first response (the baseline row) pauses the attack
        // and the probe queued behind it is held, not sent.
        assert_eq!(held, 1, "nothing went out after the pause");
        assert!(run.is_running(), "paused, not finished");
        assert!(
            shared
                .events
                .lock()
                .iter()
                .any(|l| l.contains("paused automatically") && l.contains("\"locked\"")),
            "the event log says why"
        );
        // Resume: the next response pauses it again, after exactly one
        // more request. The count is polled: it rises just after the flag.
        run.paused.store(false, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(10);
        while !(run.paused.load(Ordering::SeqCst) && run.progress().0 > held) {
            assert!(
                Instant::now() < until,
                "paused again after one more request"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(run.progress().0, held + 1, "one request per Resume");
        run.stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn a_pause_during_the_processor_call_holds_that_request() {
        let (run, _in_call, release, returned) = run_with_gated_processor();
        run.paused.store(true, Ordering::SeqCst);
        release.store(true, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(5);
        while !returned.load(Ordering::SeqCst) {
            assert!(Instant::now() < until, "the processor returned");
            std::thread::sleep(Duration::from_millis(2));
        }
        // Settle: `returned` is set inside the processor closure, so it does
        // not show that the dispatcher has taken the answer and reached its
        // pause check. Pause was set before the release, so that check can
        // only find it set; this wait just gives the dispatcher time to get
        // there, so the window below starts after the point where a request
        // that was not held would already be on its way. It is a fixed time,
        // there is no signal for "waiting for Resume" to wait on.
        std::thread::sleep(Duration::from_millis(100));
        // The request is held, not sent: the wait for Resume polls every
        // 30 ms, so a request that was not held would be a row well inside
        // this window. A held one stays out of it.
        let window = Instant::now() + Duration::from_millis(300);
        while Instant::now() < window {
            assert_eq!(
                run.progress().0,
                1,
                "only the baseline row: the processed request waits for Resume"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        run.paused.store(false, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(5);
        while run.progress().0 < 2 {
            assert!(
                Instant::now() < until,
                "the held request is sent after Resume"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        run.stop.store(true, Ordering::SeqCst);
    }

    /// Stop pressed while the processor call is open ends the attack without
    /// sending that request (a Stop is not held like a Pause: it ends the
    /// wait).
    #[test]
    fn a_stop_during_the_processor_call_ends_the_attack_without_that_request() {
        let (run, _in_call, release, returned) = run_with_gated_processor();
        run.stop.store(true, Ordering::SeqCst);
        release.store(true, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(5);
        while run.is_running() {
            assert!(Instant::now() < until, "the attack ended after Stop");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(returned.load(Ordering::SeqCst), "the call was open at Stop");
        assert_eq!(
            run.progress().0,
            1,
            "only the baseline row: the processed request was not sent"
        );
    }

    /// #708 item 5: through the runner, a processor that does not answer in
    /// time ends the attack with that reason; the late call, which cannot be
    /// cancelled, finishes on its own and changes nothing: no further call,
    /// no further row. Until it returns, the run stays claimed (#1121
    /// review). The processor waits for the test's go-ahead instead of a
    /// fixed sleep, so a slow machine cannot let it answer before the
    /// timeout is seen.
    #[test]
    fn a_recursive_processor_that_times_out_ends_the_attack_and_its_late_answer_is_dropped() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let template = &format!("GET /?t=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(template).unwrap();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::RecursiveGrep {
                initial: "i0".into(),
                extract_index: 0,
                stop_on_duplicate: true,
            }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.grep_extract.enabled = true;
        settings.grep_extract.items = vec![Default::default()];
        let calls = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicBool::new(false));
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = Arc::new(Mutex::new(wait));
        let processor: RecursiveProcessor = {
            let (calls, finished) = (calls.clone(), finished.clone());
            Arc::new(move |p, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                let _ = wait.lock().recv_timeout(Duration::from_secs(30));
                finished.store(true, Ordering::SeqCst);
                Ok(format!("late-{p}"))
            })
        };
        let run = start_with_processor_within(
            net::Shared::new(),
            template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
            (Some(processor), Duration::from_millis(150)),
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while run.running.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < until,
                "the dispatcher ended on the timeout"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!finished.load(Ordering::SeqCst), "the call is still parked");
        assert_eq!(
            run.error.lock().as_deref(),
            Some("the payload processor did not answer within 150 ms")
        );
        assert!(
            run.is_running(),
            "the parked call still holds its blocking thread, so the run is claimed"
        );
        assert_eq!(
            run.status_text(),
            "Stopping: payload processor failed: the payload processor did not answer within 150 ms; waiting for the call to return"
        );
        // Let the late call finish; nothing follows from it.
        go.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while run.is_running() {
            assert!(Instant::now() < until, "the late call returned");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(finished.load(Ordering::SeqCst));
        assert_eq!(
            run.status_text(),
            "Stopped: payload processor failed: the payload processor did not answer within 150 ms"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "no further call");
        assert_eq!(run.snapshot_rows().len(), 1, "only the baseline row");
        assert_eq!(run.progress().0, 1);
    }

    /// #1121 review: a whole-second timeout with a fraction keeps it.
    #[test]
    fn processor_timeout_message_keeps_the_fraction_of_a_second() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let template = &format!("GET /?t=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(template).unwrap();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::RecursiveGrep {
                initial: "i0".into(),
                extract_index: 0,
                stop_on_duplicate: true,
            }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.grep_extract.enabled = true;
        settings.grep_extract.items = vec![Default::default()];
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = Arc::new(Mutex::new(wait));
        let processor: RecursiveProcessor = Arc::new(move |p, _| {
            let _ = wait.lock().recv_timeout(Duration::from_secs(30));
            Ok(p.to_string())
        });
        let run = start_with_processor_within(
            net::Shared::new(),
            template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
            (Some(processor), Duration::from_millis(1500)),
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while run.running.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < until,
                "the dispatcher ended on the timeout"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            run.error.lock().as_deref(),
            Some("the payload processor did not answer within 1.5 s")
        );
        go.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while run.is_running() {
            assert!(Instant::now() < until, "the late call returned");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A recursive-grep payload processor that fails ends the attack before
    /// attack request is sent, says so in the event log, and the status line
    /// reports it instead of "Finished".
    #[test]
    fn recursive_processor_failure_stops_the_attack_and_status_says_so() {
        // A port that refuses connections: bound, then closed again.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let template = &format!("GET /?t=§x§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let parsed = Template::parse(template).unwrap();
        let specs = intruder::resolve_specs(
            &parsed,
            AttackType::Sniper,
            &[intruder::PayloadSource::RecursiveGrep {
                initial: "i0".into(),
                extract_index: 0,
                stop_on_duplicate: true,
            }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.grep_extract.enabled = true;
        settings.grep_extract.items = vec![Default::default()];
        let shared = net::Shared::new();
        let processor: RecursiveProcessor =
            Arc::new(|_, _| Err(intruder::PayloadProcessError("extension said no".into())));
        let run = start_with_processor(
            shared.clone(),
            template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
            Some(processor),
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while run.is_running() {
            assert!(Instant::now() < until, "the attack ended");
            std::thread::sleep(Duration::from_millis(5));
        }
        // A GET template sends one baseline row first; the processor fails
        // on the first attack payload, so nothing after that row is sent.
        assert_eq!(run.progress().0, 1, "only the baseline row was sent");
        let rows = run.snapshot_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].number, 0, "the baseline row");
        assert_eq!(
            run.status_text(),
            "Stopped: payload processor failed: extension said no"
        );
        assert!(
            shared.events.lock().iter().any(|l| l.contains(
                "Intruder attack stopped: the payload processor failed on request 1: extension said no; no further request was sent"
            )),
            "the event log says why and that nothing more was sent"
        );
    }

    /// Burp Suite Professional 2026.7.3, 2026-12-09 (#894): an attack with
    /// no processing rule and the default payload encoding sent this to a
    /// loopback listener for the payload below.
    #[test]
    fn default_payload_encoding_matches_burp() {
        let enc = PayloadEncoding::default();
        assert_eq!(
            enc.apply("!\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~"),
            "!%22%23$%%26'()%2a%2b,-%2e%2f09%3a%3b%3c%3d%3e%3f@AZ[%5c]%5e_%60az%7b%7c%7d~"
        );
        assert_eq!(enc.apply("a b"), "a%20b");
    }
}
