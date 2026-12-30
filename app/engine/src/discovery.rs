//! L-03 Content discovery (Burp: Target > site map > Engagement tools >
//! Discover content).
//!
//! Burp's dialog (burp.Zrf3 "Discover content", Zrf7 "Filenames", Zrfa "File
//! extensions", Zrft "Discovery engine") is a wordlist-driven brute force of a
//! site-map branch. Defaults read from those classes: "Discover: Files and
//! directories", "Recurse subdirectories" on with "Max depth: 16", case
//! sensitivity "Auto-detect", "Add discovered content to suite site map".
//! The extension lists and thread counts are encrypted in the jar; the values
//! used here are inferred (marked below).
//!
//! Wordlists: Burp's built-in short/long file and directory lists live in its
//! resources (PayloadStrings/"Filenames - short.pay" etc.). They are loaded at
//! runtime from `$WEBPROBE_WORDLIST_DIR` or an extracted Burp jar when present;
//! otherwise a small built-in list is used. Custom list files can be added.
//!
//! Safety: discovery only runs when the user presses Start; it is bounded by a
//! request cap, a fixed thread count and a stop flag. Soft-404 handling: each
//! directory is first probed with random file and directory names; responses
//! that look like those baselines are not reported.
//!
//! The engine lives here so the desktop dialog, `webprobe-headless discover`
//! and the agent API run the same code.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use webprobe_support::sync::Mutex;

use crate::steady::{Budget, Checked, Control, Steady, status_of};

/// Most requests one run sends at once.
pub const MAX_THREADS: usize = 512;

/// burp.Zrf3 "Discover:".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoverMode {
    FilesAndDirectories,
    FilesOnly,
    DirectoriesOnly,
}

/// burp.Zrft "Case sensitivity:".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseMode {
    Sensitive,
    Insensitive,
    AutoDetect,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveryConfig {
    pub mode: DiscoverMode,
    /// Branch to start from, e.g. "/" or "/app/".
    pub start_dir: String,
    pub recurse: bool,
    pub max_depth: usize,
    pub file_words: Vec<String>,
    pub dir_words: Vec<String>,
    /// "Test these extensions:" (inferred default).
    pub extensions: Vec<String>,
    /// "Test file stems with no extension".
    pub test_no_extension: bool,
    /// "Test these variant extensions on discovered files:" (inferred default).
    pub variant_extensions: Vec<String>,
    pub test_variants: bool,
    pub case: CaseMode,
    /// "Number of discovery threads:". Default 50, feroxbuster's; at most
    /// [`MAX_THREADS`].
    pub threads: usize,
    /// Cap on requests for one run; 0 means none (the default, as in Burp
    /// and feroxbuster).
    pub max_requests: usize,
    /// Read each result's links (href, src, action, absolute URLs on the
    /// same host, robots.txt rules) and try what they name under the start
    /// directory, as feroxbuster's `--extract-links` does. Off by default:
    /// Burp's dialog has no such option.
    pub extract_links: bool,
    /// Try `word/` as well as `word` (Burp's way, the default). Off, each
    /// word costs one request and directories are found from redirects to
    /// their slash form and from links, as in feroxbuster; directories-only
    /// mode still tries `word/`.
    pub slash_probe: bool,
    /// Probe with HEAD and fall back to GET when HEAD is refused (405, 501)
    /// or unanswered; a hit is fetched again with GET so its evidence has a
    /// body. Off by default: Burp probes with GET.
    pub head_first: bool,
    /// Report only these statuses (empty: any status that is not a soft 404).
    pub match_status: Vec<u16>,
    /// Never report these statuses.
    pub hide_status: Vec<u16>,
    /// Never report a response whose body has one of these lengths.
    pub hide_lengths: Vec<usize>,
    /// Most requests per second across all threads; 0 means no limit
    /// (feroxbuster's `--rate-limit`).
    pub rate_limit: u32,
    /// Stop the run after this many seconds; 0 means no limit
    /// (feroxbuster's `--time-limit`).
    pub time_limit_secs: u64,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            mode: DiscoverMode::FilesAndDirectories,
            start_dir: "/".into(),
            recurse: true,
            max_depth: 16,
            file_words: Vec::new(),
            dir_words: Vec::new(),
            extensions: [
                "php", "asp", "aspx", "jsp", "html", "txt", "js", "json", "bak",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            test_no_extension: true,
            variant_extensions: ["bak", "old", "orig", "~", "1", "txt"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            test_variants: true,
            case: CaseMode::AutoDetect,
            threads: 50,
            max_requests: 0,
            extract_links: false,
            slash_probe: true,
            head_first: false,
            match_status: Vec::new(),
            hide_status: Vec::new(),
            hide_lengths: Vec::new(),
            rate_limit: 0,
            time_limit_secs: 0,
        }
    }
}

/// Small built-in fallback lists (WebProbe's own).
pub const BUILTIN_FILES: &[&str] = &[
    "index",
    "default",
    "home",
    "login",
    "logout",
    "admin",
    "config",
    "configuration",
    "settings",
    "backup",
    "test",
    "debug",
    "info",
    "phpinfo",
    "readme",
    "README",
    "changelog",
    "CHANGELOG",
    "license",
    "robots",
    "sitemap",
    "web",
    "server-status",
    "console",
    "api",
    "swagger",
    "openapi",
    "package",
    "composer",
    "Dockerfile",
    ".env",
    ".htaccess",
    ".git/config",
    ".DS_Store",
    "crossdomain",
    "clientaccesspolicy",
    "status",
    "health",
    "metrics",
    "version",
    "upload",
    "download",
    "register",
    "signup",
    "user",
    "users",
    "account",
    "profile",
    "search",
    "error",
    "dump",
    "db",
    "database",
    "old",
    "temp",
    "tmp",
];

pub const BUILTIN_DIRS: &[&str] = &[
    "admin",
    "administrator",
    "api",
    "app",
    "assets",
    "backup",
    "backups",
    "bin",
    "cgi-bin",
    "config",
    "css",
    "data",
    "db",
    "debug",
    "dev",
    "docs",
    "download",
    "downloads",
    "files",
    "ftp",
    "images",
    "img",
    "include",
    "includes",
    "js",
    "lib",
    "log",
    "logs",
    "old",
    "private",
    "public",
    "rest",
    "scripts",
    "secret",
    "server",
    "static",
    "test",
    "tests",
    "tmp",
    "upload",
    "uploads",
    "user",
    "users",
    "v1",
    "v2",
    "vendor",
    "web",
    "webadmin",
    ".git",
    ".svn",
    "console",
    "manage",
    "management",
    "portal",
    "internal",
];

/// SecLists' raft-medium file names (MIT; see data/wordlists/README.md),
/// the fallback when Burp's file lists are not available.
pub fn seclists_files() -> &'static [&'static str] {
    static WORDS: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| {
        include_str!("../data/wordlists/raft-medium-files.txt")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect()
    });
    &WORDS
}

/// SecLists' raft-medium directory names (feroxbuster's default word
/// list), the fallback when Burp's directory lists are not available.
pub fn seclists_dirs() -> &'static [&'static str] {
    static WORDS: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| {
        include_str!("../data/wordlists/raft-medium-directories.txt")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect()
    });
    &WORDS
}

/// One-entry-per-line list, blank lines and `#` comments dropped.
pub fn parse_wordlist(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Burp's named list ("Filenames - short", ...) from the directory
/// `paths::payload_strings` resolves, or the built-in fallback; the source
/// string says which, and why when Burp's lists are not found.
pub fn load_named_list(name: &str, fallback: &[&str]) -> (Vec<String>, String) {
    let builtin = || fallback.iter().map(|s| s.to_string()).collect();
    match webprobe_support::paths::payload_strings() {
        Ok(d) => {
            let p = d.join(format!("{name}.pay"));
            match std::fs::read_to_string(&p).map(|t| parse_wordlist(&t)) {
                Ok(words) if !words.is_empty() => (words, p.display().to_string()),
                _ => (
                    builtin(),
                    format!(
                        "built-in, {} words ({} not found)",
                        fallback.len(),
                        p.display()
                    ),
                ),
            }
        }
        Err(missing) => (
            builtin(),
            format!("built-in, {} words ({missing})", fallback.len()),
        ),
    }
}

/// One reported item.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub path: String,
    pub status: u16,
    pub length: usize,
    pub is_dir: bool,
    pub request: Vec<u8>,
    pub response: Vec<u8>,
    /// When the request was made (seconds), so the site map's Time
    /// requested is the request's time, not when the result was copied
    /// into the site map (#952 review).
    pub at: u64,
}

/// Shared run state, read by the UI each frame.
#[derive(Default)]
pub struct Progress {
    pub sent: AtomicUsize,
    /// Requests that got no answer.
    pub failed: AtomicUsize,
    /// Set when requests were sent and none was answered.
    pub unanswered: AtomicBool,
    pub queued_dirs: AtomicUsize,
    pub done: AtomicBool,
    pub stop: AtomicBool,
    pub found: Mutex<Vec<Found>>,
    pub current: Mutex<String>,
    pub error: Mutex<Option<String>>,
}

pub use crate::steady::{SendFailed, Sender};

/// Whether discovery may ask for a path of its server.
pub type Admits = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// All paths but those whose URL the Target scope or the scan that this thread
/// works for excludes (#2406). A rule that matches `start_dir`, which the user
/// chose, does not count.
pub fn not_excluded(
    shared: Arc<crate::net::Shared>,
    https: bool,
    host: String,
    port: u16,
    start_dir: &str,
) -> Admits {
    let prefixes = shared.scan.run().excluded.lock().clone();
    let url_of = move |path: &str| {
        let line = format!("GET {path} HTTP/1.1\r\n\r\n");
        crate::net::request_url(&host, port, https, line.as_bytes())
    };
    let start = url_of(&format!("/{}", start_dir.trim_start_matches('/')));
    Arc::new(move |path: &str| {
        !crate::exclusions::excludes(&shared, &prefixes, &url_of(path), Some(&start))
    })
}

/// `run_to_end` was given something that is not `scheme://host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotAnOrigin(pub String);

impl std::fmt::Display for NotAnOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not an origin: {}", self.0)
    }
}

/// A response reduced to what the comparison needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sig {
    pub status: u16,
    pub length: usize,
}

/// A HEAD answer's Content-Length, standing in for the body it left out.
fn declared_len(resp: &[u8]) -> usize {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    String::from_utf8_lossy(&resp[..head])
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0)
}

fn sig_of(resp: &[u8], head: bool) -> Sig {
    Sig {
        status: status_of(resp),
        length: if head {
            declared_len(resp)
        } else {
            body_len(resp)
        },
    }
}

/// Whether HEAD gave no usable answer, so GET has to be sent instead.
pub fn head_refused(status: u16) -> bool {
    matches!(status, 0 | 405 | 501)
}

/// Whether the user's filters let a non-baseline response be reported.
pub fn passes_filters(r: Sig, cfg: &DiscoveryConfig) -> bool {
    (cfg.match_status.is_empty() || cfg.match_status.contains(&r.status))
        && !cfg.hide_status.contains(&r.status)
        && !cfg.hide_lengths.contains(&r.length)
}

fn body_len(resp: &[u8]) -> usize {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    resp.len().saturating_sub(head)
}

/// Whether a response looks like the not-found baseline for its kind. A
/// soft 404 answers like a random name: same status and a body length within
/// 5% (+16 bytes, for names echoed back in the page).
pub fn is_like_baseline(r: Sig, baseline: Option<Sig>) -> bool {
    if r.status == 404 || r.status == 0 {
        return true;
    }
    match baseline {
        Some(b) if b.status == r.status => {
            let tol = b.length / 20 + 16;
            r.length.abs_diff(b.length) <= tol
        }
        _ => false,
    }
}

/// A word made safe for a request line: anything outside the characters
/// a path segment may carry as-is is percent-encoded (`About Us` ->
/// `About%20Us`), as feroxbuster does. An existing `%XX` is kept.
pub fn encode_word(w: &str) -> String {
    let mut out = String::with_capacity(w.len());
    for b in w.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@%/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Candidates for one directory: (path, is_dir).
pub fn candidates(dir: &str, cfg: &DiscoveryConfig, case_insensitive: bool) -> Vec<(String, bool)> {
    let norm = |w: &str| {
        encode_word(&if case_insensitive {
            w.to_lowercase()
        } else {
            w.to_string()
        })
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    if cfg.mode == DiscoverMode::DirectoriesOnly
        || (cfg.mode == DiscoverMode::FilesAndDirectories && cfg.slash_probe)
    {
        for w in &cfg.dir_words {
            let p = format!("{dir}{}/", norm(w.trim_matches('/')));
            if seen.insert(p.clone()) {
                out.push((p, true));
            }
        }
    }
    if cfg.mode != DiscoverMode::DirectoriesOnly {
        for w in &cfg.file_words {
            let w = norm(w.trim_start_matches('/'));
            if cfg.test_no_extension && seen.insert(format!("{dir}{w}")) {
                out.push((format!("{dir}{w}"), false));
            }
            for e in &cfg.extensions {
                let p = format!("{dir}{w}.{}", e.trim_start_matches('.'));
                if seen.insert(p.clone()) {
                    out.push((p, false));
                }
            }
        }
    }
    out
}

/// Variant names for a discovered file (`index.php` -> `index.php.bak`,
/// `index.php~`).
pub fn variants(path: &str, cfg: &DiscoveryConfig) -> Vec<String> {
    if !cfg.test_variants {
        return Vec::new();
    }
    cfg.variant_extensions
        .iter()
        .map(|v| {
            if v.starts_with('~') {
                format!("{path}{v}")
            } else {
                format!("{path}.{}", v.trim_start_matches('.'))
            }
        })
        .collect()
}

pub(crate) fn random_name() -> String {
    use rand::Rng;
    let mut r = rand::thread_rng();
    (0..12)
        .map(|_| (b'a' + r.gen_range(0..26)) as char)
        .collect()
}

/// `GET <path>` for the target authority.
pub fn build_request(host_header: &str, path: &str) -> Vec<u8> {
    build_request_with(host_header, path, "GET")
}

/// `<method> <path>` for the target authority.
pub fn build_request_with(host_header: &str, path: &str, method: &str) -> Vec<u8> {
    format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Mozilla/5.0 (WebProbe content discovery)\r\nAccept: */*\r\nConnection: close\r\n\r\n").into_bytes()
}

/// What the walk needs of one word-list hit once it is recorded. The
/// messages are not kept here: a wave can send 200,000 requests (#1852).
struct Hit {
    path: String,
    /// The directory to walk in the next wave.
    walk: Option<String>,
    /// A reported file: its variants are tried.
    is_file: bool,
    links: Vec<String>,
}

/// Soft-404 baselines per directory: (file, directory).
type Baselines = std::collections::HashMap<String, (Sig, Sig)>;

/// An answer's signature, and the request and response.
type Answer = (Sig, Vec<u8>, Vec<u8>);

struct Run {
    cfg: DiscoveryConfig,
    host_header: String,
    prog: Arc<Progress>,
    pace: Pacer,
    steady: Steady,
    admits: Admits,
}

/// Spreads requests evenly for a rate limit and ends the run at its time
/// limit. Each request takes the next free slot, so the limit holds across
/// all threads.
struct Pacer {
    interval: Option<std::time::Duration>,
    next: Mutex<std::time::Instant>,
    deadline: Option<std::time::Instant>,
}

impl Pacer {
    fn new(rate: u32, time_limit_secs: u64) -> Self {
        let now = std::time::Instant::now();
        Self {
            interval: (rate > 0).then(|| std::time::Duration::from_secs_f64(1.0 / f64::from(rate))),
            next: Mutex::new(now),
            deadline: (time_limit_secs > 0)
                .then(|| now + std::time::Duration::from_secs(time_limit_secs)),
        }
    }

    fn expired(&self) -> bool {
        self.deadline
            .is_some_and(|d| std::time::Instant::now() >= d)
    }

    /// Wait for this request's slot. False once the time limit has passed.
    fn wait(&self) -> bool {
        if self.expired() {
            return false;
        }
        let Some(step) = self.interval else {
            return true;
        };
        let slot = {
            let mut next = self.next.lock();
            let now = std::time::Instant::now();
            let slot = (*next).max(now);
            *next = slot + step;
            slot
        };
        loop {
            let now = std::time::Instant::now();
            if now >= slot {
                return !self.expired();
            }
            std::thread::park_timeout(slot - now);
        }
    }
}

impl Run {
    /// Whether the `n`th request (from 0) is past the cap.
    fn capped(&self, n: usize) -> bool {
        self.cfg.max_requests != 0 && n >= self.cfg.max_requests
    }

    /// One request, counted against the cap. None once stopped or capped.
    fn probe(&self, path: &str) -> Option<Answer> {
        if self.prog.stop.load(Ordering::SeqCst) {
            return None;
        }
        if !self.pace.wait() {
            if !self.prog.stop.swap(true, Ordering::SeqCst) {
                *self.prog.error.lock() = Some(format!(
                    "Time limit of {}s reached",
                    self.cfg.time_limit_secs
                ));
            }
            return None;
        }
        let n = self.prog.sent.fetch_add(1, Ordering::SeqCst);
        if self.capped(n) {
            self.prog.sent.fetch_sub(1, Ordering::SeqCst);
            self.prog.stop.store(true, Ordering::SeqCst);
            *self.prog.error.lock() =
                Some(format!("Request cap of {} reached", self.cfg.max_requests));
            return None;
        }
        let hit = self.answer(path);
        if self.halted() { None } else { Some(hit) }
    }

    fn budget(&self) -> Budget<'_> {
        Budget {
            stop: &self.prog.stop,
            sent: &self.prog.sent,
            max: self.cfg.max_requests,
        }
    }

    /// Whether the server ended the run; the reason is shown.
    fn halted(&self) -> bool {
        let Some(why) = self.steady.why() else {
            return false;
        };
        if !self.prog.stop.swap(true, Ordering::SeqCst) {
            *self.prog.error.lock() = Some(why);
        }
        true
    }

    fn answer(&self, path: &str) -> (Sig, Vec<u8>, Vec<u8>) {
        if self.cfg.head_first {
            let hit = self.send_one(path, "HEAD");
            if !head_refused(hit.0.status) {
                return hit;
            }
            // The GET fallback is a second request, counted like the first.
            if self.capped(self.prog.sent.fetch_add(1, Ordering::SeqCst)) {
                self.prog.sent.fetch_sub(1, Ordering::SeqCst);
                return hit;
            }
        }
        self.send_one(path, "GET")
    }

    fn send_one(&self, path: &str, method: &str) -> (Sig, Vec<u8>, Vec<u8>) {
        let req = build_request_with(&self.host_header, path, method);
        match self.steady.ask(&req, self.budget()) {
            Some(answer) => (sig_of(&answer.resp, method == "HEAD"), req, answer.resp),
            None => {
                let failed = self.steady.failed();
                self.prog.failed.store(failed, Ordering::SeqCst);
                (
                    Sig {
                        status: 0,
                        length: 0,
                    },
                    req,
                    Vec::new(),
                )
            }
        }
    }

    /// One request, and for an answer that `known` does not explain, a check
    /// that the server still answers as at the start. None when the run is
    /// over; `Some(None)` when the answer cannot be trusted.
    fn probe_sure(
        &self,
        path: &str,
        is_dir: bool,
        known: Option<&Baselines>,
    ) -> Option<Option<Answer>> {
        let base = known
            .and_then(|known| known.get(&parent_dir(path, is_dir)))
            .map(|(file, dir)| if is_dir { *dir } else { *file });
        for _ in 0..3 {
            let hit = self.probe(path)?;
            let since = std::time::Instant::now();
            if base.is_none() || is_like_baseline(hit.0, base) {
                return Some(Some(hit));
            }
            match self.steady.check(since, self.budget()) {
                Checked::Same => return Some(Some(hit)),
                Checked::Recovered => {}
                Checked::Changed => {
                    self.halted();
                    return None;
                }
            }
        }
        Some(None)
    }

    /// The evidence to keep for a hit: a HEAD answer has no body, so the
    /// item is fetched again with GET when the cap allows.
    fn evidence(&self, path: &str, req: Vec<u8>, resp: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
        if !req.starts_with(b"HEAD ") || self.capped(self.prog.sent.fetch_add(1, Ordering::SeqCst))
        {
            if req.starts_with(b"HEAD ") {
                self.prog.sent.fetch_sub(1, Ordering::SeqCst);
            }
            return (req, resp);
        }
        let (_, greq, gresp) = self.send_one(path, "GET");
        // This may be the run's last request, with no later one to say why.
        self.halted();
        if gresp.is_empty() {
            (req, resp)
        } else {
            (greq, gresp)
        }
    }

    /// Probe `paths` with the configured thread count. Answers unlike the
    /// baselines in `known` are checked. `judge` gets each answer (path,
    /// directory, signature, request, response) on the thread that read it,
    /// so a page that is no result is dropped at once and a result is
    /// reported at once. What `judge` keeps comes back in no particular
    /// order.
    fn probe_all<T: Send>(
        &self,
        paths: &[(String, bool)],
        known: Option<&Baselines>,
        judge: impl Fn(&str, bool, Sig, Vec<u8>, Vec<u8>) -> Option<T> + Sync,
    ) -> Vec<T> {
        let next = AtomicUsize::new(0);
        let out = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..self.cfg.threads.clamp(1, MAX_THREADS).min(paths.len()) {
                s.spawn(|| {
                    loop {
                        let _tool = crate::net::tool_scope("Target");
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        let Some((p, d)) = paths.get(i) else { break };
                        if !(self.admits)(p) {
                            continue;
                        }
                        let Some(hit) = self.probe_sure(p, *d, known) else {
                            break;
                        };
                        let Some((sig, req, resp)) = hit else {
                            continue;
                        };
                        if let Some(kept) = judge(p, *d, sig, req, resp) {
                            out.lock().push(kept);
                        }
                    }
                });
            }
        });
        out.into_inner()
    }

    fn record(&self, path: &str, is_dir: bool, sig: Sig, req: Vec<u8>, resp: Vec<u8>) -> bool {
        if self.prog.found.lock().iter().any(|x| x.path == path) {
            return false;
        }
        let (req, resp) = self.evidence(path, req, resp);
        let mut f = self.prog.found.lock();
        if f.iter().any(|x| x.path == path) {
            return false;
        }
        f.push(Found {
            path: path.to_string(),
            status: sig.status,
            length: sig.length,
            is_dir,
            request: req,
            response: resp,
            at: webprobe_support::util::now_secs(),
        });
        true
    }

    fn run(&self) {
        let mut start = self.cfg.start_dir.clone();
        if !start.starts_with('/') {
            start.insert(0, '/');
        }
        if !start.ends_with('/') {
            start.push('/');
        }
        let base_depth = start.matches('/').count();
        let mut queue: Vec<String> = vec![start.clone()];
        let mut visited = BTreeSet::new();
        let mut baselines = Baselines::new();
        // Linked entries (path, is_dir) waiting for their parent's baseline.
        let mut linked: BTreeSet<(String, bool)> = BTreeSet::new();
        // Case: Insensitive dedupes lower case from the start; AutoDetect
        // decides on the first discovered file.
        let mut case_insensitive = self.cfg.case == CaseMode::Insensitive;
        let mut case_known = self.cfg.case != CaseMode::AutoDetect;
        let depth_of = |dir: &str| dir.matches('/').count().saturating_sub(base_depth);
        while (!queue.is_empty() || !linked.is_empty()) && !self.prog.stop.load(Ordering::SeqCst) {
            // One wave takes every queued directory at once, so a deep tree
            // is walked level by level with all threads busy (feroxbuster
            // scans directories concurrently too).
            let wave: Vec<String> = std::mem::take(&mut queue)
                .into_iter()
                .filter(|d| visited.insert(d.clone()))
                .collect();
            self.prog.queued_dirs.store(wave.len(), Ordering::SeqCst);
            *self.prog.current.lock() = match wave.as_slice() {
                [one] => one.clone(),
                [first, ..] => format!("{first} (+{} more)", wave.len() - 1),
                [] => "linked files".into(),
            };
            let mut todo: Vec<(String, bool)> = wave
                .iter()
                .flat_map(|d| candidates(d, &self.cfg, case_insensitive))
                .collect();
            // A word can hold a slash (`.git/config`): its folder needs a
            // baseline of its own.
            let folders: BTreeSet<String> = (todo.iter())
                .map(|(path, is_dir)| parent_dir(path, *is_dir))
                .filter(|d| !baselines.contains_key(d) && !wave.contains(d))
                .collect();
            let rnd = random_name();
            let base_paths: Vec<(String, bool)> = (wave.iter().chain(&folders))
                .flat_map(|d| {
                    [
                        (format!("{d}{rnd}.html"), false),
                        (format!("{d}{rnd}/"), true),
                    ]
                })
                .collect();
            let base_hits = self.probe_all(&base_paths, None, |path, is_dir, sig, req, _| {
                Some((parent_dir(path, is_dir), is_dir, sig, req))
            });
            if base_hits.len() < base_paths.len() {
                break;
            }
            for (dir, is_dir, sig, req) in base_hits {
                if !is_dir && sig.status != 0 && !self.steady.has_control() {
                    let head = req.starts_with(b"HEAD ");
                    self.steady.set_control(Control {
                        request: Box::new(move || req.clone()),
                        status: sig.status,
                        same: Box::new(move |resp| is_like_baseline(sig_of(resp, head), Some(sig))),
                    });
                }
                let e = baselines.entry(dir).or_insert((sig, sig));
                if is_dir {
                    e.1 = sig;
                } else {
                    e.0 = sig;
                }
            }
            // Linked entries whose parent now has a baseline.
            let ready: Vec<(String, bool)> = linked
                .iter()
                .filter(|(p, d)| baselines.contains_key(&parent_dir(p, *d)))
                .cloned()
                .collect();
            for entry in ready {
                linked.remove(&entry);
                todo.push(entry);
            }
            let mut seen_todo = BTreeSet::new();
            todo.retain(|(p, _)| seen_todo.insert(p.clone()));
            let mut hits =
                self.probe_all(&todo, Some(&baselines), |path, is_dir, sig, req, resp| {
                    let &(file_base, dir_base) = baselines.get(&parent_dir(path, is_dir))?;
                    let base = if is_dir { dir_base } else { file_base };
                    if is_like_baseline(sig, Some(base)) {
                        return None;
                    }
                    let links = if self.cfg.extract_links {
                        extract_links(&resp, &self.host_header, path)
                    } else {
                        Vec::new()
                    };
                    // A name that redirects to itself with a slash is a
                    // directory (feroxbuster walks those too).
                    let dir_path = if is_dir {
                        Some(path.to_string())
                    } else if redirects_to_dir(&resp, path, &self.host_header) {
                        Some(format!("{path}/"))
                    } else {
                        None
                    };
                    let mut walk = dir_path.filter(|d| {
                        self.cfg.recurse && depth_of(d) < self.cfg.max_depth && !visited.contains(d)
                    });
                    let mut is_file = false;
                    // A filtered directory is still walked: the filters hide
                    // entries from the results, they do not prune the tree.
                    if passes_filters(sig, &self.cfg) {
                        if self.record(path, is_dir, sig, req, resp) {
                            is_file = !is_dir && walk.is_none();
                        } else {
                            walk = None;
                        }
                    }
                    Some(Hit {
                        path: path.to_string(),
                        walk,
                        is_file,
                        links,
                    })
                });
            // The next wave does not depend on which answer came first.
            hits.sort_by(|a, b| a.path.cmp(&b.path));
            let mut found_files = Vec::new();
            let mut links = Vec::new();
            for hit in hits {
                links.extend(hit.links);
                queue.extend(hit.walk);
                if hit.is_file {
                    found_files.push(hit.path);
                }
            }
            for link in links {
                if !link.starts_with(&start) {
                    continue;
                }
                // Every directory on the way is tried as an entry; one that
                // answers is recorded and walked like a word-list hit.
                let mut entries = Vec::new();
                let mut at = start.len();
                while let Some(i) = link[at..].find('/') {
                    let dir = &link[..at + i + 1];
                    if self.cfg.recurse && depth_of(dir) <= self.cfg.max_depth {
                        entries.push((dir.to_string(), true));
                    }
                    at += i + 1;
                }
                if !link.ends_with('/') {
                    entries.push((link.clone(), false));
                }
                for (path, is_dir) in entries {
                    if !visited.contains(&path)
                        && !queue.contains(&path)
                        && !seen_todo.contains(&path)
                        && !self.prog.found.lock().iter().any(|f| f.path == path)
                    {
                        linked.insert((path, is_dir));
                    }
                }
            }
            if !case_known && let Some(f) = found_files.first() {
                let upper = flip_case(f);
                let file_base = baselines.get(&parent_dir(f, false)).map(|b| b.0);
                if upper != *f
                    && let Some((sig, _, _)) = self.probe(&upper)
                {
                    case_insensitive = !is_like_baseline(sig, file_base);
                    case_known = true;
                }
            }
            let vars: Vec<(String, bool)> = found_files
                .iter()
                .flat_map(|f| variants(f, &self.cfg))
                .map(|p| (p, false))
                .collect();
            self.probe_all(&vars, Some(&baselines), |path, is_dir, sig, req, resp| {
                let file_base = baselines.get(&parent_dir(path, false)).map(|b| b.0);
                if !is_like_baseline(sig, file_base) && passes_filters(sig, &self.cfg) {
                    self.record(path, is_dir, sig, req, resp);
                }
                None::<()>
            });
            // With no directory left to walk, linked entries whose parent
            // never answered can never get a baseline: drop them.
            if queue.is_empty()
                && !linked
                    .iter()
                    .any(|(p, d)| baselines.contains_key(&parent_dir(p, *d)))
            {
                linked.clear();
            }
        }
        self.prog.queued_dirs.store(0, Ordering::SeqCst);
        if let Some(why) = self.steady.unanswered() {
            self.prog.unanswered.store(true, Ordering::SeqCst);
            self.prog.error.lock().get_or_insert(why);
        }
    }
}

/// Whether `resp` redirects `path` to `path/` on the same authority
/// (`Location: /fu/` or `http://host/fu/` for `/fu`).
pub fn redirects_to_dir(resp: &[u8], path: &str, authority: &str) -> bool {
    if !(300..400).contains(&status_of(resp)) {
        return false;
    }
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let Some(loc) = String::from_utf8_lossy(&resp[..head])
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("location")
                .then(|| v.trim().to_string())
        })
    else {
        return false;
    };
    let want = format!("{path}/");
    let loc = loc.split(['?', '#']).next().unwrap_or("");
    if loc == want {
        return true;
    }
    for scheme in ["http://", "https://"] {
        if let Some(rest) = loc.strip_prefix(scheme)
            && let Some(p) = rest.strip_prefix(authority)
        {
            return p == want;
        }
    }
    // A bare relative `fu/` from `/fu`.
    let last = path.rsplit('/').next().unwrap_or("");
    !last.is_empty() && loc == format!("{last}/")
}

/// The directory a candidate sits in: `/a/b/` -> `/a/`, `/a/x.php` -> `/a/`.
pub fn parent_dir(path: &str, is_dir: bool) -> String {
    let trimmed = if is_dir {
        path.trim_end_matches('/')
    } else {
        path
    };
    match trimmed.rfind('/') {
        Some(i) => trimmed[..=i].to_string(),
        None => "/".into(),
    }
}

/// Paths a response links to on the same authority: href, src, action and
/// similar attributes, absolute URLs in the body, and robots.txt
/// Allow/Disallow rules. Relative links resolve against `from`; query
/// strings and fragments are dropped.
pub fn extract_links(resp: &[u8], authority: &str, from: &str) -> Vec<String> {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(0);
    let body = String::from_utf8_lossy(&resp[head.min(resp.len())..]);
    let mut raw: Vec<String> = Vec::new();
    // ASCII lowering keeps byte offsets, so positions found in the lowered
    // copy index `body` too.
    let lower_body = body.to_ascii_lowercase();
    for attr in [
        "href=",
        "src=",
        "action=",
        "data-src=",
        "data-url=",
        "formaction=",
    ] {
        for (i, _) in lower_body.match_indices(attr) {
            let rest = &body[i + attr.len()..];
            let quote = rest.chars().next().unwrap_or(' ');
            let value = if quote == '"' || quote == '\'' {
                rest[1..].split(quote).next().unwrap_or("")
            } else {
                rest.split(|c: char| c.is_whitespace() || c == '>')
                    .next()
                    .unwrap_or("")
            };
            raw.push(value.to_string());
        }
    }
    for scheme in ["http://", "https://"] {
        let needle = format!("{scheme}{authority}/");
        let mut rest = body.as_ref();
        while let Some(i) = rest.find(&needle) {
            rest = &rest[i + needle.len() - 1..];
            let end = rest
                .find(|c: char| c.is_whitespace() || "\"'<>()`,;".contains(c))
                .unwrap_or(rest.len());
            raw.push(format!("{scheme}{authority}{}", &rest[..end]));
        }
    }
    if from.ends_with("/robots.txt") {
        for line in body.lines() {
            let line = line.trim();
            if let Some((k, v)) = line.split_once(':')
                && (k.trim().eq_ignore_ascii_case("allow")
                    || k.trim().eq_ignore_ascii_case("disallow"))
            {
                let v = v.trim().trim_end_matches(['*', '$']);
                if v.starts_with('/') && v.len() > 1 {
                    raw.push(v.to_string());
                }
            }
        }
    }
    let base = parent_dir(from, from.ends_with('/'));
    let base = if from.ends_with('/') {
        from.to_string()
    } else {
        base
    };
    let mut out = BTreeSet::new();
    for link in raw {
        let link = link.trim();
        let lower = link.to_ascii_lowercase();
        if link.is_empty()
            || link.starts_with('#')
            || ["javascript:", "mailto:", "data:", "tel:", "about:"]
                .iter()
                .any(|p| lower.starts_with(p))
        {
            continue;
        }
        let path = if let Some(rest) = lower
            .strip_prefix("http://")
            .or_else(|| lower.strip_prefix("https://"))
        {
            let after = &link[link.len() - rest.len()..];
            let (auth, path) = after.split_at(after.find('/').unwrap_or(after.len()));
            if !auth.eq_ignore_ascii_case(authority) {
                continue;
            }
            path.to_string()
        } else if let Some(rest) = link.strip_prefix("//") {
            let (auth, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            if !auth.eq_ignore_ascii_case(authority) {
                continue;
            }
            path.to_string()
        } else if link.starts_with('/') {
            link.to_string()
        } else if link.contains(':') && !link.contains('/') {
            continue;
        } else {
            format!("{base}{link}")
        };
        let path = path.split(['?', '#']).next().unwrap_or("");
        if let Some(clean) = normalize_path(path) {
            out.insert(clean);
        }
    }
    out.into_iter().collect()
}

/// Resolve `.` and `..` segments; None for an empty path.
fn normalize_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/').skip(1) {
        match seg {
            "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    let mut out = String::from("/");
    out.push_str(&encode_word(&segs.join("/")));
    (out.len() > 1).then_some(out)
}

/// Upper-case the last path segment (case-sensitivity probe).
fn flip_case(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((a, b)) => format!("{a}/{}", b.to_uppercase()),
        None => path.to_uppercase(),
    }
}

/// Marks the run done when its worker ends, by a panic too: the command
/// line, the agent API and the dialog wait for `done` (#1862).
struct DoneOnEnd(Arc<Progress>);

impl Drop for DoneOnEnd {
    fn drop(&mut self) {
        if std::thread::panicking() {
            *self.0.error.lock() = Some("Stopped by an internal error".into());
        }
        self.0.done.store(true, Ordering::SeqCst);
    }
}

/// Start a run on a background thread. `host_header` is the authority
/// (`host[:port]`).
pub fn start(
    cfg: DiscoveryConfig,
    host_header: String,
    send: Sender,
    admits: Admits,
) -> Arc<Progress> {
    let prog = Arc::new(Progress::default());
    let p = prog.clone();
    webprobe_support::util::spawn_contained("discovery", move || {
        let _done = DoneOnEnd(p.clone());
        let _tool = crate::net::tool_scope("Target");
        let run = Run {
            pace: Pacer::new(cfg.rate_limit, cfg.time_limit_secs),
            steady: Steady::new(send, &cfg.match_status),
            cfg,
            host_header,
            prog: p,
            admits,
        };
        run.run();
    });
    prog
}

/// Names observed in use under `origin`: path segments of stored items, split
/// into directory names and file stems.
pub fn observed_names(
    entries: &[impl std::borrow::Borrow<crate::net::HistEntry>],
    origin: &str,
) -> (Vec<String>, Vec<String>) {
    let mut files = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    for e in entries
        .iter()
        .map(|e| e.borrow())
        .filter(|e| crate::net::history_host_is(e, origin))
    {
        let p = e.path.split(['?', '#']).next().unwrap_or("");
        let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
        for (i, s) in segs.iter().enumerate() {
            if i + 1 < segs.len() || p.ends_with('/') {
                dirs.insert(s.to_string());
            } else {
                files.insert(s.split('.').next().unwrap_or(s).to_string());
            }
        }
    }
    (files.into_iter().collect(), dirs.into_iter().collect())
}

/// Parse `scheme://host[:port]` into (https, host, port, Host header).
pub fn parse_origin(origin: &str) -> Option<(bool, String, u16, String)> {
    let (scheme, rest) = origin.split_once("://")?;
    let https = scheme.eq_ignore_ascii_case("https");
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = crate::net::split_h_p(authority, if https { 443 } else { 80 });
    Some((https, host, port, authority.to_string()))
}

/// A sender over the engine's own upstream stack (proxy, TLS settings and
/// client certificates of `shared`), for an origin from `parse_origin`.
pub fn sender_for(shared: Arc<crate::net::Shared>, https: bool, host: String, port: u16) -> Sender {
    Arc::new(move |req: &[u8]| {
        let up = crate::net::send_to(
            &shared,
            &crate::net::SendContext::capture(),
            crate::net::SendTarget::new(&host, port, https),
            req,
            None,
        );
        up.resp
            .ok_or_else(|| SendFailed(up.error.unwrap_or_default()))
    })
}

/// The words of Burp's short file and directory lists (or SecLists'
/// raft-medium lists), with a line saying where each came from.
pub fn default_words() -> (Vec<String>, Vec<String>, String) {
    let (files, fsrc) = load_named_list("Filenames - short", seclists_files());
    let (dirs, dsrc) = load_named_list("Directories - short", seclists_dirs());
    (files, dirs, format!("files: {fsrc}; directories: {dsrc}"))
}

/// How a run to the end finished.
#[derive(Clone, Debug)]
pub struct Finished {
    pub found: Vec<Found>,
    /// Requests sent, HEAD fallbacks and evidence refetches included.
    pub sent: usize,
    /// Requests that got no answer.
    pub failed: usize,
    /// Whether no request got an answer at all.
    pub unanswered: bool,
    /// Why the run stopped early (the request cap, a server that refuses),
    /// if it did.
    pub stopped: Option<String>,
}

/// Run discovery on `origin` (`scheme://host[:port]`) to the end, for the
/// command line and the agent API. `on_found` sees each result once, in
/// the order found; the results, the requests sent and any stop
/// reason are returned.
pub fn run_to_end(
    shared: Arc<crate::net::Shared>,
    origin: &str,
    cfg: DiscoveryConfig,
    stop: &AtomicBool,
    mut on_found: impl FnMut(&Found),
) -> Result<Finished, NotAnOrigin> {
    let (https, host, port, authority) =
        parse_origin(origin).ok_or_else(|| NotAnOrigin(origin.to_string()))?;
    let admits = not_excluded(shared.clone(), https, host.clone(), port, &cfg.start_dir);
    let prog = start(
        cfg,
        authority,
        sender_for(shared, https, host, port),
        admits,
    );
    let mut seen = 0;
    loop {
        let done = prog.done.load(Ordering::SeqCst);
        {
            let found = prog.found.lock();
            for f in &found[seen..] {
                on_found(f);
            }
            seen = found.len();
        }
        if done {
            break;
        }
        if stop.load(Ordering::SeqCst) {
            prog.stop.store(true, Ordering::SeqCst);
        }
        std::thread::park_timeout(std::time::Duration::from_millis(100));
    }
    let found = prog.found.lock().clone();
    let stopped = prog.error.lock().clone();
    Ok(Finished {
        found,
        sent: prog.sent.load(Ordering::SeqCst),
        failed: prog.failed.load(Ordering::SeqCst),
        unanswered: prog.unanswered.load(Ordering::SeqCst),
        stopped,
    })
}

/// Site-map items for results (Burp: "Add discovered content to suite site
/// map"); the caller hands them to `Shared::add_crawl_items`.
pub fn site_map_items(
    shared: &crate::net::Shared,
    https: bool,
    host: &str,
    port: u16,
    found: &[Found],
) -> Vec<crate::net::HistEntry> {
    found
        .iter()
        .map(|f| {
            let method = if f.request.starts_with(b"HEAD ") {
                "HEAD"
            } else {
                "GET"
            };
            let mut e = crate::net::HistEntry {
                id: shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst),
                ts: f.at,
                method: method.into(),
                host: host.to_string(),
                port,
                https,
                path: f.path.clone(),
                status: f.status.to_string(),
                resp_len: f.response.len(),
                req_raw: f.request.clone().into(),
                resp_raw: Some(f.response.clone().into()),
                ..Default::default()
            };
            let (params, extension, title, cookies) = crate::net::derive_history_fields(&e);
            e.params = params;
            e.extension = extension;
            e.title = title;
            e.cookies = cookies;
            e
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn path_of(req: &[u8]) -> String {
        String::from_utf8_lossy(req)
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .to_string()
    }

    /// #1852: one thread asks for `/admin`, then `/later`, in the same wave.
    /// The first is a result by the time the second is sent.
    #[test]
    fn a_result_is_reported_before_its_wave_ends() {
        let prog = Arc::new(Progress::default());
        let seen_by_later = Arc::new(Mutex::new(None));
        let (p, seen) = (prog.clone(), seen_by_later.clone());
        let send: Sender = Arc::new(move |req: &[u8]| {
            Ok(match path_of(req).as_str() {
                "/admin" => answer(200, "hello admin"),
                "/later" => {
                    let paths: Vec<String> =
                        p.found.lock().iter().map(|f| f.path.clone()).collect();
                    *seen.lock() = Some(paths);
                    answer(404, "nope")
                }
                _ => answer(404, "nope"),
            })
        });
        let cfg = DiscoveryConfig {
            file_words: vec!["admin".into(), "later".into()],
            extensions: Vec::new(),
            test_variants: false,
            threads: 1,
            ..Default::default()
        };
        Run {
            pace: Pacer::new(cfg.rate_limit, cfg.time_limit_secs),
            steady: Steady::new(send, &cfg.match_status),
            cfg,
            host_header: "example.test".into(),
            prog,
            admits: Arc::new(|_| true),
        }
        .run();
        assert_eq!(
            seen_by_later.lock().take(),
            Some(vec!["/admin".to_string()]),
            "results at the time of the wave's last request"
        );
    }

    /// #1850: the refetch of the last result is refused, and no request
    /// comes after it. The result stays, and the run says why it stopped.
    #[test]
    fn a_refused_last_refetch_gives_the_reason() {
        let send: Sender = Arc::new(|req: &[u8]| {
            Ok(match (path_of(req).as_str(), req.starts_with(b"HEAD ")) {
                ("/admin", true) => answer(200, ""),
                ("/admin", false) => {
                    b"HTTP/1.1 429 X\r\nRetry-After: 3600\r\nContent-Length: 0\r\n\r\n".to_vec()
                }
                _ => answer(404, ""),
            })
        });
        let cfg = DiscoveryConfig {
            file_words: vec!["admin".into()],
            extensions: Vec::new(),
            test_variants: false,
            case: CaseMode::Sensitive,
            slash_probe: false,
            head_first: true,
            threads: 1,
            ..Default::default()
        };
        let prog = Arc::new(Progress::default());
        Run {
            pace: Pacer::new(cfg.rate_limit, cfg.time_limit_secs),
            steady: Steady::new(send, &cfg.match_status),
            cfg,
            host_header: "example.test".into(),
            prog: prog.clone(),
            admits: Arc::new(|_| true),
        }
        .run();
        let found: Vec<String> = prog.found.lock().iter().map(|f| f.path.clone()).collect();
        assert_eq!(found, ["/admin"]);
        let why = prog.error.lock().clone();
        assert!(
            why.as_deref().is_some_and(|w| w.contains("3600 s")),
            "reason: {why:?}"
        );
    }

    /// #1862: whoever waits for the run sees it end, and why.
    #[test]
    fn a_run_whose_worker_panics_still_ends() {
        let send: Sender = Arc::new(|_req: &[u8]| panic!("a fault in the sender"));
        let all: Admits = Arc::new(|_| true);
        let prog = start(DiscoveryConfig::default(), "example.test".into(), send, all);
        let t0 = std::time::Instant::now();
        while !prog.done.load(Ordering::SeqCst) {
            assert!(t0.elapsed().as_secs() < 10, "the run never ended");
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
        assert!(
            prog.error
                .lock()
                .as_deref()
                .is_some_and(|e| e.contains("internal error"))
        );
    }
}
