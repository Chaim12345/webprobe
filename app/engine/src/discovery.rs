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
//! request cap, a fixed thread count and a stop flag. What the results teach
//! during the run is capped too ([`MAX_LEARNED_NAMES`],
//! [`MAX_LEARNED_EXTENSIONS`]), and every path it adds is asked for once.
//! Soft-404 handling: made-up
//! names are asked for in every directory, per kind of name (extension, no
//! extension, directory, dot file), and once more for each result with random
//! letters added to its name; answers like those are not reported
//! ([`crate::not_found`]).
//!
//! The engine lives here so the desktop dialog, `webprobe-headless discover`
//! and the agent API run the same code.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use webprobe_support::sync::Mutex;

use crate::not_found::{Kind, Name, NotFound, Page, is_absent, name_of};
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
    /// "Test numbers next to the number in a discovered file's name".
    pub test_numbers: bool,
    /// "Names observed in use on target site": the names of the site map, and
    /// the folders it knows under the start directory, are used (#2459).
    pub test_observed_names: bool,
    /// "Learn names of results and try them in every folder as the run goes"
    /// (#2459), at most [`MAX_LEARNED_NAMES`] of them.
    pub learn_names: bool,
    /// "Test all extensions observed on the site, except:" (#2459): the
    /// extensions of the site map and of this run's results, without those in
    /// [`Self::extensions_except`], at most [`MAX_LEARNED_EXTENSIONS`].
    pub test_observed_extensions: bool,
    /// Extensions left out of the observed ones: an image, a font or a style
    /// sheet costs a request per name in every folder and is no entry point.
    pub extensions_except: Vec<String>,
    /// Extensions seen on the site before the run, from its site map: the run
    /// adds the extensions of its own results to these.
    pub observed_extensions: Vec<String>,
    /// Folders under the start directory that the site map knows: they are
    /// walked as well as named (#2459).
    pub known_dirs: Vec<String>,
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
            test_numbers: true,
            test_observed_names: true,
            learn_names: true,
            test_observed_extensions: true,
            extensions_except: [
                "png", "jpg", "jpeg", "gif", "svg", "ico", "bmp", "css", "woff", "woff2", "ttf",
                "eot", "map",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            observed_extensions: Vec::new(),
            known_dirs: Vec::new(),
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

/// What the filters look at in a response.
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
    candidates_of(
        dir,
        cfg,
        &cfg.dir_words,
        &cfg.file_words,
        &cfg.extensions,
        case_insensitive,
    )
}

/// Candidates for one directory from these directory names, file names and
/// extensions: (path, is_dir).
fn candidates_of(
    dir: &str,
    cfg: &DiscoveryConfig,
    dir_words: &[String],
    file_words: &[String],
    extensions: &[String],
    case_insensitive: bool,
) -> Vec<(String, bool)> {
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
        for w in dir_words {
            let p = format!("{dir}{}/", norm(w.trim_matches('/')));
            if seen.insert(p.clone()) {
                out.push((p, true));
            }
        }
    }
    if cfg.mode != DiscoverMode::DirectoriesOnly {
        for w in file_words {
            let w = norm(w.trim_start_matches('/'));
            if cfg.test_no_extension && seen.insert(format!("{dir}{w}")) {
                out.push((format!("{dir}{w}"), false));
            }
            for e in extensions {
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

/// Most neighbours of one series (the same folder, text before the number and
/// text after it) tried in one run.
pub const MAX_NUMBER_NEIGHBOURS: usize = 200;

/// How far above and below a found number its neighbours are tried.
const NUMBER_REACH: u64 = 10;

/// A discovered file whose name holds a number: the numbers next to it, and
/// the series they belong to.
pub struct Numbered {
    /// The folder, with its slash.
    pub folder: String,
    pub before: String,
    pub after: String,
    pub names: Vec<String>,
}

/// The neighbours of a discovered file whose name holds a number: the numbers
/// from 10 below to 10 above it, in the same place, with the run's leading
/// zeros kept (`img007` -> `img006`, `img017`). None for a name without a
/// number, or with a run of more than 9 digits (a time stamp or an id). The
/// number is the last run of digits in the name without its extension, never
/// one in the folder or in the extension (`song.mp3`, `v2/readme.txt`).
pub fn numbered_variants(path: &str) -> Option<Numbered> {
    let cut = path.rfind('/').map_or(0, |i| i + 1);
    let (folder, name) = path.split_at(cut);
    let stem = match name.rfind('.') {
        Some(dot) if dot > 0 => &name[..dot],
        _ => name,
    };
    let run_end = stem.as_bytes().iter().rposition(u8::is_ascii_digit)? + 1;
    let run_start = (stem.as_bytes()[..run_end])
        .iter()
        .rposition(|b| !b.is_ascii_digit())
        .map_or(0, |i| i + 1);
    let run = &stem[run_start..run_end];
    if run.len() > 9 {
        return None;
    }
    let n: u64 = run.parse().ok()?;
    // A number written without leading zeros gets its neighbours without them.
    let width = if run.starts_with('0') { run.len() } else { 0 };
    let (before, after) = (&name[..run_start], &name[run_end..]);
    let names = (n.saturating_sub(NUMBER_REACH)..=n + NUMBER_REACH)
        .filter(|v| *v != n)
        .map(|v| format!("{folder}{before}{v:0width$}{after}"))
        .collect();
    Some(Numbered {
        folder: folder.to_string(),
        before: before.to_string(),
        after: after.to_string(),
        names,
    })
}

/// Most names one run learns from its results, and most extensions (#2459):
/// a site can show thousands of names, and every one of them costs a request
/// in every folder.
pub const MAX_LEARNED_NAMES: usize = 200;
pub const MAX_LEARNED_EXTENSIONS: usize = 20;

/// How much of what the run learned one folder has been given (#2459).
#[derive(Clone, Copy, Default)]
struct Given {
    files: usize,
    dirs: usize,
    extensions: usize,
}

/// The names and extensions a run learns from its results, and what each
/// folder it walked has been given of them: a folder walked before gets only
/// what was learned since, and both lists are capped, so the run ends.
#[derive(Default)]
struct Learned {
    files: Vec<String>,
    dirs: Vec<String>,
    extensions: Vec<String>,
    known_files: BTreeSet<String>,
    known_dirs: BTreeSet<String>,
    known_extensions: BTreeSet<String>,
    given: HashMap<String, Given>,
    names_on: bool,
    extensions_on: bool,
}

impl Learned {
    /// What the words in use, the extensions in use and the site map's
    /// extensions already cover stays as it is.
    fn new(cfg: &DiscoveryConfig) -> Self {
        let mut learned = Self {
            known_files: cfg.file_words.iter().cloned().collect(),
            known_dirs: cfg.dir_words.iter().cloned().collect(),
            names_on: cfg.learn_names,
            extensions_on: cfg.test_observed_extensions,
            ..Default::default()
        };
        learned.known_extensions = cfg
            .extensions
            .iter()
            .chain(&cfg.extensions_except)
            .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
            .collect();
        for e in &cfg.observed_extensions {
            learned.extension(e);
        }
        learned
    }

    /// The extensions in use: the configured ones and those learned.
    fn extensions_in_use(&self, cfg: &DiscoveryConfig) -> Vec<String> {
        cfg.extensions
            .iter()
            .chain(&self.extensions)
            .cloned()
            .collect()
    }

    /// Add an extension, if it is wanted and new.
    fn extension(&mut self, ext: &str) {
        if !self.extensions_on || self.extensions.len() >= MAX_LEARNED_EXTENSIONS {
            return;
        }
        let ext = ext.trim_start_matches('.').to_ascii_lowercase();
        if ext.is_empty() || !self.known_extensions.insert(ext.clone()) {
            return;
        }
        self.extensions.push(ext);
    }

    /// Take in a result: its name, and its extension. Only results come here,
    /// never a "not found" answer.
    fn learn(&mut self, path: &str, is_dir: bool) {
        let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        if name.is_empty() {
            return;
        }
        if is_dir {
            if self.names_on
                && self.dirs.len() < MAX_LEARNED_NAMES
                && self.known_dirs.insert(name.to_string())
            {
                self.dirs.push(name.to_string());
            }
            return;
        }
        if let Some(ext) = extension_of(name) {
            self.extension(&ext);
        }
        // The stem is what the word lists hold: the part before the first dot.
        let stem = name.split('.').next().unwrap_or(name);
        if self.names_on
            && !stem.is_empty()
            && self.files.len() < MAX_LEARNED_NAMES
            && self.known_files.insert(stem.to_string())
        {
            self.files.push(stem.to_string());
        }
    }

    /// The paths `dir` has yet to be given: all of what was learned, for a
    /// folder the run has not walked, and what was learned since it last was
    /// for one it has. A new name comes with every extension in use, a new
    /// extension with every name the folder has.
    fn catch_up(
        &mut self,
        dir: &str,
        cfg: &DiscoveryConfig,
        extensions: &[String],
        case_insensitive: bool,
    ) -> Vec<(String, bool)> {
        let before = self.given.get(dir).copied().unwrap_or_default();
        let files = self.files[before.files..].to_vec();
        let dirs = self.dirs[before.dirs..].to_vec();
        let new_extensions = self.extensions[before.extensions..].to_vec();
        let mut out = Vec::new();
        if !(files.is_empty() && dirs.is_empty() && new_extensions.is_empty()) {
            out.extend(candidates_of(
                dir,
                cfg,
                &dirs,
                &files,
                extensions,
                case_insensitive,
            ));
            if !new_extensions.is_empty() {
                let mut names = cfg.file_words.clone();
                names.extend(self.files.iter().cloned());
                out.extend(candidates_of(
                    dir,
                    cfg,
                    &[],
                    &names,
                    &new_extensions,
                    case_insensitive,
                ));
            }
        }
        self.given.insert(
            dir.to_string(),
            Given {
                files: self.files.len(),
                dirs: self.dirs.len(),
                extensions: self.extensions.len(),
            },
        );
        out
    }
}

/// What the site map shows for an origin (#2459).
#[derive(Debug, Default, PartialEq)]
pub struct Observed {
    /// File stems, as the file word list takes them.
    pub files: Vec<String>,
    /// Directory names, as the directory word list takes them.
    pub dirs: Vec<String>,
    /// Extensions, without the dot and in lower case, the most used first.
    pub extensions: Vec<String>,
    /// Folders under the start directory, with their slash.
    pub folders: Vec<String>,
}

/// Read the site map for [`Observed`]: the proxy history and the crawl items
/// of `origin`, for the options that use what the site shows (#2459).
pub fn observed_on_site(shared: &crate::net::Shared, origin: &str, start_dir: &str) -> Observed {
    use webprobe_session::history::Which;
    let mut entries = shared
        .history
        .select(Which::Proxied, |e| crate::net::history_host_is(e, origin));
    entries.extend(
        shared
            .crawl
            .items
            .select(Which::All, |e| crate::net::history_host_is(e, origin)),
    );
    let (files, dirs) = observed_names(&entries, origin);
    let mut extensions: BTreeMap<String, usize> = BTreeMap::new();
    let mut folders = BTreeSet::new();
    // What the site does not have says nothing about it.
    for e in entries.iter().filter(|e| e.status != "404") {
        let path = e.path.split(['?', '#']).next().unwrap_or("");
        if let Some(ext) = extension_of(path.rsplit('/').next().unwrap_or("")) {
            *extensions.entry(ext).or_default() += 1;
        }
        folders.extend(folders_under(path, start_dir));
    }
    // A run takes the first of them only: the most used come first.
    let mut extensions: Vec<(String, usize)> = extensions.into_iter().collect();
    extensions.sort_by_key(|(_, uses)| std::cmp::Reverse(*uses));
    Observed {
        files,
        dirs,
        extensions: extensions.into_iter().map(|(ext, _)| ext).collect(),
        folders: folders.into_iter().collect(),
    }
}

/// The extension of a file name, in lower case. The end of a version (`v1.2`)
/// or of a sentence is none.
fn extension_of(name: &str) -> Option<String> {
    let (_, ext) = name.rsplit_once('.')?;
    let is_one = (1..=8).contains(&ext.len())
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        && ext.bytes().any(|b| b.is_ascii_alphabetic());
    is_one.then(|| ext.to_ascii_lowercase())
}

/// The folders on the way to `path` that lie under `start_dir`, with their
/// slash: "/app/x/y.php" under "/app/" gives "/app/x/".
fn folders_under(path: &str, start_dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = start_dir.to_string();
    if !start.starts_with('/') {
        start.insert(0, '/');
    }
    if !start.ends_with('/') {
        start.push('/');
    }
    if !path.starts_with(&start) {
        return out;
    }
    let mut at = start.len();
    while let Some(i) = path[at..].find('/') {
        out.push(path[..=at + i].to_string());
        at += i + 1;
    }
    out
}

pub(crate) fn random_name() -> String {
    letters(12)
}

/// The `n`th random name of a series: of another length than the one before
/// it, so that a page which repeats the name is recognized.
fn made_up_name(n: usize) -> String {
    letters(if n.is_multiple_of(2) { 12 } else { 7 })
}

/// A random name that does not go on as `rest` does: `admi` and a random
/// `nxkw...` would be one more name that begins with `admin`.
fn unlike(rest: &str) -> String {
    let next = rest.chars().next().map(|c| c.to_ascii_lowercase());
    loop {
        let name = made_up_name(0);
        if name.chars().next() != next {
            return name;
        }
    }
}

fn letters(n: usize) -> String {
    use rand::Rng;
    let mut r = rand::thread_rng();
    (0..n)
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
    /// A reported result, with whether it is a folder: what the run learns
    /// from (#2459).
    recorded: Option<bool>,
    links: Vec<String>,
}

/// An answer's signature, and the request and response.
type Answer = (Sig, Vec<u8>, Vec<u8>);

fn page_of((sig, req, resp): &Answer) -> Page {
    Page::read(resp, sig.status, sig.length, req.starts_with(b"HEAD "))
}

/// The answers to made-up names of one kind in one directory.
#[derive(Default)]
struct Samples {
    known: NotFound,
    taken: usize,
}

impl Samples {
    fn add(&mut self, path: &str, hit: &Answer) {
        self.known.learn(page_of(hit), &hit.2, name_of(path));
        self.taken += 1;
    }

    /// One 404 is enough; what a soft 404 always says takes two.
    fn enough(&self) -> bool {
        self.taken >= 2 || (self.taken == 1 && self.known.is_empty())
    }
}

/// Locked while they are taken, so that each is asked for once.
type SharedSamples = Arc<Mutex<Samples>>;

/// All names of a directory that begin alike get one answer (nginx's
/// `location /admin`, a rule on `^/admin`).
struct Rule {
    beginning: String,
    known: NotFound,
}

struct Run {
    cfg: DiscoveryConfig,
    host_header: String,
    prog: Arc<Progress>,
    pace: Pacer,
    steady: Steady,
    admits: Admits,
    samples: Mutex<HashMap<(String, Kind), SharedSamples>>,
    /// Per directory, for its files and for its directories.
    rules: Mutex<HashMap<(String, bool), Vec<Rule>>>,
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
    fn new(
        cfg: DiscoveryConfig,
        host_header: String,
        send: Sender,
        admits: Admits,
        prog: Arc<Progress>,
    ) -> Self {
        Self {
            pace: Pacer::new(cfg.rate_limit, cfg.time_limit_secs),
            steady: Steady::new(send, &cfg.match_status),
            cfg,
            host_header,
            prog,
            admits,
            samples: Mutex::default(),
            rules: Mutex::default(),
        }
    }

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

    /// The answer to a made-up path. None when it may not be asked for, or
    /// the run is over.
    fn probe_made_up(&self, path: &str) -> Option<Answer> {
        if !(self.admits)(path) {
            return None;
        }
        self.probe(path)
    }

    fn samples_like(&self, path: &str, is_dir: bool) -> SharedSamples {
        let key = (parent_dir(path, is_dir), Kind::of(path, is_dir));
        self.samples.lock().entry(key).or_default().clone()
    }

    /// Whether `hit` is what the server says to any name of this kind. The
    /// made-up names are asked for when the first answer needs them; other
    /// threads with a name of this kind wait for them. An error when the
    /// server did not answer as at the start meanwhile.
    fn is_not_found(&self, path: &str, is_dir: bool, hit: &Answer) -> Result<bool, Checked> {
        if is_absent(hit.0.status) {
            return Ok(true);
        }
        let page = page_of(hit);
        let samples = self.samples_like(path, is_dir);
        let mut samples = samples.lock();
        let before = samples.taken;
        while !samples.enough() {
            let made_up = Kind::of(path, is_dir)
                .path(&parent_dir(path, is_dir), &made_up_name(samples.taken));
            let Some(answer) = self.probe_made_up(&made_up) else {
                break;
            };
            samples.add(&made_up, &answer);
        }
        // A firewall that stepped in just now would pass for "not found".
        if samples.taken > before && !samples.known.is_empty() {
            match (self.steady).check(std::time::Instant::now(), self.budget()) {
                Checked::Same => {}
                other => {
                    *samples = Samples::default();
                    return Err(other);
                }
            }
        }
        Ok(samples.known.explains(&page, name_of(path)))
    }

    /// Whether `page` is a "not found" page after all, with what `answers`
    /// to more made-up names add: a page can have changing parts that the
    /// first two samples happened to share.
    fn is_not_found_now(
        &self,
        path: &str,
        is_dir: bool,
        page: &Page,
        answers: &[(String, Answer)],
    ) -> bool {
        let samples = self.samples_like(path, is_dir);
        let mut samples = samples.lock();
        for (made_up, answer) in answers {
            if (samples.known).resembles(&page_of(answer), name_of(made_up)) {
                samples.add(made_up, answer);
            }
        }
        samples.known.explains(page, name_of(path))
    }

    /// A result, unless random letters added to its name get the same
    /// answer. When all names with some beginning get it, that beginning is
    /// the one result.
    fn settle(&self, path: &str, is_dir: bool, hit: Answer) -> Option<(String, Answer)> {
        let place = (parent_dir(path, is_dir), is_dir);
        let name = Name::of(path);
        let page = page_of(&hit);
        let is_known = |r: &Rule| {
            // The beginning alone is the result; its backup names are not.
            (name.stem != r.beginning || !matches!(name.rest, "" | "/"))
                && name.stem.starts_with(&r.beginning)
                && r.known.explains(&page, name_of(path))
        };
        if (self.rules.lock().get(&place)).is_some_and(|rules| rules.iter().any(is_known)) {
            return None;
        }
        let result = Some((path.to_string(), hit));
        let mut like_it = NotFound::default();
        let mut answers = Vec::new();
        for n in 0..2 {
            let made_up = name.like(name.stem.len(), &made_up_name(n));
            let Some(answer) = self.probe_made_up(&made_up) else {
                return result;
            };
            like_it.learn(page_of(&answer), &answer.2, name_of(&made_up));
            answers.push((made_up, answer));
            if !like_it.resembles(&page, name_of(path)) {
                return result;
            }
        }
        if !like_it.explains(&page, name_of(path)) {
            return result.filter(|_| !self.is_not_found_now(path, is_dir, &page, &answers));
        }
        // The shortest beginning whose names all get this answer.
        let cuts = name.cuts();
        let (mut from, mut to) = (0, cuts.len() - 1);
        while from < to {
            let middle = usize::midpoint(from, to);
            let made_up = name.like(cuts[middle], &unlike(&name.stem[cuts[middle]..]));
            let Some(answer) = self.probe_made_up(&made_up) else {
                return result;
            };
            if like_it.explains(&page_of(&answer), name_of(&made_up)) && !is_absent(answer.0.status)
            {
                to = middle;
            } else {
                from = middle + 1;
            }
        }
        if cuts[to] == 0 {
            // Any name gets it: the ending decides (`.php.bak`).
            return None;
        }
        self.rules.lock().entry(place).or_default().push(Rule {
            beginning: name.stem[..cuts[to]].to_string(),
            known: like_it,
        });
        let beginning = name.beginning(cuts[to], is_dir);
        if beginning == path || !(self.admits)(&beginning) {
            return result;
        }
        match self.probe(&beginning) {
            Some(answer) if !is_absent(answer.0.status) => Some((beginning, answer)),
            _ => result,
        }
    }

    /// One request, and for an answer that made-up names do not get, a
    /// check that the server still answers as at the start. None when the
    /// run is over; `Some(None)` when nothing is there. The result can be
    /// another path than the one asked for ([`Self::settle`]).
    fn probe_sure(&self, path: &str, is_dir: bool) -> Option<Option<(String, Answer)>> {
        for _ in 0..3 {
            let hit = self.probe(path)?;
            let since = std::time::Instant::now();
            let checked = match self.is_not_found(path, is_dir, &hit) {
                Ok(true) => {
                    // Every name is sent on to itself with a slash, so only
                    // that address can tell.
                    if !is_dir
                        && !self.cfg.slash_probe
                        && self.cfg.mode != DiscoverMode::FilesOnly
                        && redirects_to_dir(&hit.2, path, &self.host_header)
                    {
                        return self.probe_sure(&format!("{path}/"), true);
                    }
                    return Some(None);
                }
                Ok(false) => self.steady.check(since, self.budget()),
                Err(other) => other,
            };
            match checked {
                Checked::Same => return Some(self.settle(path, is_dir, hit)),
                Checked::Recovered => {}
                Checked::Changed => {
                    self.halted();
                    return None;
                }
            }
        }
        Some(None)
    }

    /// Ask for a made-up file in `folder`, whose answer says later whether
    /// the server still answers as at the start.
    fn take_control(&self, folder: &str) {
        let path = format!("{folder}{}.html", random_name());
        let Some(hit) = self.probe_made_up(&path) else {
            return;
        };
        if hit.0.status == 0 {
            return;
        }
        self.samples_like(&path, false).lock().add(&path, &hit);
        let head = hit.1.starts_with(b"HEAD ");
        let status = hit.0.status;
        let mut known = NotFound::default();
        known.learn(page_of(&hit), &hit.2, name_of(&path));
        let req = hit.1;
        self.steady.set_control(Control {
            request: Box::new(move || req.clone()),
            status,
            same: Box::new(move |resp| {
                let sig = sig_of(resp, head);
                let page = Page::read(resp, sig.status, sig.length, head);
                is_absent(sig.status) || known.resembles(&page, name_of(&path))
            }),
        });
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

    /// Probe `paths` with the configured thread count. `judge` gets each
    /// result (path, directory, signature, request, response) on the thread
    /// that read it, so a page that is no result is dropped at once and a
    /// result is reported at once. What `judge` keeps comes back in no
    /// particular order.
    fn probe_all<T: Send>(
        &self,
        paths: &[(String, bool)],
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
                        let Some(hit) = self.probe_sure(p, *d) else {
                            break;
                        };
                        let Some((at, (sig, req, resp))) = hit else {
                            continue;
                        };
                        let is_dir = *d || at.ends_with('/');
                        if let Some(kept) = judge(&at, is_dir, sig, req, resp) {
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

    /// The numbers next to each discovered file's number, and then next to
    /// those, so a series is followed as far as it goes. `asked` and `series`
    /// belong to the run, so no name is asked for twice and a series keeps to
    /// [`MAX_NUMBER_NEIGHBOURS`] names across waves.
    fn follow_numbers(
        &self,
        found_files: &[String],
        asked: &mut BTreeSet<String>,
        series: &mut HashMap<(String, String, String), usize>,
    ) {
        // A result is not asked for again.
        asked.extend(self.prog.found.lock().iter().map(|f| f.path.clone()));
        let mut queue: Vec<String> = found_files.to_vec();
        while !queue.is_empty() && !self.prog.stop.load(Ordering::SeqCst) {
            let mut todo: Vec<(String, bool)> = Vec::new();
            for file in std::mem::take(&mut queue) {
                let Some(n) = numbered_variants(&file) else {
                    continue;
                };
                let tried = series.entry((n.folder, n.before, n.after)).or_default();
                for path in n.names {
                    if *tried >= MAX_NUMBER_NEIGHBOURS {
                        break;
                    }
                    if asked.insert(path.clone()) {
                        *tried += 1;
                        todo.push((path, false));
                    }
                }
            }
            if todo.is_empty() {
                break;
            }
            queue = self.probe_all(&todo, |path, is_dir, sig, req, resp| {
                if passes_filters(sig, &self.cfg) && self.record(path, is_dir, sig, req, resp) {
                    return Some(path.to_string());
                }
                None
            });
        }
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
        // Linked entries (path, is_dir) for the next wave, and all so far.
        let mut linked: BTreeSet<(String, bool)> = BTreeSet::new();
        let mut linked_before: BTreeSet<String> = BTreeSet::new();
        // Every path the run plans or asks for, so none is asked twice, and
        // how many neighbours each number series has had.
        let mut asked: BTreeSet<String> = BTreeSet::new();
        let mut number_series: HashMap<(String, String, String), usize> = HashMap::new();
        // What the results teach the run while it goes (#2459).
        let mut learned = Learned::new(&self.cfg);
        // Case: Insensitive dedupes lower case from the start; AutoDetect
        // decides on the first discovered file.
        let mut case_insensitive = self.cfg.case == CaseMode::Insensitive;
        let mut case_known = self.cfg.case != CaseMode::AutoDetect;
        let depth_of = |dir: &str| dir.matches('/').count().saturating_sub(base_depth);
        // A folder the site map knows is walked, not only named (#2459).
        if self.cfg.recurse && self.cfg.test_observed_names {
            for dir in &self.cfg.known_dirs {
                let dir = if dir.ends_with('/') {
                    dir.clone()
                } else {
                    format!("{dir}/")
                };
                if dir.starts_with(&start) && depth_of(&dir) <= self.cfg.max_depth {
                    queue.push(dir);
                }
            }
        }
        // Each folder is walked once and gets only what was learned since it
        // last was, and the learned names and extensions are capped, so the
        // catch-up adds a bounded amount of work and the run ends.
        loop {
            if self.prog.stop.load(Ordering::SeqCst) {
                break;
            }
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
                [] => "names from results".into(),
            };
            let mut todo: Vec<(String, bool)> = wave
                .iter()
                .flat_map(|d| candidates(d, &self.cfg, case_insensitive))
                .collect();
            let extensions = learned.extensions_in_use(&self.cfg);
            for dir in &visited {
                todo.extend(learned.catch_up(dir, &self.cfg, &extensions, case_insensitive));
            }
            todo.extend(std::mem::take(&mut linked));
            let mut seen_todo = BTreeSet::new();
            todo.retain(|(p, _)| seen_todo.insert(p.clone()) && asked.insert(p.clone()));
            if !self.steady.has_control() {
                self.take_control(wave.first().unwrap_or(&start));
            }
            if todo.is_empty() {
                break;
            }
            let mut hits = self.probe_all(&todo, |path, is_dir, sig, req, resp| {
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
                let mut recorded = None;
                // A filtered directory is still walked: the filters hide
                // entries from the results, they do not prune the tree.
                if passes_filters(sig, &self.cfg) {
                    if self.record(path, is_dir, sig, req, resp) {
                        is_file = !is_dir && walk.is_none();
                        recorded = Some(is_dir);
                    } else {
                        walk = None;
                    }
                }
                Some(Hit {
                    path: path.to_string(),
                    walk,
                    is_file,
                    recorded,
                    links,
                })
            });
            // The next wave does not depend on which answer came first.
            hits.sort_by(|a, b| a.path.cmp(&b.path));
            let mut found_files = Vec::new();
            let mut links = Vec::new();
            for hit in hits {
                if let Some(is_dir) = hit.recorded {
                    learned.learn(&hit.path, is_dir);
                }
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
                        && linked_before.insert(path.clone())
                    {
                        linked.insert((path, is_dir));
                    }
                }
            }
            if !case_known && let Some(f) = found_files.first() {
                let upper = flip_case(f);
                if upper != *f
                    && let Some(hit) = self.probe(&upper)
                {
                    case_insensitive = self.is_not_found(&upper, false, &hit) == Ok(false);
                    case_known = true;
                }
            }
            let vars: Vec<(String, bool)> = found_files
                .iter()
                .flat_map(|f| variants(f, &self.cfg))
                .filter(|p| asked.insert(p.clone()))
                .map(|p| (p, false))
                .collect();
            self.probe_all(&vars, |path, is_dir, sig, req, resp| {
                if passes_filters(sig, &self.cfg) {
                    self.record(path, is_dir, sig, req, resp);
                }
                None::<()>
            });
            if self.cfg.test_numbers {
                self.follow_numbers(&found_files, &mut asked, &mut number_series);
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
        Run::new(cfg, host_header, send, admits, p).run();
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

    /// `results`, and the paths asked for, in order.
    fn asked_and_found(
        cfg: DiscoveryConfig,
        site: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    ) -> (Vec<String>, Vec<String>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let send: Sender = Arc::new(move |req: &[u8]| {
            let path = path_of(req);
            seen.lock().push(path.clone());
            Ok(site(&path))
        });
        let prog = Arc::new(Progress::default());
        let all: Admits = Arc::new(|_| true);
        Run::new(cfg, "example.test".into(), send, all, prog.clone()).run();
        let found = prog.found.lock().iter().map(|f| f.path.clone()).collect();
        let asked = asked.lock().clone();
        (asked, found)
    }

    /// How often `path` was asked for.
    fn times(asked: &[String], path: &str) -> usize {
        asked.iter().filter(|p| *p == path).count()
    }

    /// A name the run made up: twelve random letters, of its control request
    /// and of the samples that show what a "not found" answer looks like.
    fn made_up(path: &str) -> bool {
        let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let stem = name.split('.').next().unwrap_or(name);
        stem.len() == 12 && stem.bytes().all(|b| b.is_ascii_lowercase())
    }

    /// What the site map shows for a site that sent `/a/report.do`: the name,
    /// the extension and the folder.
    fn site_map_of_report() -> Observed {
        let shared = crate::net::Shared::new();
        shared.add_crawl_items([crate::net::HistEntry {
            host: "site.test".into(),
            port: 80,
            path: "/a/report.do".into(),
            status: "200".into(),
            ..Default::default()
        }]);
        observed_on_site(&shared, "http://site.test", "/")
    }

    /// `cfg` for the tests here: one thread, no variants and no numbers, and
    /// the options of #2459 as the test wants them.
    fn learning_cfg(files: &[&str], dirs: &[&str], extensions: &[&str]) -> DiscoveryConfig {
        DiscoveryConfig {
            file_words: files.iter().map(|w| w.to_string()).collect(),
            dir_words: dirs.iter().map(|w| w.to_string()).collect(),
            extensions: extensions.iter().map(|e| e.to_string()).collect(),
            test_no_extension: false,
            test_variants: false,
            test_numbers: false,
            case: CaseMode::Sensitive,
            threads: 1,
            ..Default::default()
        }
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
            test_numbers: false,
            threads: 1,
            ..Default::default()
        };
        let all: Admits = Arc::new(|_| true);
        Run::new(cfg, "example.test".into(), send, all, prog.clone()).run();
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
            test_numbers: false,
            case: CaseMode::Sensitive,
            slash_probe: false,
            head_first: true,
            threads: 1,
            ..Default::default()
        };
        let prog = Arc::new(Progress::default());
        let all: Admits = Arc::new(|_| true);
        Run::new(cfg, "example.test".into(), send, all, prog.clone()).run();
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

    /// The numbers next to a found number, in the same place: leading zeros
    /// kept, nothing below 0, ids and folders left alone. (path, first
    /// neighbour, last neighbour, how many, the number's own name)
    #[test]
    fn numbers_next_to_a_name_keep_their_leading_zeros() {
        let n = numbered_variants("/a/b/img007.png").unwrap();
        assert_eq!(
            (n.folder.as_str(), n.before.as_str(), n.after.as_str()),
            ("/a/b/", "img", ".png")
        );
        let cases: &[(&str, &str, &str, usize, &str)] = &[
            (
                "/img007.png",
                "/img000.png",
                "/img017.png",
                17,
                "/img007.png",
            ),
            ("/a1.txt", "/a0.txt", "/a11.txt", 11, "/a1.txt"),
            (
                "/chap099.txt",
                "/chap089.txt",
                "/chap109.txt",
                20,
                "/chap099.txt",
            ),
            (
                "/img07-2024.png",
                "/img07-2014.png",
                "/img07-2034.png",
                20,
                "/img07-2024.png",
            ),
            ("/song.mp3", "", "", 0, ""),
            ("/v2/readme.txt", "", "", 0, ""),
            ("/id1234567890.txt", "", "", 0, ""),
        ];
        for (path, first, last, count, itself) in cases {
            let names = numbered_variants(path).map(|n| n.names).unwrap_or_default();
            assert_eq!(names.len(), *count, "{path}: {names:?}");
            assert_eq!(
                names.first().map(String::as_str).unwrap_or(""),
                *first,
                "{path}"
            );
            assert_eq!(
                names.last().map(String::as_str).unwrap_or(""),
                *last,
                "{path}"
            );
            assert!(!names.iter().any(|n| n == itself), "{path}: {names:?}");
        }
        let widened = numbered_variants("/chap099.txt").unwrap().names;
        assert!(widened.contains(&"/chap100.txt".to_string()), "{widened:?}");
    }

    fn redirect(to: &str) -> Vec<u8> {
        format!("HTTP/1.1 302 X\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n").into_bytes()
    }

    /// The results of a run with `words` against `site`, sorted.
    fn results(
        words: &[&str],
        site: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
        change: impl Fn(&mut DiscoveryConfig),
        admits: Admits,
    ) -> Vec<String> {
        let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        let mut cfg = DiscoveryConfig {
            file_words: words.clone(),
            dir_words: words,
            extensions: vec!["php".into(), "txt".into()],
            case: CaseMode::Sensitive,
            threads: 4,
            ..Default::default()
        };
        change(&mut cfg);
        let prog = Arc::new(Progress::default());
        let send: Sender = Arc::new(move |req: &[u8]| Ok(site(&path_of(req))));
        Run::new(cfg, "example.test".into(), send, admits, prog.clone()).run();
        assert_eq!(*prog.error.lock(), None);
        let mut found: Vec<String> = prog.found.lock().iter().map(|f| f.path.clone()).collect();
        found.sort();
        found
    }

    fn found(
        words: &[&str],
        site: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    ) -> Vec<String> {
        results(words, site, |_| {}, Arc::new(|_| true))
    }

    const COMMON: &[&str] = &["about", "blog", "cart", "news", ".env", ".git/config"];

    fn with_common(words: &[&'static str]) -> Vec<&'static str> {
        [COMMON, words].concat()
    }

    /// Every path without a dot gets the start page; the rest is 404.
    #[test]
    fn the_start_page_of_a_single_page_app_is_no_result() {
        let site = |p: &str| match p {
            "/health" => answer(200, "ok"),
            "/robots.txt" => answer(200, "User-agent: *"),
            p if name_of(p).contains('.') => answer(404, ""),
            _ => answer(200, &"<div id=root></div>".repeat(50)),
        };
        let words = with_common(&["health", "robots"]);
        assert_eq!(found(&words, site), ["/health", "/robots.txt"]);
    }

    /// The handler of an extension sends every name to the login.
    #[test]
    fn an_extension_whose_every_name_is_redirected_is_no_result() {
        let site = |p: &str| match p {
            "/info.php" => answer(200, "phpinfo"),
            "/logout.php" => redirect("/"),
            "/news.txt" => answer(200, "news"),
            p if p.ends_with(".php") => redirect(&format!("/login.php?next={p}")),
            _ => answer(404, ""),
        };
        let words = with_common(&["info", "logout"]);
        let want = ["/info.php", "/logout.php", "/news.txt"];
        assert_eq!(found(&words, site), want);
    }

    /// A rule on the beginning of a name is one result, named after what
    /// the rule is for, whichever name met it first.
    #[test]
    fn names_refused_for_their_beginning_are_one_result() {
        let site = |p: &str| match p {
            "/server-status" => answer(403, "Forbidden"),
            p if p.starts_with("/.ht") || p.starts_with("/admin") => answer(403, "Forbidden"),
            _ => answer(404, ""),
        };
        let words = with_common(&[
            "administrator",
            "adminpanel",
            "admin1",
            ".htaccess",
            ".htpasswd",
            "server-status",
        ]);
        let want = ["/admin", "/admin/", "/server-status"];
        assert_eq!(found(&words, site), want);
    }

    /// Where a rule begins is found with random names, one of which could
    /// happen to go on as the real one does.
    #[test]
    fn a_made_up_name_does_not_go_on_as_the_real_one() {
        for _ in 0..2_000 {
            assert!(!unlike("nistrator").starts_with('n'));
            assert!(!unlike("Nistrator").starts_with('n'));
        }
        assert_eq!(unlike("").len(), 12);
    }

    /// The "not found" page repeats the name and has a part that changes.
    #[test]
    fn a_not_found_page_with_changing_text_is_no_result() {
        let turn = AtomicUsize::new(0);
        let footer = "<p>always here</p>".repeat(80);
        let site = move |p: &str| {
            let quote = ["alpha beta", "gamma delta", "epsilon zeta", "eta theta"]
                [turn.fetch_add(1, Ordering::SeqCst) % 4];
            match p {
                "/status" => answer(200, &format!("<h1>Service is up</h1>{quote}{footer}")),
                p => answer(200, &format!("<h1>Could not find {p}</h1>{quote}{footer}")),
            }
        };
        assert_eq!(found(&with_common(&["status"]), site), ["/status"]);
    }

    /// With one request per word, a server that adds the slash to every
    /// name still gives its directories.
    #[test]
    fn a_slash_added_to_every_name_does_not_hide_the_directories() {
        let site = |p: &str| match p {
            "/blog/" => answer(200, "the blog"),
            p if p.ends_with('/') || name_of(p).contains('.') => answer(404, ""),
            p => redirect(&format!("{p}/")),
        };
        let one = |c: &mut DiscoveryConfig| c.slash_probe = false;
        let got = results(COMMON, site, one, Arc::new(|_| true));
        assert_eq!(got, ["/blog/"]);
    }

    /// A folder outside the scope ended the run without a word.
    #[test]
    fn an_excluded_folder_does_not_end_the_run() {
        let site = |p: &str| match p {
            "/admin" => redirect("/admin/"),
            "/admin/" | "/blog/" | "/blog/news.txt" => answer(200, "here"),
            _ => answer(404, ""),
        };
        let admits: Admits = Arc::new(|p: &str| !(p.starts_with("/admin/") && p.len() > 7));
        let words = with_common(&["admin"]);
        let got = results(&words, site, |_| {}, admits);
        assert_eq!(got, ["/admin", "/admin/", "/blog/", "/blog/news.txt"]);
    }

    /// A link to a file in a folder that itself answers 404.
    #[test]
    fn a_linked_file_is_tried_though_its_folder_is_not_found() {
        let site = |p: &str| match p {
            "/news.txt" => answer(200, "<a href='/old/deep/file.txt'>x</a>"),
            "/old/deep/file.txt" => answer(200, "deep"),
            _ => answer(404, ""),
        };
        let links = |c: &mut DiscoveryConfig| c.extract_links = true;
        let got = results(COMMON, site, links, Arc::new(|_| true));
        assert_eq!(got, ["/news.txt", "/old/deep/file.txt"]);
    }

    /// #2459: a run takes 20 extensions of the site map at most, so those the
    /// site uses most come first, and what is no extension takes no place.
    #[test]
    fn the_extensions_a_site_uses_most_come_first() {
        let shared = crate::net::Shared::new();
        let paths = [
            ("/api/v1.2", "200"),
            ("/a.Do", "200"),
            ("/b.do", "200"),
            ("/c.asp", "200"),
            ("/gone.old", "404"),
            ("/x.y z", "200"),
        ];
        shared.add_crawl_items(paths.map(|(path, status)| crate::net::HistEntry {
            host: "site.test".into(),
            port: 80,
            path: path.into(),
            status: status.into(),
            ..Default::default()
        }));
        let seen = observed_on_site(&shared, "http://site.test", "/");
        assert_eq!(seen.extensions, ["do", "asp"]);
    }

    /// #2459: the site map shows `/a/report.do`, so the run tries the `.do`
    /// extension its word list does not have, and searches the folder `/a/`
    /// itself: the report in the other folder is found.
    #[test]
    fn the_site_map_teaches_an_extension_and_a_folder() {
        let obs = site_map_of_report();
        assert_eq!(obs.files, ["report"]);
        assert_eq!(obs.extensions, ["do"]);
        assert_eq!(obs.folders, ["/a/"]);
        let mut cfg = learning_cfg(&["report"], &["b"], &[]);
        cfg.observed_extensions = obs.extensions;
        cfg.known_dirs = obs.folders;
        let site = |p: &str| match p {
            "/a/" | "/b/" | "/a/report.do" | "/b/report.do" => answer(200, "here"),
            _ => answer(404, ""),
        };
        let (asked, found) = asked_and_found(cfg, site);
        assert_eq!(found, ["/b/", "/a/report.do", "/b/report.do"]);
        // The folder the site map knows was searched: the report in it was
        // asked for, and neither report twice.
        assert_eq!(times(&asked, "/a/report.do"), 1);
        assert_eq!(times(&asked, "/b/report.do"), 1);
    }

    /// #2459: a name found in the last folder is tried in the first one,
    /// which the run has walked already.
    #[test]
    fn a_name_found_in_the_last_folder_is_tried_in_the_first() {
        let site = |p: &str| match p {
            "/a/" => answer(200, "a"),
            "/b/" => answer(200, "<a href='extra.do'>x</a>"),
            "/b/extra.do" | "/a/extra.do" => answer(200, "found"),
            _ => answer(404, ""),
        };
        let mut cfg = learning_cfg(&["index"], &["a", "b"], &["php"]);
        cfg.extract_links = true;
        let (asked, found) = asked_and_found(cfg, site);
        assert_eq!(found, ["/a/", "/b/", "/b/extra.do", "/a/extra.do"]);
        assert_eq!(times(&asked, "/a/extra.do"), 1);
    }

    /// #2459: with the option off, a name found in one folder is not tried in
    /// the others.
    #[test]
    fn names_are_not_learned_when_turned_off() {
        let site = |p: &str| match p {
            "/a/" => answer(200, "a"),
            "/b/" => answer(200, "<a href='extra.do'>x</a>"),
            "/b/extra.do" | "/a/extra.do" => answer(200, "found"),
            _ => answer(404, ""),
        };
        let mut cfg = learning_cfg(&["index"], &["a", "b"], &["php"]);
        cfg.extract_links = true;
        cfg.learn_names = false;
        let (asked, found) = asked_and_found(cfg, site);
        assert_eq!(found, ["/a/", "/b/", "/b/extra.do"]);
        assert_eq!(times(&asked, "/a/extra.do"), 0);
    }

    /// #2459: an extension on the "except" list is not tried; without the
    /// list the same run finds it.
    #[test]
    fn an_extension_on_the_except_list_is_not_asked_for() {
        let site = |p: &str| match p {
            "/index.do" => answer(200, "yes"),
            _ => answer(404, ""),
        };
        let mut cfg = learning_cfg(&["index"], &[], &["php"]);
        cfg.observed_extensions = vec!["do".into()];
        cfg.extensions_except = vec!["do".into()];
        let (asked, found) = asked_and_found(cfg, site);
        assert_eq!(times(&asked, "/index.do"), 0);
        assert!(found.is_empty(), "{found:?}");
        let mut cfg = learning_cfg(&["index"], &[], &["php"]);
        cfg.observed_extensions = vec!["do".into()];
        let (asked, found) = asked_and_found(cfg, site);
        assert_eq!(times(&asked, "/index.do"), 1);
        assert_eq!(found, ["/index.do"]);
    }

    /// #2459: a name that is no result is not learned, so it is not tried in
    /// the other folders.
    #[test]
    fn a_name_that_is_no_result_is_not_learned() {
        let site = |p: &str| match p {
            "/a/" => answer(200, "<a href='ghost.do'>x</a>"),
            _ => answer(404, ""),
        };
        let mut cfg = learning_cfg(&["index"], &["a"], &["php"]);
        cfg.extract_links = true;
        let (asked, found) = asked_and_found(cfg, site);
        assert_eq!(found, ["/a/"]);
        assert_eq!(times(&asked, "/a/ghost.do"), 1);
        assert_eq!(times(&asked, "/ghost.do"), 0);
        assert_eq!(times(&asked, "/ghost.php"), 0);
    }

    /// #2459: a path is asked for once per run, though the site map's folder
    /// is also a word and a link from the last folder names a path the word
    /// list tried in the first.
    #[test]
    fn no_path_is_asked_for_twice() {
        let site = |p: &str| match p {
            "/a/" => answer(200, "<a href='/deep/'>x</a>"),
            "/deep/" => answer(200, "<a href='/a/extra.php'>y</a>"),
            _ => answer(404, ""),
        };
        let mut cfg = learning_cfg(&["extra"], &["a"], &["php"]);
        cfg.extract_links = true;
        cfg.known_dirs = vec!["/a/".into()];
        let (asked, found) = asked_and_found(cfg, site);
        assert_eq!(found, ["/a/", "/deep/"]);
        assert_eq!(times(&asked, "/a/"), 1);
        assert_eq!(times(&asked, "/a/extra.php"), 1);
        // Only the run's own made-up probes are asked for more than once.
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for p in &asked {
            *counts.entry(p.as_str()).or_default() += 1;
        }
        let twice: Vec<&&str> = counts
            .iter()
            .filter(|(_, n)| **n > 1)
            .map(|(p, _)| p)
            .collect();
        assert!(twice.iter().all(|p| made_up(p)), "{twice:?}");
    }
}
