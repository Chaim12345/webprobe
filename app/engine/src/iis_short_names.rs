//! IIS short file names: find out whether a server gives away the 8.3
//! names of its files and folders, and list them.
//!
//! Windows keeps a short name (`DOCUME~1`, `WEBCON~1.BAK`) beside every
//! name that does not fit eight characters and a three-character
//! extension. IIS answers a path that holds a wildcard and a tilde in one
//! way when a short name matches it and in another when none does, with
//! some method and some ending of the URL. That difference is an oracle:
//! `/a*~1*/a.aspx` says whether a short name starts with A, and asking
//! letter by letter spells the names out. A short name gives the first six
//! characters of the real name and three of its extension, which is often
//! enough to guess a backup file or an admin folder.
//!
//! The run has two steps. Detection tries methods and endings until the
//! answer to `*~1*` (matches any short name) differs from the answer to a
//! made-up name that matches none, twice over. Listing then asks for one
//! more character at a time. Every request is counted against the cap,
//! waits while the run is paused and for the delay between requests, and
//! is sent only if the scope admits its URL when it is about to go.
//!
//! Shared by the desktop's "List IIS short names" site-map action,
//! `webprobe-headless shortnames` and the `iis_short_names` agent tool.

use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;

use crate::steady::{Sender, status_of};

/// The characters a short name is tried with by default: letters, digits,
/// underscore and hyphen.
pub const COMMON_CHARS: &str = "abcdefghijklmnopqrstuvwxyz0123456789_-";
/// The other characters a short name can hold. Rare, and each costs a
/// request at every position, so they are tried only when asked for.
pub const RARE_CHARS: &str = "$()&!#%'@^`{}";

/// How a URL ends after the pattern, most telling first. IIS looks the
/// folder up before it decides what to do with the file under it.
const ENDINGS: [&str; 8] = [
    "/a.aspx",
    "/a.asp",
    "/a.ashx",
    "/a.asmx",
    "/a.shtml",
    "/a.config",
    "/a.jpg",
    "/webresource.axd",
];
/// The methods tried in detection. All are read-only for a path that does
/// not exist; none carries a body.
const METHODS: [&str; 4] = ["GET", "OPTIONS", "HEAD", "TRACE"];

/// Most characters before the tilde of a short name.
const NAME_MAX: usize = 6;
/// Most characters of a short name's extension.
const EXT_MAX: usize = 3;
/// The highest number after the tilde that is asked for.
const TILDE_MAX: u32 = 9;
/// Answers that are neither of the two known ones, after which a run ends.
const ODD_MAX: usize = 20;
/// Requests in a row without an answer, after which a run ends.
const FAILED_IN_A_ROW_MAX: usize = 10;

#[derive(Clone, Debug)]
pub struct ShortNameConfig {
    /// Requests at once.
    pub threads: usize,
    /// Cap on requests; 0 means none.
    pub max_requests: usize,
    /// Wait between the starts of two requests.
    pub delay: Duration,
    /// Try [`RARE_CHARS`] too.
    pub rare_chars: bool,
    /// Stop listing after this many names; 0 means no limit.
    pub max_names: usize,
}

/// The request cap a run starts with.
pub const DEFAULT_MAX_REQUESTS: usize = 10_000;
pub const MAX_THREADS: usize = 32;

impl Default for ShortNameConfig {
    fn default() -> Self {
        Self {
            threads: 8,
            max_requests: DEFAULT_MAX_REQUESTS,
            delay: Duration::ZERO,
            rare_chars: false,
            max_names: 500,
        }
    }
}

/// A short name that was spelled out.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ShortName {
    /// The name as Windows holds it: `WEBCON~1.BAK`.
    pub name: String,
    /// The folder it is in and the name: `/app/WEBCON~1.BAK`.
    pub path: String,
    /// It has an extension. A name without one is a folder, or a file
    /// without an extension.
    pub has_extension: bool,
}

/// What told a match from no match.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Detection {
    pub method: String,
    /// What follows the pattern in the URL.
    pub ending: String,
    /// The status when a short name matches, and when none does.
    pub match_status: u16,
    pub no_match_status: u16,
    /// The statuses are the same and the bodies tell the two apart.
    pub by_body: bool,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ShortNameRun {
    /// `None`: no difference was found, so the behaviour is not there (or
    /// the folder holds no name with a short form).
    pub detection: Option<Detection>,
    pub names: Vec<ShortName>,
    pub sent: usize,
    /// Requests that got no answer.
    pub failed: usize,
    /// Why the run ended before it was through, if it did.
    pub stopped: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShortNameError {
    #[error("not a URL: {0}")]
    NotUrl(String),
    #[error("{0} is out of scope")]
    OutOfScope(String),
    #[error("no answer from the server: {0}")]
    NoAnswer(String),
}

/// Pause, resume and stop of one run, and what it has done so far. The
/// window that started the run and the run itself both hold it.
#[derive(Default)]
pub struct Control {
    /// This run is over: it was stopped from its window, or ended by
    /// itself (the cap, the scope, a server that cannot be read).
    over: AtomicBool,
    /// A stop someone else holds (an agent task's cancel). It is read,
    /// never written: a run that ends by itself must not end its caller.
    outside: Option<Arc<AtomicBool>>,
    paused: StdMutex<bool>,
    changed: Condvar,
    sent: AtomicUsize,
    found: Mutex<Vec<ShortName>>,
    /// When the last request was let go, for the delay between requests.
    last_start: Mutex<Option<Instant>>,
}

impl Control {
    pub fn new() -> Self {
        Self::default()
    }

    /// A control that also stops when `stop` is set by someone else. The
    /// run only reads that flag.
    pub fn with_stop(stop: Arc<AtomicBool>) -> Self {
        Self {
            outside: Some(stop),
            ..Self::default()
        }
    }

    pub fn pause(&self) {
        *self.paused.lock().unwrap_or_else(|e| e.into_inner()) = true;
    }

    pub fn resume(&self) {
        *self.paused.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.changed.notify_all();
    }

    /// End this run. A flag given to [`Control::with_stop`] is left as it
    /// is.
    pub fn stop(&self) {
        self.over.store(true, Ordering::SeqCst);
        self.changed.notify_all();
    }

    pub fn is_paused(&self) -> bool {
        *self.paused.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn stopped(&self) -> bool {
        self.over.load(Ordering::SeqCst)
            || self
                .outside
                .as_ref()
                .is_some_and(|stop| stop.load(Ordering::SeqCst))
    }

    /// Requests sent so far.
    pub fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }

    /// The names found so far.
    pub fn found(&self) -> Vec<ShortName> {
        self.found.lock().clone()
    }

    /// Wait until a request may start: not while paused, and `delay` after
    /// the one before. False when the run was stopped meanwhile. The stop
    /// flag may be set by a holder that cannot wake this, so the wait
    /// looks at it again every 100 ms.
    fn wait_for_turn(&self, delay: Duration) -> bool {
        let tick = Duration::from_millis(100);
        let mut paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.stopped() {
                return false;
            }
            if *paused {
                paused = self
                    .changed
                    .wait_timeout(paused, tick)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
                continue;
            }
            let wait = {
                let mut last = self.last_start.lock();
                let now = Instant::now();
                match *last {
                    Some(at) if now < at + delay => at + delay - now,
                    _ => {
                        *last = Some(now);
                        return true;
                    }
                }
            };
            paused = self
                .changed
                .wait_timeout(paused, wait.min(tick))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// What an answer looks like for the comparison: its status, and its body
/// without the text of the request, which error pages like to repeat.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shape {
    status: u16,
    body: u64,
}

fn shape(resp: &[u8], sent: &[&str]) -> Shape {
    use std::hash::{Hash, Hasher};
    let head = webprobe_support::util::parse_http(resp)
        .head_len
        .min(resp.len());
    let mut body = String::from_utf8_lossy(&resp[head..]).to_ascii_lowercase();
    for text in sent {
        let text = text.to_ascii_lowercase();
        if !text.is_empty() {
            body = body.replace(&text, "");
        }
    }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    body.hash(&mut h);
    Shape {
        status: status_of(resp),
        body: h.finish(),
    }
}

/// A pattern as it goes into the URL. The wildcards and the characters a
/// path may hold stay; the rest is percent-encoded. `?` stands for one
/// character and has to be encoded, or it would start the query.
fn in_url(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    for c in pattern.bytes() {
        if c.is_ascii_alphanumeric() || b"*~._-!$'()@".contains(&c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

/// What one question came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Match,
    NoMatch,
    /// Neither known answer, no answer, or the run ended first.
    Unknown,
}

/// How the two answers are told apart, once detection found a way.
struct Oracle {
    method: &'static str,
    ending: &'static str,
    hit: Shape,
    miss: Shape,
}

impl Oracle {
    fn by_body(&self) -> bool {
        self.hit.status == self.miss.status
    }

    fn read(&self, got: &Shape) -> Answer {
        if self.by_body() {
            if *got == self.hit {
                Answer::Match
            } else if *got == self.miss {
                Answer::NoMatch
            } else {
                Answer::Unknown
            }
        } else if got.status == self.hit.status {
            Answer::Match
        } else if got.status == self.miss.status {
            Answer::NoMatch
        } else {
            Answer::Unknown
        }
    }
}

/// Whether the scope admits a URL, asked before each request.
pub type Gate<'a> = &'a (dyn Fn(&str) -> bool + Sync);

/// One run against one folder of one server.
struct Probe<'a> {
    /// `scheme://host[:port]`, for the scope question.
    origin: &'a str,
    /// The `Host` header.
    host: &'a str,
    /// The folder, with a slash at both ends.
    dir: &'a str,
    cfg: &'a ShortNameConfig,
    send: &'a Sender,
    gate: Gate<'a>,
    control: &'a Control,
    failed: AtomicUsize,
    failed_in_a_row: AtomicUsize,
    odd: AtomicUsize,
    /// Why the run cannot go on, once it cannot.
    why: Mutex<Option<String>>,
}

impl Probe<'_> {
    fn end(&self, why: String) {
        let mut slot = self.why.lock();
        if slot.is_none() {
            *slot = Some(why);
        }
        drop(slot);
        self.control.stop();
    }

    fn ended(&self) -> bool {
        self.control.stopped()
    }

    /// Send one request for `pattern`, if the run may still send one. The
    /// answer's shape, or `None` when nothing was sent or nothing came.
    fn ask(&self, method: &str, ending: &str, pattern: &str) -> Option<Shape> {
        if !self.control.wait_for_turn(self.cfg.delay) {
            return None;
        }
        let in_path = in_url(pattern);
        let target = format!("{}{in_path}{ending}", self.dir);
        let url = format!("{}{target}", self.origin);
        // The scope is asked now, not at the start: a rule added or taken
        // away while the run goes on counts for the very next request.
        if !(self.gate)(&url) {
            self.end(format!("{url} is out of scope"));
            return None;
        }
        let n = self.control.sent.fetch_add(1, Ordering::SeqCst);
        if self.cfg.max_requests != 0 && n >= self.cfg.max_requests {
            self.control.sent.fetch_sub(1, Ordering::SeqCst);
            self.end(format!("Request cap of {} reached", self.cfg.max_requests));
            return None;
        }
        let request = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (WebProbe)\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.host
        );
        match (self.send)(request.as_bytes()) {
            Ok(resp) => {
                self.failed_in_a_row.store(0, Ordering::SeqCst);
                Some(shape(&resp, &[&target, &in_path, pattern]))
            }
            Err(e) => {
                self.failed.fetch_add(1, Ordering::SeqCst);
                if self.failed_in_a_row.fetch_add(1, Ordering::SeqCst) + 1 >= FAILED_IN_A_ROW_MAX {
                    self.end(format!("no answer from the server: {e}"));
                }
                None
            }
        }
    }

    /// Whether a short name matches `pattern`. An answer that is neither
    /// known one is asked for once more; a server that keeps giving such
    /// answers ends the run, because nothing it says can be read.
    fn matches(&self, oracle: &Oracle, pattern: &str) -> Answer {
        for _ in 0..2 {
            let Some(got) = self.ask(oracle.method, oracle.ending, pattern) else {
                if self.ended() {
                    return Answer::Unknown;
                }
                continue;
            };
            match oracle.read(&got) {
                Answer::Unknown => {}
                known => return known,
            }
        }
        if !self.ended() && self.odd.fetch_add(1, Ordering::SeqCst) + 1 >= ODD_MAX {
            self.end(format!(
                "the server gave {ODD_MAX} answers that are neither of the two it gave at the start"
            ));
        }
        Answer::Unknown
    }

    /// [`Self::matches`] for many patterns, `cfg.threads` at a time.
    fn matches_all(&self, oracle: &Oracle, patterns: &[String]) -> Vec<Answer> {
        let next = AtomicUsize::new(0);
        let out = Mutex::new(vec![Answer::Unknown; patterns.len()]);
        let threads = self.cfg.threads.clamp(1, MAX_THREADS).min(patterns.len());
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    let _tool = crate::net::tool_scope("Target");
                    loop {
                        if self.ended() {
                            break;
                        }
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        let Some(pattern) = patterns.get(i) else {
                            break;
                        };
                        let answer = self.matches(oracle, pattern);
                        out.lock()[i] = answer;
                    }
                });
            }
        });
        out.into_inner()
    }

    /// Find a method and an ending with which a pattern that matches every
    /// short name is answered differently from one that matches none.
    /// Statuses that differ are preferred to bodies that differ.
    fn detect(&self) -> Option<Oracle> {
        let salt = webprobe_support::util::now_secs() & 0xffff;
        // Ten characters before the tilde: no short name is that long.
        let none = |n: u32| format!("zq{salt:04x}{n:04}*~1*");
        let mut by_body: Option<Oracle> = None;
        for ending in ENDINGS {
            for method in METHODS {
                // Four answers: a match and none, and both once more with
                // another made-up name, because the difference has to hold.
                let asks = ["*~1*".to_string(), none(1), "*~1*".to_string(), none(2)];
                let mut got = Vec::new();
                for (i, pattern) in asks.iter().enumerate() {
                    if self.ended() {
                        return None;
                    }
                    match self.ask(method, ending, pattern) {
                        Some(shape) => got.push(shape),
                        None => break,
                    }
                    // Alike after two: this method and ending tell nothing.
                    if i == 1 && got[0] == got[1] {
                        break;
                    }
                }
                let [hit, miss, hit_again, miss_again] = got.as_slice() else {
                    continue;
                };
                let oracle = Oracle {
                    method,
                    ending,
                    hit: hit.clone(),
                    miss: miss.clone(),
                };
                if hit.status != miss.status {
                    // Statuses decide; a body that changes from answer to
                    // answer does not matter then.
                    if hit_again.status == hit.status && miss_again.status == miss.status {
                        return Some(oracle);
                    }
                } else if hit_again == hit && miss_again == miss {
                    by_body.get_or_insert(oracle);
                }
            }
        }
        by_body
    }

    fn chars(&self) -> Vec<char> {
        let mut all: Vec<char> = COMMON_CHARS.chars().collect();
        if self.cfg.rare_chars {
            all.extend(RARE_CHARS.chars());
        }
        all
    }

    /// The parts before the tilde of every short name: `WEBCON` of
    /// `WEBCON~1.BAK`. A prefix is taken further while some name goes on
    /// after it.
    fn bases(&self, oracle: &Oracle, single: bool) -> Vec<String> {
        let chars = self.chars();
        let mut bases = Vec::new();
        let mut open = vec![String::new()];
        while let Some(prefix) = open.pop() {
            if self.ended() {
                break;
            }
            let patterns: Vec<String> = chars.iter().map(|c| format!("{prefix}{c}*~1*")).collect();
            let hits = self.matches_all(oracle, &patterns);
            let found: Vec<String> = chars
                .iter()
                .zip(hits)
                .filter(|(_, a)| *a == Answer::Match)
                .map(|(c, _)| format!("{prefix}{c}"))
                .collect();
            for name in found {
                if name.len() >= NAME_MAX {
                    bases.push(name);
                    continue;
                }
                // Is this the whole part, and does a longer one start so?
                let mut asks = vec![format!("{name}~1*")];
                if single {
                    asks.push(format!("{name}?*~1*"));
                }
                let got = self.matches_all(oracle, &asks);
                if got[0] == Answer::Match {
                    bases.push(name.clone());
                }
                // Without a one-character wildcard the only way to know
                // is to try every character.
                if got.get(1).is_none_or(|a| *a == Answer::Match) {
                    open.push(name);
                }
            }
        }
        bases.sort();
        bases.dedup();
        bases
    }

    /// The short names that start with `stem` (`WEBCON~1`): the one
    /// without an extension, if there is one, and each with one.
    fn with_extensions(&self, oracle: &Oracle, stem: &str, single: bool) -> Vec<(String, bool)> {
        let chars = self.chars();
        let mut names = Vec::new();
        // A leading star keeps a wildcard in a pattern that names the
        // whole of a name, which is what makes the server look it up.
        if self.matches(oracle, &format!("*{stem}")) == Answer::Match {
            names.push((stem.to_string(), false));
        }
        let mut open = vec![String::new()];
        while let Some(ext) = open.pop() {
            if self.ended() {
                break;
            }
            let patterns: Vec<String> = chars.iter().map(|c| format!("{stem}.{ext}{c}*")).collect();
            let hits = self.matches_all(oracle, &patterns);
            for (c, _) in chars.iter().zip(hits).filter(|(_, a)| *a == Answer::Match) {
                let longer = format!("{ext}{c}");
                if longer.len() >= EXT_MAX {
                    names.push((format!("{stem}.{longer}"), true));
                    continue;
                }
                let goes_on =
                    !single || self.matches(oracle, &format!("{stem}.{longer}?*")) == Answer::Match;
                if !goes_on {
                    names.push((format!("{stem}.{longer}"), true));
                    continue;
                }
                // Some extension goes on after it; is it one itself too?
                if self.matches(oracle, &format!("*{stem}.{longer}")) == Answer::Match {
                    names.push((format!("{stem}.{longer}"), true));
                }
                open.push(longer);
            }
        }
        names
    }

    fn list(&self, oracle: &Oracle) {
        // `?` for one character saves most of the requests where it works.
        let single = self.matches(oracle, "?*~1*") == Answer::Match;
        for base in self.bases(oracle, single) {
            // Names that shorten alike are told apart by the number.
            let mut numbers = vec![1];
            let asks: Vec<String> = (2..=TILDE_MAX).map(|n| format!("{base}~{n}*")).collect();
            let got = self.matches_all(oracle, &asks);
            numbers.extend(
                (2..=TILDE_MAX)
                    .zip(got)
                    .filter(|(_, a)| *a == Answer::Match)
                    .map(|(n, _)| n),
            );
            for n in numbers {
                if self.ended() {
                    return;
                }
                let stem = format!("{base}~{n}");
                for (name, has_extension) in self.with_extensions(oracle, &stem, single) {
                    let name = name.to_ascii_uppercase();
                    let mut found = self.control.found.lock();
                    found.push(ShortName {
                        path: format!("{}{name}", self.dir),
                        name,
                        has_extension,
                    });
                    let full = self.cfg.max_names != 0 && found.len() >= self.cfg.max_names;
                    drop(found);
                    if full {
                        self.end(format!("{} names listed, the limit", self.cfg.max_names));
                        return;
                    }
                }
            }
        }
    }
}

/// The folder a path names, with a slash at both ends: `/app/x.aspx` and
/// `/app/` are `/app/`, nothing is `/`. A query is dropped.
pub fn folder_of(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let path = if path.starts_with('/') { path } else { "/" };
    match path.rfind('/') {
        Some(i) => path[..=i].to_string(),
        None => "/".to_string(),
    }
}

/// Look for the behaviour in `folder` of the server `send` reaches, and
/// list the short names if it is there. `origin` is `scheme://host[:port]`
/// and `host` what goes into the Host header. `gate` is asked about each
/// request's URL just before it is sent.
pub fn run(
    origin: &str,
    host: &str,
    folder: &str,
    cfg: &ShortNameConfig,
    send: &Sender,
    gate: Gate<'_>,
    control: &Control,
) -> Result<ShortNameRun, ShortNameError> {
    let dir = folder_of(folder);
    let first = format!("{origin}{dir}");
    if !gate(&first) {
        return Err(ShortNameError::OutOfScope(first));
    }
    let probe = Probe {
        origin,
        host,
        dir: &dir,
        cfg,
        send,
        gate,
        control,
        failed: AtomicUsize::new(0),
        failed_in_a_row: AtomicUsize::new(0),
        odd: AtomicUsize::new(0),
        why: Mutex::new(None),
    };
    let _tool = crate::net::tool_scope("Target");
    let oracle = probe.detect();
    if let Some(oracle) = &oracle {
        probe.list(oracle);
    }
    let sent = control.sent();
    let failed = probe.failed.load(Ordering::SeqCst);
    let why = probe.why.lock().clone();
    if oracle.is_none() && sent > 0 && failed == sent {
        return Err(ShortNameError::NoAnswer(why.unwrap_or_default()));
    }
    let mut names = control.found();
    names.sort_by(|a, b| a.name.cmp(&b.name));
    names.dedup();
    Ok(ShortNameRun {
        detection: oracle.map(|o| Detection {
            method: o.method.to_string(),
            ending: o.ending.to_string(),
            match_status: o.hit.status,
            no_match_status: o.miss.status,
            by_body: o.by_body(),
        }),
        names,
        sent,
        failed,
        stopped: why.or_else(|| control.stopped().then(|| "Stopped".to_string())),
    })
}

/// [`run`] for the folder of `url` (`scheme://host[:port]/path`) over the
/// engine's upstream stack.
pub fn run_on(
    shared: Arc<crate::net::Shared>,
    url: &str,
    cfg: &ShortNameConfig,
    gate: Gate<'_>,
    control: &Control,
) -> Result<ShortNameRun, ShortNameError> {
    let not_url = || ShortNameError::NotUrl(url.to_string());
    let (scheme, rest) = url.split_once("://").ok_or_else(not_url)?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let origin = format!("{scheme}://{authority}");
    let (https, host, port, authority) =
        crate::discovery::parse_origin(&origin).ok_or_else(not_url)?;
    let send = crate::discovery::sender_for(shared, https, host, port);
    run(&origin, &authority, path, cfg, &send, gate, control)
}

/// One line on what a run came to, for a status line or a terminal.
pub fn summary(run: &ShortNameRun) -> String {
    let requests = webprobe_support::util::plurals(format!("{} request(s)", run.sent));
    let mut text = match &run.detection {
        None => format!(
            "No sign of IIS short names: a pattern that matches every short name is answered like one that matches none ({requests})"
        ),
        Some(d) => {
            let how = if d.by_body {
                format!("{} {} answers with another page", d.method, d.ending)
            } else {
                format!(
                    "{} {} answers {} for a match and {} for none",
                    d.method, d.ending, d.match_status, d.no_match_status
                )
            };
            webprobe_support::util::plurals(format!(
                "IIS short names are given away ({how}). {} name(s) listed with {requests}",
                run.names.len()
            ))
        }
    };
    if run.failed > 0 {
        text.push_str(&webprobe_support::util::plurals(format!(
            ", {} request(s) without an answer",
            run.failed
        )));
    }
    text.push('.');
    if let Some(why) = &run.stopped {
        text.push_str(&format!(" Ended early: {why}."));
    }
    text
}

#[cfg(test)]
#[path = "iis_short_names_tests.rs"]
mod tests;
