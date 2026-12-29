//! Simulate manual testing (#2149): requests that look like a tester trying
//! things by hand. It sends common test payloads in the parameters of
//! requests that were already recorded, one at a time, at irregular
//! intervals. It reads no answer and reports nothing: the traffic is the
//! point.
//!
//! It sends to a target, so these limits come before everything else. Each
//! is kept here, at the moment a request is sent, and not only when the plan
//! is made:
//!
//! 1. Scope: an item is used only when the scope question says yes, and the
//!    question is asked again before each request.
//! 2. Recorded requests only: what is sent is a recorded request with the
//!    value of one of its own parameters replaced. Nothing else changes, and
//!    no address is made up.
//! 3. Safe methods: GET, HEAD and OPTIONS, unless the user chose otherwise.
//! 4. Harmless payloads: the fixed list [`PAYLOADS`].
//! 5. Stop: a stop ends the run before the next request, also in the middle
//!    of a wait.
//!
//! There is also a cap on the number of requests and a shortest wait between
//! two. This module is given the sender and the scope question, so that all
//! of this is tested without a network.
//!
//! Written from PortSwigger's public documentation of what the tool does.

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant};

/// The name its requests carry in the Logger.
pub const TOOL: &str = "Simulated testing";

/// Methods that are not meant to change anything.
pub const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// What is put in a parameter. None of these runs a command or a script,
/// asks a database for more than it would give, waits, or names another
/// server: a lone quote, a harmless tag, arithmetic for a template, a path
/// that names no file, a marker word and a number.
pub const PAYLOADS: [&str; 11] = [
    "'",
    "\"",
    "'\"",
    "<i>wptest</i>",
    "<wptest>",
    "{{7*7}}",
    "${7*7}",
    "<%= 7*7 %>",
    "../wptest",
    "wptest",
    "-1",
];

/// No run sends more than this, whatever is asked for.
pub const MAX_REQUESTS: usize = 500;

/// The shortest wait between two requests of a run.
pub const SHORTEST_GAP: Duration = Duration::from_secs(1);

/// After this many requests in a row without an answer the run ends.
const UNANSWERED_IN_A_ROW: usize = 5;

/// At most this many different requests are kept in a plan.
pub const MAX_CANDIDATES: usize = 5000;

/// A request as it was recorded, and where it went.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Recorded {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub request: Vec<u8>,
}

impl Recorded {
    /// The method and the target of the request line.
    fn line(&self) -> Option<(&str, &str)> {
        let end = self.request.iter().position(|b| *b == b'\r')?;
        let line = std::str::from_utf8(&self.request[..end]).ok()?;
        let mut words = line.split(' ');
        let (method, target, version) = (words.next()?, words.next()?, words.next()?);
        (words.next().is_none() && version.starts_with("HTTP/")).then_some((method, target))
    }

    pub fn method(&self) -> &str {
        self.line().map_or("", |(method, _)| method)
    }

    /// The path and query, as recorded.
    pub fn path(&self) -> &str {
        self.line().map_or("", |(_, target)| target)
    }

    /// `scheme://host[:port]`, without a default port.
    pub fn origin(&self) -> String {
        let (scheme, default) = if self.https {
            ("https", 443)
        } else {
            ("http", 80)
        };
        if self.port == default {
            format!("{scheme}://{}", self.host)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }

    pub fn url(&self) -> String {
        format!("{}{}", self.origin(), self.path())
    }
}

/// Whether a run may send a request of this method.
pub fn method_allowed(method: &str, other_methods: bool) -> bool {
    SAFE_METHODS.contains(&method) || (other_methods && !method.is_empty() && method != "CONNECT")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Also use requests whose method is not one of [`SAFE_METHODS`].
    pub other_methods: bool,
    /// How many requests the run sends; never more than [`MAX_REQUESTS`].
    pub max_requests: usize,
    /// The wait between two requests is picked between these two; never
    /// less than [`SHORTEST_GAP`].
    pub min_gap: Duration,
    pub max_gap: Duration,
    /// For a run that picks the same in every run (tests).
    pub seed: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            other_methods: false,
            max_requests: 50,
            min_gap: Duration::from_secs(2),
            max_gap: Duration::from_secs(15),
            seed: None,
        }
    }
}

/// A parameter of a recorded request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    /// Where its value stands in the request.
    pub value: Range<usize>,
    pub in_body: bool,
}

/// A recorded request a run can use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub item: Recorded,
    pub params: Vec<Param>,
}

/// Why items are not in the plan, by number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeftOut {
    pub out_of_scope: usize,
    /// A method that can change something, and the user has not ticked it.
    pub other_method: usize,
    pub no_parameter: usize,
    /// No request line that can be read.
    pub unreadable: usize,
    /// The same request as one already in the plan.
    pub repeated: usize,
    /// More different requests than a plan keeps.
    pub over_limit: usize,
}

/// What a run would use. Made before anything is sent, to show the user.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub candidates: Vec<Candidate>,
    pub left_out: LeftOut,
}

impl Plan {
    /// The hosts a run sends to, with the number of requests it can pick
    /// from for each.
    pub fn hosts(&self) -> BTreeMap<String, usize> {
        let mut hosts = BTreeMap::new();
        for c in &self.candidates {
            *hosts.entry(c.item.origin()).or_insert(0) += 1;
        }
        hosts
    }

    /// The methods of the requests in the plan, with their numbers.
    pub fn methods(&self) -> BTreeMap<String, usize> {
        let mut methods = BTreeMap::new();
        for c in &self.candidates {
            *methods.entry(c.item.method().to_string()).or_insert(0) += 1;
        }
        methods
    }
}

/// The `name=value` pairs of `text`, which starts at `base` in the request.
fn pairs(text: &[u8], base: usize, in_body: bool, out: &mut Vec<Param>) {
    let mut start = 0;
    for piece in text.split(|b| *b == b'&') {
        if let Some(eq) = piece.iter().position(|b| *b == b'=')
            && eq > 0
        {
            out.push(Param {
                name: String::from_utf8_lossy(&piece[..eq]).into_owned(),
                value: base + start + eq + 1..base + start + piece.len(),
                in_body,
            });
        }
        start += piece.len() + 1;
    }
}

/// The parameters of a request: those of its query string, and those of a
/// form body.
fn params_of(request: &[u8]) -> Vec<Param> {
    let mut out = Vec::new();
    let line_end = request
        .iter()
        .position(|b| *b == b'\r')
        .unwrap_or(request.len());
    let line = &request[..line_end];
    let spaces: Vec<usize> = (0..line.len()).filter(|i| line[*i] == b' ').collect();
    if let [first, second] = spaces[..] {
        let target = &line[first + 1..second];
        if let Some(q) = target.iter().position(|b| *b == b'?') {
            pairs(&target[q + 1..], first + 1 + q + 1, false, &mut out);
        }
    }
    let Some(head_end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
        return out;
    };
    let head = String::from_utf8_lossy(&request[line_end..head_end]).to_ascii_lowercase();
    let header = |name: &str| {
        head.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim() == name)
            .map(|(_, v)| v.trim().to_string())
    };
    let form =
        header("content-type").is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    // A body that is packed or sent in pieces is not one to write into.
    let plain = header("transfer-encoding").is_none() && header("content-encoding").is_none();
    if form && plain {
        pairs(&request[head_end + 4..], head_end + 4, true, &mut out);
    }
    out
}

/// Look through `items` for what a run can use. `in_scope` is the Target
/// scope's answer for an item. Nothing is sent.
pub fn plan(items: &[Recorded], cfg: &Config, in_scope: &dyn Fn(&Recorded) -> bool) -> Plan {
    let mut plan = Plan::default();
    let mut seen = HashSet::new();
    for item in items {
        let Some((method, target)) = item.line() else {
            plan.left_out.unreadable += 1;
            continue;
        };
        // A target that is not a path (a proxy's absolute form, CONNECT's
        // host and port) is not replayed.
        if !target.starts_with('/') || item.host.is_empty() {
            plan.left_out.unreadable += 1;
        } else if !in_scope(item) {
            plan.left_out.out_of_scope += 1;
        } else if !method_allowed(method, cfg.other_methods) {
            plan.left_out.other_method += 1;
        } else if !seen.insert(item) {
            plan.left_out.repeated += 1;
        } else {
            let params = params_of(&item.request);
            if params.is_empty() {
                plan.left_out.no_parameter += 1;
            } else if plan.candidates.len() < MAX_CANDIDATES {
                plan.candidates.push(Candidate {
                    item: item.clone(),
                    params,
                });
            } else {
                plan.left_out.over_limit += 1;
            }
        }
    }
    plan
}

/// `payload` as it stands in a query string or a form body: every byte but
/// letters, digits and `-._~` is percent-encoded, so that the request keeps
/// its form.
fn encoded(payload: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for b in payload.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

/// The recorded request with the value of `param` replaced by `payload`.
/// Nothing else changes, but the Content-Length of a body that was written
/// into.
pub fn request_with(candidate: &Candidate, param: &Param, payload: &str) -> Vec<u8> {
    let recorded = &candidate.item.request;
    let mut out = recorded[..param.value.start].to_vec();
    out.extend_from_slice(&encoded(payload));
    out.extend_from_slice(&recorded[param.value.end..]);
    if param.in_body {
        webprobe_support::util::update_content_length(&out)
    } else {
        out
    }
}

/// How a run is stopped and watched from outside.
#[derive(Default)]
pub struct Control {
    stopped: AtomicBool,
    /// A stop someone else holds. It is read, never written.
    outside: Option<Arc<AtomicBool>>,
    sent: AtomicUsize,
    failed: AtomicUsize,
    skipped: AtomicUsize,
    /// The last request that went out, for the window.
    last: StdMutex<String>,
    gate: StdMutex<()>,
    changed: Condvar,
}

impl Control {
    pub fn new() -> Self {
        Self::default()
    }

    /// A control that also stops when `stop` is set by someone else.
    pub fn with_stop(stop: Arc<AtomicBool>) -> Self {
        Self {
            outside: Some(stop),
            ..Self::default()
        }
    }

    /// End the run: no request is sent after this, and a wait ends at once.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Taken so that a waiter is either before its check or in its wait.
        let _gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        self.changed.notify_all();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
            || self
                .outside
                .as_ref()
                .is_some_and(|s| s.load(Ordering::SeqCst))
    }

    /// Requests that got an answer.
    pub fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }

    /// Requests that got none.
    pub fn failed(&self) -> usize {
        self.failed.load(Ordering::SeqCst)
    }

    pub fn last(&self) -> String {
        self.last.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Wait for `gap`. False when the run was stopped meanwhile.
    fn wait(&self, gap: Duration) -> bool {
        let until = Instant::now() + gap;
        let mut gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.is_stopped() {
                return false;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            // A stop from outside does not wake the wait: look at it often.
            let slice = left.min(Duration::from_millis(100));
            gate = self
                .changed
                .wait_timeout(gate, slice)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ended {
    /// It sent as many requests as were asked for.
    Done,
    Stopped,
    /// The plan had no request to use.
    NothingToSend,
    /// Several requests in a row got no answer.
    Unanswered(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Requests that got an answer.
    pub sent: usize,
    /// Requests that got none.
    pub failed: usize,
    /// Picks that were not sent, because the scope or the method no longer
    /// allowed them when their turn came.
    pub skipped: usize,
    pub ended: Ended,
}

/// Why a request got no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoAnswer(pub String);

/// Sends one request to where its recorded one went, and gives the answer.
pub type Sender<'a> = &'a (dyn Fn(&Recorded, &[u8]) -> Result<Vec<u8>, NoAnswer> + Sync);

/// Small and repeatable; picking a request needs no more.
struct Pick(u64);

impl Pick {
    fn new(seed: Option<u64>) -> Self {
        Self(seed.unwrap_or_else(rand::random))
    }

    fn next(&mut self) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Send up to `cfg.max_requests` requests of `plan`, one at a time, with a
/// wait of irregular length between two. `in_scope` is asked again before
/// each.
pub fn run(
    plan: &Plan,
    cfg: &Config,
    send: Sender<'_>,
    in_scope: &dyn Fn(&Recorded) -> bool,
    control: &Control,
) -> Outcome {
    run_with_floor(plan, cfg, send, in_scope, control, SHORTEST_GAP)
}

/// [`run`] with the shortest wait given, so that tests need not take
/// seconds.
fn run_with_floor(
    plan: &Plan,
    cfg: &Config,
    send: Sender<'_>,
    in_scope: &dyn Fn(&Recorded) -> bool,
    control: &Control,
    floor: Duration,
) -> Outcome {
    let outcome = |ended| Outcome {
        sent: control.sent(),
        failed: control.failed(),
        skipped: control.skipped.load(Ordering::SeqCst),
        ended,
    };
    if plan.candidates.is_empty() {
        return outcome(Ended::NothingToSend);
    }
    let mut pick = Pick::new(cfg.seed);
    let min_gap = cfg.min_gap.max(floor);
    let spread = cfg.max_gap.saturating_sub(min_gap).as_millis() as u64;
    let mut unanswered = 0;
    for turn in 0..cfg.max_requests.min(MAX_REQUESTS) {
        if turn > 0 {
            let gap = min_gap + Duration::from_millis(pick.next() % (spread + 1));
            if !control.wait(gap) {
                return outcome(Ended::Stopped);
            }
        }
        if control.is_stopped() {
            return outcome(Ended::Stopped);
        }
        let candidate = &plan.candidates[pick.below(plan.candidates.len())];
        let param = &candidate.params[pick.below(candidate.params.len())];
        let payload = PAYLOADS[pick.below(PAYLOADS.len())];
        // The limits once more, now that the request is about to go: the
        // scope may have changed since the plan was made.
        let item = &candidate.item;
        if !in_scope(item) || !method_allowed(item.method(), cfg.other_methods) {
            control.skipped.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        let request = request_with(candidate, param, payload);
        *control.last.lock().unwrap_or_else(|e| e.into_inner()) = format!(
            "{} {} ({} = {payload})",
            item.method(),
            item.url(),
            param.name
        );
        match send(item, &request) {
            Ok(_) => {
                control.sent.fetch_add(1, Ordering::SeqCst);
                unanswered = 0;
            }
            Err(NoAnswer(why)) => {
                control.failed.fetch_add(1, Ordering::SeqCst);
                unanswered += 1;
                if unanswered >= UNANSWERED_IN_A_ROW {
                    return outcome(Ended::Unanswered(why));
                }
            }
        }
    }
    outcome(Ended::Done)
}

/// One line on how a run ended.
pub fn summary(outcome: &Outcome) -> String {
    let mut text = webprobe_support::util::plurals(format!("{} request(s) sent", outcome.sent));
    if outcome.failed > 0 {
        text.push_str(&format!(", {} without an answer", outcome.failed));
    }
    if outcome.skipped > 0 {
        text.push_str(&format!(
            ", {} not sent because the scope no longer has them",
            outcome.skipped
        ));
    }
    match &outcome.ended {
        Ended::Done => text.push('.'),
        Ended::Stopped => text.push_str(". Stopped."),
        Ended::NothingToSend => {
            text = "Nothing was sent: no recorded request in scope has a parameter.".into()
        }
        Ended::Unanswered(why) => text.push_str(&format!(
            ". Ended early: {UNANSWERED_IN_A_ROW} requests in a row got no answer ({why})."
        )),
    }
    text
}

/// The Target scope's answer for a recorded request. An empty scope has
/// nothing in it.
pub fn target_scope(shared: Arc<crate::net::Shared>) -> impl Fn(&Recorded) -> bool + Sync {
    move |item: &Recorded| {
        shared
            .scope
            .lock()
            .in_scope_exchange(item.https, &item.host, item.port, item.path())
    }
}

/// Sends over the engine's own upstream stack, under this tool's name: the
/// Logger lists each request with the source [`TOOL`].
pub fn sender(
    shared: Arc<crate::net::Shared>,
) -> impl Fn(&Recorded, &[u8]) -> Result<Vec<u8>, NoAnswer> + Sync {
    move |item: &Recorded, request: &[u8]| {
        let _tool = crate::net::tool_scope(TOOL);
        let up = crate::net::send_to(
            &shared,
            &crate::net::SendContext::capture(),
            crate::net::SendTarget::new(&item.host, item.port, item.https),
            request,
            None,
        );
        up.resp
            .ok_or_else(|| NoAnswer(up.error.unwrap_or_else(|| "no answer".into())))
    }
}

#[cfg(test)]
#[path = "simulate_testing_tests.rs"]
mod tests;
