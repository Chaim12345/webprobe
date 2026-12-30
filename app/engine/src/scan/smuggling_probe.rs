//! "Smuggling probe": the scanner's request smuggling and desync checks, and
//! no others, on one chosen request (ledger NX-13). A scan runs them once per
//! host, stops at the first finding and shows only that; the probe keeps a
//! row for every technique with what was sent and what came back.
//!
//! Shared by the desktop app's menu action, `webprobe-headless smuggling` and
//! the `smuggling_probe` agent tool. It keeps to Target scope, the scan
//! resource pool, a paused task engine and the scan configuration's switches
//! for these checks, and records issues as a scan does.
//!
//! What it does to other users of the target:
//! - The timeout techniques (CL.TE, TE.CL, H2.TE, H2.CL) come first and carry
//!   no second request. Once one is found the rest are not sent, which also
//!   keeps TE.CL's one odd byte away from a CL.TE pair; `timing::smuggling`
//!   says what that order does and does not rule out. That H2.CL leaves
//!   nothing behind is guaranteed in `timing::smuggling::h2_cl_requests`.
//! - CL.0 and client-side desync put a second request in a body and send the
//!   request that should receive its answer straight after it, on the same
//!   connection, which is then closed. Behind a front-end that shares its
//!   back-end connections, someone else's request can come in between, so
//!   [`WARNING`] is shown before a run and [`ProbeOptions::follow_ups`]
//!   leaves both out.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_h2::h2::H2Request;

use super::smuggling_send::{
    DesyncSender, FreshH1, FreshH2, cl0_issue, desync_issue, request_host, timeout_issue,
};
use super::*;
use crate::scan::timing::cl0::run_cl0;
use crate::scan::timing::client_desync::{
    Confidence, GadgetCache, Pair, PairSend, Waits, has_body, run_client_desync,
};
use crate::scan::timing::smuggling::{
    ATTACK_TIMEOUT, H2_TECHNIQUES, H2Send, H2Sent, RawSend, SmuggleOutcome, Technique, Variant,
    run_h1_permutation, run_h2_cl, run_h2_te_permutation,
};

const SMUGGLING_ID: &str = "active.request-smuggling-timeout";
const SMUGGLING_ISSUE: &str = "HTTP request smuggling";
const DESYNC_ID: &str = "active.client-side-desync";
const DESYNC_ISSUE: &str = "Client-side desync";

/// Said before a run, on every surface.
pub const WARNING: &str = "These checks send malformed requests. On a server that other people use, their requests can be delayed, fail or, with CL.0 and client-side desync, get the wrong answer. Run it only where that is allowed.";

/// Why a probe did not start.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    #[error("{0} is out of Target scope")]
    OutOfScope(String),
    #[error("the request has no Host header")]
    NoHost,
}

/// The chosen request and the service it goes to.
#[derive(Clone, Debug)]
pub struct ProbeTarget {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub request: Vec<u8>,
}

impl ProbeTarget {
    /// `raw` as captured or typed: line ends, an absolute-form target and an
    /// HTTP/2 request line are put in the form the checks work on.
    pub fn new(https: bool, host: &str, port: u16, raw: &[u8]) -> Self {
        let raw = crate::param_discovery::crlf_head(raw);
        ProbeTarget {
            https,
            host: host.to_string(),
            port,
            request: crate::net::as_http1(&util::origin_form(&raw)).into_owned(),
        }
    }

    /// The URL scope is checked on, without the query.
    pub fn url(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        let target = util::parse_http(&self.request).path;
        // An absolute-form target names the whole URL.
        let path = match target.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
            None => target.as_str(),
        };
        let path = path.split('?').next().unwrap_or("/");
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("{scheme}://[{}]:{}{path}", self.host, self.port)
        } else {
            format!("{scheme}://{}:{}{path}", self.host, self.port)
        }
    }

    pub fn method(&self) -> String {
        util::parse_http(&self.request).method
    }
}

/// How long the probes wait for an answer.
#[derive(Clone, Copy, Debug)]
pub struct ProbeWaits {
    pub attack: Duration,
    pub cl0: Duration,
    pub desync: Waits,
}

impl Default for ProbeWaits {
    /// A scan's.
    fn default() -> Self {
        ProbeWaits {
            attack: ATTACK_TIMEOUT,
            cl0: Duration::from_secs(5),
            desync: Waits::BURP,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProbeOptions {
    /// Run CL.0 and client-side desync, which put a second request in a body.
    pub follow_ups: bool,
    /// Record what is found in the Issues list.
    pub record: bool,
    pub waits: ProbeWaits,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        ProbeOptions {
            follow_ups: false,
            record: true,
            waits: ProbeWaits::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// Shown by a response meant for another request.
    Vulnerable,
    /// Shown by timing, or without a recognisable response.
    Possible,
    NotFound,
    /// The host does not answer an ordinary request in time.
    Unreliable,
    NotTried,
}

impl ProbeVerdict {
    pub fn label(self) -> &'static str {
        match self {
            ProbeVerdict::Vulnerable => "Vulnerable",
            ProbeVerdict::Possible => "Possibly vulnerable",
            ProbeVerdict::NotFound => "Not found",
            ProbeVerdict::Unreliable => "No verdict",
            ProbeVerdict::NotTried => "Not tried",
        }
    }

    pub fn is_finding(self) -> bool {
        matches!(self, ProbeVerdict::Vulnerable | ProbeVerdict::Possible)
    }
}

/// What a request was sent for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Attack,
    /// The well-formed twin of the attack.
    Control,
    /// Sent after an attack on the same connection.
    FollowUp,
    /// An ordinary request whose answer the others are compared with.
    Reference,
}

impl Role {
    const ALL: [Role; 4] = [Role::Attack, Role::Control, Role::FollowUp, Role::Reference];

    pub fn label(self) -> &'static str {
        match self {
            Role::Attack => "Attack",
            Role::Control => "Control",
            Role::FollowUp => "Follow-up",
            Role::Reference => "Reference",
        }
    }
}

/// One request of a technique and its answer.
#[derive(Clone, Debug)]
pub struct ProbeExchange {
    pub role: Role,
    /// From handing the request over to its answer or the end of the wait,
    /// any wait for a place in the resource pool included. None for a
    /// follow-up, which is timed with its attack.
    pub millis: Option<u64>,
    /// "answered", "no answer" and the like.
    pub outcome: &'static str,
    pub evidence: ScanEvidence,
}

/// One technique's row.
#[derive(Clone, Debug)]
pub struct ProbeRow {
    pub technique: String,
    pub verdict: ProbeVerdict,
    /// Why, in a sentence.
    pub note: String,
    /// The longest wait per kind of request.
    pub timing: String,
    pub exchanges: Vec<ProbeExchange>,
}

/// The longest message part `to_json` gives, in bytes.
const JSON_TEXT_BYTES: usize = 4096;

impl ProbeRow {
    pub fn tried(&self) -> bool {
        !self.exchanges.is_empty()
    }

    pub fn to_json(&self) -> Value {
        let text =
            |b: &[u8]| String::from_utf8_lossy(&b[..b.len().min(JSON_TEXT_BYTES)]).into_owned();
        let exchanges: Vec<Value> = self
            .exchanges
            .iter()
            .map(|e| {
                json!({
                    "role": e.role.label(),
                    "millis": e.millis,
                    "outcome": e.outcome,
                    "request": text(&e.evidence.request[..]),
                    "response": e.evidence.response.as_deref().map(text),
                })
            })
            .collect();
        json!({
            "technique": self.technique,
            "tried": self.tried(),
            "verdict": self.verdict.label(),
            "timing": self.timing,
            "note": self.note,
            "exchanges": exchanges,
        })
    }
}

/// A finished (or stopped) probe.
#[derive(Clone, Debug, Default)]
pub struct ProbeReport {
    pub rows: Vec<ProbeRow>,
    pub issues_recorded: usize,
    pub stopped: bool,
}

impl ProbeReport {
    pub fn findings(&self) -> usize {
        self.rows.iter().filter(|r| r.verdict.is_finding()).count()
    }

    pub fn requests(&self) -> usize {
        self.rows.iter().map(|r| r.exchanges.len()).sum()
    }

    pub fn summary(&self) -> String {
        let mut s = util::plurals(format!(
            "{} finding(s) from {} request(s). {} issue(s) recorded",
            self.findings(),
            self.requests(),
            self.issues_recorded
        ));
        if self.stopped {
            s.push_str(". Stopped before the end");
        }
        s
    }
}

/// The name of a timeout technique's row.
pub fn technique_name(variant: Variant, technique: Technique) -> String {
    let variant = match variant {
        Variant::ClTe => "CL.TE",
        Variant::TeCl => "TE.CL",
        Variant::H2Te => "H2.TE",
        Variant::H2Cl => return "H2.CL, length one byte too long".into(),
    };
    let how = match technique {
        Technique::NoModification => "plain header",
        Technique::SinisterSpace => "space before the colon",
        Technique::WickedWrap => "header line starting with a space",
        Technique::LethalLf => "header after a bare line feed",
        Technique::GangsterGareth => "colon on the next line",
        Technique::KillerChunks => "second header with another value",
        Technique::BourneIdentity => "chunked, identity",
        Technique::Http2CrlfBoogaloo => "header after a line break in a value",
    };
    format!("{variant}, {how}")
}

/// Sends through the scanner's own senders and keeps each exchange.
struct Recorder<'a> {
    cx: &'a ScanCtx,
    stop: &'a AtomicBool,
    waits: ProbeWaits,
    seen: Vec<ProbeExchange>,
}

impl Recorder<'_> {
    /// Whether the next request may go out. Waits while task execution is
    /// paused; the caller's stop flag becomes the run's, which the senders,
    /// the resource pool and the pause all watch.
    fn ready(&self) -> bool {
        while self.cx.shared.scan.held() && !self.stop.load(Ordering::SeqCst) {
            crate::tasks::wait_for_change(&self.cx.shared, Duration::from_millis(100));
        }
        if self.stop.load(Ordering::SeqCst) {
            self.cx.shared.scan.run().stop.store(true, Ordering::SeqCst);
        }
        !self.cx.stopped()
    }

    fn keep(&mut self, role: Role, started: Instant, outcome: &'static str, ev: &ScanEvidence) {
        self.seen.push(ProbeExchange {
            role,
            millis: Some(started.elapsed().as_millis() as u64),
            outcome,
            evidence: ev.clone(),
        });
    }
}

fn answered(response: &[u8]) -> &'static str {
    if response.is_empty() {
        "no answer"
    } else {
        "answered"
    }
}

/// An attack has a wait of its own; a control has none.
fn role_of(timeout: Option<Duration>) -> Role {
    if timeout.is_some() {
        Role::Attack
    } else {
        Role::Control
    }
}

impl RawSend for Recorder<'_> {
    type Evidence = ScanEvidence;
    fn send(&mut self, req: &str, timeout: Option<Duration>) -> Option<(Vec<u8>, ScanEvidence)> {
        if !self.ready() {
            return None;
        }
        let started = Instant::now();
        let mut sender = FreshH1::new(self.cx, self.waits.attack);
        let (resp, ev) = sender.send(req, timeout)?;
        self.keep(role_of(timeout), started, answered(&resp), &ev);
        Some((resp, ev))
    }
}

impl H2Send for Recorder<'_> {
    type Evidence = ScanEvidence;
    fn send_h2(&mut self, req: &H2Request, timeout: Option<Duration>) -> H2Sent<ScanEvidence> {
        if !self.ready() {
            return H2Sent::Stopped;
        }
        let started = Instant::now();
        let mut sender = FreshH2 {
            cx: self.cx,
            control_wait: self.waits.attack,
        };
        let sent = sender.send_h2(req, timeout);
        match &sent {
            H2Sent::Answered(resp, ev) => {
                self.keep(role_of(timeout), started, answered(resp), ev);
            }
            H2Sent::Refused(ev) => self.keep(role_of(timeout), started, "refused", ev),
            H2Sent::NotH2 | H2Sent::Stopped => {}
        }
        sent
    }
}

impl PairSend for Recorder<'_> {
    type Evidence = ScanEvidence;
    fn pair(&mut self, first: &str, second: &str, wait: Duration) -> Option<Pair<ScanEvidence>> {
        if !self.ready() {
            return None;
        }
        let started = Instant::now();
        let got = DesyncSender { cx: self.cx }.pair(first, second, wait)?;
        let unanswered = |request: &str| ScanEvidence::new(request.as_bytes(), None);
        let (e1, how, follow_up) = match &got {
            Pair::FirstFailed => (unanswered(first), "no answer", None),
            Pair::SecondFailed | Pair::LengthMismatch => (
                unanswered(first),
                "answered",
                Some((unanswered(second), "no answer")),
            ),
            Pair::Answered { e1, e2, .. } => {
                (e1.clone(), "answered", Some((e2.clone(), "answered")))
            }
        };
        self.keep(Role::Attack, started, how, &e1);
        if let Some((evidence, outcome)) = follow_up {
            self.seen.push(ProbeExchange {
                role: Role::FollowUp,
                millis: None,
                outcome,
                evidence,
            });
        }
        Some(got)
    }

    fn send(&mut self, request: &str) -> Option<Option<Vec<u8>>> {
        if !self.ready() {
            return None;
        }
        let started = Instant::now();
        let resp = PairSend::send(&mut DesyncSender { cx: self.cx }, request)?;
        let ev = ScanEvidence::new(request.as_bytes(), resp.as_deref());
        self.keep(
            Role::Reference,
            started,
            answered(resp.as_deref().unwrap_or_default()),
            &ev,
        );
        Some(resp)
    }
}

fn timing_of(exchanges: &[ProbeExchange]) -> String {
    Role::ALL
        .into_iter()
        .filter_map(|role| {
            let longest = exchanges
                .iter()
                .filter(|e| e.role == role)
                .filter_map(|e| e.millis)
                .max()?;
            Some(format!("{} {longest} ms", role.label()))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

const OFF: &str = "Switched off in the scan configuration";
const STOPPED: &str = "Stopped";
const FOUND_ALREADY: &str = "Not sent: request smuggling was already found";

struct Run<'a> {
    rec: Recorder<'a>,
    options: &'a ProbeOptions,
    report: ProbeReport,
    on_row: &'a mut dyn FnMut(&ProbeRow),
}

impl Run<'_> {
    /// The row of the technique that has just ended, with the exchanges
    /// recorded since the last one.
    fn row(&mut self, technique: String, verdict: ProbeVerdict, note: &str) {
        let exchanges = std::mem::take(&mut self.rec.seen);
        let row = ProbeRow {
            technique,
            verdict,
            note: note.to_string(),
            timing: timing_of(&exchanges),
            exchanges,
        };
        (self.on_row)(&row);
        self.report.rows.push(row);
    }

    fn record(&mut self, issue: ScanIssue) {
        if self.options.record {
            self.rec.cx.report(vec![issue]);
            self.report.issues_recorded += 1;
        }
    }

    /// Whether the caller asked to stop.
    fn stopped(&self) -> bool {
        self.rec.stop.load(Ordering::SeqCst) || self.rec.cx.stopped()
    }

    /// Whether every attack since the last row lasted (nearly) its whole wait.
    fn attacks_waited(&self) -> bool {
        let wait = self.rec.waits.attack.mul_f64(0.9).as_millis() as u64;
        self.rec
            .seen
            .iter()
            .filter(|e| e.role == Role::Attack)
            .all(|e| e.millis.is_some_and(|ms| ms >= wait))
    }

    /// The row of a timeout technique; Some says why the ones after it are
    /// not to be sent.
    fn timeout_row(
        &mut self,
        technique: String,
        outcome: SmuggleOutcome<ScanEvidence>,
    ) -> Option<&'static str> {
        match outcome {
            // An HTTP/1 sender cannot tell a closed connection from a hang;
            // the clock can. (The HTTP/2 one says so itself.)
            SmuggleOutcome::Hit(_) if !self.attacks_waited() => {
                self.row(
                    technique,
                    ProbeVerdict::NotFound,
                    "The server closed the connection on the attack instead of waiting for more",
                );
                None
            }
            SmuggleOutcome::Hit(hit) => {
                self.row(
                    technique,
                    ProbeVerdict::Possible,
                    "Every attack went unanswered and every control was answered",
                );
                let issue = timeout_issue(self.rec.cx, hit);
                self.record(issue);
                Some(FOUND_ALREADY)
            }
            SmuggleOutcome::Miss => {
                self.row(
                    technique,
                    ProbeVerdict::NotFound,
                    "The server did not hang on the attack alone",
                );
                None
            }
            SmuggleOutcome::Unreliable => {
                self.row(
                    technique,
                    ProbeVerdict::Unreliable,
                    "A well-formed control was not answered in time either, so a missing answer proves nothing",
                );
                Some("Not sent: the server is too slow or refuses the controls")
            }
            SmuggleOutcome::NotH2 => {
                const NOT_H2: &str = "The server does not speak HTTP/2";
                self.row(technique, ProbeVerdict::NotTried, NOT_H2);
                Some(NOT_H2)
            }
            SmuggleOutcome::Stopped => {
                self.row(technique, ProbeVerdict::NotTried, STOPPED);
                Some(STOPPED)
            }
        }
    }

    /// CL.TE, TE.CL, H2.TE and H2.CL. True when one was found.
    fn timeout_techniques(&mut self, enabled: bool) -> bool {
        let cx = self.rec.cx;
        let wait = self.rec.waits.attack;
        let mut skip = (!enabled).then_some(OFF);
        for technique in Technique::ALL {
            for variant in [Variant::ClTe, Variant::TeCl] {
                let name = technique_name(variant, technique);
                if let Some(why) = skip {
                    self.row(name, ProbeVerdict::NotTried, why);
                    continue;
                }
                let outcome = run_h1_permutation(&mut self.rec, &cx.req, technique, variant, wait);
                skip = self.timeout_row(name, outcome);
            }
        }
        if !cx.entry.https {
            skip = skip.or(Some("Needs HTTPS, where HTTP/2 is agreed on"));
        } else if !cx.http2_enabled {
            skip = skip.or(Some("HTTP/2 is switched off in the settings"));
        }
        for technique in H2_TECHNIQUES {
            let name = technique_name(Variant::H2Te, technique);
            if let Some(why) = skip {
                self.row(name, ProbeVerdict::NotTried, why);
                continue;
            }
            let outcome = run_h2_te_permutation(&mut self.rec, &cx.req, technique, wait);
            // A server that hangs on any transfer-encoding header gives no
            // verdict here, which is no reason to leave H2.CL out: its
            // control is a valid HTTP/2 request.
            skip = match self.timeout_row(name, outcome) {
                Some(why) if why == FOUND_ALREADY || why == STOPPED => Some(why),
                Some(why) if self.report.rows.last().is_some_and(|r| !r.tried()) => Some(why),
                _ => None,
            };
        }
        let name = technique_name(Variant::H2Cl, Technique::NoModification);
        match skip {
            Some(why) => self.row(name, ProbeVerdict::NotTried, why),
            None => {
                let outcome = run_h2_cl(&mut self.rec, &cx.req, wait);
                self.timeout_row(name, outcome);
            }
        }
        self.report.findings() > 0
    }

    /// Why CL.0 or client-side desync is not sent.
    fn follow_up_skip(&self, enabled: bool) -> Option<&'static str> {
        if !enabled {
            Some(OFF)
        } else if self.stopped() {
            Some(STOPPED)
        } else if !self.options.follow_ups {
            Some("Left out: it puts a second request in a body")
        } else if has_body(&self.rec.cx.req) {
            Some("Needs a request without a body")
        } else {
            None
        }
    }

    fn cl0(&mut self, enabled: bool, found: bool) {
        let name = "CL.0, body read as the next request".to_string();
        let skip = self
            .follow_up_skip(enabled)
            .or_else(|| found.then_some(FOUND_ALREADY));
        if let Some(why) = skip {
            self.row(name, ProbeVerdict::NotTried, why);
            return;
        }
        let cx = self.rec.cx;
        let wait = self.rec.waits.cl0;
        let mut rnd = |n| crate::scan::active_checks::rnd_lower(n);
        match run_cl0(&mut self.rec, &cx.req, &request_host(cx), wait, &mut rnd) {
            Some(hit) => {
                self.row(
                    name,
                    ProbeVerdict::Vulnerable,
                    "Twice, the follow-up got the answer meant for the request in the attack's body",
                );
                self.record(cl0_issue(cx, hit));
            }
            None => self.unfound(
                name,
                "The follow-up did not get the answer to a request in the body",
            ),
        }
    }

    fn desync(&mut self, enabled: bool) {
        let name = "Client-side desync".to_string();
        if let Some(why) = self.follow_up_skip(enabled) {
            self.row(name, ProbeVerdict::NotTried, why);
            return;
        }
        let cx = self.rec.cx;
        let waits = self.rec.waits.desync;
        let mut cache = GadgetCache::default();
        let mut rnd = |n| crate::scan::active_checks::rnd_lower(n);
        let hit = run_client_desync(
            &mut self.rec,
            &cx.req,
            &request_host(cx),
            waits,
            &mut cache,
            &mut rnd,
        );
        match hit {
            Some(hit) => {
                let (verdict, note) = match hit.confidence {
                    Confidence::Firm => (
                        ProbeVerdict::Vulnerable,
                        "The follow-up got the answer to the request in the attack's body",
                    ),
                    Confidence::Tentative => (
                        ProbeVerdict::Possible,
                        "The server answered without the body and kept the connection open",
                    ),
                };
                self.row(name, verdict, note);
                self.record(desync_issue(cx, hit));
            }
            None => self.unfound(
                name,
                "The server waited for the body, closed the connection or read what followed as it should",
            ),
        }
    }

    /// The row of a check that ended without a finding, which a stop also
    /// looks like.
    fn unfound(&mut self, name: String, note: &str) {
        if self.stopped() {
            self.row(name, ProbeVerdict::NotTried, STOPPED);
        } else {
            self.row(name, ProbeVerdict::NotFound, note);
        }
    }
}

/// Run the probe on this thread. `on_row` gets each row as its technique
/// ends; `stop` ends the run after the request in flight.
pub fn run_on(
    shared: &Arc<crate::net::Shared>,
    target: &ProbeTarget,
    options: &ProbeOptions,
    stop: &AtomicBool,
    on_row: &mut dyn FnMut(&ProbeRow),
) -> Result<ProbeReport, ProbeError> {
    let url = target.url();
    if !shared.scope.lock().in_scope_or_unscoped(&url) {
        return Err(ProbeError::OutOfScope(url));
    }
    let parts = util::parse_http(&target.request);
    let host_hdr = util::get_header(&parts.headers, "Host").unwrap_or_default();
    if host_hdr.is_empty() {
        return Err(ProbeError::NoHost);
    }
    // A run of its own: stopping the probe stops no scan, and a stopped scan
    // does not stop the probe. The default resource pool still holds.
    let _run = crate::net::enter_task_run(Arc::default());
    let _tool = crate::net::tool_scope("Scanner");
    let _timeouts = crate::scan_config::run_config(shared)
        .lock()
        .audit_timeouts
        .enter();
    let entry = HistEntry {
        method: parts.method.clone(),
        host: target.host.clone(),
        port: target.port,
        https: target.https,
        path: parts.path.clone(),
        req_raw: target.request.clone().into(),
        ..Default::default()
    };
    // Built without `ScanCtx::start`, which would send a baseline request the
    // smuggling checks have no use for.
    let cx = ScanCtx {
        silent: Default::default(),
        shared: shared.clone(),
        entry,
        req: String::from_utf8_lossy(&target.request).into_owned(),
        parts,
        host: target.host.clone(),
        port: target.port,
        host_hdr,
        settings: Settings {
            speed: ScanSpeed::from_u8(crate::scan_config::run_speed(shared)),
            accuracy: webprobe_variations::Accuracy::from_u8(crate::scan_config::run_accuracy(
                shared,
            )),
        },
        baseline: Arc::new(Baseline {
            resp: None,
            raw: Vec::new(),
            body: String::new(),
            elapsed_ms: 0,
        }),
        oob: Vec::new(),
        smtp: Vec::new(),
        item: 0,
        stored_report: false,
        http2_enabled: crate::scan_config::run_http2(shared),
        host_scope: crate::host_probe_state::AttemptScope::detached(),
        collect_gen: 0,
        point: String::new(),
    };
    let enabled = |id: &str, issue: &str| {
        // The user asked for this run, so the switch that keeps these checks
        // out of scans does not count.
        let off = crate::scan_config::run_config(shared)
            .lock()
            .disabled_checks
            .contains(id);
        !off && cx.runs_check(id, issue)
    };
    let smuggling = enabled(SMUGGLING_ID, SMUGGLING_ISSUE);
    let desync = enabled(DESYNC_ID, DESYNC_ISSUE);
    let mut run = Run {
        rec: Recorder {
            cx: &cx,
            stop,
            waits: options.waits,
            seen: Vec::new(),
        },
        options,
        report: ProbeReport::default(),
        on_row,
    };
    let found = run.timeout_techniques(smuggling);
    run.cl0(smuggling, found);
    run.desync(desync);
    run.report.stopped = run.stopped();
    Ok(run.report)
}
