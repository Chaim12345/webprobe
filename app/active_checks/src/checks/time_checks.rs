//! Point checks over Burp's timing engine (51467 `Zwj_`): time-based SQL
//! injection (`Zppj.Zj`), OS command injection (`Zx8l`) and code injection
//! (`Zsn3`).
//! Each payload is confirmed by paired control/attack probes.

use super::*;
use crate::scan::timing::code::{code_time_detail, run_code_time_check};
use crate::scan::timing::os::{os_time_detail, run_os_time_check};
use crate::scan::timing::payload_html;
use crate::scan::timing::redos::{redos_detail, run_redos_check};
use crate::scan::timing::smuggling::{
    ATTACK_TIMEOUT, SmuggleOutcome, run_h2_cl, run_h2_smuggling_timeout, run_smuggling_timeout,
};
use crate::scan::timing::sql::{point_speed, run_sql_time_check, timing_sentence};
use crate::scan::timing::ssjs::{self, ValueKind, run_ssjs_check, ssjs_detail};
use crate::scan::timing::{Outcome, Probe, Schedule, Sent, TimedSend, TimingConfig};
use std::time::Duration;

/// Sends one probe on the scan's point and keeps the exchange.
struct PointSender<'a> {
    cx: &'a ScanCtx,
    ip: &'a InsertionPoint,
    /// The longest answer seen, in milliseconds.
    slowest_ms: u64,
    /// The original request's time that probes are compared with.
    reference_ms: u64,
}

impl<'a> PointSender<'a> {
    fn new(cx: &'a ScanCtx, ip: &'a InsertionPoint, cfg: &TimingConfig) -> Self {
        PointSender {
            cx,
            ip,
            slowest_ms: 0,
            reference_ms: cfg.baseline_ms,
        }
    }
}

/// A 20 s attack answered at least this much slower than the original
/// request, but short of a confirmed delay, earns the short-delay retry.
const PARTIAL_DELAY_MS: u64 = 2500;

impl TimedSend for PointSender<'_> {
    type Evidence = ScanEvidence;
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<ScanEvidence>> {
        if self.cx.stopped() {
            return None;
        }
        let raw = inject_payload(&self.cx.req, self.ip, payload);
        let (up, probe): (_, Probe) = self.cx.exchange_timed(raw.as_bytes(), timeout)?;
        if !probe.timed_out {
            self.slowest_ms = self.slowest_ms.max(probe.elapsed_ms);
        }
        Some(Sent {
            probe,
            evidence: ScanEvidence::new(raw.as_bytes(), up.resp.as_deref()),
        })
    }
    fn may_delay(
        &mut self,
        payload: &str,
        timeout: Duration,
        late: &dyn Fn(&Probe) -> bool,
    ) -> Option<bool> {
        if self.cx.stopped() {
            return None;
        }
        let raw = inject_payload(&self.cx.req, self.ip, payload);
        let (again, probe) = self.cx.may_delay(raw.as_bytes(), timeout, late);
        if let Some(probe) = probe.filter(|probe| !probe.timed_out) {
            self.slowest_ms = self.slowest_ms.max(probe.elapsed_ms);
        }
        Some(again)
    }
    fn reference(&mut self, baseline_ms: u64, timeout: Duration) -> Outcome<u64> {
        if self.cx.stopped() {
            return Outcome::Stopped;
        }
        match self.cx.reference(baseline_ms, timeout) {
            Some(reference_ms) => {
                self.reference_ms = reference_ms;
                Outcome::Hit(reference_ms)
            }
            None => Outcome::Miss,
        }
    }
}

/// Run after the error and boolean checks, and skipped (one progress unit)
/// when either already reported this point: one SQL injection issue per
/// point, as Burp's merge keeps.
pub struct SqlTimeInjection;

impl PointCheck for SqlTimeInjection {
    fn id(&self) -> &'static str {
        "active.sql-injection-time"
    }
    fn issue(&self) -> &'static str {
        "SQL injection"
    }
    /// burp.Zg_c / Zppj: as SqlErrorInjection.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        SqlErrorInjection.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() || pt.sqli_reported {
            cx.progress();
            return;
        }
        let ip = pt.ip;
        let (speed, cfg) = timing_setup(cx, ip);
        let mut sender = PointSender::new(cx, ip, &cfg);
        let mut found =
            run_sql_time_check(&mut sender, &ip.value, speed, &Schedule::STANDARD, &cfg);
        let mut short = false;
        // WebProbe extra: a server that caps its sleep (a 20 s attack answered
        // a few seconds late) is retried with a 4 s delay.
        if matches!(found, Outcome::Miss)
            && crate::scan_config::run_extra_checks(&cx.shared)
            && !cx.stopped()
            && sender.slowest_ms.saturating_sub(sender.reference_ms) >= PARTIAL_DELAY_MS
        {
            found = run_sql_time_check(&mut sender, &ip.value, speed, &Schedule::SHORT, &cfg);
            short = true;
            // A short delay is easy to fake: anything that sleeps on the word
            // alone (a job DSL, a template) would pass. The same payload with
            // its SQL broken by a stray quote pair must not delay.
            if let Outcome::Hit(hit) = &found {
                let broken = format!("{}'\"{}", ip.value, hit.payload);
                let timeout = Schedule::SHORT.timeout(&Schedule::SHORT.attack, cfg.baseline_ms);
                match sender.send(&broken, timeout) {
                    None => found = Outcome::Stopped,
                    Some(b) if Schedule::SHORT.delayed(&b.probe, sender.reference_ms) => {
                        found = Outcome::Miss;
                    }
                    Some(_) => {}
                }
            }
        }
        if let Outcome::Hit(hit) = found {
            let text = format!(
                "The {} appears to be vulnerable to SQL injection attacks. The payload <b>{}</b> was submitted in the {}. {}<br><br>The database appears to be {}.",
                ip.describe_short(true),
                payload_html(&hit.payload),
                ip.describe_short(false),
                timing_sentence(
                    hit.sent.probe.elapsed_ms,
                    hit.sent.probe.timed_out,
                    sender.reference_ms,
                    "SQL command"
                ),
                hit.db.name(),
            );
            let text = if short {
                format!(
                    "{text}<br><br>The application appears to cap the delay: a 20 second delay did not hold, so a 4 second delay was confirmed against a zero-second control instead."
                )
            } else {
                text
            };
            let mut i = mk("high", "SQL injection", &cx.entry, text);
            i.confidence = if short { "Tentative" } else { "Firm" }.into();
            cx.report(vec![i.with_evidence(vec![hit.sent.evidence])]);
            pt.sqli_reported = true;
        } else if crate::scan_config::run_extra_checks(&cx.shared)
            && !cx.stopped()
            && let Outcome::Hit(hit) = crate::scan::timing::sql_heavy::run_sql_heavy_check(
                &mut sender,
                &ip.value,
                cfg.baseline_ms,
                Duration::from_secs(1),
            )
        {
            let text = crate::scan::timing::sql_heavy::heavy_detail(
                &hit,
                &ip.describe_short(true),
                &ip.describe_short(false),
                sender.reference_ms,
            );
            let mut i = mk("high", "SQL injection", &cx.entry, text);
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![hit.sent.evidence])]);
            pt.sqli_reported = true;
        }
        cx.progress();
    }
}

/// The point's speed (`Zppj.Zn`, `Zx8l`) and the timing configuration.
fn timing_setup(cx: &ScanCtx, ip: &InsertionPoint) -> (ScanSpeed, TimingConfig) {
    let header = matches!(ip.kind, IpKind::Header).then_some(ip.name.as_str());
    let speed = point_speed(
        cx.settings.speed,
        matches!(ip.kind, IpKind::PathFolder(_)),
        header,
    );
    let cfg = TimingConfig {
        baseline_ms: cx.baseline.elapsed_ms,
        repeats: cx.settings.accuracy.timing_repeats(),
        encode_flags: 0,
    };
    (speed, cfg)
}

/// Time-based OS command injection with ping delays, run after
/// [`OsCommandInjection`] and skipped when that already reported the point
/// (Burp merges the two findings into one issue).
pub struct OsCommandTimeInjection;

impl PointCheck for OsCommandTimeInjection {
    fn id(&self) -> &'static str {
        "active.os-command-injection-time"
    }
    fn issue(&self) -> &'static str {
        "OS command injection"
    }
    /// burp.Zx8l.Zh: as OsCommandInjection.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        OsCommandInjection.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() || pt.cmd_reported {
            cx.progress();
            return;
        }
        let ip = pt.ip;
        let (speed, cfg) = timing_setup(cx, ip);
        let mut sender = PointSender::new(cx, ip, &cfg);
        if let Outcome::Hit(hit) =
            run_os_time_check(&mut sender, &ip.value, speed, &Schedule::OS_PING, &cfg)
        {
            let text = os_time_detail(
                &ip.describe_short(true),
                &ip.describe_short(false),
                hit.payload.meta,
                &hit.text,
                &timing_sentence(
                    hit.sent.probe.elapsed_ms,
                    hit.sent.probe.timed_out,
                    sender.reference_ms,
                    "command",
                ),
            );
            let mut i = mk("high", "OS command injection", &cx.entry, text);
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![hit.sent.evidence])]);
            pt.cmd_reported = true;
        }
        cx.progress();
    }
}

/// Time-based code injection (Ruby, Python, PHP, Perl, unidentified), run
/// after the SQL checks: an SQL finding on the point limits it to the typed
/// languages, as `Zsn3` does.
pub struct CodeInjectionTime;

impl PointCheck for CodeInjectionTime {
    fn id(&self) -> &'static str {
        "active.code-injection-time"
    }
    fn issue(&self) -> &'static str {
        "Unidentified code injection"
    }
    /// burp.Zsn3: the server-side points SqlErrorInjection takes.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        SqlErrorInjection.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            cx.progress();
            return;
        }
        let ip = pt.ip;
        let (speed, cfg) = timing_setup(cx, ip);
        let mut sender = PointSender::new(cx, ip, &cfg);
        if let Outcome::Hit(hit) = run_code_time_check(
            &mut sender,
            &ip.value,
            speed,
            &Schedule::STANDARD,
            &cfg,
            pt.sqli_reported,
        ) {
            let lang = hit.payload.lang;
            if !cx.method_on(self.id(), lang.issue_name()) {
                cx.progress();
                return;
            }
            let text = code_time_detail(
                lang,
                hit.payload.quote,
                &ip.describe_short(true),
                &ip.describe_short(false),
                &hit.text,
                &timing_sentence(
                    hit.sent.probe.elapsed_ms,
                    hit.sent.probe.timed_out,
                    sender.reference_ms,
                    lang.noun(),
                ),
            );
            let mut i = mk("high", lang.issue_name(), &cx.entry, text);
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![hit.sent.evidence])]);
        }
        cx.progress();
    }
}

/// A regular expression that takes exponential time on the value (WebProbe
/// extra, run only with "WebProbe extra checks" on).
pub struct SlowRegularExpression;

pub const REDOS_ISSUE: &str = "Regular expression denial of service";

impl PointCheck for SlowRegularExpression {
    fn id(&self) -> &'static str {
        "active.regular-expression-dos"
    }
    fn issue(&self) -> &'static str {
        REDOS_ISSUE
    }
    /// The values an application checks the form of: its parameters.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        matches!(
            ip.kind,
            IpKind::Query
                | IpKind::Body
                | IpKind::Json(_)
                | IpKind::Multipart { filename: None, .. }
                | IpKind::XmlParam { .. }
        )
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() || !crate::scan_config::run_extra_checks(&cx.shared) {
            cx.progress();
            return;
        }
        let ip = pt.ip;
        // The same operation can be audited more than once, as recorded and
        // from an API definition.
        let path = cx.entry.path.split('?').next().unwrap_or("/");
        let key = format!(
            "slow-pattern|{}:{} {} {path} {}",
            cx.host, cx.port, cx.entry.method, ip.name
        );
        let state = cx.state();
        if state.openapi_hosts.lock().contains(&key) {
            pt.slow_pattern = true;
            return;
        }
        let (_, cfg) = timing_setup(cx, ip);
        let mut sender = PointSender::new(cx, ip, &cfg);
        if let Outcome::Hit(hit) = run_redos_check(&mut sender, cfg.baseline_ms, cfg.repeats) {
            let text = redos_detail(
                &hit,
                &ip.describe_short(true),
                &ip.describe_short(false),
                sender.reference_ms,
            );
            let mut i = mk("medium", REDOS_ISSUE, &cx.entry, text);
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![hit.sent.evidence])]);
            state.openapi_hosts.lock().insert(key);
            pt.slow_pattern = true;
        }
        cx.progress();
    }
}

/// Server-side JavaScript code injection (Burp `Zg_v`): busy-wait payloads
/// chosen by the value's kind, confirmed by pairs of a short and a longer
/// delay. Burp's ladder here is 1, 3 or 6 pairs by accuracy (the other timing checks use 2, 3, 6).
pub struct ServerSideJsInjection;

impl PointCheck for ServerSideJsInjection {
    fn id(&self) -> &'static str {
        "active.server-side-js-injection"
    }
    fn issue(&self) -> &'static str {
        "Server-side JavaScript code injection"
    }
    /// burp.Zg_v.Zh: the server-side points SqlErrorInjection takes.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        SqlErrorInjection.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            cx.progress();
            return;
        }
        let ip = pt.ip;
        let (speed, mut cfg) = timing_setup(cx, ip);
        cfg.repeats = match cx.settings.accuracy {
            webprobe_variations::Accuracy::MinimizeFalseNegatives => 1,
            webprobe_variations::Accuracy::Normal => 3,
            webprobe_variations::Accuracy::MinimizeFalsePositives => 6,
        };
        // WebProbe extra: what the expression comes to, before the waits.
        if crate::scan_config::run_extra_checks(&cx.shared) && js_expression::probe(cx, ip) {
            cx.progress();
            return;
        }
        let kind = ValueKind::of(&ip.decoded_value(), crate::scan::insertion::value_is_json);
        let list = ssjs::payloads(&ip.value, speed, kind);
        let mut sender = PointSender::new(cx, ip, &cfg);
        let mut canary = ssjs::random_canary;
        if let Outcome::Hit(hit) = run_ssjs_check(&mut sender, &ip.value, &list, &cfg, &mut canary)
        {
            let text = ssjs_detail(
                hit.context,
                &ip.describe_short(true),
                &ip.describe_short(false),
                &hit.text,
                &timing_sentence(
                    hit.sent.probe.elapsed_ms,
                    hit.sent.probe.timed_out,
                    sender.reference_ms,
                    "JavaScript code",
                ),
                &hit.canary,
            );
            let mut i = mk(
                "high",
                "Server-side JavaScript code injection",
                &cx.entry,
                text,
            );
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![hit.sent.evidence])]);
        }
        cx.progress();
    }
}

/// A file a crawler fetches for itself (robots.txt, a sitemap, the favicon,
/// `/.well-known/`). A check that runs once per host waits for the host's
/// next item, so its issue is located at a page of the application.
fn crawler_metadata(path: &str) -> bool {
    let path = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        path.as_str(),
        "/robots.txt" | "/sitemap.xml" | "/favicon.ico"
    ) || path.starts_with("/.well-known/")
}

/// HTTP request smuggling, Burp's TIMEOUT detection (`Zg3d`), once per
/// host: medium severity, tentative confidence, as `Zpm3.TIMEOUT` rates it.
/// Burp gives a TIMEOUT finding no extra detail beyond the issue background.
pub struct RequestSmugglingTimeout;

impl RequestCheck for RequestSmugglingTimeout {
    fn id(&self) -> &'static str {
        "active.request-smuggling-timeout"
    }
    fn issue(&self) -> &'static str {
        "HTTP request smuggling"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        let (scheme, _) = origin_of(cx);
        let key = format!("smuggle|{scheme}://{}:{}", cx.host, cx.port);
        if cx.stopped()
            || crawler_metadata(&cx.entry.path)
            || !cx.state().openapi_hosts.lock().insert(key)
        {
            return;
        }
        let control_wait = ATTACK_TIMEOUT;
        let mut outcome =
            run_smuggling_timeout(&mut FreshH1::new(cx, control_wait), &cx.req, ATTACK_TIMEOUT);
        // H2_TE (#1300): only over TLS, to a host that negotiates HTTP/2.
        if matches!(outcome, SmuggleOutcome::Miss) && cx.entry.https {
            let mut sender = FreshH2 { cx, control_wait };
            outcome = run_h2_smuggling_timeout(&mut sender, &cx.req, ATTACK_TIMEOUT);
            // H2.CL is not among Burp's TIMEOUT permutations: an extra.
            if matches!(outcome, SmuggleOutcome::Miss)
                && crate::scan_config::run_extra_checks(&cx.shared)
            {
                outcome = run_h2_cl(&mut sender, &cx.req, ATTACK_TIMEOUT);
            }
        }
        if let SmuggleOutcome::Hit(hit) = outcome {
            cx.report(vec![timeout_issue(cx, hit)]);
        } else if !crate::scan::timing::client_desync::has_body(&cx.req) {
            // CL.0: the endpoint answers without reading its declared body,
            // so the body becomes the next request on the connection.
            let mut rnd = |n| crate::scan::active_checks::rnd_lower(n);
            if let Some(hit) = crate::scan::timing::cl0::run_cl0(
                &mut DesyncSender { cx },
                &cx.req,
                &request_host(cx),
                Duration::from_secs(5),
                &mut rnd,
            ) {
                cx.report(vec![cl0_issue(cx, hit)]);
            }
        }
        cx.progress();
    }
}

/// Client-side desync (Burp `Zhao`, #1419), once per host, for a request
/// without a body: high severity; firm when a gadget's response came back
/// to the smuggled request, tentative otherwise.
///
/// Registered last in `REQUEST_CHECKS`, and run beside the rest of its audit
/// (`beside`): Burp sends the pair about 2 s into the audit and its other
/// checks go on during the 62 s pause (golden montoya-scanner). Run inline,
/// the pause left an audit sending nothing for over 30 s, so the scanner
/// corpus extension saw it as finished before its own checks had run.
pub struct ClientSideDesync;

impl RequestCheck for ClientSideDesync {
    fn id(&self) -> &'static str {
        "active.client-side-desync"
    }
    fn issue(&self) -> &'static str {
        "Client-side desync"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn beside(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx) {
        use crate::scan::timing::client_desync::{GadgetCache, Waits, has_body, run_client_desync};
        let (scheme, _) = origin_of(cx);
        let key = format!("csd|{scheme}://{}:{}", cx.host, cx.port);
        if cx.stopped()
            || has_body(&cx.req)
            || crawler_metadata(&cx.entry.path)
            || !cx.state().openapi_hosts.lock().insert(key)
        {
            cx.progress();
            return;
        }
        let mut cache = GadgetCache::default();
        let mut rnd = |n| crate::scan::active_checks::rnd_lower(n);
        if let Some(hit) = run_client_desync(
            &mut DesyncSender { cx },
            &cx.req,
            &request_host(cx),
            Waits::BURP,
            &mut cache,
            &mut rnd,
        ) {
            cx.report(vec![desync_issue(cx, hit)]);
        }
        cx.progress();
    }
}

#[cfg(test)]
mod pool_tests {
    use super::DesyncSender;
    use crate::scan::timing::client_desync::PairSend;
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// A loopback server that answers every request on a connection with
    /// `status`, keeping the connection open.
    fn server(status: &'static str) -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                let _ = s.set_nonblocking(false);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\nok");
                        if s.write_all(answer.as_bytes()).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    /// How long the next scan request waits for its start after one
    /// desync pair answered with `status`.
    fn wait_after_pair(status: &'static str) -> Duration {
        let port = server(status);
        let shared = Arc::new(crate::net::Shared::in_memory());
        let cx = super::super::timing_gate_tests::ctx(&shared, port);
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let got = DesyncSender { cx: &cx }.pair(&req, &req, Duration::from_secs(2));
        assert!(
            matches!(
                got,
                Some(crate::scan::timing::client_desync::Pair::Answered { .. })
            ),
            "both requests of the pair are answered"
        );
        let start = Instant::now();
        let _permit = crate::resource_pool::scan_permits(&shared).acquire(&shared);
        start.elapsed()
    }

    #[test]
    fn a_429_to_a_desync_pair_throttles_the_next_scan_request() {
        let waited = wait_after_pair("429 Too Many Requests");
        assert!(
            waited >= crate::resource_pool::THROTTLE_DELAY - Duration::from_millis(200),
            "waited {waited:?}"
        );
        let waited = wait_after_pair("200 OK");
        assert!(waited < Duration::from_millis(500), "waited {waited:?}");
    }
}

#[cfg(test)]
mod crawler_metadata_tests {
    use super::crawler_metadata;

    #[test]
    fn crawler_files_wait_for_a_page() {
        assert!(crawler_metadata("/robots.txt"));
        assert!(crawler_metadata("/Sitemap.xml?x=1"));
        assert!(crawler_metadata("/.well-known/security.txt"));
        assert!(!crawler_metadata("/desync/clte"));
        assert!(!crawler_metadata("/docs/robots.txt"));
    }
}

/// #2162: the first look at a timed probe goes beside the host's other
/// requests, and what may be a finding is measured alone.
#[cfg(test)]
mod look_tests {
    use super::*;
    use crate::scan::timing::test_payload;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    /// One delay-second of the schedule.
    const UNIT: Duration = Duration::from_millis(20);

    #[derive(Clone)]
    struct Seen {
        line: String,
        came: Instant,
        answered: Instant,
    }

    impl Seen {
        fn timed(&self) -> bool {
            self.line.contains("sleep-")
        }
        fn overlaps(&self, other: &Seen) -> bool {
            self.came < other.answered && other.came < self.answered
        }
    }

    /// Sleeps N units for `sleep-N` when `sleeps`, and answers what `status`
    /// says to the n-th timed request.
    fn server(sleeps: bool, status: fn(usize) -> &'static str) -> (u16, Arc<Mutex<Vec<Seen>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (log, timed) = (seen.clone(), Arc::new(AtomicUsize::new(0)));
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let (log, timed) = (log.clone(), timed.clone());
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let came = Instant::now();
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let line = head.lines().next().unwrap_or("").to_string();
                    let mut answer = "200 OK";
                    let mut slept = None;
                    if let Some((_, rest)) = line.split_once("sleep-") {
                        answer = status(timed.fetch_add(1, Ordering::SeqCst));
                        let digits: String =
                            rest.chars().take_while(char::is_ascii_digit).collect();
                        if sleeps && answer == "200 OK" {
                            let time = UNIT * digits.parse().unwrap_or(0);
                            std::thread::sleep(time);
                            slept = Some(came + time);
                        }
                    }
                    log.lock().unwrap().push(Seen {
                        line,
                        came,
                        // A slow machine wakes late, when the client may have
                        // given up on the answer.
                        answered: slept.unwrap_or_else(Instant::now),
                    });
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 {answer}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        )
                        .as_bytes(),
                    );
                });
            }
        });
        (port, seen)
    }

    /// What the server saw, once it has seen `timed` timed requests: it notes
    /// one when it answers, which can be after the client gave up on it.
    fn seen_with(seen: &Mutex<Vec<Seen>>, timed: usize) -> Vec<Seen> {
        let from = Instant::now();
        loop {
            let now = seen.lock().unwrap().clone();
            if now.iter().filter(|s| s.timed()).count() >= timed
                || from.elapsed() > Duration::from_secs(5)
            {
                return now;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn context(shared: &Arc<crate::net::Shared>, port: u16) -> ScanCtx {
        // The status of an answer must not slow the test down.
        crate::resource_pool::pool_state(shared).set_options(crate::resource_pool::PoolOptions {
            auto_backoff: false,
            ..Default::default()
        });
        let mut cx = super::super::timing_gate_tests::ctx(shared, port);
        cx.req = format!("GET /item?id=7 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        cx
    }

    fn test(cx: &ScanCtx) -> Outcome<Sent<ScanEvidence>> {
        test_from(cx, 1)
    }

    /// The original request took `baseline_ms`.
    fn test_from(cx: &ScanCtx, baseline_ms: u64) -> Outcome<Sent<ScanEvidence>> {
        let points = insertion_points(&cx.req);
        let ip = points.iter().find(|p| p.name == "id").unwrap();
        let cfg = TimingConfig {
            baseline_ms,
            repeats: 2,
            encode_flags: 0,
        };
        let mut sender = PointSender::new(cx, ip, &cfg);
        let schedule = Schedule::STANDARD.with_unit(UNIT);
        test_payload(&mut sender, "sleep-%%-", &schedule, &cfg)
    }

    /// What `run` gives the first time it finds the delay. The best of a few:
    /// a delay is 400 ms here, and a busy machine can hold one probe up for
    /// long enough to hide it.
    fn first_hit<T>(run: impl Fn() -> Option<T>) -> T {
        (0..3).find_map(|_| run()).expect("the delay is found")
    }

    /// [`test`] while two threads send ordinary requests without a pause.
    fn test_under_load(cx: &ScanCtx) -> Outcome<Sent<ScanEvidence>> {
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    while !done.load(Ordering::SeqCst) {
                        cx.send(b"GET /other HTTP/1.1\r\nHost: a\r\n\r\n");
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(50));
            let outcome = test(cx);
            done.store(true, Ordering::SeqCst);
            outcome
        })
    }

    #[test]
    fn a_finding_rests_on_probes_that_were_alone() {
        let (shared, seen) = first_hit(|| {
            let (port, seen) = server(true, |_| "200 OK");
            let shared = crate::net::Shared::in_memory();
            let outcome = test_under_load(&context(&shared, port));
            matches!(outcome, Outcome::Hit(_)).then_some((shared, seen))
        });
        let seen = seen_with(&seen, 6);
        let beside = |probe: &Seen| {
            (seen.iter())
                .filter(|other| !other.timed() && other.overlaps(probe))
                .count()
        };
        let mut timed: Vec<&Seen> = seen.iter().filter(|s| s.timed()).collect();
        timed.sort_by_key(|s| s.came);
        // The look, the attack, and two pairs of a control and an attack. The
        // original request was sent alone too.
        assert_eq!(timed.len(), 6);
        assert!(beside(timed[0]) > 5, "the look held up the others");
        for probe in &timed[1..] {
            assert_eq!(beside(probe), 0, "{}", probe.line);
        }
        let waits = crate::net::check_stats::report(&shared).waits;
        assert_eq!(
            (waits.timed_beside, waits.timed_alone, waits.timed_again),
            (1, 6, 1)
        );
        assert!(waits.host_held_millis >= 1_200, "{waits:?}");
    }

    #[test]
    fn a_target_that_does_not_sleep_is_never_held() {
        let (port, seen) = server(false, |_| "200 OK");
        let shared = crate::net::Shared::in_memory();
        let cx = context(&shared, port);
        assert!(matches!(test_under_load(&cx), Outcome::Miss));
        assert_eq!(seen.lock().unwrap().iter().filter(|s| s.timed()).count(), 1);
        let waits = crate::net::check_stats::report(&shared).waits;
        assert_eq!((waits.timed_alone, waits.host_held_millis), (0, 0));
    }

    /// A target that had no room for the look has not said that it does not
    /// sleep.
    #[test]
    fn a_look_that_was_turned_away_is_measured_alone() {
        for turned_away in [
            (|n| if n == 0 { "503 Busy" } else { "200 OK" }) as fn(usize) -> &'static str,
            |n| if n == 0 { "429 Slow down" } else { "200 OK" },
        ] {
            first_hit(|| {
                let (port, _) = server(true, turned_away);
                let shared = crate::net::Shared::in_memory();
                matches!(test(&context(&shared, port)), Outcome::Hit(_)).then_some(())
            });
        }
    }

    /// With "Time-based probes beside other requests" there is no first look:
    /// the measurement itself goes beside the others.
    #[test]
    fn the_setting_sends_no_more_probes_than_before() {
        let seen = first_hit(|| {
            let (port, seen) = server(true, |_| "200 OK");
            let shared = crate::net::Shared::in_memory();
            crate::scan_config::shared_config(&shared)
                .lock()
                .parallel_timing = true;
            matches!(test(&context(&shared, port)), Outcome::Hit(_)).then_some(seen)
        });
        assert_eq!(seen_with(&seen, 5).len(), 5);
    }

    /// The wait for a place in the pool is not the target's delay.
    #[test]
    fn a_probe_that_queued_is_not_late() {
        let (port, _) = server(true, |_| "200 OK");
        let shared = crate::net::Shared::in_memory();
        shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
        let cx = context(&shared, port);
        let held = crate::resource_pool::scan_permits(&shared).acquire(&shared);
        std::thread::scope(|scope| {
            let probe = scope.spawn(|| {
                let raw = b"GET /quick HTTP/1.1\r\nHost: a\r\n\r\n";
                cx.exchange_timed(raw, Duration::from_secs(5)).unwrap().1
            });
            std::thread::sleep(Duration::from_millis(600));
            drop(held);
            let probe = probe.join().unwrap();
            assert!(!probe.timed_out && probe.elapsed_ms < 400, "{probe:?}");
        });
        assert!(
            crate::net::check_stats::report(&shared).waits.pool_millis >= 500,
            "the wait is reported"
        );
    }

    /// A server that works on one request at a time, as one with a lock on
    /// the session does: who waits is late without a delay of its own.
    /// Every request takes a moment.
    fn one_at_a_time() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let busy = Arc::new(Mutex::new(()));
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let busy = busy.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let turn = busy.lock().unwrap();
                    if let Some((_, rest)) = head.split_once("sleep-") {
                        let digits: String =
                            rest.chars().take_while(char::is_ascii_digit).collect();
                        std::thread::sleep(UNIT * digits.parse().unwrap_or(0));
                    }
                    drop(turn);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        port
    }

    /// Points that sleep at the same time leave the server work to do after
    /// their answers were given up.
    #[test]
    fn points_that_sleep_together_are_all_found() {
        let port = one_at_a_time();
        let shared = crate::net::Shared::in_memory();
        let cx = context(&shared, port);
        let found = || {
            std::thread::scope(|scope| {
                let points: Vec<_> = (0..4).map(|_| scope.spawn(|| test(&cx))).collect();
                (points.into_iter())
                    .map(|point| point.join().unwrap())
                    .filter(|outcome| matches!(outcome, Outcome::Hit(_)))
                    .count()
            })
        };
        // The best of a few: a busy machine can hold one probe up.
        let tries: Vec<usize> = (0..3).map(|_| found()).collect();
        assert!(tries.contains(&4), "{tries:?}");
    }

    /// The original request was timed while the server slept for another
    /// point: a delay is not measured against that.
    #[test]
    fn a_delay_is_found_when_the_original_request_was_held_up() {
        first_hit(|| {
            let port = one_at_a_time();
            let shared = crate::net::Shared::in_memory();
            let cx = context(&shared, port);
            matches!(test_from(&cx, 380), Outcome::Hit(_)).then_some(())
        });
    }

    /// A server that takes every request and never answers; how many came.
    fn silent() -> (u16, Arc<AtomicUsize>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            let mut open = Vec::new();
            for mut s in l.incoming().flatten() {
                let _ = s.read(&mut [0u8; 4096]);
                seen.fetch_add(1, Ordering::SeqCst);
                open.push(s);
            }
        });
        (port, count)
    }

    /// No answer at all is no delay: the target cannot be measured.
    #[test]
    fn a_target_that_never_answers_has_no_finding() {
        let (port, seen) = silent();
        let shared = crate::net::Shared::in_memory();
        let cx = context(&shared, port);
        assert!(!matches!(test(&cx), Outcome::Hit(_)));
        // The look, and the original request it was given time with.
        assert_eq!(seen.load(Ordering::SeqCst), 2);
        // It is still not known to have caught up.
        assert!(cx.exchange_timed(cx.req.as_bytes(), UNIT).is_none());
    }

    /// Stop does not wait for a target to catch up.
    #[test]
    fn a_stop_ends_the_wait_for_a_busy_target() {
        let (port, seen) = silent();
        let shared = crate::net::Shared::in_memory();
        let cx = context(&shared, port);
        shared
            .scan
            .timing_gate
            .gave_up(&format!("127.0.0.1:{port}"));
        std::thread::scope(|scope| {
            let probe = scope.spawn(|| {
                let _tool = crate::net::tool_scope("Scanner");
                cx.exchange_timed(b"GET /x HTTP/1.1\r\n\r\n", Duration::from_secs(25))
            });
            while seen.load(Ordering::SeqCst) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            let stopped = Instant::now();
            // As `tasks::cancel` does.
            shared.scan.run().stop.store(true, Ordering::SeqCst);
            crate::net::abort_scanner_sends(&shared);
            assert!(probe.join().unwrap().is_none());
            assert!(stopped.elapsed() < Duration::from_secs(5), "{stopped:?}");
        });
        assert_eq!(seen.load(Ordering::SeqCst), 1, "the probe was not sent");
    }
}
