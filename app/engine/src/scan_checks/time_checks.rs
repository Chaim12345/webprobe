//! Point checks over Burp's timing engine (51467 `Zwj_`): time-based SQL
//! injection (`Zppj.Zj`), OS command injection (`Zx8l`) and code injection
//! (`Zsn3`).
//! Each payload is confirmed by paired control/attack probes.

use super::*;
use crate::scan::timing::code::{code_time_detail, run_code_time_check};
use crate::scan::timing::os::{os_time_detail, run_os_time_check};
use crate::scan::timing::payload_html;
use crate::scan::timing::smuggling::{
    ATTACK_TIMEOUT, H2Send, H2Sent, RawSend, SmuggleOutcome, h2_text, run_h2_smuggling_timeout,
    run_smuggling_timeout,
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
        let (up, probe): (_, Probe) = self.cx.exchange_timed(raw.as_bytes(), timeout);
        if !probe.timed_out {
            self.slowest_ms = self.slowest_ms.max(probe.elapsed_ms);
        }
        Some(Sent {
            probe,
            evidence: ScanEvidence::new(raw.as_bytes(), up.resp.as_deref()),
        })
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
        let mut sender = PointSender {
            cx,
            ip,
            slowest_ms: 0,
        };
        let mut found =
            run_sql_time_check(&mut sender, &ip.value, speed, &Schedule::STANDARD, &cfg);
        let mut short = false;
        // WebProbe extra: a server that caps its sleep (a 20 s attack answered
        // a few seconds late) is retried with a 4 s delay.
        if matches!(found, Outcome::Miss)
            && crate::scan_config::run_extra_checks(&cx.shared)
            && !cx.stopped()
            && sender.slowest_ms.saturating_sub(cfg.baseline_ms) >= PARTIAL_DELAY_MS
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
                    Some(b) if Schedule::SHORT.delayed(&b.probe, cfg.baseline_ms) => {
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
                    cfg.baseline_ms,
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
                cfg.baseline_ms,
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
        let mut sender = PointSender {
            cx,
            ip,
            slowest_ms: 0,
        };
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
                    cfg.baseline_ms,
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
        let mut sender = PointSender {
            cx,
            ip,
            slowest_ms: 0,
        };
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
                    cfg.baseline_ms,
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

/// Server-side JavaScript code injection (Burp `Zg_v`): busy-wait payloads
/// chosen by the value's kind, confirmed by 2 s / 22 s pairs. Burp's ladder
/// here is 1, 3 or 6 pairs by accuracy (the other timing checks use 2, 3, 6).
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
        let kind = ValueKind::of(&ip.value, crate::scan::insertion::value_is_json);
        let list = ssjs::payloads(&ip.value, speed, kind);
        let mut sender = PointSender {
            cx,
            ip,
            slowest_ms: 0,
        };
        let mut canary = || crate::scan::active_checks::rnd_alnum(5);
        if let Outcome::Hit(hit) = run_ssjs_check(
            &mut sender,
            &ip.value,
            &list,
            &ssjs::FIRST,
            &ssjs::CONFIRM,
            &cfg,
            &mut canary,
        ) {
            let text = ssjs_detail(
                hit.context,
                &ip.describe_short(true),
                &ip.describe_short(false),
                &hit.text,
                &timing_sentence(
                    hit.sent.probe.elapsed_ms,
                    hit.sent.probe.timed_out,
                    cfg.baseline_ms,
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

/// Sends a smuggling probe on a new HTTP/1 connection that is not pooled
/// afterwards, so a hung back-end cannot poison a pooled connection.
struct FreshH1<'a> {
    cx: &'a ScanCtx,
}

impl RawSend for FreshH1<'_> {
    type Evidence = ScanEvidence;
    fn send(&mut self, req: &str, timeout: Option<Duration>) -> Option<(Vec<u8>, ScanEvidence)> {
        if self.cx.stopped() {
            return None;
        }
        let ctx = crate::net::SendContext {
            http2: Some(crate::net::Http2Choice {
                want_h2: Some(false),
                strip_connection: false,
                force_h2: false,
                force_h3: false,
                reuse: crate::net::ConnReuse {
                    h1: Some(false),
                    h2: None,
                    client_header: false,
                },
            }),
            response_timeout_ms: timeout.map(|t| t.as_millis() as u64),
            ..crate::net::SendContext::capture()
        };
        let started = std::time::Instant::now();
        let up = self.cx.exchange_with(req.as_bytes(), &ctx);
        let resp = up.resp.unwrap_or_default();
        let ev = ScanEvidence::new(req.as_bytes(), (!resp.is_empty()).then_some(&resp[..]));
        // An empty response to an attack reads as a hang. One that came
        // before the wait was over is a connection the server closed, as a
        // correct one may on a bad chunk size (#1833): an answer of a kind.
        let closed =
            resp.is_empty() && timeout.is_some_and(|wait| started.elapsed() < wait.mul_f64(0.9));
        if closed {
            return Some((b"(connection closed)".to_vec(), ev));
        }
        Some((resp, ev))
    }
}

/// The response timeout of an H2_TE control: Burp uses the scan's default;
/// a control that does not answer in this long counts as unanswered.
const H2_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

/// Sends an H2_TE probe on a new HTTP/2 connection that is not pooled.
struct FreshH2<'a> {
    cx: &'a ScanCtx,
}

impl H2Send for FreshH2<'_> {
    type Evidence = ScanEvidence;
    fn send_h2(
        &mut self,
        req: &webprobe_h2::h2::H2Request,
        timeout: Option<Duration>,
    ) -> H2Sent<ScanEvidence> {
        if self.cx.stopped() {
            return H2Sent::Stopped;
        }
        crate::tasks::wait_while_paused(&self.cx.shared);
        // The resource pool's limit, delay and back-off hold for these
        // probes too.
        let _permit = crate::resource_pool::scan_permits(&self.cx.shared).acquire(&self.cx.shared);
        if self.cx.stopped() {
            return H2Sent::Stopped;
        }
        let got = crate::net::send_h2_probe(
            &self.cx.shared,
            &self.cx.host,
            self.cx.port,
            req,
            timeout.unwrap_or(H2_CONTROL_TIMEOUT),
        );
        if got.not_h2 {
            return H2Sent::NotH2;
        }
        let resp = got.response.unwrap_or_default();
        crate::resource_pool::run_pool_state(&self.cx.shared).observe(&resp);
        let text = h2_text(req);
        let ev = ScanEvidence::new(text.as_bytes(), (!resp.is_empty()).then_some(&resp[..]));
        H2Sent::Answered(resp, ev)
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
        let mut sender = FreshH1 { cx };
        // The technique and variant are the issue's variant and flag in Burp;
        // the issue text does not name them.
        let mut outcome = run_smuggling_timeout(&mut sender, &cx.req, ATTACK_TIMEOUT);
        // H2_TE (#1300): only over TLS, to a host that negotiates HTTP/2.
        if matches!(outcome, SmuggleOutcome::Miss) && cx.entry.https {
            outcome = run_h2_smuggling_timeout(&mut FreshH2 { cx }, &cx.req, ATTACK_TIMEOUT);
        }
        if let SmuggleOutcome::Hit(hit) = outcome {
            let mut i = mk("medium", "HTTP request smuggling", &cx.entry, String::new());
            i.confidence = "Tentative".into();
            cx.report(vec![i.with_evidence(vec![hit.control, hit.attack])]);
        } else if !crate::scan::timing::client_desync::has_body(&cx.req) {
            // CL.0: the endpoint answers without reading its declared body,
            // so the body becomes the next request on the connection.
            let host = cx
                .req
                .split("\r\n")
                .skip(1)
                .take_while(|l| !l.is_empty())
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("host")
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_else(|| cx.host.clone());
            let mut rnd = |n| crate::scan::active_checks::rnd_lower(n);
            if let Some(hit) = crate::scan::timing::cl0::run_cl0(
                &mut DesyncSender { cx },
                &cx.req,
                &host,
                Duration::from_secs(5),
                &mut rnd,
            ) {
                let path = cx.req.split(' ').nth(1).unwrap_or("/");
                let detail = format!(
                    "The server appears to be vulnerable to CL.0 request smuggling. A POST request was sent to the path '{}' with a partial second request as its body. The server answered without reading the body, which was then taken as the start of the next request on the connection: the follow-up request received the response meant for the smuggled one. This was confirmed twice.",
                    webprobe_support::util::html_encode(path)
                );
                let mut i = mk("high", "HTTP request smuggling", &cx.entry, detail);
                i.confidence = "Firm".into();
                cx.report(vec![i.with_evidence(vec![hit.e1, hit.e2])]);
            }
        }
        cx.progress();
    }
}

/// Sends client-side desync pairs on one new connection each, and gadget
/// probes as ordinary scanner requests.
struct DesyncSender<'a> {
    cx: &'a ScanCtx,
}

impl crate::scan::timing::client_desync::PairSend for DesyncSender<'_> {
    type Evidence = ScanEvidence;
    fn pair(
        &mut self,
        first: &str,
        second: &str,
        wait: Duration,
    ) -> Option<crate::scan::timing::client_desync::Pair<ScanEvidence>> {
        use crate::scan::timing::client_desync::Pair;
        if self.cx.stopped() {
            return None;
        }
        crate::tasks::wait_while_paused(&self.cx.shared);
        // The pair shares one connection, so it takes one place in the
        // resource pool, like any other scan request.
        let _permit = crate::resource_pool::scan_permits(&self.cx.shared).acquire(&self.cx.shared);
        if self.cx.stopped() {
            return None;
        }
        let up = crate::net::send_pair(
            &self.cx.shared,
            self.cx.entry.https,
            &self.cx.host,
            self.cx.port,
            first.as_bytes(),
            second.as_bytes(),
            wait,
        );
        // Both answers count towards automatic throttling, as any other
        // scan answer does.
        let pool = crate::resource_pool::run_pool_state(&self.cx.shared);
        for resp in [&up.first, &up.second].into_iter().flatten() {
            pool.observe(resp);
        }
        Some(match (up.first, up.second) {
            (None, _) => Pair::FirstFailed,
            (Some(_), None) => Pair::SecondFailed,
            (Some(r1), Some(r2)) => Pair::Answered {
                e1: ScanEvidence::new(first.as_bytes(), Some(&r1)),
                e2: ScanEvidence::new(second.as_bytes(), Some(&r2)),
                r1,
                r2,
                sent2: up.second_sent.len(),
            },
        })
    }
    fn send(&mut self, request: &str) -> Option<Option<Vec<u8>>> {
        if self.cx.stopped() {
            return None;
        }
        Some(self.cx.exchange(request.as_bytes()).resp)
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
        use crate::scan::timing::client_desync::{
            Confidence, GadgetCache, Waits, detail, has_body, run_client_desync,
        };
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
        let host = cx
            .req
            .split("\r\n")
            .skip(1)
            .take_while(|l| !l.is_empty())
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("host")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_else(|| cx.host.clone());
        let mut sender = DesyncSender { cx };
        let mut cache = GadgetCache::default();
        let mut rnd = |n| crate::scan::active_checks::rnd_lower(n);
        if let Some(hit) = run_client_desync(
            &mut sender,
            &cx.req,
            &host,
            Waits::BURP,
            &mut cache,
            &mut rnd,
        ) {
            let path = cx.req.split(' ').nth(1).unwrap_or("/");
            let mut i = mk(
                "high",
                "Client-side desync",
                &cx.entry,
                detail(path, hit.pause, hit.confidence),
            );
            i.confidence = match hit.confidence {
                Confidence::Firm => "Firm",
                Confidence::Tentative => "Tentative",
            }
            .into();
            cx.report(vec![i.with_evidence(vec![hit.e1, hit.e2])]);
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

/// #1833: a connection that is closed is not one that hangs.
#[cfg(test)]
mod smuggling_close_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Arc;

    /// How far a chunked body has come.
    #[derive(PartialEq)]
    enum Body {
        Whole,
        Unfinished,
        BadSize,
    }

    fn chunked(mut body: &str) -> Body {
        loop {
            let Some((size, rest)) = body.split_once("\r\n") else {
                return Body::Unfinished;
            };
            let Ok(size) = usize::from_str_radix(size, 16) else {
                return Body::BadSize;
            };
            let Some(after) = rest.get(size + 2..) else {
                return Body::Unfinished;
            };
            if size == 0 {
                return Body::Whole;
            }
            body = after;
        }
    }

    /// One server with nothing behind it. It reads a chunked body, or one
    /// with a Content-Length only, and answers it; on a bad chunk size it
    /// closes the connection, or `waits` for more.
    fn server(waits: bool) -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    while let Ok(n @ 1..) = s.read(&mut buf) {
                        raw.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&raw);
                        let Some((head, body)) = text.split_once("\r\n\r\n") else {
                            continue;
                        };
                        let state = if head.contains("\r\nTransfer-Encoding: chunked\r\n") {
                            chunked(body)
                        } else {
                            Body::Whole
                        };
                        if state == Body::Whole {
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        }
                        if state == Body::Whole || state == Body::BadSize && !waits {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    /// The issues the check reports on `port`. The request has a body, so
    /// CL.0 is not tried.
    fn issues(port: u16) -> Vec<String> {
        let shared = Arc::new(crate::net::Shared::in_memory());
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        cx.req =
            format!("POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 3\r\n\r\na=1");
        RequestSmugglingTimeout.run(&cx);
        let issues = shared.issues.lock();
        issues.iter().map(|i| i.name.clone()).collect()
    }

    #[test]
    fn a_server_that_closes_on_a_bad_chunk_size_is_not_reported() {
        assert!(issues(server(false)).is_empty());
    }

    #[test]
    fn a_server_that_waits_after_a_bad_chunk_size_is_reported() {
        assert_eq!(issues(server(true)), ["HTTP request smuggling"]);
    }
}
