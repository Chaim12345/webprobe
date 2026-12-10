//! Point checks over Burp's timing engine (51467 `Zwj_`): time-based SQL
//! injection (`Zppj.Zj`), OS command injection (`Zx8l`) and code injection
//! (`Zsn3`).
//! Each payload is confirmed by paired control/attack probes.

use super::*;
use crate::scan::timing::code::{code_time_detail, run_code_time_check};
use crate::scan::timing::os::{os_time_detail, run_os_time_check};
use crate::scan::timing::payload_html;
use crate::scan::timing::smuggling::{
    ATTACK_TIMEOUT, RawSend, SmuggleOutcome, run_smuggling_timeout,
};
use crate::scan::timing::sql::{point_speed, run_sql_time_check, timing_sentence};
use crate::scan::timing::{Outcome, Probe, Schedule, Sent, TimedSend, TimingConfig};
use std::time::Duration;

/// Sends one probe on the scan's point and keeps the exchange.
struct PointSender<'a> {
    cx: &'a ScanCtx,
    ip: &'a InsertionPoint,
}

impl TimedSend for PointSender<'_> {
    type Evidence = ScanEvidence;
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<ScanEvidence>> {
        if self.cx.stopped() {
            return None;
        }
        let raw = inject_payload(&self.cx.req, self.ip, payload);
        let (up, probe): (_, Probe) = self.cx.exchange_timed(raw.as_bytes(), timeout);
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
        let mut sender = PointSender { cx, ip };
        if let Outcome::Hit(hit) =
            run_sql_time_check(&mut sender, &ip.value, speed, &Schedule::STANDARD, &cfg)
        {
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
        let mut sender = PointSender { cx, ip };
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
        let mut sender = PointSender { cx, ip };
        if let Outcome::Hit(hit) = run_code_time_check(
            &mut sender,
            &ip.value,
            speed,
            &Schedule::STANDARD,
            &cfg,
            pt.sqli_reported,
        ) {
            let lang = hit.payload.lang;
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
                reuse: crate::net::ConnReuse {
                    h1: Some(false),
                    h2: None,
                },
            }),
            response_timeout_ms: timeout.map(|t| t.as_millis() as u64),
            ..crate::net::SendContext::capture()
        };
        let up = self.cx.exchange_with(req.as_bytes(), &ctx);
        let resp = up.resp.unwrap_or_default();
        let ev = ScanEvidence::new(req.as_bytes(), (!resp.is_empty()).then_some(&resp[..]));
        Some((resp, ev))
    }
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
        if cx.stopped() || !cx.state().openapi_hosts.lock().insert(key) {
            return;
        }
        let mut sender = FreshH1 { cx };
        // The technique and variant are the issue's variant and flag in Burp;
        // the issue text does not name them.
        if let SmuggleOutcome::Hit(hit) =
            run_smuggling_timeout(&mut sender, &cx.req, ATTACK_TIMEOUT)
        {
            let mut i = mk("medium", "HTTP request smuggling", &cx.entry, String::new());
            i.confidence = "Tentative".into();
            cx.report(vec![i.with_evidence(vec![hit.control, hit.attack])]);
        }
        cx.progress();
    }
}
