//! Time-based SQL injection (51467 `Zppj.Zj` over the timing engine
//! `Zwj_`): MySQL, MSSQL and PostgreSQL delay payloads, each confirmed by
//! paired control/attack probes.

use super::*;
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
        let mut sender = PointSender { cx, ip };
        if let Outcome::Hit(hit) =
            run_sql_time_check(&mut sender, &ip.value, speed, &Schedule::STANDARD, &cfg)
        {
            let text = format!(
                "The {} appears to be vulnerable to SQL injection attacks. The payload <b>{}</b> was submitted in the {}. {}<br><br>The database appears to be {}.",
                ip.describe_short(true),
                webprobe_support::util::html_encode(&hit.payload),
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
