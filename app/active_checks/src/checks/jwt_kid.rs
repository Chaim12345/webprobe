//! OS command injection through the "kid" header of a JWT (WebProbe's own
//! probe, run by [`JwtAttacks`]).
//!
//! An application that looks its key up with a command, for instance
//! `openssl ... keys/<kid>.pem`, reads "kid" before it checks the
//! signature, so the forged token needs none that is good. The ordinary OS
//! command check cannot reach it: it puts its payload in place of the whole
//! token.
//!
//! The commands are those of the ordinary check that change nothing on the
//! server: a lookup of a Collaborator name, and a ping of 127.0.0.1 that
//! takes as long as the timing schedule asks. Nothing is written, deleted
//! or read.

use super::*;
use crate::scan::timing::os::{os_time_detail, run_os_time_check};
use crate::scan::timing::sql::timing_sentence;
use crate::scan::timing::{Outcome, Schedule, Sent, TimedSend, TimingConfig};
use std::time::Duration;
use webprobe_support::jwt::Jwt;

const ISSUE: &str = "OS command injection";
/// The Collaborator slot of a point: `#<point>:kidcmd`.
const SLOT: &str = "kidcmd";

/// The token a point holds, and whether "Bearer " stands before it.
pub(super) fn token_at(ip: &InsertionPoint) -> Option<(Jwt, bool)> {
    let value = ip.decoded_value();
    let value = value.trim();
    let bare = value.strip_prefix("Bearer ");
    Some((Jwt::parse(bare.unwrap_or(value))?, bare.is_some()))
}

/// The token's key id, when it has one a command could be built from.
fn kid(token: &Jwt) -> Option<String> {
    match token.header.get("kid")? {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The probe is one of the JWT check's and one of the OS command checks':
/// each can switch it off. `by` is the OS command check whose way it is.
fn enabled(config: &crate::scan_config::ScanConfig, by: &str) -> bool {
    config.check_enabled("active.jwt")
        && config.check_enabled(&jwt_issue_id("kid OS command injection"))
        && config.check_enabled(by)
        && config.issue_allowed(ISSUE, true)
}

/// The Collaborator slots of the points that hold a token with a "kid".
pub(super) fn slots(req_raw: &[u8], config: &crate::scan_config::ScanConfig) -> Vec<String> {
    if !enabled(config, OsCommandInjection.id()) {
        return Vec::new();
    }
    crate::scan::audit_points(&String::from_utf8_lossy(req_raw), config)
        .iter()
        .enumerate()
        .filter(|(_, ip)| {
            check_applies(&JwtAttacks, ip, config)
                && token_at(ip).is_some_and(|(token, _)| kid(&token).is_some())
        })
        .map(|(i, _)| format!("#{i}:{SLOT}"))
        .collect()
}

/// Sends a payload as the "kid" of the point's token.
struct KidSender<'a> {
    cx: &'a ScanCtx,
    ip: &'a InsertionPoint,
    token: &'a Jwt,
    bearer: bool,
    /// The original request's time that probes are compared with.
    reference_ms: u64,
}

impl KidSender<'_> {
    fn request(&self, kid: &str) -> String {
        let forged = webprobe_support::jwt::with_kid(self.token, kid);
        let value = if self.bearer {
            format!("Bearer {forged}")
        } else {
            forged
        };
        inject_payload(&self.cx.req, self.ip, &value)
    }
}

impl TimedSend for KidSender<'_> {
    type Evidence = ScanEvidence;
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<ScanEvidence>> {
        if self.cx.stopped() {
            return None;
        }
        let raw = self.request(payload);
        let (up, probe) = self.cx.exchange_timed(raw.as_bytes(), timeout)?;
        Some(Sent {
            probe,
            evidence: ScanEvidence::new(raw.as_bytes(), up.resp.as_deref()),
        })
    }
    fn may_delay(
        &mut self,
        payload: &str,
        timeout: Duration,
        late: &dyn Fn(&crate::scan::timing::Probe) -> bool,
    ) -> Option<bool> {
        if self.cx.stopped() {
            return None;
        }
        let raw = self.request(payload);
        Some(self.cx.may_delay(raw.as_bytes(), timeout, late).0)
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

/// Both ways, for a point that holds a token with a "kid". `schedule` says
/// how long the ping is to take.
pub(super) fn probe(cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun, schedule: &Schedule) {
    let ip = pt.ip;
    let Some((token, bearer)) = token_at(ip) else {
        return;
    };
    let Some(kid) = kid(&token) else {
        return;
    };
    let on = |by: &'static str| {
        cx.runs(ISSUE)
            && enabled(&crate::scan_config::run_config(&cx.shared).lock(), by)
            && cx.method_on(by, ISSUE)
    };
    let mut sender = KidSender {
        cx,
        ip,
        token: &token,
        bearer,
        reference_ms: cx.baseline.elapsed_ms,
    };
    let place = format!(
        "\"kid\" header of the JWT within the {}",
        ip.describe_short(true)
    );
    if on(OsCommandInjection.id()) && !cx.stopped() {
        // The one payload that covers the quotings of all others.
        let mut id = None;
        let payloads = active_checks::os_cmd_payloads(ScanSpeed::Fast, |_| {
            let (_, oob_token, domain) =
                oob_slot(&cx.oob, pt.idx, &ip.name, SLOT, &mut st.oob_used)?;
            id = Some(oob_token.clone());
            Some(domain.clone())
        });
        if let (Some((_, payload, _)), Some(id)) = (payloads.first(), id) {
            let raw = sender.request(&format!("{kid}{payload}"));
            let resp = cx.send(raw.as_bytes());
            let issue = mk_point(
                ISSUE,
                "high",
                "Firm",
                &cx.entry,
                ip,
                format!(
                    "The payload {} was appended to the {place}. The application performed a DNS lookup of type CNAME for the Collaborator id {id}, indicating that the injected command was executed. The key id is read before the signature is checked, so no valid token is needed.",
                    util::html_encode(payload)
                ),
            )
            .with_evidence(vec![ScanEvidence::new(raw.as_bytes(), resp.as_deref())]);
            let delivery = webprobe_collab::oob::delivery_sentence(
                "The nslookup shell command",
                payload,
                &place,
                ". This payload is designed to trigger a CNAME DNS lookup if the application is vulnerable to OS command injection.",
            );
            cx.shared
                .oob
                .register_delivered(id, Some("CNAME"), issue, delivery);
        }
    }
    if !on(OsCommandTimeInjection.id()) || cx.stopped() {
        return;
    }
    let cfg = TimingConfig {
        baseline_ms: cx.baseline.elapsed_ms,
        repeats: cx.settings.accuracy.timing_repeats(),
        encode_flags: 0,
    };
    if let Outcome::Hit(hit) =
        run_os_time_check(&mut sender, &kid, cx.settings.speed, schedule, &cfg)
    {
        let timing = timing_sentence(
            hit.sent.probe.elapsed_ms,
            hit.sent.probe.timed_out,
            sender.reference_ms,
            "command",
        );
        let text = os_time_detail(&place, &place, hit.payload.meta, &hit.text, &timing);
        let text = format!(
            "{text} The key id is read before the signature is checked, so no valid token is needed."
        );
        cx.report(vec![
            mk_point(ISSUE, "high", "Firm", &cx.entry, ip, text)
                .with_evidence(vec![hit.sent.evidence]),
        ]);
    }
}

#[cfg(test)]
#[path = "jwt_kid_tests.rs"]
mod tests;
