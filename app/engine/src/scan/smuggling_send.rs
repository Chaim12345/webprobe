// How the desync checks send: a fresh connection per probe, and the issues
// a hit raises. Shared by the checks and the smuggling probe.

use std::time::Duration;

use super::*;
use crate::scan::timing::smuggling::{
    H2Send, H2Sent, RawSend, SmuggleHit, Variant, h2_text,
};

/// Sends a smuggling probe on a new HTTP/1 connection that is not pooled
/// afterwards, so a hung back-end cannot poison a pooled connection.
///
/// A control waits no longer than an attack does (Burp gives it the scan's
/// own timeout). With a longer wait, a server that is merely slow, answering
/// everything after ten seconds, leaves every attack unanswered and answers
/// every control, which is the pattern of a vulnerable one.
pub struct FreshH1<'a> {
    cx: &'a ScanCtx,
    control_wait: Duration,
    refused: bool,
}

impl<'a> FreshH1<'a> {
    pub fn new(cx: &'a ScanCtx, control_wait: Duration) -> Self {
        FreshH1 {
            cx,
            control_wait,
            refused: false,
        }
    }
}

impl RawSend for FreshH1<'_> {
    type Evidence = ScanEvidence;
    fn send(&mut self, req: &str, timeout: Option<Duration>) -> Option<(Vec<u8>, ScanEvidence)> {
        if self.cx.stopped() {
            return None;
        }
        let wait = timeout.unwrap_or(self.control_wait);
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
            response_timeout_ms: Some(wait.as_millis() as u64),
            ..crate::net::SendContext::capture()
        };
        let started = std::time::Instant::now();
        let up = self.cx.exchange_with(req.as_bytes(), &ctx);
        let resp = up.resp.unwrap_or_default();
        // A closed connection and a hang both come back as no response; the
        // clock tells them apart, as in `ScanCtx::exchange_timed`.
        self.refused = resp.is_empty() && started.elapsed() < wait.mul_f64(0.9);
        let ev = ScanEvidence::new(req.as_bytes(), (!resp.is_empty()).then_some(&resp[..]));
        Some((resp, ev))
    }
    fn refused(&self) -> bool {
        self.refused
    }
}

/// Sends an H2_TE or H2.CL probe on a new HTTP/2 connection that is not
/// pooled. `control_wait` is as in [`FreshH1`].
pub struct FreshH2<'a> {
    pub cx: &'a ScanCtx,
    pub control_wait: Duration,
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
            timeout.unwrap_or(self.control_wait),
        );
        if got.not_h2 {
            return H2Sent::NotH2;
        }
        // A stop cuts the send short; that is no answer from the server.
        if self.cx.stopped() {
            return H2Sent::Stopped;
        }
        let resp = got.response.unwrap_or_default();
        crate::resource_pool::run_pool_state(&self.cx.shared).observe(&resp);
        let text = h2_text(req);
        let ev = ScanEvidence::new(text.as_bytes(), (!resp.is_empty()).then_some(&resp[..]));
        if resp.is_empty() && !got.timed_out {
            return H2Sent::Refused(ev);
        }
        H2Sent::Answered(resp, ev)
    }
}

/// The host the scanned request names, else the one it goes to.
pub fn request_host(cx: &ScanCtx) -> String {
    cx.req
        .split("\r\n")
        .skip(1)
        .take_while(|l| !l.is_empty())
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("host")
                .then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| cx.host.clone())
}

/// The issue for a TIMEOUT hit.
pub fn timeout_issue(cx: &ScanCtx, hit: SmuggleHit<ScanEvidence>) -> ScanIssue {
    // Burp's variants: the technique and variant are the issue's variant and
    // flag in Burp; the issue text does not name them. H2.CL is not one of
    // them, so it says what was seen.
    let detail = if hit.variant == Variant::H2Cl {
        let path = cx.req.split(' ').nth(1).unwrap_or("/");
        format!(
            "The front-end accepts HTTP/2 and appears to pass requests on as HTTP/1.1 with the content-length header the client sent, without checking it against the body (H2.CL). A POST request to the path '{}' that declared one byte more than it sent got no answer each of the four times it was sent. The same request with the missing byte was answered, and so was the short one when it declared its true length. Only requests no longer than they declare were sent: smuggling a request to another user was not attempted.",
            webprobe_support::util::html_encode(path)
        )
    } else {
        String::new()
    };
    let mut i = mk("medium", "HTTP request smuggling", &cx.entry, detail);
    i.confidence = "Tentative".into();
    i.with_evidence(vec![hit.control, hit.attack])
}

/// The issue for a CL.0 hit.
pub fn cl0_issue(
    cx: &ScanCtx,
    hit: crate::scan::timing::cl0::Cl0Hit<ScanEvidence>,
) -> ScanIssue {
    let path = cx.req.split(' ').nth(1).unwrap_or("/");
    let detail = format!(
        "The server appears to be vulnerable to CL.0 request smuggling. A POST request was sent to the path '{}' with a partial second request as its body. The server answered without reading the body, which was then taken as the start of the next request on the connection: the follow-up request received the response meant for the smuggled one. This was confirmed twice.",
        webprobe_support::util::html_encode(path)
    );
    let mut i = mk("high", "HTTP request smuggling", &cx.entry, detail);
    i.confidence = "Firm".into();
    i.with_evidence(vec![hit.e1, hit.e2])
}

/// The issue for a client-side desync hit.
pub fn desync_issue(
    cx: &ScanCtx,
    hit: crate::scan::timing::client_desync::Hit<ScanEvidence>,
) -> ScanIssue {
    use crate::scan::timing::client_desync::{Confidence, detail};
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
    i.with_evidence(vec![hit.e1, hit.e2])
}

/// Sends client-side desync pairs on one new connection each, and gadget
/// probes as ordinary scanner requests.
///
/// A pair's body can hold a second request, so the request meant to receive
/// its answer follows at once on the same connection, which is then closed:
/// on a server reached directly nothing outlives the pair. Behind a front-end
/// that shares back-end connections between users that cannot be promised,
/// which is why the smuggling probe warns first and can leave these out.
pub struct DesyncSender<'a> {
    pub cx: &'a ScanCtx,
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
