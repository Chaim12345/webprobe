//! Wiring of BCheck definitions into the scanner: passive (`given response`)
//! checks run from the passive pass, request/host/path/insertion-point
//! checks from the active scan. Issues report as Burp's "BCheck generated
//! issue" type.

use std::time::Duration;

use crate::net::{HistEntry, Shared};
use crate::scan::checks::ScanCtx;
use crate::scan::insertion::{InsertionPoint, IpKind, NameSite, inject_payload};
use crate::scan::{ScanEvidence, ScanIssue};
use std::sync::Arc;
use webprobe_bcheck::bcheck::exec::{Collaborator, Exchange, IoError, RequestData, ResponseData};
use webprobe_bcheck::bcheck::runner::{
    InsertionPoint as BcheckIp, Issue as BcheckIssue, Place, Reply, RunError, Transport,
    run_definition,
};
use webprobe_bcheck::bcheck::{Definition, GivenMode, InsertionPointKind, parse};
use webprobe_support::util;

/// A configured definition, and what tells it from the others in the record
/// of what ran: two checks may have the same name.
struct Check {
    def: Definition,
    key: String,
}

/// Parse and validate the configured definitions, cached against the
/// configured sources: parsing ran on every passive entry and every
/// active request, and an invalid definition logged on every call.
/// Failures now genuinely log once per scan (Burp refuses invalid
/// BChecks at import time; the UI validates at load, so a failure here
/// means the config was edited by hand).
fn configured_defs(shared: &Shared) -> Arc<Vec<Check>> {
    let mut sources = crate::scan_config::run_config(shared)
        .lock()
        .bchecks
        .clone();
    // #1007: and the enabled checks of the user's library; a check that is
    // in both runs once.
    for src in crate::scan_config::library_bchecks(shared) {
        if !sources.contains(&src) {
            sources.push(src);
        }
    }
    if let Some((srcs, defs)) = &*defs_cache(shared).0.lock()
        && *srcs == sources
    {
        return defs.clone();
    }
    let mut defs = Vec::new();
    for src in &sources {
        match parse(src) {
            Ok(def) => {
                let key = format!("{}#{:016x}", def.metadata.name, fnv1a(src));
                defs.push(Check { def, key });
            }
            Err(errs) => {
                let summary = errs
                    .iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("; ");
                shared.log(&format!(
                    "Scanner: BCheck skipped, invalid definition: {summary}"
                ));
            }
        }
    }
    let defs = Arc::new(defs);
    *defs_cache(shared).0.lock() = Some((sources, defs.clone()));
    defs
}

/// The request `raw`, of which `parts` is the parsed form, to `host_hdr`.
fn request_data(raw: &[u8], parts: &util::HttpParts, https: bool, host_hdr: &str) -> RequestData {
    let scheme = if https { "https" } else { "http" };
    let version = parts.first.split_whitespace().last();
    RequestData {
        method: parts.method.clone(),
        url: format!("{scheme}://{host_hdr}{}", parts.path),
        http_version: version.unwrap_or("HTTP/1.1").to_string(),
        headers: parts.headers.clone(),
        body: String::from_utf8_lossy(&raw[parts.head_len.min(raw.len())..]).into_owned(),
    }
}

/// The base exchange of an active scan: the audited request and its
/// baseline response.
fn ctx_exchange(cx: &ScanCtx) -> Exchange {
    Exchange {
        request: request_data(cx.req.as_bytes(), &cx.parts, cx.entry.https, &cx.host_hdr),
        response: parse_response(&cx.baseline.raw).unwrap_or(ResponseData {
            status_code: 0,
            http_version: String::new(),
            headers: Vec::new(),
            body: String::new(),
        }),
    }
}

/// The exchange of a history item (passive path).
fn entry_exchange(e: &HistEntry) -> Option<Exchange> {
    let req_raw: &[u8] = &e.req_raw;
    let parts = util::parse_http(req_raw);
    let host_hdr = util::get_header(&parts.headers, "Host").unwrap_or_default();
    let resp_raw: &[u8] = e.resp_raw.as_deref()?;
    Some(Exchange {
        request: request_data(req_raw, &parts, e.https, &host_hdr),
        response: parse_response(resp_raw)?,
    })
}

fn parse_response(raw: &[u8]) -> Option<ResponseData> {
    if raw.is_empty() {
        return None;
    }
    let parts = util::parse_http(raw);
    let status_code: u16 = parts.status.trim().parse().unwrap_or(0);
    Some(ResponseData {
        status_code,
        http_version: parts
            .first
            .split_whitespace()
            .next()
            .unwrap_or("HTTP/1.1")
            .to_string(),
        headers: parts.headers.clone(),
        body: String::from_utf8_lossy(&raw[parts.head_len.min(raw.len())..]).into_owned(),
    })
}

/// Active-scan transport: requests go through the scan's single choke point
/// (`ScanCtx::send`), so stored-input observation and cancellation apply.
struct CxTransport<'a> {
    cx: &'a ScanCtx,
}

/// The (host, port) a check-built request targets: the authority of an
/// absolute URL, or the Host header for a relative one. Check logic can
/// derive destinations from anything (mods, called exchanges, a redirect's
/// Location header), so this is re-derived per request.
fn derived_destination(https: bool, req: &RequestData) -> Option<(String, Option<u16>)> {
    let authority_of = |url: &str| -> Option<(String, Option<u16>)> {
        let i = url.find("://")?;
        // An absent port defaults by the request's own scheme.
        let default_port = if url[..i].eq_ignore_ascii_case("https") {
            Some(443)
        } else {
            Some(80)
        };
        let rest = &url[i + 3..];
        let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
        let auth = auth.rsplit('@').next().unwrap_or(auth);
        // RFC 3986: an IPv6 literal is bracketed, its port follows `]`.
        if let Some(v6) = auth.strip_prefix('[') {
            return match v6.find(']') {
                Some(e) => {
                    let port = v6[e + 1..]
                        .strip_prefix(':')
                        .and_then(|p| p.parse::<u16>().ok())
                        .or(default_port);
                    Some((v6[..e].to_string(), port))
                }
                None => Some((auth.to_string(), None)),
            };
        }
        match auth.rsplit_once(':') {
            // A port that does not parse keeps the whole authority as the
            // host: it matches nothing and the gate fails closed.
            Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                Some((h.to_string(), p.parse::<u16>().ok()))
            }
            _ => Some((auth.to_string(), default_port)),
        }
    };
    if let Some(hp) = authority_of(&req.url) {
        return Some(hp);
    }
    // Relative URL: the Host header (when present) is the derived destination.
    let hdr = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_string());
    match hdr {
        Some(h) if !h.is_empty() => {
            // No port in the Host header: the audited entry's scheme decides.
            authority_of(&format!("{}://{h}", if https { "https" } else { "http" }))
        }
        // No URL authority and no Host drift: the request goes to the
        // audited origin the connection is pinned to.
        _ => None,
    }
}

/// Scope gate, fail-closed: a BCheck may only reach the audited origin
/// (the host/port of the request being audited, Burp's per-item scope for
/// BCheck traffic). A derived destination that drifted - an absolute URL
/// or Host pointing elsewhere, a redirect target, a different port - is
/// an error, never a sent request.
fn in_scope_destination(
    https: bool,
    host: &str,
    port: u16,
    host_hdr: &str,
    req: &RequestData,
) -> bool {
    let Some((dhost, dport)) = derived_destination(https, req) else {
        return true;
    };
    let dhost = dhost.trim_end_matches('.');
    // A destination with no derivable port matches nothing (fail closed).
    let Some(dport) = dport else { return false };
    let header_host = match host_hdr.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host_hdr.split(':').next().unwrap_or(""),
    };
    dport == port
        && [host, header_host]
            .into_iter()
            .any(|c| !c.is_empty() && c.trim_end_matches('.').eq_ignore_ascii_case(dhost))
}

impl Transport for CxTransport<'_> {
    fn send(&self, req: &RequestData) -> Result<Reply, IoError> {
        if self.cx.stopped() {
            return Err(IoError::Stopped);
        }
        if !in_scope_destination(
            self.cx.entry.https,
            &self.cx.host,
            self.cx.port,
            &self.cx.host_hdr,
            req,
        ) {
            return Err(IoError::Refused(format!(
                "BCheck request to out-of-scope destination `{}` refused",
                req.url
            )));
        }
        let raw = req.raw();
        let resp = self
            .cx
            .send(raw.as_bytes())
            .ok_or_else(|| IoError::NoResponse("no response".into()))?;
        Ok(Reply {
            response: parse_response(&resp)
                .ok_or_else(|| IoError::NoResponse("unparseable response".into()))?,
            evidence: Some(ScanEvidence::new(raw.as_bytes(), Some(&resp))),
        })
    }
}

/// Collaborator over the scan's payload pool and the recorded interactions.
struct ScanCollab {
    shared: Arc<Shared>,
    tokens: Vec<String>,
    /// Interaction ids already counted by an earlier condition in this
    /// check run. Burp's own Log4Shell example only works when each
    /// `... interactions` condition sees interactions not already counted
    /// (its second `if not(dns interactions)` must not re-see the first
    /// payload's DNS lookup), so conditions consume what they observe.
    counted: std::collections::HashSet<u64>,
}

impl Collaborator for ScanCollab {
    fn generate_address(&mut self) -> Result<String, IoError> {
        let ids = self.shared.oob.take(1, Duration::from_millis(1500));
        match ids.into_iter().next() {
            Some((token, dns)) => {
                self.tokens.push(token);
                Ok(dns)
            }
            None => Err(IoError::NoCollaborator(
                "no Collaborator payloads available".into(),
            )),
        }
    }

    fn has_interaction(&mut self, kind: webprobe_bcheck::bcheck::InteractionKind) -> bool {
        // Interactions land after the response that triggered them: poll
        // briefly instead of judging on the first, likely-empty, read.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let observed = self.shared.oob.observed_for(&self.tokens);
            let mut found = false;
            for i in observed {
                if self.counted.contains(&i.id) {
                    continue;
                }
                let k = i.kind();
                let matches = match kind {
                    webprobe_bcheck::bcheck::InteractionKind::Any => true,
                    webprobe_bcheck::bcheck::InteractionKind::Dns => {
                        k == webprobe_collab::collaborator::InteractionKind::Dns
                    }
                    webprobe_bcheck::bcheck::InteractionKind::Http => {
                        k == webprobe_collab::collaborator::InteractionKind::Http
                    }
                    webprobe_bcheck::bcheck::InteractionKind::Smtp => {
                        k == webprobe_collab::collaborator::InteractionKind::Smtp
                    }
                };
                if matches {
                    self.counted.insert(i.id);
                    found = true;
                }
            }
            // No wait when nothing was minted or the scan is stopping:
            // there is nothing to arrive.
            if found
                || self.tokens.is_empty()
                || self
                    .shared
                    .scan
                    .run()
                    .stop
                    .load(std::sync::atomic::Ordering::SeqCst)
                || std::time::Instant::now() >= deadline
            {
                return found;
            }
            // A stop wakes the wait; the check above then returns.
            self.shared
                .scan
                .run()
                .stop
                .sleep(Duration::from_millis(250));
        }
    }
}

fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Convert a runner issue to a scan issue on the audited entry. Its evidence
/// is what the check sent and got back; a check that reports without having
/// sent anything judged the audited exchange, `audited`.
fn to_scan_issue(i: BcheckIssue, e: &HistEntry, audited: &ScanEvidence) -> ScanIssue {
    let confidence = match i.confidence.to_ascii_lowercase().as_str() {
        "certain" => "Certain",
        "firm" => "Firm",
        _ => "Tentative",
    };
    // A BCheck is a third-party script: its words are text, not markup.
    let detail = format!(
        "<b>{}</b> (BCheck)<br><br>{}",
        util::html_encode(&i.name),
        webprobe_support::issues::untrusted_detail(&i.detail, &i.remediation)
    );
    // Distinct BChecks can report the same name for the same host/path;
    // key the merge identity on the finding's text so different findings
    // do not collapse into the first (FNV-1a). The hash runs over the
    // script's own words, as stored projects have always hashed them, not
    // over the sanitized markup: a change to the sanitizer must not give a
    // finding in an older project a new identity (a rescan would add a
    // duplicate row).
    let h = fnv1a(&finding_identity_text(&i));
    ScanIssue {
        base_url: None,
        insertion_point: String::new(),
        id: 0, // assigned by add_issues
        sev: i.severity.to_ascii_lowercase(),
        name: i.name.clone(),
        host: e.host.clone(),
        path: e.path.split('?').next().unwrap_or("").to_string(),
        detail,
        false_positive: false,
        confidence: confidence.to_string(),
        ts: util::now_secs(),
        // Burp reports every BCheck issue under its generated type
        // (burp.Zcot.BCHECK_GENERATED), whatever the BCheck calls it.
        type_id: webprobe_support::issues::issue_type_id("BCheck generated issue"),
        evidence: if i.evidence.is_empty() {
            vec![audited.clone()]
        } else {
            i.evidence
        },
        ident: format!("bcheck-{h:016x}"),
    }
}

/// What a finding's merge identity is computed from: the name, detail and
/// remediation exactly as the BCheck wrote them, in the layout the issue
/// detail had before extension text was sanitized.
fn finding_identity_text(i: &BcheckIssue) -> String {
    format!(
        "<b>{}</b> (BCheck)<br><br>{}{}",
        i.name,
        i.detail,
        if i.remediation.is_empty() {
            String::new()
        } else {
            format!("<br><br><b>Remediation:</b> {}", i.remediation)
        }
    )
}

/// Where in the request a point is, in the words a definition has for it;
/// None for a place only `any` names (the URL path). A nested point is where
/// the outermost one around it is.
fn site_of(ip: &InsertionPoint) -> Option<InsertionPointKind> {
    if let Some(parent) = &ip.parent {
        return site_of(parent);
    }
    match &ip.kind {
        IpKind::Query | IpKind::ParamName(NameSite::Url) => Some(InsertionPointKind::Query),
        IpKind::Header => Some(InsertionPointKind::Header),
        IpKind::Cookie => Some(InsertionPointKind::Cookie),
        IpKind::Body
        | IpKind::EntireBody
        | IpKind::Json(_)
        | IpKind::Multipart { .. }
        | IpKind::MultipartFilename { .. }
        | IpKind::XmlParam { .. }
        | IpKind::XmlTag { .. }
        | IpKind::XmlAttr { .. }
        | IpKind::ParamName(NameSite::Body | NameSite::Multipart) => Some(InsertionPointKind::Body),
        IpKind::PathFolder(_)
        | IpKind::PathFilename(_)
        | IpKind::ParamName(NameSite::PhpPathInfo)
        | IpKind::Base64 { .. }
        | IpKind::GraphqlArg { .. } => None,
    }
}

/// Whether a definition for the kinds in `want` runs on the point.
fn wants(want: &[InsertionPointKind], ip: &InsertionPoint) -> bool {
    let site = site_of(ip);
    want.iter()
        .any(|w| *w == InsertionPointKind::Any || Some(*w) == site)
}

/// The point as the runner takes it. A parameter, a header, a cookie or the
/// whole body the runner places itself; every other point goes through the
/// scan's own insertion.
fn to_bcheck_ip(ip: &InsertionPoint, req: &str, https: bool, host_hdr: &str) -> BcheckIp {
    let by_name = matches!(
        ip.kind,
        IpKind::Query | IpKind::Header | IpKind::Cookie | IpKind::Body | IpKind::EntireBody
    );
    let place = (!by_name || ip.parent.is_some()).then(|| {
        let (point, req, host_hdr) = (ip.clone(), req.to_string(), host_hdr.to_string());
        Place(Arc::new(move |value| {
            let raw = inject_payload(&req, &point, value).into_bytes();
            request_data(&raw, &util::parse_http(&raw), https, &host_hdr)
        }))
    });
    BcheckIp {
        kind: site_of(ip).unwrap_or(InsertionPointKind::Any),
        name: ip.name.clone(),
        base_value: ip.decoded_value(),
        place,
    }
}

/// Run the configured BChecks for one audited request in an active scan:
/// request / host / path / insertion-point modes. `given response` checks
/// are passive and run from the passive pass.
pub fn run_bcheck_checks(cx: &ScanCtx, points: &[InsertionPoint]) {
    let defs = configured_defs(&cx.shared);
    if defs.is_empty() || cx.stopped() {
        return;
    }
    let base = ctx_exchange(cx);
    let transport = CxTransport { cx };
    for check in defs.iter() {
        if cx.stopped() {
            break;
        }
        let def = &check.def;
        match &def.given {
            GivenMode::Response => {}
            GivenMode::Request => {
                run_active_def(cx, def, &base, None, &transport, |_| true);
            }
            GivenMode::Host => {
                let key = format!("H|{}|{}", cx.host, cx.port);
                run_claimed(cx, check, &base, &transport, &key);
            }
            GivenMode::Path => {
                let key = format!(
                    "P|{}|{}|{}",
                    cx.host,
                    cx.port,
                    cx.parts.path.split('?').next().unwrap_or("")
                );
                run_claimed(cx, check, &base, &transport, &key);
            }
            GivenMode::InsertionPoints(want) => {
                for ip in points {
                    if cx.stopped() {
                        break;
                    }
                    if !wants(want, ip) {
                        continue;
                    }
                    let bip = to_bcheck_ip(ip, &cx.req, cx.entry.https, &cx.host_hdr);
                    run_active_def(cx, def, &base, Some(&bip), &transport, |_| true);
                }
            }
        }
    }
}

/// A host or path check: once per `key` in a scan. A failure that can pass
/// (no answer, no Collaborator payload) must not consume the one attempt, so
/// a later audited request runs the check again, [`MAX_TRIES`] times at most.
fn run_claimed(
    cx: &ScanCtx,
    Check { def, key: check }: &Check,
    base: &Exchange,
    transport: &dyn Transport,
    key: &str,
) {
    if !claim_once(&cx.shared, check, key) {
        return;
    }
    // A check that runs again starts from its first value.
    let known = reported(&cx.shared, check, key);
    if run_active_def(cx, def, base, None, transport, |issue| {
        let finding = finding_of(issue);
        let new = !known.contains(&finding);
        note_reported(&cx.shared, check, key, finding);
        new
    }) {
        unclaim(&cx.shared, check, key);
    }
}

/// Run a definition and report what it found that `new` lets through, also
/// when it failed on the way. Returns whether it failed in a way that can
/// pass, so that running it again may find more.
fn run_active_def(
    cx: &ScanCtx,
    def: &Definition,
    base: &Exchange,
    ip: Option<&BcheckIp>,
    transport: &dyn Transport,
    new: impl Fn(&ScanIssue) -> bool,
) -> bool {
    let collab = ScanCollab {
        shared: Arc::clone(&cx.shared),
        tokens: Vec::new(),
        counted: std::collections::HashSet::new(),
    };
    let result = run_definition(def, base, ip, transport, Some(Box::new(collab)));
    let (issues, can_pass) = split_run(&cx.shared, def, result);
    if !issues.is_empty() {
        let audited = ScanEvidence::new(cx.req.as_bytes(), cx.baseline.resp.as_deref());
        let converted: Vec<ScanIssue> = issues
            .into_iter()
            .map(|i| to_scan_issue(i, &cx.entry, &audited))
            .filter(new)
            .collect();
        // BCheck issue names are the check's own (not KB names), so
        // they bypass the built-in name gate the way extensions do.
        crate::scan::add_issues(&cx.shared, converted);
    }
    can_pass
}

/// A run's issues, and whether it failed in a way that can pass. A failure
/// is logged.
fn split_run(
    shared: &Shared,
    def: &Definition,
    result: Result<Vec<BcheckIssue>, RunError>,
) -> (Vec<BcheckIssue>, bool) {
    match result {
        Ok(issues) => (issues, false),
        Err(e) => {
            shared.log(&format!(
                "Scanner: BCheck `{}` failed: {e}",
                def.metadata.name
            ));
            let can_pass = e.can_pass();
            (e.issues, can_pass)
        }
    }
}

/// How often a host or path check runs for one host or path in a scan.
const MAX_TRIES: u32 = 3;

/// A host or path check's runs for one host or path (Burp's per-host /
/// per-path semantics); the scan claim resets them all.
#[derive(Default)]
struct Claim {
    tries: u32,
    /// The last run failed in a way that can pass: the next request may try.
    open: bool,
    reported: std::collections::HashSet<Finding>,
}

/// An issue's ident and the first line of the request that found it: one
/// check may report the same words for several paths.
type Finding = (String, Vec<u8>);

fn finding_of(issue: &ScanIssue) -> Finding {
    let request = issue.evidence.first().map_or(&[][..], |e| &e.request);
    let line = request.split(|b| *b == b'\r').next().unwrap_or_default();
    (issue.ident.clone(), line.to_vec())
}

/// What the earlier runs under a claim reported.
fn reported(shared: &Shared, check: &str, key: &str) -> std::collections::HashSet<Finding> {
    let claims = bcheck_ran(shared);
    let claims = claims.lock();
    claims
        .get(&format!("{check}|{key}"))
        .map(|c| c.reported.clone())
        .unwrap_or_default()
}

fn note_reported(shared: &Shared, check: &str, key: &str, finding: Finding) {
    if let Some(claim) = bcheck_ran(shared).lock().get_mut(&format!("{check}|{key}")) {
        claim.reported.insert(finding);
    }
}

/// Retract a claim after a failed run so a later request retries.
fn unclaim(shared: &Shared, check: &str, key: &str) {
    if let Some(claim) = bcheck_ran(shared).lock().get_mut(&format!("{check}|{key}")) {
        claim.open = true;
    }
}

fn claim_once(shared: &Shared, check: &str, key: &str) -> bool {
    let claims = bcheck_ran(shared);
    let mut claims = claims.lock();
    let claim = claims.entry(format!("{check}|{key}")).or_default();
    if claim.tries > 0 && !(claim.open && claim.tries < MAX_TRIES) {
        return false;
    }
    claim.tries += 1;
    claim.open = false;
    true
}

/// Passive pass: `given response` definitions over the audited exchange.
/// Returns issues to merge into the passive result.
pub fn bcheck_passive_issues(shared: &Shared, e: &HistEntry) -> Vec<ScanIssue> {
    let defs = configured_defs(shared);
    if defs.is_empty() {
        return Vec::new();
    }
    let Some(exchange) = entry_exchange(e) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for Check { def, .. } in defs.iter() {
        if !matches!(def.given, GivenMode::Response) {
            continue;
        }
        // Passive checks never send; a transport that always fails keeps a
        // stray (invalid) definition from doing anything.
        let transport = |_: &RequestData| -> Result<Reply, IoError> {
            Err(IoError::Refused(
                "passive checks cannot send requests".into(),
            ))
        };
        let result = run_definition(def, &exchange, None, &transport, None);
        let (issues, _) = split_run(shared, def, result);
        if !issues.is_empty() {
            let audited = ScanEvidence::new(&e.req_raw, e.resp_raw.as_deref());
            out.extend(issues.into_iter().map(|i| to_scan_issue(i, e, &audited)));
        }
    }
    out
}

/// A request a check sent and the response it got, if any.
pub type SentExchange = (Vec<u8>, Option<Vec<u8>>);

/// One run of Burp's custom scan check tester: what a check reported
/// against a test request, every request it sent (with the response), and
/// what happened, in order.
#[derive(Clone, Debug, Default)]
pub struct CheckTestReport {
    /// (name, severity, confidence) of each issue.
    pub issues: Vec<(String, String, String)>,
    pub sent: Vec<SentExchange>,
    pub log: Vec<String>,
}

/// Sends a tester's requests to the test case's origin only (the same
/// fail-closed scope gate as a scan) and records each exchange.
struct TestTransport<'a> {
    shared: &'a Shared,
    https: bool,
    host: String,
    port: u16,
    host_hdr: String,
    stop: &'a std::sync::atomic::AtomicBool,
    sent: webprobe_support::sync::Mutex<Vec<SentExchange>>,
}

impl TestTransport<'_> {
    fn exchange(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let up = crate::resource_pool::pooled_exchange(
            self.shared,
            self.https,
            &self.host,
            self.port,
            raw,
        );
        self.sent.lock().push((raw.to_vec(), up.resp.clone()));
        up.resp
    }
}

impl Transport for TestTransport<'_> {
    fn send(&self, req: &RequestData) -> Result<Reply, IoError> {
        if self.stop.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(IoError::Stopped);
        }
        if !in_scope_destination(self.https, &self.host, self.port, &self.host_hdr, req) {
            return Err(IoError::Refused(format!(
                "BCheck request to out-of-scope destination `{}` refused",
                req.url
            )));
        }
        let resp = self
            .exchange(req.raw().as_bytes())
            .ok_or_else(|| IoError::NoResponse("no response".into()))?;
        Ok(Reply {
            response: parse_response(&resp)
                .ok_or_else(|| IoError::NoResponse("unparseable response".into()))?,
            evidence: None,
        })
    }
}

/// Burp's custom scan check tester: run the BCheck `src` once against
/// `request` (sent to its Host over TLS when `https`), as a scan would
/// for that item: the base request is fetched first, a `given response`
/// check reads that exchange, and an insertion-point check runs for each
/// matching point. Issues are returned, not added to the project.
pub fn test_bcheck(
    shared: &Arc<Shared>,
    src: &str,
    request: &[u8],
    https: bool,
    stop: &std::sync::atomic::AtomicBool,
) -> CheckTestReport {
    let mut report = CheckTestReport::default();
    let def = match parse(src) {
        Ok(d) => d,
        Err(errs) => {
            for e in errs {
                report.log.push(format!("Invalid check: {e}"));
            }
            return report;
        }
    };
    let parts = util::parse_http(request);
    let host_hdr = util::get_header(&parts.headers, "Host").unwrap_or_default();
    let (host, port) = match host_hdr.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => match p.parse::<u16>() {
            Ok(p) => (h.trim_matches(['[', ']']).to_string(), p),
            Err(_) => (
                host_hdr.trim_matches(['[', ']']).to_string(),
                if https { 443 } else { 80 },
            ),
        },
        _ => (
            host_hdr.trim_matches(['[', ']']).to_string(),
            if https { 443 } else { 80 },
        ),
    };
    if host.is_empty() {
        report
            .log
            .push("The test request has no Host header".into());
        return report;
    }
    let transport = TestTransport {
        shared,
        https,
        host: host.clone(),
        port,
        host_hdr: host_hdr.clone(),
        stop,
        sent: webprobe_support::sync::Mutex::new(Vec::new()),
    };
    report.log.push(format!(
        "Fetching the base request from {}://{host}:{port}",
        if https { "https" } else { "http" }
    ));
    let base_resp = transport.exchange(request);
    let base = Exchange {
        request: request_data(request, &parts, https, &host_hdr),
        response: base_resp
            .as_deref()
            .and_then(parse_response)
            .unwrap_or(ResponseData {
                status_code: 0,
                http_version: String::new(),
                headers: Vec::new(),
                body: String::new(),
            }),
    };
    if base_resp.is_none() {
        report.log.push("The base request got no response".into());
    }
    let mut run = |ip: Option<&BcheckIp>, label: &str| {
        let collab = ScanCollab {
            shared: Arc::clone(shared),
            tokens: Vec::new(),
            counted: std::collections::HashSet::new(),
        };
        let collab: Option<Box<dyn Collaborator>> = Some(Box::new(collab));
        let result = if matches!(def.given, GivenMode::Response) {
            let passive = |_: &RequestData| -> Result<Reply, IoError> {
                Err(IoError::Refused(
                    "passive checks cannot send requests".into(),
                ))
            };
            run_definition(&def, &base, None, &passive, None)
        } else {
            run_definition(&def, &base, ip, &transport, collab)
        };
        let issues = result.unwrap_or_else(|e| {
            report.log.push(format!("{label}: failed: {e}"));
            e.issues
        });
        report
            .log
            .push(format!("{label}: {} issue(s)", issues.len()));
        report.issues.extend(
            issues
                .into_iter()
                .map(|i| (i.name, i.severity, i.confidence)),
        );
    };
    match &def.given {
        GivenMode::Response => run(None, "Response"),
        GivenMode::Request => run(None, "Request"),
        GivenMode::Host => run(None, "Host"),
        GivenMode::Path => run(None, "Path"),
        GivenMode::InsertionPoints(want) => {
            let request = String::from_utf8_lossy(request);
            let points = crate::scan::insertion::insertion_points(&request);
            let mut any = false;
            for ip in &points {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                if !wants(want, ip) {
                    continue;
                }
                let bip = to_bcheck_ip(ip, &request, https, &host_hdr);
                any = true;
                let label = format!("Insertion point {}", bip.name);
                run(Some(&bip), &label);
            }
            if !any {
                report
                    .log
                    .push("The test request has no insertion point this check runs on".into());
            }
        }
    }
    report.sent = transport.sent.into_inner();
    report
}

crate::net::tool_slot!(
    /// BCheck host/path checks already run this scan (check|key), reset per scan claim.
    BcheckRan(webprobe_support::sync::Mutex<std::collections::HashMap<String, Claim>>)
);

fn bcheck_ran(shared: &Shared) -> BcheckRan {
    shared.tool_state.get_or_insert()
}

/// Parsed definitions cached against the sources they came from.
type DefsCache = Option<(Vec<String>, Arc<Vec<Check>>)>;

/// The parsed-definition cache, kept in the tool-state slot for this type.
#[derive(Clone, Default)]
struct BcheckDefsCache(std::sync::Arc<webprobe_support::sync::Mutex<DefsCache>>);

fn defs_cache(shared: &Shared) -> BcheckDefsCache {
    shared.tool_state.get_or_insert()
}

/// Reset the per-scan host/path claim set (called when a scan claims the
/// scanner).
pub fn reset_scan_state(shared: &Shared) {
    bcheck_ran(shared).lock().clear();
    *defs_cache(shared).0.lock() = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn req_to(url: &str) -> RequestData {
        RequestData {
            method: "GET".into(),
            url: url.into(),
            http_version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: String::new(),
        }
    }

    #[test]
    fn scope_gate_allows_the_audited_origin() {
        // Absolute URL on the audited host/port, any casing, trailing dot.
        assert!(in_scope_destination(
            false,
            "Example.COM",
            80,
            "example.com",
            &req_to("http://example.com./a?x=1")
        ));
        // The Host header of the audited entry is an equivalent identity.
        assert!(in_scope_destination(
            true,
            "10.0.0.5",
            8443,
            "victim.internal:8443",
            &req_to("https://victim.internal:8443/a")
        ));
        // Default ports by scheme.
        assert!(in_scope_destination(
            false,
            "example.com",
            80,
            "example.com",
            &req_to("http://example.com/a")
        ));
        assert!(in_scope_destination(
            true,
            "example.com",
            443,
            "example.com",
            &req_to("https://example.com/a")
        ));
        // A relative URL with the audited Host header stays in scope.
        let mut rel = req_to("/rel/path");
        rel.headers
            .push(("Host".to_string(), "example.com".to_string()));
        assert!(in_scope_destination(
            false,
            "example.com",
            80,
            "example.com",
            &rel
        ));
        // IPv6 literal, bracketed with a port.
        assert!(in_scope_destination(
            false,
            "::1",
            8080,
            "[::1]:8080",
            &req_to("http://[::1]:8080/a")
        ));
    }

    #[test]
    fn scope_gate_fails_closed_off_origin() {
        let audited = ("victim.example", 80, "victim.example");
        // Another host outright.
        assert!(!in_scope_destination(
            false,
            audited.0,
            audited.1,
            audited.2,
            &req_to("http://evil.example/")
        ));
        // A redirect target the check derived from a response.
        assert!(!in_scope_destination(
            false,
            audited.0,
            audited.1,
            audited.2,
            &req_to("http://attacker.example/landing")
        ));
        // Same host, another port.
        assert!(!in_scope_destination(
            false,
            audited.0,
            audited.1,
            audited.2,
            &req_to("http://victim.example:8080/admin")
        ));
        // Default-port mismatch (https default 443 vs audited 80).
        assert!(!in_scope_destination(
            false,
            audited.0,
            audited.1,
            audited.2,
            &req_to("https://victim.example/")
        ));
        // Userinfo does not launder the authority.
        assert!(!in_scope_destination(
            false,
            audited.0,
            audited.1,
            audited.2,
            &req_to("http://victim.example@evil.example/")
        ));
        // A garbage port keeps the whole authority as host: no match.
        assert!(!in_scope_destination(
            false,
            audited.0,
            audited.1,
            audited.2,
            &req_to("http://victim.example:9x/")
        ));
        // Relative URL with a drifted Host header.
        let mut rel = req_to("/rel");
        rel.headers
            .push(("Host".to_string(), "evil.example".to_string()));
        assert!(!in_scope_destination(
            false, audited.0, audited.1, audited.2, &rel
        ));
    }

    #[test]
    fn response_parse_reads_status_headers_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>hi</html>";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status_code, 200);
        assert_eq!(r.http_version, "HTTP/1.1");
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "Content-Type" && v == "text/html")
        );
        assert_eq!(r.body, "<html>hi</html>");
        assert!(parse_response(b"").is_none());
    }

    #[test]
    fn configured_defs_parse_and_log_once_per_scan() {
        let shared = Shared::new();
        crate::scan_config::shared_config(&shared).lock().bchecks =
            vec!["this is not a bcheck".to_string()];
        let a = configured_defs(&shared);
        let b = configured_defs(&shared);
        assert!(a.is_empty() && b.is_empty());
        assert!(
            std::sync::Arc::ptr_eq(&a, &b),
            "second call must hit the cache"
        );
        let logs = shared.events.lock();
        let n = logs.iter().filter(|l| l.contains("BCheck skipped")).count();
        drop(logs);
        assert_eq!(n, 1, "an invalid definition must log once, not per call");
        // A config change re-parses.
        crate::scan_config::shared_config(&shared).lock().bchecks =
            vec!["still not a bcheck".to_string()];
        let c = configured_defs(&shared);
        assert!(
            !std::sync::Arc::ptr_eq(&a, &c),
            "changed sources must re-parse"
        );
        let logs = shared.events.lock();
        let n = logs.iter().filter(|l| l.contains("BCheck skipped")).count();
        drop(logs);
        assert_eq!(n, 2, "a config change logs again");
        // A new scan re-parses and re-logs.
        reset_scan_state(&shared);
        let d = configured_defs(&shared);
        assert!(!std::sync::Arc::ptr_eq(&c, &d), "a new scan re-parses");
    }

    #[test]
    fn claim_once_dedups_per_check_and_key() {
        let shared = Shared::new();
        assert!(claim_once(&shared, "c", "k"));
        assert!(!claim_once(&shared, "c", "k"));
        assert!(claim_once(&shared, "c", "k2"));
        assert!(claim_once(&shared, "c2", "k"));
        reset_scan_state(&shared);
        assert!(claim_once(&shared, "c", "k"));
        // A failed run retracts the claim and the next request retries.
        unclaim(&shared, "c", "k");
        assert!(claim_once(&shared, "c", "k"));
    }

    // ------------------------------------------------------------------
    // Acceptance: Burp's seven worked-example BChecks against a live lab.
    // ------------------------------------------------------------------

    fn lab_serve(handler: impl Fn(&str, &str, &str) -> String + Send + Sync + 'static) -> u16 {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let handler = std::sync::Arc::new(handler);
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let handler = handler.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 8192];
                    loop {
                        let n = s.read(&mut buf).unwrap_or(0);
                        raw.extend_from_slice(&buf[..n]);
                        let done =
                            String::from_utf8_lossy(&raw)
                                .find("\r\n\r\n")
                                .is_some_and(|h| {
                                    let cl = String::from_utf8_lossy(&raw[..h])
                                        .lines()
                                        .find_map(|l| {
                                            l.to_ascii_lowercase()
                                                .strip_prefix("content-length:")
                                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                        })
                                        .unwrap_or(0);
                                    raw.len() >= h + 4 + cl
                                });
                        if n == 0 || done {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&raw).to_string();
                    let (head, _) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                    let method = head.split_whitespace().next().unwrap_or("").to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let _ = s.write_all(handler(&method, &path, &text).as_bytes());
                });
            }
        });
        port
    }

    fn http(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
    }

    fn http_status(status: u16, body: &str) -> String {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
    }

    /// Scan one request against the lab with the given BChecks loaded and
    /// every built-in check disabled; return (name, severity, confidence).
    fn scan_with_bchecks(
        port: u16,
        bchecks: &[&str],
        req_raw: String,
        path: &str,
    ) -> (Arc<Shared>, Vec<(String, String, String)>) {
        let shared = crate::net::Shared::new();
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            cfg.disabled_checks.insert(id.into());
        }
        cfg.bchecks = bchecks.iter().map(|s| s.to_string()).collect();
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        let mut e = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            ..Default::default()
        };
        e.req_raw = req_raw.into_bytes().into();
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
        let issues = shared.issues.lock();
        let names = issues
            .iter()
            .map(|i| (i.name.clone(), i.sev.clone(), i.confidence.clone()))
            .collect();
        drop(issues);
        (shared, names)
    }

    const HOST_BC: &str = include_str!("../../tests/fixtures/bchecks/host.bcheck");
    const PATH_BC: &str = include_str!("../../tests/fixtures/bchecks/path.bcheck");
    const PASSIVE_BC: &str = include_str!("../../tests/fixtures/bchecks/passive.bcheck");
    const INSERTION_BC: &str = include_str!("../../tests/fixtures/bchecks/insertion-point.bcheck");
    const COLLAB_BC: &str = include_str!("../../tests/fixtures/bchecks/collaborator.bcheck");
    const LOG4SHELL_BC: &str = include_str!("../../tests/fixtures/bchecks/log4shell.bcheck");
    const SSPP_BC: &str = include_str!("../../tests/fixtures/bchecks/sspp.bcheck");

    /// The tester runs a check against one request without adding issues
    /// to the project, and records every request it sent.
    #[test]
    fn tester_runs_a_check_against_one_request_and_records_its_requests() {
        let port = lab_serve(|_m, path, _raw| {
            if path == "/.git/config" {
                http("[core]\n\trepositoryformatversion = 0\n")
            } else {
                http_status(404, "nope")
            }
        });
        let shared = crate::net::Shared::new();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let r = test_bcheck(&shared, HOST_BC, req.as_bytes(), false, &stop);
        assert_eq!(
            r.issues.iter().map(|i| i.0.as_str()).collect::<Vec<_>>(),
            ["Host-level"],
            "{:?}",
            r.log
        );
        assert!(
            r.sent.len() >= 2,
            "base request and the check's probe: {}",
            r.sent.len()
        );
        assert!(r.sent[0].0.starts_with(b"GET / "));
        assert!(
            r.sent
                .iter()
                .any(|(q, resp)| q.starts_with(b"GET /.git/config") && resp.is_some())
        );
        assert!(
            shared.issues.lock().is_empty(),
            "the tester does not report into the project"
        );

        // A passive check reads the base exchange and sends nothing more.
        let r = test_bcheck(&shared, PASSIVE_BC, req.as_bytes(), false, &stop);
        assert_eq!(r.sent.len(), 1, "{:?}", r.log);

        // An invalid check says why and sends nothing.
        let r = test_bcheck(
            &shared,
            "metadata:\n    nonsense",
            req.as_bytes(),
            false,
            &stop,
        );
        assert!(
            r.sent.is_empty() && r.log.iter().any(|l| l.starts_with("Invalid check")),
            "{:?}",
            r.log
        );
    }

    #[test]
    fn burp_host_example_finds_the_exposed_git_directory() {
        let port = lab_serve(|_m, path, _raw| {
            if path == "/.git/config" {
                http("[core]\n\trepositoryformatversion = 0\n")
            } else {
                http_status(404, "nope")
            }
        });
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (_shared, issues) = scan_with_bchecks(port, &[HOST_BC], req, "/");
        assert_eq!(
            issues,
            vec![(
                "Host-level".to_string(),
                "info".to_string(),
                "Certain".to_string()
            )]
        );
    }

    #[test]
    fn burp_path_example_finds_the_backup_file() {
        let port = lab_serve(|_m, path, _raw| {
            if path == "/page.bak" {
                http("backup-contents")
            } else if path == "/page" {
                http("normal page")
            } else {
                http_status(404, "nope")
            }
        });
        let req = format!("GET /page HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (_shared, issues) = scan_with_bchecks(port, &[PATH_BC], req, "/page");
        assert_eq!(
            issues,
            vec![(
                "Path-level".to_string(),
                "info".to_string(),
                "Firm".to_string()
            )]
        );
    }

    #[test]
    fn burp_passive_example_flags_the_leaked_aws_key() {
        // Passive runs from the passive pass, not the active scan.
        let shared = crate::net::Shared::new();
        crate::scan_config::shared_config(&shared).lock().bchecks = vec![PASSIVE_BC.to_string()];
        let req = b"GET / HTTP/1.1\r\nHost: lab.local\r\n\r\n".to_vec();
        let resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\nkey: AKIAIOSFODNN7EXAMPLE".to_vec();
        let mut e = crate::net::HistEntry {
            host: "lab.local".into(),
            path: "/".into(),
            ..Default::default()
        };
        e.req_raw = req.into();
        e.resp_raw = Some(resp.into());
        let issues = crate::scan::passive_check_for(&shared, &e);
        assert!(
            issues
                .iter()
                .any(|i| i.name == "Response-level (passive) check"
                    && i.sev == "high"
                    && i.confidence == "Firm"),
            "issues: {:?}",
            issues.iter().map(|i| &i.name).collect::<Vec<_>>()
        );
        // a clean response stays quiet
        let resp2 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
        let mut e2 = crate::net::HistEntry {
            host: "lab.local".into(),
            path: "/".into(),
            ..Default::default()
        };
        e2.req_raw = b"GET / HTTP/1.1\r\nHost: lab.local\r\n\r\n".to_vec().into();
        e2.resp_raw = Some(resp2.into());
        let issues2 = crate::scan::passive_check_for(&shared, &e2);
        assert!(
            !issues2
                .iter()
                .any(|i| i.name == "Response-level (passive) check")
        );
    }

    #[test]
    fn burp_passive_example_survives_add_passive_issues_gate() {
        // Regression: BCheck issues carry the check's own display name,
        // which is not a KB issue name, so add_passive_issues dropped them
        // while "WebProbe extra checks" was off (the existing test bypasses
        // that gate by calling passive_check_for directly).
        let shared = crate::net::Shared::new();
        crate::scan_config::shared_config(&shared).lock().bchecks = vec![PASSIVE_BC.to_string()];
        let mut e = crate::net::HistEntry {
            host: "lab.local".into(),
            path: "/".into(),
            ..Default::default()
        };
        e.req_raw = b"GET / HTTP/1.1\r\nHost: lab.local\r\n\r\n".to_vec().into();
        e.resp_raw = Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\nkey: AKIAIOSFODNN7EXAMPLE"
                .to_vec()
                .into(),
        );
        let issues = crate::scan::passive_check_for(&shared, &e);
        crate::scan::add_passive_issues(&shared, issues);
        let stored = shared.issues.lock();
        assert!(
            stored
                .iter()
                .any(|i| i.name == "Response-level (passive) check"),
            "stored: {:?}",
            stored.iter().map(|i| &i.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn burp_insertion_point_example_flags_input_transformation() {
        let port = lab_serve(|_m, path, _raw| {
            if path.contains("{{1337*1337}}") || path.contains("%7B%7B1337*1337%7D%7D") {
                // the second form is the URL-encoded payload Burp sends;
                // a real application decodes the parameter value
                http("result: 1787569")
            } else {
                http("result: ")
            }
        });
        let req = format!("GET /calc?n=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (_shared, issues) = scan_with_bchecks(port, &[INSERTION_BC], req, "/calc?n=1");
        assert!(
            issues.contains(&(
                "Insertion-point-level".to_string(),
                "high".to_string(),
                "Tentative".to_string()
            )),
            "issues: {issues:?}"
        );
    }

    /// #1837: a check for any point gets the values inside a JSON body and
    /// the path too; one for the query does not. The value goes in as the
    /// scan's own payloads do.
    #[test]
    fn an_insertion_point_check_runs_on_json_and_path_points() {
        let port = lab_serve(|_m, _path, _raw| http("ok"));
        let request = format!(
            "POST /shop/cart HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{{\"item\":\"1\"}}"
        );
        let sent = |given: &str| -> Vec<String> {
            let src = format!(
                "metadata:\n language: v2-beta\n name: \"t\"\ngiven {given} insertion point then\n send payload:\n  appending: \"q\\\"z\"\n report issue and continue:\n  severity: low\n  confidence: firm\n"
            );
            let shared = Shared::in_memory();
            let stop = std::sync::atomic::AtomicBool::new(false);
            let report = test_bcheck(&shared, &src, request.as_bytes(), false, &stop);
            // The first one fetches the base response.
            (report.sent.iter().skip(1))
                .map(|(raw, _)| String::from_utf8_lossy(raw).into_owned())
                .collect()
        };
        let any = sent("any");
        assert!(
            any.iter().any(|r| r.ends_with("{\"item\":\"1q\\\"z\"}")),
            "{any:#?}"
        );
        assert!(any.iter().any(|r| r.starts_with("POST /shopq")), "{any:#?}");
        let body = sent("body");
        assert!(body.iter().any(|r| r.contains("1q\\\"z")), "{body:#?}");
        assert!(body.iter().all(|r| r.starts_with("POST /shop/cart ")));
        assert!(!any.is_empty() && sent("cookie").is_empty());
    }

    /// #1837: two host checks of the same name both run.
    #[test]
    fn checks_that_share_a_name_run_each() {
        let port = lab_serve(|_m, _path, _raw| http("ok"));
        let check = |detail: &str| {
            format!(
                "metadata:\n language: v2-beta\n name: \"same\"\ngiven host then\n send request:\n  method: \"GET\"\n report issue:\n  severity: low\n  confidence: firm\n  detail: \"{detail}\"\n"
            )
        };
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (one, two) = (check("one"), check("two"));
        let (_shared, issues) = scan_with_bchecks(port, &[&one, &two], req, "/");
        let same = issues.iter().filter(|(name, ..)| name == "same").count();
        assert_eq!(same, 2, "issues: {issues:?}");
    }

    fn stock_and_observe(shared: &Shared, kinds: &[&str]) {
        shared
            .oob
            .stock(vec![("tok1".to_string(), "t1.oast.test".to_string())]);
        shared
            .oob
            .stock(vec![("tok2".to_string(), "t2.oast.test".to_string())]);
        shared
            .oob
            .stock(vec![("tok3".to_string(), "t3.oast.test".to_string())]);
        shared
            .oob
            .stock(vec![("tok4".to_string(), "t4.oast.test".to_string())]);
        let mut interactions = Vec::new();
        for (i, kind) in kinds.iter().enumerate() {
            let detail = match *kind {
                "dns" => webprobe_collab::collaborator::InteractionDetail::Dns(
                    webprobe_collab::collaborator::DnsInteraction {
                        qname: "t.oast.test".into(),
                        qtype: 1,
                        raw_query: Vec::new(),
                    },
                ),
                "http" => webprobe_collab::collaborator::InteractionDetail::Http(
                    webprobe_collab::collaborator::HttpInteraction {
                        method: "GET".into(),
                        target: "/".into(),
                        version: "HTTP/1.1".into(),
                        headers: Vec::new(),
                        body: Vec::new(),
                    },
                ),
                _ => continue,
            };
            // the pool hands out tokens from the end: tok4 is drawn first
            interactions.push(webprobe_collab::collaborator::Interaction {
                id: (i + 1) as u64,
                at: 0,
                source: "192.0.2.1".into(),
                token: Some(format!("tok{}", 4 - i)),
                detail,
            });
        }
        shared.oob.observe(&interactions);
    }

    #[test]
    fn burp_collaborator_example_reports_blind_ssrf() {
        let port = lab_serve(|_m, _path, _raw| http("ok"));
        let req_t = format!("GET /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        // the "target" fetched the collaborator URL: an HTTP interaction
        // arrives for the generated payload
        let shared = crate::net::Shared::new();
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            cfg.disabled_checks.insert(id.into());
        }
        cfg.bchecks = vec![COLLAB_BC.to_string()];
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        stock_and_observe(&shared, &["http"]);
        let mut e = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/a".into(),
            ..Default::default()
        };
        e.req_raw = req_t.into_bytes().into();
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let issues = shared.issues.lock();
        assert!(
            issues
                .iter()
                .any(|i| i.name == "Request-level collaborator-based check"
                    && i.sev == "high"
                    && i.confidence == "Firm"),
            "issues: {:?}",
            issues.iter().map(|i| &i.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn burp_log4shell_example_reports_only_with_a_first_payload_interaction() {
        // The lab answers everything 200; the Collaborator sees a DNS
        // interaction for the first payload only (the app resolved the LDAP
        // host, the invalid `jmdi:lxap` scheme never reaches DNS).
        let port = lab_serve(|_m, _path, _raw| http("ok"));
        let shared = crate::net::Shared::new();
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            cfg.disabled_checks.insert(id.into());
        }
        cfg.bchecks = vec![LOG4SHELL_BC.to_string()];
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        stock_and_observe(&shared, &["dns"]);
        let req_t = format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 3\r\n\r\nabc"
        );
        let mut e = crate::net::HistEntry {
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/login".into(),
            ..Default::default()
        };
        e.req_raw = req_t.into_bytes().into();
        crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!shared.scan.is_busy(), "scan did not finish");
        let issues = shared.issues.lock();
        assert!(
            issues
                .iter()
                .any(|i| i.name == "Log4Shell check" && i.sev == "high" && i.confidence == "Firm"),
            "issues: {:?}",
            issues.iter().map(|i| &i.name).collect::<Vec<_>>()
        );
        drop(issues);

        // Without any interaction, the check stays quiet.
        let shared2 = crate::net::Shared::new();
        let mut cfg2 = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            cfg2.disabled_checks.insert(id.into());
        }
        cfg2.bchecks = vec![LOG4SHELL_BC.to_string()];
        *crate::scan_config::shared_config(&shared2).lock() = cfg2;
        stock_and_observe(&shared2, &[]);
        let req_t2 = format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 3\r\n\r\nabc"
        );
        let mut e2 = crate::net::HistEntry {
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/login".into(),
            ..Default::default()
        };
        e2.req_raw = req_t2.into_bytes().into();
        crate::scan::start_active_scan(shared2.clone(), e2, &[], &[]);
        let t0 = std::time::Instant::now();
        while shared2.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let issues2 = shared2.issues.lock();
        assert!(
            !issues2.iter().any(|i| i.name == "Log4Shell check"),
            "issues: {:?}",
            issues2.iter().map(|i| &i.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn burp_sspp_example_reports_server_side_prototype_pollution() {
        let polluted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p2 = polluted.clone();
        let port = lab_serve(move |method, _path, raw| {
            let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
            if method == "POST" {
                if body.contains("\"status\":510") || body.contains("\"status\": 510") {
                    p2.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                if body.contains("\"status\":0") {
                    p2.store(false, std::sync::atomic::Ordering::SeqCst);
                }
                if body == "{,}" && p2.load(std::sync::atomic::Ordering::SeqCst) {
                    return http_status(510, "{\"statusCode\":510}");
                }
            }
            http("{}")
        });
        let base_body = "{\"a\":1}";
        let req = format!(
            "POST /merge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            base_body.len(),
            base_body
        );
        let (_shared, issues) = scan_with_bchecks(port, &[SSPP_BC], req, "/merge");
        assert!(
            issues
                .iter()
                .any(|i| i.0 == "Server-side prototype pollution"
                    && i.1 == "high"
                    && i.2 == "Firm"),
            "issues: {issues:?}"
        );
    }

    #[test]
    fn bcheck_issue_text_is_encoded_not_markup() {
        let i = BcheckIssue {
            name: "<script>n()</script>".into(),
            severity: "high".into(),
            confidence: "firm".into(),
            detail: "see <img src=x onerror=d()> <b>bold</b>".into(),
            remediation: "use <iframe src=r></iframe>".into(),
            evidence: Vec::new(),
        };
        let e = crate::net::HistEntry {
            host: "h".into(),
            path: "/p".into(),
            ..Default::default()
        };
        let out = to_scan_issue(i, &e, &ScanEvidence::new(b"", None));
        assert!(!out.detail.contains("<script"), "{}", out.detail);
        assert!(!out.detail.contains("<img"), "{}", out.detail);
        assert!(!out.detail.contains("<iframe"), "{}", out.detail);
        assert!(out.detail.contains("&lt;script&gt;n()"), "{}", out.detail);
        assert!(out.detail.contains("<b>bold</b>"));
        assert!(out.detail.contains("<b>Remediation:</b>"));
        assert!(
            out.detail
                .contains("use &lt;iframe src=r&gt;&lt;/iframe&gt;"),
            "the remediation text is kept, tags encoded: {}",
            out.detail
        );
        assert!(
            out.detail.starts_with("<b>&lt;script&gt;"),
            "{}",
            out.detail
        );
    }

    /// A finding's merge identity hashes what the script wrote, as stored
    /// projects always did, so a sanitizer change cannot make a rescan add a
    /// duplicate row for a finding an older project already holds.
    #[test]
    fn bcheck_identity_does_not_depend_on_the_sanitizer() {
        let issue = |detail: &str| BcheckIssue {
            name: "n".into(),
            severity: "low".into(),
            confidence: "firm".into(),
            detail: detail.into(),
            remediation: "fix it".into(),
            evidence: Vec::new(),
        };
        let e = crate::net::HistEntry {
            host: "h".into(),
            path: "/p".into(),
            ..Default::default()
        };
        // The FNV-1a of "<b>n</b> (BCheck)<br><br>a &Aacute; b<br><br><b>Remediation:</b> fix it".
        let mut expected: u64 = 0xcbf2_9ce4_8422_2325;
        for b in "<b>n</b> (BCheck)<br><br>a &Aacute; b<br><br><b>Remediation:</b> fix it".bytes() {
            expected ^= u64::from(b);
            expected = expected.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let out = to_scan_issue(issue("a &Aacute; b"), &e, &ScanEvidence::new(b"", None));
        assert_eq!(out.ident, format!("bcheck-{expected:016x}"));
        // Different words are still different findings.
        let other = to_scan_issue(issue("a &Aacute; c"), &e, &ScanEvidence::new(b"", None));
        assert_ne!(out.ident, other.ident);
    }

    /// The context of an active scan of `GET <path>` against the lab.
    fn audit(shared: &Arc<Shared>, port: u16, path: &str) -> ScanCtx {
        let raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        ScanCtx::start(
            shared.clone(),
            HistEntry {
                method: "GET".into(),
                host: "127.0.0.1".into(),
                port,
                path: path.into(),
                req_raw: raw.clone().into_bytes().into(),
                ..Default::default()
            },
            raw.clone(),
            util::parse_http(raw.as_bytes()),
            "127.0.0.1".into(),
            port,
            crate::scan::checks::Settings {
                speed: crate::scan::ScanSpeed::from_u8(0),
                accuracy: webprobe_variations::Accuracy::from_u8(0),
            },
            Vec::new(),
            Vec::new(),
            0,
            crate::host_probe_state::experimental_scope(shared),
            0,
        )
    }

    fn shared_with(bcheck: &str) -> Arc<Shared> {
        let shared = Shared::in_memory();
        crate::scan_config::shared_config(&shared).lock().bchecks = vec![bcheck.to_string()];
        shared
    }

    /// A lab that knows `/hit*`, closes the connection without an answer on
    /// `/gone*`, and keeps the paths it was asked for.
    fn lab_with_gaps() -> (u16, Arc<webprobe_support::sync::Mutex<Vec<String>>>) {
        let asked = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let log = asked.clone();
        let port = lab_serve(move |_m, path, _raw| {
            log.lock().push(path.to_string());
            if path.starts_with("/gone") {
                String::new()
            } else if path.starts_with("/hit") {
                http(&format!("secret of {path}"))
            } else {
                http_status(404, "nope")
            }
        });
        (port, asked)
    }

    /// A check that asks for each path and reports the ones that answer with
    /// the lab's secret.
    fn path_list(given: &str, paths: &[&str]) -> String {
        let paths = paths
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "metadata:\n    language: v2-beta\n    name: \"Paths\"\nrun for each:\n    probe = {paths}\ngiven {given} then\n    send request called check:\n        method: \"GET\"\n        path: {{probe}}\n    if \"secret\" in {{check.response.body}} then\n        report issue:\n            severity: high\n            confidence: firm\n            detail: \"A secret is served.\"\n    end if\n"
        )
    }

    fn count(asked: &webprobe_support::sync::Mutex<Vec<String>>, path: &str) -> usize {
        asked.lock().iter().filter(|p| *p == path).count()
    }

    #[test]
    fn a_failed_send_keeps_the_issues_and_the_next_value_runs() {
        let (port, _) = lab_with_gaps();
        let shared = shared_with(&path_list("request", &["/none", "/hit1", "/gone", "/hit2"]));
        run_bcheck_checks(&audit(&shared, port, "/"), &[]);
        let issues = shared.issues.lock();
        let found: Vec<String> = issues
            .iter()
            .map(|i| {
                let request = String::from_utf8_lossy(&i.evidence[0].request).into_owned();
                request.lines().next().unwrap_or_default().to_string()
            })
            .collect();
        assert_eq!(found, ["GET /hit1 HTTP/1.1", "GET /hit2 HTTP/1.1"]);
    }

    /// #1812: three paths, the second reports and the third gets no answer.
    #[test]
    fn an_issue_carries_the_exchange_that_the_check_made() {
        let (port, _) = lab_with_gaps();
        let shared = shared_with(&path_list("request", &["/none", "/hit", "/gone"]));
        run_bcheck_checks(&audit(&shared, port, "/"), &[]);
        let issues = shared.issues.lock();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].evidence.len(), 1, "the other values' are not its");
        let evidence = &issues[0].evidence[0];
        assert!(evidence.request.starts_with(b"GET /hit HTTP/1.1\r\n"));
        assert_eq!(
            evidence.response.as_deref(),
            Some(http("secret of /hit").as_bytes())
        );
    }

    #[test]
    fn an_issue_has_the_latest_exchange_first_and_the_audited_one_when_none_was_made() {
        let (port, _) = lab_with_gaps();
        let shared = shared_with(
            "metadata:\n    language: v2-beta\n    name: \"Steps\"\ngiven request then\n    report issue and continue:\n        severity: info\n        confidence: firm\n    send request:\n        path: \"/one\"\n    send request:\n        path: \"/two\"\n    report issue:\n        severity: info\n        confidence: firm\n",
        );
        run_bcheck_checks(&audit(&shared, port, "/audited"), &[]);
        let issues = shared.issues.lock();
        let paths = |i: &ScanIssue| -> Vec<String> {
            i.evidence
                .iter()
                .map(|e| util::parse_http(&e.request).path)
                .collect()
        };
        assert_eq!(paths(&issues[0]), ["/audited"]);
        assert_eq!(paths(&issues[1]), ["/two", "/one"]);
    }

    #[test]
    fn a_host_check_that_gets_no_answer_runs_again_a_few_times() {
        let (port, asked) = lab_with_gaps();
        let shared = shared_with(&path_list("host", &["/hit1", "/hit2", "/gone"]));
        for _ in 0..5 {
            run_bcheck_checks(&audit(&shared, port, "/"), &[]);
        }
        assert_eq!(count(&asked, "/hit1"), 3);
        // The same words for two paths are two findings, each reported once.
        assert_eq!(shared.issues.lock().len(), 2);
    }

    #[test]
    fn a_host_check_with_a_fault_of_its_own_runs_once() {
        let (port, asked) = lab_with_gaps();
        let shared = shared_with(
            "metadata:\n    language: v2-beta\n    name: \"Faulty\"\ngiven host then\n    send request:\n        path: \"/hit\"\n    if {undefined} is \"x\" then\n        report issue:\n            severity: info\n            confidence: firm\n    end if\n",
        );
        for _ in 0..3 {
            run_bcheck_checks(&audit(&shared, port, "/"), &[]);
        }
        assert_eq!(count(&asked, "/hit"), 1);
    }

    #[test]
    fn a_passive_check_keeps_what_it_reported_before_an_error() {
        let shared = shared_with(
            "metadata:\n    language: v2-beta\n    name: \"Partly\"\ngiven response then\n    report issue and continue:\n        severity: info\n        confidence: firm\n    if {undefined} is \"x\" then\n        report issue:\n            severity: info\n            confidence: firm\n    end if\n",
        );
        let e = HistEntry {
            host: "lab.local".into(),
            path: "/".into(),
            req_raw: b"GET / HTTP/1.1\r\nHost: lab.local\r\n\r\n".to_vec().into(),
            resp_raw: Some(http("x").into_bytes().into()),
            ..Default::default()
        };
        let issues = bcheck_passive_issues(&shared, &e);
        assert_eq!(issues.len(), 1);
        assert_eq!(&*issues[0].evidence[0].request, &*e.req_raw);
        assert!(shared.events.lock().iter().any(|l| l.contains("undefined")));
    }

    /// The tester shows both: what was found and what failed.
    #[test]
    fn the_tester_shows_the_issues_of_a_check_that_failed() {
        let (port, _) = lab_with_gaps();
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let r = test_bcheck(
            &Shared::in_memory(),
            &path_list("request", &["/hit", "/gone"]),
            req.as_bytes(),
            false,
            &std::sync::atomic::AtomicBool::new(false),
        );
        assert_eq!(r.issues.len(), 1, "{:?}", r.log);
        assert!(
            r.log.iter().any(|l| l.starts_with("Request: failed: ")),
            "{:?}",
            r.log
        );
    }
}
