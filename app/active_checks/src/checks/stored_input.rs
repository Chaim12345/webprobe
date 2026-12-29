use std::sync::Arc;
use std::sync::atomic::Ordering;
use webprobe_support::diagnostics::Field;

use super::*;

// ---------------------------------------------------------------- stored input (D-10)

/// Check id of the stored-input probe and its issue (burp.Zwp0 stage A2,
/// burp.Zpwn), for the scan configuration.
/// burp.Zwp0 stage A2 / burp.Zuvm.ZO: every point gets its token in place
/// of the value (STORED_DATA_REPLACE through burp.Zx2y, redirects
/// followed); the responses go through [`ScanCtx::send`] like all others.
/// Runs before the point checks, as stage A2 precedes Burp's audit stage.
pub fn run_stored_seeding(cx: &ScanCtx, points: &[InsertionPoint]) {
    if !cx.stored_report || !cx.runs(STORED_INPUT_ISSUE) {
        return;
    }
    for ip in points {
        if cx.stopped() {
            break;
        }
        let token = cx.shared.scan.run().stored.token(cx.item, ip);
        let req = inject_payload(&cx.req, ip, &token);
        let chain = cx.send_following(&req);
        if let Some((r, resp)) = chain.first() {
            cx.shared
                .scan
                .run()
                .stored
                .note_injection(&token, r.as_bytes(), resp.as_deref());
        }
        cx.progress();
    }
}

/// Open redirection (stored), burp.Zuag in the stored stage: burp.Zcug
/// registers the same check class for OPEN_REDIRECTION_STORED, and its
/// factory burp.Zezc makes the stored variant Medium, Certain. Each payload
/// of the reflected check goes to the pair's injection request; the
/// redirect test reads the direct response to the retrieval request
/// replayed after it (not the page a same-origin redirect leads to). As
/// for the other stored checks, only a GET or HEAD retrieval is replayed.
pub struct OpenRedirectionStored;

impl StoredCheck for OpenRedirectionStored {
    fn id(&self) -> &'static str {
        "active.open-redirection-stored"
    }
    fn issue(&self) -> &'static str {
        "Open redirection (stored)"
    }
    /// As the reflected check (burp.Zuag has no applicability test).
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        OpenRedirect.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &PairCtx) {
        if cx.stopped() || !cx.retrieval_is_safe() {
            return;
        }
        let pair = &cx.pair;
        let ip = &pair.point;
        let log: std::cell::RefCell<Vec<ScanEvidence>> = std::cell::RefCell::new(Vec::new());
        let record = |exchange: Option<(String, Option<Vec<u8>>)>| -> Option<Vec<u8>> {
            let (req, resp) = exchange?;
            log.borrow_mut()
                .push(cx.record_exchange(req.as_bytes(), resp.as_deref())?);
            resp
        };
        let send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let injected = inject_payload(&pair.item.req, ip, payload);
            record(cx.send_following(&pair.item, &injected).into_iter().last())?;
            if cx.stopped() {
                return None;
            }
            let chain = cx.send_following(&pair.retrieval, &pair.retrieval.req);
            record(chain.into_iter().next())
        };
        let speed = ScanSpeed::from_u8(crate::scan_config::run_speed(&cx.shared));
        if let Some(hit) = run_open_redirect_check(&ip.decoded_value(), speed, send) {
            let log = log.borrow();
            let ev: Vec<ScanEvidence> = log.iter().rev().take(2).rev().cloned().collect();
            cx.report(vec![
                mk_point(
                    self.issue(),
                    "medium",
                    "Certain",
                    &pair.item.entry,
                    ip,
                    format!(
                        "Payload {:?}, submitted in the {} in a previous request, was stored and made the response to the later request {:?} ({}) redirect to {:?}.",
                        hit.payload,
                        ip.describe_short(false),
                        pair.retrieval.req.lines().next().unwrap_or(""),
                        pair.retrieval.url(),
                        hit.target
                    ),
                )
                .with_evidence(ev),
            ]);
        }
        cx.progress();
    }
}

/// SQL injection (second order), burp.Zg_c in the stored stage: burp.Zcug
/// registers the SQL check for SQL_INJECTION_2ND_ORDER and burp.Zppj picks
/// the type by context (Zcrn.ZL). This is the error-based half
/// (burp.Zppj.ZE): the quote series goes to the pair's injection request
/// and the error test reads the response to the retrieval request replayed
/// after each, against the retrieval response as it was before. Severity
/// and confidence as in the reflected check.
///
/// Then the boolean half (burp.Zppj.Zi in the stored context): the same
/// true and false condition pairs as the reflected check go to the
/// injection request, and the differential engine compares the responses
/// to the retrieval request replayed after each, with the retrieval
/// response as it was before as the base. Burp builds the comparison on the
/// retrieval side's base record (Zmaq over `Zo.ZB()`), so a retrieval page
/// that changes with every stored payload is judged only on the attributes
/// that stay apart between the true and the false side over every round;
/// the OR/AND follow-up of the reflected check is skipped when stored
/// (Zppj.ZO: `if ZC`). Time-based and Collaborator variants are not ported
/// for stored input. Only a GET or HEAD retrieval is replayed.
pub struct SqlInjectionSecondOrder;

impl StoredCheck for SqlInjectionSecondOrder {
    fn id(&self) -> &'static str {
        "active.sql-injection-second-order"
    }
    fn issue(&self) -> &'static str {
        "SQL injection (second order)"
    }
    /// As the reflected check (burp.Zg_c / Zppj have no point-type rule).
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        SqlErrorInjection.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &PairCtx) {
        if cx.stopped() || !cx.retrieval_is_safe() {
            return;
        }
        let pair = &cx.pair;
        let ip = &pair.point;
        let log: std::cell::RefCell<Vec<ScanEvidence>> = std::cell::RefCell::new(Vec::new());
        let retrieve = |keep: bool| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let chain = cx.send_following(&pair.retrieval, &pair.retrieval.req);
            let (req, resp) = chain.into_iter().last()?;
            if keep {
                log.borrow_mut()
                    .push(cx.record_exchange(req.as_bytes(), resp.as_deref())?);
            }
            resp
        };
        let Some(baseline_raw) = retrieve(false) else {
            return;
        };
        let baseline = String::from_utf8_lossy(&baseline_raw).into_owned();
        let send = |payload: &str| -> Option<String> {
            if cx.stopped() {
                return None;
            }
            let injected = inject_payload(&pair.item.req, ip, payload);
            let (req, resp) = cx
                .send_following(&pair.item, &injected)
                .into_iter()
                .last()?;
            log.borrow_mut()
                .push(cx.record_exchange(req.as_bytes(), resp.as_deref())?);
            resp?;
            Some(String::from_utf8_lossy(&retrieve(true)?).into_owned())
        };
        let speed = ScanSpeed::from_u8(crate::scan_config::run_speed(&cx.shared));
        if let Some(hit) = run_sql_error_check(&ip.value, &baseline, speed, send) {
            let general = hit.database == "General";
            let text = format!(
                "The {} appears to be vulnerable to second-order SQL injection attacks. {} submitted in the {} in a previous request, and a {} error message was returned in the response to the later request {:?} ({}).{} You should review the contents of the error message, and the application's handling of other input, to confirm whether a vulnerability is present.",
                ip.describe_short(true),
                hit.said[0],
                ip.describe_short(false),
                if general { "general" } else { "database" },
                pair.retrieval.req.lines().next().unwrap_or(""),
                pair.retrieval.url(),
                hit.gone(),
            );
            let confidence = if general {
                "Tentative"
            } else if hit.confirmed {
                "Certain"
            } else {
                "Firm"
            };
            // The first quote's injection and retrieval, the two exchanges
            // the hit rests on.
            let ev: Vec<ScanEvidence> = log.borrow().iter().take(2).cloned().collect();
            cx.report(vec![
                mk_point(self.issue(), "high", confidence, &pair.item.entry, ip, text)
                    .with_evidence(ev),
            ]);
            cx.progress();
            return;
        }
        // The boolean half, through the retrieval page.
        let accuracy =
            webprobe_variations::Accuracy::from_u8(crate::scan_config::run_accuracy(&cx.shared));
        let sent: std::cell::RefCell<Vec<(String, usize)>> = std::cell::RefCell::new(Vec::new());
        let send_raw = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let injected = inject_payload(&pair.item.req, ip, payload);
            let (req, resp) = cx
                .send_following(&pair.item, &injected)
                .into_iter()
                .last()?;
            let at = log.borrow().len();
            log.borrow_mut()
                .push(cx.record_exchange(req.as_bytes(), resp.as_deref())?);
            resp?;
            let retrieved = retrieve(true)?;
            sent.borrow_mut().push((payload.to_string(), at));
            Some(retrieved)
        };
        if let Some(hit) =
            run_sql_boolean_check(&ip.value, &baseline_raw, speed, accuracy, send_raw)
        {
            let text = format!(
                "The {} appears to be vulnerable to second-order SQL injection attacks. The true condition {:?} and the false condition {:?} were submitted in the {} in previous requests, and the responses to the later request {:?} ({}) were consistently different over {} rounds (attributes: {:?}). You should review the application's handling of this input to confirm whether a vulnerability is present.",
                ip.describe_short(true),
                hit.positive,
                hit.negative,
                ip.describe_short(false),
                pair.retrieval.req.lines().next().unwrap_or(""),
                pair.retrieval.url(),
                accuracy.rounds(),
                hit.attributes
            );
            // The last injection and retrieval of each condition.
            let ev: Vec<ScanEvidence> = {
                let log = log.borrow();
                let sent = sent.borrow();
                [&hit.positive, &hit.negative]
                    .iter()
                    .filter_map(|p| sent.iter().rev().find(|(q, _)| q.starts_with(p.as_str())))
                    .flat_map(|(_, at)| log.iter().skip(*at).take(2).cloned())
                    .collect()
            };
            cx.report(vec![
                mk_point(
                    self.issue(),
                    "high",
                    "Tentative",
                    &pair.item.entry,
                    ip,
                    text,
                )
                .with_evidence(ev),
            ]);
        }
        cx.progress();
    }
}

/// Suspicious input transformation (stored), burp.Zeo6 in the stored stage
/// (burp.Zcug registers it for SUSPICIOUS_INPUT_TRANSFORMATION_STORED) with
/// burp.Zc6w's issue: each probe of [`run_input_transformation_check`],
/// the plain reflection gate included, goes to the pair's injection
/// request, and the response to the retrieval request replayed after it is
/// searched. Information, firm; the injection and retrieval exchanges as
/// evidence. Only a GET or HEAD retrieval is replayed.
pub struct SuspiciousInputTransformationStored;

impl StoredCheck for SuspiciousInputTransformationStored {
    fn id(&self) -> &'static str {
        "active.suspicious-input-transformation-stored"
    }
    fn issue(&self) -> &'static str {
        "Suspicious input transformation (stored)"
    }
    /// As the reflected check (burp.Zeo6.Zh).
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        SuspiciousInputTransformation.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &PairCtx) {
        if cx.stopped() || !cx.retrieval_is_safe() {
            return;
        }
        let pair = &cx.pair;
        let ip = &pair.point;
        type Logged = (String, ScanEvidence, ScanEvidence);
        let log: std::cell::RefCell<Vec<Logged>> = std::cell::RefCell::new(Vec::new());
        let send = |payload: &str, append: bool| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let injected = transformation_request(&pair.item.req, ip, payload, append)?;
            let (req, resp) = cx
                .send_following(&pair.item, &injected)
                .into_iter()
                .last()?;
            let injection = cx.record_exchange(req.as_bytes(), resp.as_deref())?;
            if cx.stopped() {
                return None;
            }
            let (req, resp) = cx
                .send_following(&pair.retrieval, &pair.retrieval.req)
                .into_iter()
                .next()?;
            let retrieval = cx.record_exchange(req.as_bytes(), resp.as_deref())?;
            log.borrow_mut()
                .push((payload.to_string(), injection, retrieval));
            resp
        };
        let hits = run_input_transformation_check(
            transformation_appends(ip),
            webprobe_support::util::rnd_id,
            send,
        );
        let log = log.into_inner();
        let (injection_url, retrieval_url) = (pair.item.url(), pair.retrieval.url());
        let issues: Vec<ScanIssue> = hits
            .into_iter()
            .map(|h| {
                let mut i = mk(
                    "info",
                    self.issue(),
                    &pair.item.entry,
                    transformation_detail(
                        h.variant,
                        &ip.describe_bold(),
                        &ip.describe_short(false),
                        Some((&injection_url, &retrieval_url)),
                        &h.payload,
                        &h.reflection,
                    ),
                );
                i.confidence = "Firm".into();
                let ev = log.iter().rev().find(|(p, ..)| *p == h.payload);
                i.with_evidence(
                    ev.map(|(_, inj, ret)| vec![inj.clone(), ret.clone()])
                        .unwrap_or_default(),
                )
            })
            .collect();
        cx.report(issues);
        cx.progress();
    }
}

/// S-04: the stored variant of the static JavaScript analysis (research
/// §3, burp "buildReconfirmStoredDomReflectionsStage"). A unique value is
/// submitted at the pair's insertion point and the retrieval request is
/// replayed; when the value is in that response's JavaScript as a string,
/// its scripts are analysed with that string as the only source. A flow
/// from it to a sink is the family's "(stored DOM-based)" issue. Nothing
/// is executed. Runs only with "Use static JavaScript analysis" on, and,
/// as the other stored checks, only when the retrieval is a GET or HEAD.
pub struct StaticJsStored;

impl StoredCheck for StaticJsStored {
    fn id(&self) -> &'static str {
        "active.static-js-stored"
    }
    fn issue(&self) -> &'static str {
        "Cross-site scripting (stored DOM-based)"
    }
    fn applies_to(&self, _ip: &InsertionPoint) -> bool {
        true
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &PairCtx) {
        let (on, budget) = {
            let slot = crate::scan_config::run_config(&cx.shared);
            let config = slot.lock();
            (config.static_js, config.static_js_budget())
        };
        if !on || budget.is_zero() || cx.stopped() || !cx.retrieval_is_safe() {
            return;
        }
        let pair = &cx.pair;
        let ip = &pair.point;
        // Letters and digits only: unchanged by every encoding, and the
        // same text as a JavaScript string body.
        let payload = format!("wp{}", util::rnd_id(12));
        let mut ev: Vec<ScanEvidence> = Vec::new();
        let mut record = |exchange: Option<(String, Option<Vec<u8>>)>| -> Option<Vec<u8>> {
            let (req, resp) = exchange?;
            ev.push(cx.record_exchange(req.as_bytes(), resp.as_deref())?);
            resp
        };
        let injected = inject_payload(&pair.item.req, ip, &payload);
        if record(cx.send_following(&pair.item, &injected).into_iter().last()).is_none()
            || cx.stopped()
        {
            return;
        }
        let chain = cx.send_following(&pair.retrieval, &pair.retrieval.req);
        let Some(response) = record(chain.into_iter().next()) else {
            return;
        };
        cx.progress();
        if util::find_sub(&response, payload.as_bytes()).is_none() {
            return;
        }
        let page_url =
            webprobe_scan_state::passive_state::url_of(&pair.retrieval.entry).unwrap_or_default();
        let found = webprobe_js_static::js_static::report::analyse_stored_page(
            &response,
            &payload,
            &mut cx.shared.passive().scripts_of(&page_url),
            budget,
        );
        let issues: Vec<ScanIssue> = found
            .into_iter()
            .map(|f| {
                let detail = format!(
                    "<p>The value {payload:?}, submitted in the {} in a previous request, was stored and returned in the JavaScript of the response to the later request {:?} ({}).</p>{}",
                    ip.describe_short(false),
                    pair.retrieval.req.lines().next().unwrap_or(""),
                    util::html_encode(&pair.retrieval.url()),
                    f.detail
                );
                let mut issue =
                    mk_point(&f.name, f.sev, f.confidence, &pair.item.entry, ip, detail)
                        .with_evidence(ev.clone());
                issue.ident = f.ident;
                issue
            })
            .collect();
        if !issues.is_empty() {
            cx.report(issues);
        }
    }
}

/// Stage A4 checks, in run order.
pub static STORED_CHECKS: &[&dyn StoredCheck] = &[
    &StoredXss,
    &LinkManipulationStored,
    &CssInjectionStored,
    &HppStored,
    &FormActionHijackingStored,
    &OpenRedirectionStored,
    &SqlInjectionSecondOrder,
    &SuspiciousInputTransformationStored,
    &StaticJsStored,
];

/// Before stage A4 of a batch: every GET or HEAD item is requested once
/// more and searched for the tokens of the other items' points. Tokens are
/// placed item by item as the audit goes, so without this a pair forms
/// only when the retrieving item happens to be audited after the storing
/// one; a page audited first is never asked again.
pub fn sweep_retrievals(shared: &Arc<Shared>, collect_gen: u64) {
    sweep_retrievals_within(shared, collect_gen, SWEEP_ROUND_BUDGET);
}

/// [`sweep_retrievals`] with at most `budget` page requests for asking
/// after each point, or after each storing item.
fn sweep_retrievals_within(shared: &Arc<Shared>, collect_gen: u64, budget: usize) {
    // A token was placed once, while its item was audited, and everything
    // the audit sent after it went into the same store. A page that shows
    // only its newest entries (a "latest comments" box, the first page of a
    // paginated list) has lost the token by the end of the batch. So each
    // token's own request is sent once more before the pages are asked
    // again. Burp audits items side by side and meets tokens while they are
    // fresh; WebProbe audits one item at a time, hence this step. Nothing
    // new is sent: the same bytes as before, once per point.
    //
    // Putting every token back and then looking once would fail on the same
    // short lists when many items store. While it is affordable, the pages
    // are asked after each storing item instead.
    let injections = shared.scan.run().stored.injections();
    let pages = shared
        .scan
        .run()
        .stored
        .items()
        .iter()
        .filter(|item| retrievable(item))
        .count();
    let mut storing: Vec<usize> = injections.iter().map(|(item, _)| *item).collect();
    storing.dedup();
    let replant = |of: Option<usize>| {
        for (item, request) in &injections {
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                return;
            }
            if of.is_some_and(|only| only != *item) {
                continue;
            }
            if let Some(item) = shared.scan.run().stored.item(*item) {
                let _ = send_one(shared, item.https, &item.host, item.port, request);
                bump_progress(shared);
            }
        }
    };
    // Nothing to put back (no injection exchange was kept), or no page to
    // look at: the pages are asked once, as before, and nothing is re-sent.
    if storing.is_empty() || pages == 0 {
        sweep_once(shared, collect_gen);
        return;
    }
    // One point at a time while affordable: each injection request keeps
    // the item's other parameters at their original values, so putting back
    // a second point of the same item rewrites a single-slot store (a
    // session value, a "last search" field) with the original value and
    // loses the first point's token (DVWA high's session-input.php).
    if injections.len().saturating_mul(pages) <= budget {
        for (item, request) in &injections {
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                return;
            }
            if let Some(item) = shared.scan.run().stored.item(*item) {
                let _ = send_one(shared, item.https, &item.host, item.port, request);
                bump_progress(shared);
            }
            sweep_once(shared, collect_gen);
        }
    } else if storing.len().saturating_mul(pages) <= budget {
        for item in storing {
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                return;
            }
            replant(Some(item));
            replant_together(shared, item);
            sweep_once(shared, collect_gen);
        }
    } else {
        // The joint requests go last, after every item's own replants, so
        // that no replant puts an original value over them. Two items that
        // write the same single slot still replace each other's token here.
        replant(None);
        for item in storing {
            replant_together(shared, item);
        }
        sweep_once(shared, collect_gen);
    }
    influence_sweep(shared);
}

/// Puts the tokens of an item's parameters back at the same time. When the
/// points of an item are put back one after another and the pages are asked
/// only then, each request writes the original values of the other
/// parameters, and a store that keeps one value per field is left with the
/// last token at most. One request with all of them leaves every field its
/// token.
///
/// A second request adds the tokens a server is more likely to refuse (see
/// [`JointPart::Refusable`]), for an item that has such points. If it is
/// refused, the first one still counts.
fn replant_together(shared: &Arc<Shared>, index: usize) {
    let run = shared.scan.run();
    let Some(item) = run.stored.item(index) else {
        return;
    };
    let points = run.stored.injected_points(index);
    // The only point was put back last already.
    if points.len() < 2 {
        return;
    }
    let mut last = None;
    for with_refusable in [false, true] {
        let request = joint_request(&item.req, &points, with_refusable);
        if request == item.req || last.as_ref() == Some(&request) {
            continue;
        }
        if run.stop.load(Ordering::SeqCst) {
            return;
        }
        let _ = send_one(
            shared,
            item.https,
            &item.host,
            item.port,
            request.as_bytes(),
        );
        bump_progress(shared);
        last = Some(request);
    }
}

/// How a point takes part in the joint request of [`replant_together`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum JointPart {
    Parameter,
    /// A file name or the User-Agent or Referer header: often checked
    /// (allowed extensions, same-site Referer).
    Refusable,
    /// Not put back together with others: a cookie may be the session, a
    /// path segment changes which page is asked, the entire body replaces
    /// the parameters, other headers may carry the login, and an anti-CSRF
    /// token with another value gets the whole request refused.
    Alone,
}

fn joint_part(ip: &InsertionPoint) -> JointPart {
    // A nested point is placed inside its outermost parent's value.
    let mut root = ip;
    while let Some(parent) = &root.parent {
        root = parent;
    }
    if is_csrf_token_param(&root.name, &root.value) {
        return JointPart::Alone;
    }
    match &root.kind {
        IpKind::Query | IpKind::Body | IpKind::Json(_) | IpKind::Multipart { .. } => {
            JointPart::Parameter
        }
        // These are placed by byte offset. A nested point would move the
        // offsets of its parent's neighbours, so only the parent is used.
        IpKind::XmlParam { .. } | IpKind::XmlTag { .. } | IpKind::XmlAttr { .. }
            if ip.parent.is_none() =>
        {
            JointPart::Parameter
        }
        IpKind::MultipartFilename { .. } => JointPart::Refusable,
        IpKind::Header
            if ["User-Agent", "Referer"]
                .iter()
                .any(|name| root.name.eq_ignore_ascii_case(name)) =>
        {
            JointPart::Refusable
        }
        _ => JointPart::Alone,
    }
}

/// Where a point's byte offset into the body starts, for the kinds that are
/// placed by offset; the others are found again by name, path or index.
fn body_offset(ip: &InsertionPoint) -> Option<usize> {
    match ip.kind {
        IpKind::XmlParam { start, .. } | IpKind::XmlAttr { start, .. } => Some(start),
        IpKind::XmlTag { close, .. } => Some(close),
        _ => None,
    }
}

/// `req` with the token of every point that can share a request.
fn joint_request(req: &str, points: &[(InsertionPoint, String)], with_refusable: bool) -> String {
    let mut used: Vec<&(InsertionPoint, String)> = points
        .iter()
        .filter(|(ip, _)| match joint_part(ip) {
            JointPart::Parameter => true,
            JointPart::Refusable => with_refusable,
            JointPart::Alone => false,
        })
        .collect();
    // From the end of the body to its start, so that a token does not move
    // the offsets still to be used. The sort keeps the order of all others:
    // of a parameter and the points nested in it, the last one stays, as it
    // does when they are put back one by one.
    used.sort_by_key(|(ip, _)| std::cmp::Reverse(body_offset(ip)));
    used.iter().fold(req.to_string(), |req, (ip, token)| {
        inject_payload(&req, ip, token)
    })
}

#[cfg(test)]
#[path = "stored_budget_tests.rs"]
mod stored_budget_tests;

/// Pages whose content depends on a stored value that is never echoed: a
/// session id used in a lookup that prints only the matching row (DVWA
/// high's SQL injection page). For each point whose token never came back,
/// with extra checks on: plant the original value and fetch every page
/// twice (pages that differ between the two are dropped), plant the token
/// and fetch the stable pages again, then plant the original value once
/// more and keep the pages that changed with the token and came back
/// exactly with the original. Those become influence pairs, audited only by
/// the second-order SQL injection check. Responses are compared by body.
/// Runs only while unpaired points times pages times three stays within
/// [`SWEEP_ROUND_BUDGET`]; the original value is planted last.
fn influence_sweep(shared: &Arc<Shared>) {
    if !crate::scan_config::run_extra_checks(shared)
        || !crate::scan_config::run_config(shared)
            .lock()
            .check_enabled(SqlInjectionSecondOrder.id())
    {
        return;
    }
    let run = shared.scan.run();
    let open = run.stored.unpaired_injections();
    let items = run.stored.items();
    let pages: Vec<usize> = (0..items.len())
        .filter(|&i| retrievable(&items[i]))
        .collect();
    if open.is_empty()
        || pages.is_empty()
        || open.len().saturating_mul(pages.len()).saturating_mul(3) > SWEEP_ROUND_BUDGET
    {
        return;
    }
    let stopped = || shared.scan.run().stop.load(Ordering::SeqCst);
    let send = |item: &webprobe_stored::stored::Item, request: &[u8]| {
        let response = send_one(shared, item.https, &item.host, item.port, request);
        bump_progress(shared);
        response
    };
    let fetch = |page: usize| send(&items[page], items[page].req.as_bytes()).map(|r| body_of(&r));
    for (point, item, request) in open {
        if stopped() {
            return;
        }
        let owner = &items[item];
        let candidates: Vec<usize> = pages.iter().copied().filter(|&p| p != item).collect();
        if candidates.is_empty() {
            continue;
        }
        send(owner, owner.req.as_bytes());
        let first: Vec<Option<Vec<u8>>> = candidates.iter().map(|&p| fetch(p)).collect();
        let stable: Vec<(usize, Vec<u8>)> = candidates
            .iter()
            .zip(first)
            .filter_map(|(&p, a)| {
                let a = a?;
                (fetch(p).as_ref() == Some(&a)).then_some((p, a))
            })
            .collect();
        if stable.is_empty() || stopped() {
            continue;
        }
        send(owner, &request);
        let changed: Vec<(usize, Vec<u8>)> = stable
            .into_iter()
            .filter(|(p, a)| fetch(*p).is_some_and(|b| &b != a))
            .collect();
        send(owner, owner.req.as_bytes());
        for (p, a) in changed {
            if fetch(p).as_ref() == Some(&a) {
                run.stored.link_influence(point, p);
            }
        }
    }
}

/// The body of a raw HTTP response (everything after the blank line).
fn body_of(response: &[u8]) -> Vec<u8> {
    response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or_else(|| response.to_vec(), |at| response[at + 4..].to_vec())
}

/// Most page requests [`sweep_retrievals`] spends on asking after each
/// stored point (points times pages), then after each storing item (items
/// times pages); past both the pages are asked once, after every token is
/// back.
const SWEEP_ROUND_BUDGET: usize = 2000;

fn retrievable(item: &webprobe_stored::stored::Item) -> bool {
    let method = item.req.split_whitespace().next().unwrap_or("");
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

/// Every GET or HEAD item requested once and searched for the tokens of
/// the other items' points.
fn sweep_once(shared: &Arc<Shared>, collect_gen: u64) {
    let report = {
        let slot = crate::scan_config::run_config(shared);
        let config = slot.lock();
        config.check_enabled(STORED_INPUT_ID)
            && (is_burp_issue(STORED_INPUT_ISSUE) || crate::scan_config::run_extra_checks(shared))
            && config.issue_allowed(STORED_INPUT_ISSUE, true)
    };
    for (index, item) in shared.scan.run().stored.items().into_iter().enumerate() {
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        if !retrievable(&item) {
            continue;
        }
        let request = item.req.as_bytes();
        let response = send_one(shared, item.https, &item.host, item.port, request);
        bump_progress(shared);
        let Some(response) = response else {
            continue;
        };
        for pair in shared.scan.run().stored.observe(index, request, &response) {
            if report {
                let issue = stored_input_issue(&pair, request, &response);
                PairCtx::new(shared.clone(), pair)
                    .with_collect_gen(collect_gen)
                    .report(vec![issue]);
            }
        }
    }
}

/// Stage A4 (burp.Zwp6 / Zh7d): every stored check on every recorded pair,
/// in the order the pairs were found. Stops at the next pair (and inside a
/// check, at the next send) once the scan is stopped.
pub fn run_stored_stage(shared: &Arc<Shared>, collect_gen: u64) {
    let pairs = shared.scan.run().stored.pairs();
    if pairs.is_empty() {
        return;
    }
    let config = crate::scan_config::run_config(shared).lock().clone();
    shared.event(
        webprobe_support::diagnostics::Level::Info,
        "scan.stored.started",
        "Scanner: stored input stage",
        &[Field::Count("pairs", pairs.len() as u64)],
    );
    for pair in pairs {
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        let cx = PairCtx::new(shared.clone(), pair.clone()).with_collect_gen(collect_gen);
        for check in STORED_CHECKS {
            if pair.influence && check.id() != SqlInjectionSecondOrder.id() {
                continue;
            }
            let runs = (is_burp_issue(check.issue())
                || crate::scan_config::run_extra_checks(shared))
                && config.issue_allowed(check.issue(), true);
            if runs
                && check.applies_to(&pair.point)
                && config.check_enabled(check.id())
                && !(check.server_side() && config.skips_server_side(&pair.point))
            {
                check.run(&cx);
            }
        }
    }
}
