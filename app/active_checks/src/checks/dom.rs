// Dynamic DOM analysis, R-13 option (b): the runtime lives in
// crate::crawl (dom_analysis_probe + DomRoute); this module owns the
// family checks that consume its hits. Moved out of graphql.rs on
// 2026-11-23 (pure move) so the DOM lane has one home.

use super::*;

pub const DOM_XSS_SINKS: &[&str] = &[
    "document.write",
    "document.writeln",
    "element.innerHTML",
    "element.outerHTML",
    "element.insertAdjacentHTML",
    "element.setAttribute.onclick",
    "element.setAttribute.srcdoc",
    "iframe.srcdoc",
    "jQuery.init",
    "jQuery.html",
    "jQuery.append",
    "jQuery.prepend",
    "jQuery.before",
    "jQuery.after",
    "jQuery.wrap",
    "jQuery.wrapAll",
    "jQuery.wrapInner",
    "jQuery.replaceWith",
    "jQuery.parseHTML",
];
pub const DOM_JS_INJECTION_SINKS: &[&str] = &[
    "eval",
    "Function",
    "setTimeout",
    "setInterval",
    "jQuery.globalEval",
];
pub const DOM_OPEN_REDIRECTION_SINKS: &[&str] = &["window.open", "location"];
pub const DOM_DATA_MANIPULATION_SINKS: &[&str] = &[
    "xhr.open.url",
    "input.value",
    "document.title",
    "window.name",
    "history.pushState",
    "history.replaceState",
    "script.text",
    "anchor.target",
    "element.setAttribute.action",
    "element.setAttribute.src",
    "element.setAttribute.data",
    "element.setAttribute.formaction",
];
pub const DOM_LINK_MANIPULATION_SINKS: &[&str] = &[
    "form.action",
    "anchor.href",
    "button.formaction",
    "input.formaction",
    "element.setAttribute.href",
    "jQuery.attr.href",
    "jQuery.prop.href",
    "jQuery.attr.action",
    "jQuery.prop.action",
];
pub const DOM_WEBSOCKET_POISONING_SINKS: &[&str] = &["websocket"];
pub const DOM_DOS_SINKS: &[&str] = &["RegExp"];
/// `XMLHttpRequest.open`'s URL is an Ajax request sink in PortSwigger's
/// DOM-based vulnerability tables; it is also a DOM data manipulation sink
/// (BurpSy's `/dm/domdata` and `/sdm/domdata`).
pub const DOM_AJAX_HEADER_SINKS: &[&str] = &[
    "xhr.setRequestHeader.name",
    "xhr.setRequestHeader.value",
    "xhr.open.url",
];
pub const DOM_STORAGE_MANIPULATION_SINKS: &[&str] = &[
    "localStorage.setItem.name",
    "localStorage.setItem.value",
    "sessionStorage.setItem.name",
    "sessionStorage.setItem.value",
];
pub const DOM_JSON_INJECTION_SINKS: &[&str] = &["JSON.parse", "jQuery.parseJSON"];
pub const DOM_LOCAL_FILE_PATH_SINKS: &[&str] = &[
    "FileSystemDirectoryEntry.getFile",
    "FileSystemDirectoryEntry.getDirectory",
    "FileSystemDirectoryHandle.getFileHandle",
    "FileSystemDirectoryHandle.getDirectoryHandle",
];
pub const DOM_XPATH_INJECTION_SINKS: &[&str] = &["document.evaluate", "jQuery.parseXML"];
pub const DOM_DOCUMENT_DOMAIN_SINKS: &[&str] = &["document.domain"];
pub const DOM_COOKIE_MANIPULATION_SINKS: &[&str] = &["document.cookie"];
pub const DOM_WEB_MESSAGE_SINKS: &[&str] = &["postMessage"];

/// Addition-only Object.prototype evidence. Stored pollution is not covered.
pub const DOM_PROTOTYPE_POLLUTION_SINKS: &[&str] = &["Object.prototype"];

/// Only dedicated URL-part tokens plus new own-key evidence are admitted.
/// Reflection into a DOM sink is not pollution; stored pollution and overwrites
/// of existing prototype properties are outside this milestone.
pub struct DomPrototypePollution;

/// The URL-part payload for one token: `__proto__[t]=t` first (its
/// bracket group is the attribution token), then
/// `constructor[prototype][t]=t` and `__proto__.t=t`.
pub fn pollution_payload(token: &str) -> String {
    format!(
        "__proto__[{token}]={token}&constructor[prototype][{token}]={token}&__proto__.{token}={token}"
    )
}
impl RequestCheck for DomPrototypePollution {
    fn id(&self) -> &'static str {
        "active.dom-prototype-pollution"
    }
    fn issue(&self) -> &'static str {
        "Client-side prototype pollution"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn group(&self) -> Option<&'static str> {
        Some(BURP_GROUP)
    }
    // This check sends only through dom_analysis_hits, which after stop
    // reads existing cache cells only and never initializes a miss.
    fn consumes_cached_dom_after_stop(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx) {
        if !cx.runs(self.issue()) {
            return;
        }
        let outcome = dom_analysis_hits(cx);
        let mut seen = std::collections::HashSet::new();
        for hit in &outcome.hits {
            if !DOM_PROTOTYPE_POLLUTION_SINKS.contains(&hit.sink.as_str())
                || !matches!(
                    hit.source.as_str(),
                    "location.hash" | "location.search" | "location.hash+location.search"
                )
                || (!outcome.stored.is_empty() && hit.sink_value.contains(&outcome.stored))
                || !seen.insert((hit.sink.as_str(), hit.source.as_str()))
            {
                continue;
            }
            let source = match hit.source.as_str() {
                "location.hash+location.search" => "location.hash and location.search",
                s => s,
            };
            let mut issue = mk(
                "info",
                self.issue(),
                &cx.entry,
                format!(
                    "The application may be vulnerable to client-side prototype pollution. Data is read from <b>{}</b> and a new own property was observed on <b>Object.prototype</b>.<br><br>The source value <b>{}</b> reached the prototype as <b>{}</b>.<br><br>Addition-only evidence: existing-property overwrites and stored pollution are not covered.",
                    util::html_encode(source),
                    util::html_encode(&hit.source_value),
                    util::html_encode(&hit.sink_value)
                ),
            );
            if !outcome.complete {
                issue.detail.push_str(&format!("<br><br>DOM operation incomplete: {}. This finding retains independently observed evidence only.", util::html_encode(&outcome.diagnostic)));
            }
            issue.confidence = if hit.source == "location.hash" {
                "Firm"
            } else {
                "Tentative"
            }
            .into();
            cx.report(vec![issue]);
        }
    }
}

/// The audited page's GET with `path_query`, carrying the audited request's
/// safe headers (its session), for the stored-variant submission.
fn authed_get(cx: &ScanCtx, path_query: &str) -> Vec<u8> {
    let mut raw = format!("GET {path_query} HTTP/1.1\r\nHost: {}\r\n", cx.host_hdr);
    let connection = cx
        .parts
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join(",");
    for (k, v) in &cx.parts.headers {
        if crate::crawl::dom_safe_header(k, v, &connection) {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    raw.push_str("Connection: close\r\nAccept-Encoding: identity\r\n\r\n");
    raw.into_bytes()
}

/// Only self-delimited complete final responses acknowledge a submission.
/// The transport's Option<Vec<u8>> does not prove clean EOF, so an EOF-
/// delimited response is conservatively unknown, never replayed.
fn dom_submission_acknowledged(response: &[u8]) -> bool {
    crate::crawl::dom_complete_final_response(response)
}

#[test]
fn dom_submission_requires_complete_final_response_head() {
    for raw in [
        b"".as_slice(),
        b"HTTP/1.1 200",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nshort",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab",
        b"HTTP/1.1 200 OK\r\n\r\nunknown EOF",
    ] {
        assert!(!dom_submission_acknowledged(raw), "{raw:?}");
    }
    for raw in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice(),
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    ] {
        assert!(dom_submission_acknowledged(raw), "{raw:?}");
    }
}

/// Dynamic DOM analysis, R-13 option (b) (burp.Zel5's runAnalysis shape;
/// the injected script body is not established, so WebProbe's
/// instrumentation is its own): each HTML page is opened once in a
/// headless browser carrying the fragment and query probe payloads (the
/// location.hash and location.search sources), the wrapped sinks are
/// the families of burp.Zcwh's dynamic decoder (docs/specs/R-13), and a
/// probe token reaching a sink is reported under the sink's family. One
/// browser run per URL serves every family check; hits are kept only on
/// the probed origin (the browser's own chrome-error pages run the
/// wrapped sinks too) and merged per sink, variant and source.
/// Skipped when no Chromium is available.
/// Results belong to the current run's ScanDedup. A per-URL OnceLock
/// shares one browser probe across the fourteen families and concurrent
/// callers. The cached outcome also carries the reflected query token
/// and the stored token: burp.Zf24's REFLECTED and STORED variants are
/// per HIT (see dom_family_check!), so the tokens must be cached with
/// the hits.
pub fn dom_analysis_hits(cx: &ScanCtx) -> webprobe_support::dedup::DomProbeOutcome {
    // scanner.javascript_analysis.use_dynamic_analysis
    if !crate::scan_config::run_config(&cx.shared)
        .lock()
        .dynamic_js
        .runs()
    {
        return Default::default();
    }
    // Only GET history can be navigated faithfully as a browser GET.
    if !matches!(cx.req.split_whitespace().next(), Some("GET")) {
        return Default::default();
    }
    // Dynamic analysis runs on pages: the baseline must be HTML.
    let rp = util::parse_http(&cx.baseline.raw);
    let ct = util::get_header(&rp.headers, "Content-Type").unwrap_or_default();
    if !ct.to_ascii_lowercase().contains("html") {
        return Default::default();
    }
    // No dynamic source can run in a page with no script, inline handler
    // or javascript: URL. Avoid launching Chromium for inert HTML.
    static EXECUTABLE_HTML: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    if !EXECUTABLE_HTML
        .get_or_init(|| regex::Regex::new(r"(?i)<script\b|\bon[a-z]+\s*=|javascript:").unwrap())
        .is_match(&cx.baseline.body)
    {
        return Default::default();
    }
    let scheme = if cx.entry.https { "https" } else { "http" };
    let default = if cx.entry.https { 443 } else { 80 };
    let port = if cx.port == default {
        String::new()
    } else {
        format!(":{}", cx.port)
    };
    let path = cx.parts.path.split('#').next().unwrap_or("/");
    if !path.starts_with('/') || path.starts_with("//") {
        return Default::default();
    }
    let host = if cx.host.contains(':') {
        format!("[{}]", cx.host)
    } else {
        cx.host.clone()
    };
    let url = format!("{scheme}://{host}{port}{path}");
    let state = cx.state();
    // Cancellation is cache-only: never create or initialize a cell.
    if cx.stopped() {
        return state
            .dom_hits
            .lock()
            .get(&url)
            .and_then(|cell| cell.get())
            .cloned()
            .unwrap_or_default();
    }
    let cell = state
        .dom_hits
        .lock()
        .entry(url.clone())
        .or_default()
        .clone();
    cell.get_or_init(|| {
        if cx.stopped() {
            return Default::default();
        }
        // Two distinct run-owned tokens: the query-string payload
        // (tok_s) and the fragment payload (tok_h) ride the SAME
        // navigation, so one probe covers both URL-part sources with no
        // extra browser run. The instrumentation attributes a hit by
        // which token the evidence contains; a transformed value that
        // loses the tokens is conservatively not reported.
        let tok_s = format!("wp{}", rnd_letters(10));
        let tok_h = format!("wp{}", rnd_letters(10));
        // The bracket spelling comes first: its token is the one the
        // instrumentation attributes by. The constructor and dot spellings
        // (ppfuzz's fingerprints) carry the same token and reach parsers
        // that drop `__proto__` keys or read dotted paths, at no extra
        // navigation.
        let mut canary = pollution_payload(&tok_h);
        // WebProbe extra checks: the same navigation also carries a
        // template marker, `{{A*B}}X{{!wp}}Y`, in the fragment and appended
        // to each existing query value. An expression engine renders the
        // product A*B; a logic-less one drops the comment and renders XY.
        // The rendered text is read after the watch. No request or
        // navigation is added. Off, the URL is Burp's.
        let template = crate::scan_config::run_extra_checks(&cx.shared).then(|| {
            let (fragment, fragment_marks) = template_marker();
            let (query, query_marks) = template_marker();
            canary.push_str(&format!("&wpt={fragment}"));
            (fragment_marks, query_marks, query)
        });
        // A script that reads one named parameter never sees the appended
        // payload, so every existing query value carries the token too, as
        // `value_mark`: what came of it at a sink says whether the page
        // encoded the value on the way (see `named_value_evidence`).
        let marker = template.as_ref().map_or("", |(_, _, marker)| marker);
        let suffix = util::encode_url_param(&format!("{}{marker}", value_mark(&tok_s)));
        let origin = crate::crawl::origin_of(&url).unwrap_or_default();
        // The stored-DOM variant (burp.Zf24's STORED; Zhp's template: the
        // value "submitted to the URL ... is copied into a JavaScript string
        // literal" of a later response): submit a distinct stored token with
        // the request first; a sink hit holding it was embedded by the app,
        // not read from this navigation's URL. Each URL gets its own token
        // (the probe cache is keyed by URL), so a stored hit is attributed to
        // THIS page's submission.
        //
        // Side effect, inherent to stored-variant detection: this GET with
        // the stored payload reaches every scanned HTML page in the audited
        // request's session, and an application may persist the value (logs,
        // search history, comments). The token is a random inert string and
        // the check runs only as part of the active scan.
        // Stored DOM variants are off unless the scan configuration turns
        // them on (`stored_dom`, roadmap review R-7): submitting payloads in
        // the audited session can change server-side state. Off, the token
        // is empty and no request is sent.
        let stored_on = crate::scan_config::run_config(&cx.shared).lock().stored_dom;
        let tok_st = if stored_on {
            format!("wp{}", rnd_letters(10))
        } else {
            String::new()
        };
        let submit = if stored_on {
            let sep0 = if path.contains('?') { "&" } else { "?" };
            authed_get(cx, &format!("{path}{sep0}__proto__[{tok_st}]={tok_st}"))
        } else {
            Vec::new()
        };
        // The stored submission goes with the first load only.
        let load = |kept: &[usize], first: bool| {
            let nav_url = with_query_suffix(&url, &suffix, kept);
            let sep = if nav_url.contains('?') { "&" } else { "?" };
            crate::crawl::dom_analysis_probe(
                &cx.shared,
                &format!("{nav_url}{sep}{}", pollution_payload(&tok_s)),
                &canary,
                &cx.req,
                &cx.host,
                cx.port,
                cx.entry.https,
                &tok_st,
                || {
                    if !first {
                        return Ok(());
                    }
                    crate::tasks::wait_while_paused(&cx.shared);
                    if cx.stopped() {
                        return Err("scan stopped before stored submission".into());
                    }
                    // Only called with a non-empty token (stored_dom on).
                    let response = cx.send(&submit);
                    if response
                        .as_ref()
                        .is_some_and(|r| dom_submission_acknowledged(r))
                    {
                        Ok(())
                    } else {
                        Err(
                            "stored submission outcome unknown; not retried; DOM operation stopped"
                                .into(),
                        )
                    }
                },
            )
        };
        // The hash routes the crawl saw on this page. With some to open, one
        // browser stays for all of this page's loads.
        let here = crate::crawled_pages::row_address(cx.entry.https, &cx.host, cx.port, path);
        let seen = crate::crawled_pages::at(&cx.shared, "GET", &here);
        let routes = hash_routes(seen.iter().map(|page| page.url.clone()));
        let _browser = (!routes.is_empty())
            .then(|| crate::crawl::dom_browser_hold(&cx.shared, &cx.host))
            .flatten();
        let mut probe = load(&[], true);
        // Pages share a browser: one that ended took this page along, for
        // whatever reason. The page gets one more load.
        let lost = match &probe {
            Ok(first) => first.browser_lost,
            Err(why) => why.browser_ended(),
        };
        if lost
            && !cx.stopped()
            && let Ok(mut again) = load(&[], false)
        {
            if let Ok(first) = &mut probe {
                again.hits.append(&mut first.hits);
            }
            probe = Ok(again);
        }
        if let Err(e) = &probe {
            cx.shared
                .scan
                .record_dom(webprobe_scan_state::scan_run::DomScanRecord {
                    url: url.chars().take(500).collect(),
                    complete: false,
                    cancelled: cx.stopped(),
                    proven_hits: Vec::new(),
                    diagnostic: e.to_string().chars().take(500).collect(),
                });
            // A crashed/timed-out probe is not a clean bill of health: say so
            // in the scan log (the cached empty hit set only avoids
            // re-probing this URL for every family check in this run).
            cx.shared
                .log(&format!("DOM analysis probe failed for {url}: {e}"));
        }
        let Ok(mut probe) = probe else {
            return Default::default();
        };
        let mut responses: Vec<Vec<u8>> = probe.document_response.take().into_iter().collect();
        // A changed value may have cost the page itself: at most one more
        // load, with the values the page depends on left as they were.
        let kept = if cx.stopped() {
            Vec::new()
        } else {
            values_to_keep(cx, path, &suffix, responses.first().map(Vec::as_slice))
        };
        if !kept.is_empty() {
            let refused = responses.is_empty();
            match load(&kept, false) {
                Ok(second) => {
                    probe.hits.extend(second.hits);
                    responses.extend(second.document_response);
                    probe.rendered_text = match (probe.rendered_text, second.rendered_text) {
                        (Some(a), Some(b)) => Some(format!("{a}\n{b}")),
                        (a, b) => a.or(b),
                    };
                    // Without a response, the first load's trouble was the
                    // changed value's, and this load took its place.
                    let first_done = probe.complete || refused;
                    if refused || !second.complete {
                        probe.diagnostic = second.diagnostic;
                    }
                    probe.complete = second.complete && first_done;
                    probe.cancelled = second.cancelled;
                }
                Err(e) => {
                    probe.complete = false;
                    probe.diagnostic = format!("second load: {e}");
                    cx.shared
                        .log(&format!("DOM analysis second load failed for {url}: {e}"));
                }
            }
        }
        probe.hits.retain(|h| named_value_evidence(h, &tok_s));
        // A single-page application keeps its route in the fragment, which
        // the loads above replaced. Each route is opened with the fragment
        // token in its values.
        let route_suffix = util::encode_url_param(&value_mark(&tok_h));
        let sep = if url.contains('?') { "&" } else { "?" };
        for route in routes {
            if cx.stopped() {
                probe.complete = false;
                probe.cancelled = true;
                break;
            }
            let route = marked_route(&route, &route_suffix);
            let nav = format!("{url}{sep}{}#{route}", pollution_payload(&tok_s));
            let loaded = crate::crawl::dom_analysis_probe(
                &cx.shared,
                &nav,
                &pollution_payload(&tok_h),
                &cx.req,
                &cx.host,
                cx.port,
                cx.entry.https,
                "",
                || Ok(()),
            );
            match loaded {
                Ok(mut loaded) => {
                    loaded.hits.retain(|h| named_value_evidence(h, &tok_h));
                    probe.hits.append(&mut loaded.hits);
                    if !loaded.complete {
                        probe.complete = false;
                        probe.cancelled |= loaded.cancelled;
                        probe.diagnostic = loaded.diagnostic;
                    }
                }
                Err(e) => {
                    probe.complete = false;
                    probe.diagnostic = format!("hash route load: {e}");
                    cx.shared
                        .log(&format!("DOM analysis of {url}#{route} failed: {e}"));
                }
            }
        }
        // Only the exact navigation response fulfilled to Chromium is evidence.
        // Script-text co-occurrence is not a proven string-literal data flow.
        cx.shared
            .scan
            .record_dom(webprobe_scan_state::scan_run::DomScanRecord {
                url: url.chars().take(500).collect(),
                complete: probe.complete,
                cancelled: probe.cancelled,
                proven_hits: probe.hits.clone(),
                diagnostic: probe.diagnostic.clone(),
            });
        // A named value the server echoed there says nothing about a hit
        // that holds only the appended payload, so the two are told apart.
        let in_script_text = |response: &[u8], token: &str| {
            crate::scan::g11_contexts(response, token)
                .iter()
                .any(|c| matches!(c, crate::scan::G11Context::JsText))
        };
        let named = named_value_token(&tok_s);
        let reflected = if responses.iter().any(|r| {
            let rest = String::from_utf8_lossy(r).replace(&named, "");
            in_script_text(rest.as_bytes(), &tok_s)
        }) {
            Some(tok_s.clone())
        } else {
            responses
                .iter()
                .any(|r| in_script_text(r, &named))
                .then_some(named)
        };
        let hits: Vec<_> = probe
            .hits
            .into_iter()
            .filter(|h| crate::crawl::same_origin(&h.page_url, &origin))
            .collect();
        webprobe_support::dedup::DomProbeOutcome {
            also_served: also_served(&hits, &responses, &tok_s),
            hits,
            reflected,
            stored: tok_st,
            complete: probe.complete,
            cancelled: probe.cancelled,
            diagnostic: probe.diagnostic,
            template: template.map(|(fragment, query, _)| {
                let response = String::from_utf8_lossy(&responses.concat()).into_owned();
                webprobe_support::dedup::TemplateProbe {
                    served: [&fragment.0, &fragment.1, &query.0, &query.1]
                        .iter()
                        .any(|m| response.contains(m.as_str())),
                    angular_scope: response.contains("ng-app"),
                    fragment,
                    query,
                }
            }),
            rendered_text: probe.rendered_text,
        }
    })
    .clone()
}

/// One DOM family check: the sinks of one burp.Zcwh family, the issues it
/// reports (base DOM-based plus burp.Zf24's REFLECTED and STORED variants,
/// attributed per hit) and the check metadata. The dynamic hits come from
/// the shared probe cache.
macro_rules! dom_family_check {
    ($name:ident, $id:literal, $issue:literal, $reflected_issue:literal, $stored_issue:literal, $severity:literal, $confidence:literal, $family:literal, $sinks:expr, $doc:literal) => {
        #[doc = $doc]
        pub struct $name;

        impl RequestCheck for $name {
            fn id(&self) -> &'static str {
                $id
            }
            fn issue(&self) -> &'static str {
                $issue
            }
            fn scope(&self) -> Scope {
                Scope::Request
            }
            fn group(&self) -> Option<&'static str> {
                Some(BURP_GROUP)
            }
            fn consumes_cached_dom_after_stop(&self) -> bool { true }
            fn run(&self, cx: &ScanCtx) {
                if !cx.runs(self.issue()) {
                    return;
                }
                let webprobe_support::dedup::DomProbeOutcome {
                    hits,
                    reflected: reflected_token,
                    also_served,
                    stored: stored_token,
                    complete,
                    diagnostic,
                    ..
                } = dom_analysis_hits(cx);
                let mut seen: std::collections::HashSet<(&str, &str, &str, &str)> = std::collections::HashSet::new();
                for hit in hits.iter().filter(|h| $sinks.contains(&h.sink.as_str())) {
                    // burp.Zf24.Zw: a hit holding the stored token was
                    // embedded by the application from an earlier request
                    // (the stored variant); otherwise a hit whose sink
                    // value carries the query token the server echoed
                    // into this response's script text makes the
                    // reflected variant (per hit, not per page).
                    let (issue, detail) = if !stored_token.is_empty() && hit.sink_value.contains(&stored_token) {
                        (
                            $stored_issue,
                            format!(
                                "The application may be vulnerable to stored {}. A probe token submitted in an earlier request was later observed at <b>{}</b>. This suggests persistence but does not establish the storage mechanism or a JavaScript string-literal origin.<br><br>The stored value <b>{}</b> reached the sink as <b>{}</b>.",
                                $family,
                                util::html_encode(&hit.sink),
                                util::html_encode(&hit.source_value),
                                util::html_encode(&hit.sink_value)
                            ),
                        )
                    } else if reflected_token.as_deref().is_some_and(|qt| hit.sink_value.contains(qt)) {
                        (
                            $reflected_issue,
                            format!(
                                "The application may be vulnerable to reflected {}. The query probe token appeared in script text of the navigation response fulfilled to the browser and was also observed at <b>{}</b>. These observations do not prove that the sink value came from that script text or from a JavaScript string literal.<br><br>The source value <b>{}</b> reached the sink as <b>{}</b>.",
                                $family,
                                util::html_encode(&hit.sink),
                                util::html_encode(&hit.source_value),
                                util::html_encode(&hit.sink_value)
                            ),
                        )
                    } else {
                        let (provenance_note, set_by) = source_words(&hit.source);
                        let served_note = if also_served.contains(&hit.sink_value) {
                            "<br><br>The server's response also contains the value, so the script may have read it from the page and not from the URL."
                        } else {
                            ""
                        };
                        (
                            $issue,
                            format!(
                                "The application may be vulnerable to {}. Data is read from <b>{}</b>{set_by} and passed to <b>{}</b>.<br><br>The source value <b>{}</b> reached the sink as <b>{}</b>.{served_note}",
                                $family,
                                util::html_encode(provenance_note),
                                util::html_encode(&hit.sink),
                                util::html_encode(&hit.source_value),
                                util::html_encode(&hit.sink_value)
                            ),
                        )
                    };
                    if !seen.insert((hit.sink.as_str(), issue, hit.source.as_str(), route_of(&hit.page_url))) { continue; }
                    let detail=if complete { detail } else { format!("{}<br><br>DOM operation incomplete: {}. This finding retains independently observed evidence only.",detail,util::html_encode(&diagnostic)) };
                    let mut i = mk($severity, issue, &cx.entry, detail);
                    // burp.Zwf8's confidence mapping is established for a
                    // location.hash source only: a base-variant hit with
                    // hash-only provenance keeps the family confidence;
                    // everything else (search, mixed or unknown
                    // provenance, the reflected and stored variants) is
                    // reported conservatively as Tentative.
                    // burp.Zwf8.Zd: a jQuery-dependent result (flag 4) is
                    // always Tentative.
                    i.confidence = if issue == $issue
                        && hit.source == "location.hash"
                        && !hit.sink.starts_with("jQuery.")
                    {
                        $confidence.into()
                    } else {
                        "Tentative".into()
                    };
                    cx.report(vec![i]);
                }
            }
        }
    };
}

/// Client-side template injection through the URL fragment (WebProbe
/// extra check). Burp's own check (burp.Zrmh, [`super::ClientTemplateInjection`])
/// needs the server to echo input inside an AngularJS `ng-app` element, so
/// it cannot see a page that copies `location.hash` into a template the
/// browser then compiles. This check adds no navigation: the shared DOM
/// probe's fragment carries `{{A*B}}` when extra checks are on, and a page
/// whose rendered text shows the product, while the navigation response
/// does not, evaluated the expression client-side.
pub struct DomTemplateInjection;

/// One template marker, `{{A*B}}X{{!wp}}Y` with random operands and tokens,
/// with what an engine renders of it: (product, joined tokens).
fn template_marker() -> (String, (String, String)) {
    use rand::Rng;
    let mut g = rand::thread_rng();
    let (a, b): (u64, u64) = (g.gen_range(1103..9973), g.gen_range(1103..9973));
    let (x, y) = (
        format!("wp{}", rnd_letters(6)),
        format!("wp{}", rnd_letters(6)),
    );
    (
        format!("{{{{{a}*{b}}}}}{x}{{{{!wp}}}}{y}"),
        ((a * b).to_string(), format!("{x}{y}")),
    )
}

/// How a finding names the source of a hit, and who else can set it when it
/// is no part of the page's own URL.
fn source_words(source: &str) -> (&'static str, &'static str) {
    match source {
        "location.hash" => ("location.hash", ""),
        "location.search" => ("location.search", ""),
        "location.hash+location.search" => ("location.hash and location.search", ""),
        "window.name" => (
            "window.name",
            ", which another site sets when it opens this page in a window or a frame,",
        ),
        "document.referrer" => (
            "document.referrer",
            ", which holds the address of the page with the link to this one,",
        ),
        _ => ("the URL (query or fragment; part not attributable)", ""),
    }
}

#[test]
fn a_source_outside_the_url_is_not_called_the_url() {
    for source in ["window.name", "document.referrer"] {
        let (name, set_by) = source_words(source);
        assert_eq!(name, source);
        assert!(!set_by.is_empty(), "{source}");
    }
    assert_eq!(source_words("location.search"), ("location.search", ""));
    assert!(source_words("unknown").0.starts_with("the URL"));
}

/// The token as every existing query value carries it: `tok_s` and one more
/// character, so it still attributes to the query and is not mistaken for
/// the appended payload's.
fn named_value_token(tok_s: &str) -> String {
    format!("{tok_s}0")
}

/// What is appended to each query value. `<1` starts no tag, so it changes
/// nothing where it lands, but an encoder does not leave it as it is.
fn value_mark(tok_s: &str) -> String {
    format!("{}<1", named_value_token(tok_s))
}

/// The sink values of the hits whose query token is in a response as well.
/// The appended payload and the value of a named parameter are told apart.
fn also_served(hits: &[crate::crawl::DomHit], responses: &[Vec<u8>], tok_s: &str) -> Vec<String> {
    let named = named_value_token(tok_s);
    let tokens = |text: &str| {
        (
            text.contains(&named),
            text.replace(&named, "").contains(tok_s),
        )
    };
    let served: Vec<_> = responses
        .iter()
        .map(|r| tokens(&String::from_utf8_lossy(r)))
        .collect();
    hits.iter()
        .filter(|h| h.source.contains("location.search"))
        .map(|h| &h.sink_value)
        .filter(|value| {
            let holds = tokens(value);
            served.iter().any(|s| holds.0 && s.0 || holds.1 && s.1)
        })
        .cloned()
        .collect()
}

/// Whether a hit is evidence for its sink's family. The appended payload
/// holds nothing an encoder would change, so any hit with it counts, as
/// before. A value read from one named parameter says more:
/// * at a sink that parses HTML, the mark's `<` must have arrived as `<`
///   (`jQuery()` parses only a string that starts with one);
/// * at a sink that takes a URL, the value must not sit only in the query
///   or the fragment, where it cannot choose the destination.
fn named_value_evidence(hit: &crate::crawl::DomHit, tok_s: &str) -> bool {
    let (sink, value) = (hit.sink.as_str(), hit.sink_value.as_str());
    let named = named_value_token(tok_s);
    if !matches!(hit.source.as_str(), "location.search" | "location.hash")
        || !value.contains(&named)
        || value.replace(&named, "").contains(tok_s)
    {
        return true;
    }
    if DOM_XSS_SINKS.contains(&sink) {
        return value.contains(&format!("{named}<"))
            && (sink != "jQuery.init" || value.trim_start().starts_with('<'));
    }
    let takes_url = DOM_OPEN_REDIRECTION_SINKS.contains(&sink)
        || DOM_LINK_MANIPULATION_SINKS.contains(&sink)
        || DOM_WEBSOCKET_POISONING_SINKS.contains(&sink)
        || matches!(
            sink,
            "xhr.open.url"
                | "history.pushState"
                | "history.replaceState"
                | "element.setAttribute.action"
                | "element.setAttribute.src"
                | "element.setAttribute.data"
                | "element.setAttribute.formaction"
        );
    !takes_url
        || value
            .split(['?', '#'])
            .next()
            .is_some_and(|start| start.contains(&named))
}

/// Hash routes opened for one page.
const MAX_HASH_ROUTES: usize = 16;

/// The names tried on a hash route the crawl saw with no query.
const ROUTE_NAMES: [&str; 4] = ["q", "query", "search", "id"];

/// The hash routes (`#/…`, `#!…`) among `urls`, without the `#`: one for each
/// route and set of parameter names.
fn hash_routes(urls: impl Iterator<Item = String>) -> Vec<String> {
    let mut shapes = std::collections::BTreeSet::new();
    urls.filter_map(|url| {
        let (_, route) = url.split_once('#')?;
        route.starts_with(['/', '!']).then(|| route.to_string())
    })
    .filter(|route| {
        let (path, query) = route.split_once('?').unwrap_or((route, ""));
        let mut names: Vec<&str> = query
            .split('&')
            .map(|pair| pair.split_once('=').map_or(pair, |(name, _)| name))
            .collect();
        names.sort_unstable();
        shapes.insert((path.to_string(), names.join("&")))
    })
    .take(MAX_HASH_ROUTES)
    .collect()
}

/// The hash route a page was on, without its parameters; empty for none. Two
/// routes that reach one sink are two findings.
fn route_of(url: &str) -> &str {
    let route = url.split_once('#').map_or("", |(_, route)| route);
    if !route.starts_with(['/', '!']) {
        return "";
    }
    route.split('?').next().unwrap_or(route)
}

/// `route` with `suffix` at the end of each of its values, or under
/// [`ROUTE_NAMES`] when it has none.
fn marked_route(route: &str, suffix: &str) -> String {
    match route.split_once('?') {
        Some((_, query)) if !query.is_empty() => with_query_suffix(route, suffix, &[]),
        _ => {
            let path = route.split('?').next().unwrap_or(route);
            let values: Vec<_> = ROUTE_NAMES
                .iter()
                .map(|n| format!("{n}={suffix}"))
                .collect();
            format!("{path}?{}", values.join("&"))
        }
    }
}

#[test]
fn hash_routes_are_taken_once_each_and_marked() {
    let seen = [
        "http://h/#/search?q=a",
        "http://h/#/search?q=b",
        "http://h/#/about",
        "http://h/#top",
        "http://h/",
        "http://h/#!/item?b=1&a=",
    ];
    assert_eq!(
        hash_routes(seen.iter().map(|u| u.to_string())),
        ["/search?q=a", "/about", "!/item?b=1&a="]
    );
    assert_eq!(route_of("http://h/?a=1#/search?q=x"), "/search");
    assert_eq!(route_of("http://h/#__proto__[x]=x"), "");
    assert_eq!(marked_route("/search?q=a", "M"), "/search?q=aM");
    assert_eq!(marked_route("!/item?b=1&a=", "M"), "!/item?b=1M&a=M");
    assert_eq!(
        marked_route("/about", "M"),
        "/about?q=M&query=M&search=M&id=M"
    );
}

/// Query values tried one at a time after a page refused them all changed.
const MAX_VALUES_TRIED: usize = 8;

/// The query values (by position) a second load leaves unchanged; empty
/// when one load was enough. `response` is the page's answer with every
/// value changed.
/// * It has another status than the baseline (an id that must exist, a
///   filter in front): each value is changed alone in a plain request, and
///   those that still change the status are kept.
/// * A script of the page holds a value as a string literal: what it does
///   may hang on that value (`if (mode === 'view')`).
fn values_to_keep(cx: &ScanCtx, path: &str, suffix: &str, response: Option<&[u8]>) -> Vec<usize> {
    let Some((_, query)) = path.split_once('?') else {
        return Vec::new();
    };
    let pairs: Vec<&str> = query.split('&').collect();
    let expected = status_body(&cx.baseline.raw).0;
    if response.is_some_and(|r| status_body(r).0 == expected) {
        let scripts = webprobe_js_static::js_static::script_units(&cx.baseline.raw);
        return (0..pairs.len())
            .filter(|&i| {
                let value = util::url_decode(pairs[i].split_once('=').map_or("", |(_, v)| v));
                !value.is_empty()
                    && ['"', '\'', '`'].iter().any(|q| {
                        let literal = format!("{q}{value}{q}");
                        scripts.iter().any(|unit| unit.text.contains(&literal))
                    })
            })
            .collect();
    }
    let all: Vec<usize> = (0..pairs.len()).collect();
    if all.len() == 1 {
        return all;
    }
    let kept: Vec<usize> = all
        .iter()
        .copied()
        .filter(|&i| {
            if i >= MAX_VALUES_TRIED || cx.stopped() {
                return true;
            }
            let others: Vec<usize> = all.iter().copied().filter(|&o| o != i).collect();
            let changed = with_query_suffix(path, suffix, &others);
            cx.send(&authed_get(cx, &changed))
                .is_none_or(|r| status_body(&r).0 != expected)
        })
        .collect();
    // Each is fine alone and not together: the page as it was.
    if kept.is_empty() { all } else { kept }
}

/// `url` with `suffix` (already encoded) appended to each query value but
/// those at the positions in `kept`.
fn with_query_suffix(url: &str, suffix: &str, kept: &[usize]) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let pairs: Vec<String> = query
        .split('&')
        .enumerate()
        .map(|(i, pair)| {
            if pair.is_empty() || kept.contains(&i) {
                pair.to_string()
            } else if pair.contains('=') {
                format!("{pair}{suffix}")
            } else {
                format!("{pair}={suffix}")
            }
        })
        .collect();
    format!("{base}?{}", pairs.join("&"))
}

/// What the rendered text showed of the template marker.
#[derive(Debug, PartialEq, Eq)]
pub enum TemplateEvidence {
    /// The product of `{{A*B}}`: an expression engine evaluated it.
    Product(String),
    /// The tokens around `{{!wp}}` side by side: an engine dropped the
    /// template comment (logic-less engines such as Mustache).
    CommentDropped(String),
}

/// The finding for one probe outcome, with the URL part that carried it
/// ("location.hash" or "the query string"): the product, or the joined
/// comment tokens, in the rendered text and absent from what the server
/// sent. A query marker in a page with an AngularJS `ng-app` scope is left
/// to Burp's own check, which covers input the server echoes there.
pub fn dom_template_hit(
    outcome: &webprobe_support::dedup::DomProbeOutcome,
) -> Option<(TemplateEvidence, &'static str)> {
    let text = outcome.rendered_text.as_deref()?;
    let probe = outcome.template.as_ref()?;
    if probe.served {
        return None;
    }
    let mut sources = vec![("location.hash", &probe.fragment)];
    if !probe.angular_scope {
        sources.push(("the query string", &probe.query));
    }
    for (source, (product, _)) in &sources {
        if text.contains(product.as_str()) {
            return Some((TemplateEvidence::Product(product.clone()), source));
        }
    }
    for (source, (_, joined)) in &sources {
        if text.contains(joined.as_str()) {
            return Some((TemplateEvidence::CommentDropped(joined.clone()), source));
        }
    }
    None
}

impl RequestCheck for DomTemplateInjection {
    fn id(&self) -> &'static str {
        "active.dom-template-injection"
    }
    fn issue(&self) -> &'static str {
        "Client-side template injection"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn consumes_cached_dom_after_stop(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx) {
        if !crate::scan_config::run_extra_checks(&cx.shared)
            || !crate::scan_config::run_config(&cx.shared)
                .lock()
                .check_enabled(self.id())
            || !cx.runs(self.issue())
        {
            return;
        }
        let outcome = dom_analysis_hits(cx);
        let Some((evidence, source)) = dom_template_hit(&outcome) else {
            return;
        };
        let (shown, confidence) = match &evidence {
            TemplateEvidence::Product(p) => (
                format!(
                    "the product <b>{}</b> of the expression",
                    util::html_encode(p)
                ),
                "Firm",
            ),
            TemplateEvidence::CommentDropped(j) => (
                format!(
                    "<b>{}</b>, the two tokens around the template comment side by side, so the comment was removed",
                    util::html_encode(j)
                ),
                "Tentative",
            ),
        };
        let mut i = mk(
            "high",
            "Client-side template injection",
            &cx.entry,
            format!(
                "The page evaluated template syntax supplied in its URL. The browser navigation carried the marker <b>{{{{A*B}}}}X{{{{!wp}}}}Y</b> (random operands and tokens) in the fragment and appended to each query value. After the page ran its scripts, its rendered text showed {shown}. The server's response to that navigation does not contain it, so a client-side template engine processed the input from <b>{source}</b>."
            ),
        );
        i.confidence = confidence.into();
        cx.report(vec![i]);
    }
}

dom_family_check!(
    DomXss,
    "active.dom-xss",
    "Cross-site scripting (DOM-based)",
    "Cross-site scripting (reflected DOM-based)",
    "Cross-site scripting (stored DOM-based)",
    "high",
    "Firm",
    "DOM-based cross-site scripting",
    DOM_XSS_SINKS,
    "Cross-site scripting (DOM-based), KB 00200310, High: the HTML-writing sinks of burp.Zcwh's XSS family (first slice: document.write/writeln, inner/outerHTML, insertAdjacentHTML; jQuery groups not yet). Confidence Firm (burp.Zwf8.Zd: no Tentative rule covers a location.hash source)."
);
dom_family_check!(
    DomJsInjection,
    "active.dom-javascript-injection",
    "JavaScript injection (DOM-based)",
    "JavaScript injection (reflected DOM-based)",
    "JavaScript injection (stored DOM-based)",
    "high",
    "Firm",
    "DOM-based JavaScript injection",
    DOM_JS_INJECTION_SINKS,
    "JavaScript injection (DOM-based), KB 00200320, High: the JavaScript-execution sinks of burp.Zcwh's family (eval, Function, setTimeout/setInterval string handlers; execScript and javascript: URLs are not wrappable, not established here). Confidence Firm (burp.Zwf8.Zd)."
);
dom_family_check!(
    DomOpenRedirection,
    "active.dom-open-redirection",
    "Open redirection (DOM-based)",
    "Open redirection (reflected DOM-based)",
    "Open redirection (stored DOM-based)",
    "low",
    "Tentative",
    "DOM-based open redirection",
    DOM_OPEN_REDIRECTION_SINKS,
    "Open redirection (DOM-based), KB 00500110, Low: window.open (wrapped) and location (the Location members href, assign and replace are LegacyUnforgeable in Chromium, so the Navigation API's navigate event records a script-started push/replace navigation to a controllable URL and cancels it). Confidence Tentative (burp.Zwf8.Zd: every open-redirection variant is Tentative)."
);
dom_family_check!(
    DomDataManipulation,
    "active.dom-data-manipulation",
    "DOM data manipulation (DOM-based)",
    "DOM data manipulation (reflected DOM-based)",
    "DOM data manipulation (stored DOM-based)",
    "info",
    "Firm",
    "DOM-based data manipulation",
    DOM_DATA_MANIPULATION_SINKS,
    "DOM data manipulation (DOM-based), KB 00501200, Information: the UI/logic property sinks of burp.Zcwh's data-manipulation family (input.value, document.title, window.name, history pushState/replaceState, script.text, anchor.target, setAttribute action/src/data/formaction). script.textContent/innerText are recorded as script.text; text written into any other element is display only and not a sink (BurpSy /dm/safe/domdata). Confidence Firm (burp.Zwf8.Zd)."
);
dom_family_check!(
    DomLinkManipulation,
    "active.dom-link-manipulation",
    "Link manipulation (DOM-based)",
    "Link manipulation (reflected DOM-based)",
    "Link manipulation (stored DOM-based)",
    "low",
    "Firm",
    "DOM-based link manipulation",
    DOM_LINK_MANIPULATION_SINKS,
    "Link manipulation (DOM-based), KB 00501000, Low: the navigation-target property sinks of burp.Zcwh's link family (form.action, anchor.href, button/input.formaction, setAttribute href; jQuery prop/attr variants not yet). Confidence Firm (burp.Zwf8.Zd)."
);
dom_family_check!(
    DomWebSocketPoisoning,
    "active.dom-websocket-poisoning",
    "WebSocket URL poisoning (DOM-based)",
    "WebSocket URL poisoning (reflected DOM-based)",
    "WebSocket URL poisoning (stored DOM-based)",
    "high",
    "Firm",
    "DOM-based WebSocket URL poisoning",
    DOM_WEBSOCKET_POISONING_SINKS,
    "WebSocket URL poisoning (DOM-based), KB 00200340, High: the WebSocket constructor (burp.Zcwh's websocket sink). Confidence Firm (burp.Zwf8.Zd)."
);
dom_family_check!(
    DomDos,
    "active.dom-dos",
    "Denial of service (DOM-based)",
    "Denial of service (reflected DOM-based)",
    "Denial of service (stored DOM-based)",
    "info",
    "Firm",
    "DOM-based denial of service",
    DOM_DOS_SINKS,
    "Denial of service (DOM-based), KB 00500d00, Information: the RegExp constructor (burp.Zcwh's literal dynamic mapping for the family). Confidence Firm (burp.Zwf8.Zd)."
);
dom_family_check!(
    DomAjaxHeader,
    "active.dom-ajax-header-manipulation",
    "Ajax request header manipulation (DOM-based)",
    "Ajax request header manipulation (reflected DOM-based)",
    "Ajax request header manipulation (stored DOM-based)",
    "low",
    "Firm",
    "DOM-based Ajax request header manipulation",
    DOM_AJAX_HEADER_SINKS,
    "Ajax request header manipulation (DOM-based), KB 00500c00, Low: XMLHttpRequest.setRequestHeader name and value. Confidence Firm (burp.Zwf8.Zd's Tentative rule covers a document.cookie source, not location.hash)."
);
dom_family_check!(
    DomStorageManipulation,
    "active.dom-storage-manipulation",
    "HTML5 storage manipulation (DOM-based)",
    "HTML5 storage manipulation (reflected DOM-based)",
    "HTML5 storage manipulation (stored DOM-based)",
    "info",
    "Firm",
    "DOM-based HTML5 storage manipulation",
    DOM_STORAGE_MANIPULATION_SINKS,
    "HTML5 storage manipulation (DOM-based), KB 00500f00, Information: the localStorage/sessionStorage setItem name and value sinks of burp.Zcwh's storage family. Confidence Firm (burp.Zwf8.Zd)."
);
dom_family_check!(
    DomJsonInjection,
    "active.dom-json-injection",
    "Client-side JSON injection (DOM-based)",
    "Client-side JSON injection (reflected DOM-based)",
    "Client-side JSON injection (stored DOM-based)",
    "low",
    "Firm",
    "DOM-based client-side JSON injection",
    DOM_JSON_INJECTION_SINKS,
    "Client-side JSON injection (DOM-based), KB 00200370, Low: JSON.parse and jQuery.parseJSON, burp.Zcwh's client-side JSON injection sinks. Confidence Firm for hash-only non-jQuery sinks (burp.Zwf8.Zd); jQuery.parseJSON is always Tentative (flag 4)."
);
dom_family_check!(
    DomLocalFilePath,
    "active.dom-local-file-path",
    "Local file path manipulation (DOM-based)",
    "Local file path manipulation (reflected DOM-based)",
    "Local file path manipulation (stored DOM-based)",
    "high",
    "Firm",
    "DOM-based local file path manipulation",
    DOM_LOCAL_FILE_PATH_SINKS,
    "Local file path manipulation (DOM-based), KB 00200350, High: the path or name argument of FileSystemDirectoryEntry.getFile / getDirectory (burp.Zeys's root.getFile and root.getDirectory) and of FileSystemDirectoryHandle.getFileHandle / getDirectoryHandle. Burp reports this type from static analysis only; WebProbe observes the call at run time. The FileReader.read* sinks take a file object, not a path, and are not covered."
);
dom_family_check!(
    DomXpathInjection,
    "active.dom-xpath-injection",
    "Client-side XPath injection (DOM-based)",
    "Client-side XPath injection (reflected DOM-based)",
    "Client-side XPath injection (stored DOM-based)",
    "low",
    "Firm",
    "DOM-based client-side XPath injection",
    DOM_XPATH_INJECTION_SINKS,
    "Client-side XPath injection (DOM-based), KB 00200360, Low: document.evaluate and jQuery.parseXML, burp.Zcwh's XPath family. Confidence Firm for hash-only document.evaluate (burp.Zwf8.Zd); jQuery.parseXML is always Tentative (flag 4)."
);
dom_family_check!(
    DomDocumentDomain,
    "active.dom-document-domain",
    "Document domain manipulation (DOM-based)",
    "Document domain manipulation (reflected DOM-based)",
    "Document domain manipulation (stored DOM-based)",
    "medium",
    "Firm",
    "DOM-based document domain manipulation",
    DOM_DOCUMENT_DOMAIN_SINKS,
    "Document domain manipulation (DOM-based), KB 00501100, Medium: the document.domain setter (configurable in Chromium, wrapped). Confidence Firm (burp.Zwf8.Zd)."
);

dom_family_check!(
    DomCookieManipulation,
    "active.dom-cookie-manipulation",
    "Cookie manipulation (DOM-based)",
    "Cookie manipulation (reflected DOM-based)",
    "Cookie manipulation (stored DOM-based)",
    "low",
    "Firm",
    "DOM-based cookie manipulation",
    DOM_COOKIE_MANIPULATION_SINKS,
    "Cookie manipulation (DOM-based), KB 00500b00, Low: the document.cookie setter (burp.Zcwh's cookie family). Confidence Firm (burp.Zwf8.Zd)."
);

dom_family_check!(
    DomWebMessage,
    "active.dom-web-message-manipulation",
    "HTML5 web message manipulation (DOM-based)",
    "HTML5 web message manipulation (reflected DOM-based)",
    "HTML5 web message manipulation (stored DOM-based)",
    "info",
    "Firm",
    "DOM-based HTML5 web message manipulation",
    DOM_WEB_MESSAGE_SINKS,
    "HTML5 web message manipulation (DOM-based), KB 00500e00, Information: controllable data sent as a web message to another document (window.postMessage; no literal Zcwh sink mapping - the family is established by the KB resource). Confidence Firm (burp.Zwf8.Zd)."
);

/// Sink-set drift, both directions (burp.Zcwh's family tables drive the
/// reports): drift between the JS wrappers and the Rust checks would
/// silently drop or orphan hits.
#[test]
fn dom_sink_sets_match_the_instrumentation() {
    let families: &[&[&str]] = &[
        DOM_XSS_SINKS,
        DOM_JS_INJECTION_SINKS,
        DOM_OPEN_REDIRECTION_SINKS,
        DOM_DATA_MANIPULATION_SINKS,
        DOM_LINK_MANIPULATION_SINKS,
        DOM_WEBSOCKET_POISONING_SINKS,
        DOM_DOS_SINKS,
        DOM_AJAX_HEADER_SINKS,
        DOM_STORAGE_MANIPULATION_SINKS,
        DOM_JSON_INJECTION_SINKS,
        DOM_LOCAL_FILE_PATH_SINKS,
        DOM_XPATH_INJECTION_SINKS,
        DOM_DOCUMENT_DOMAIN_SINKS,
        DOM_COOKIE_MANIPULATION_SINKS,
        DOM_WEB_MESSAGE_SINKS,
        DOM_PROTOTYPE_POLLUTION_SINKS,
    ];
    let mut rust: Vec<&str> = families.iter().flat_map(|f| f.iter().copied()).collect();
    rust.sort_unstable();
    rust.dedup();
    let js = crate::crawl::DOM_INSTRUMENT_JS;
    let mut js_sinks: Vec<&str> = Vec::new();
    let mut rest = js;
    while let Some(i) = rest.find("record(\"") {
        let after = &rest[i + 8..];
        let end = after.find('"').expect("record literal");
        js_sinks.push(&after[..end]);
        rest = &after[end..];
    }
    // wrapSetter takes the sink name as its third argument.
    let mut rest = js;
    while let Some(i) = rest.find("wrapSetter(") {
        let after = &rest[i + 11..];
        let end = after.find(')').expect("wrapSetter call");
        if let Some(q) = after[..end].rfind('"') {
            let before = &after[..q];
            let start = before.rfind('"').expect("wrapSetter sink literal");
            js_sinks.push(&before[start + 1..]);
        }
        rest = &after[end..];
    }
    js_sinks.sort_unstable();
    js_sinks.dedup();
    // Three wrapper groups build sink names at runtime
    // (element.setAttribute.<name>, history.<method>, jQuery.<method>):
    // the extraction sees only the literal prefix.
    let (mut js_dyn, mut js_lit): (Vec<&str>, Vec<&str>) =
        js_sinks.into_iter().partition(|s| s.ends_with('.'));
    js_dyn.sort_unstable();
    js_dyn.dedup();
    assert_eq!(
        js_dyn,
        ["element.setAttribute.", "history.", "jQuery."],
        "dynamic sink-name prefixes"
    );
    js_lit.sort_unstable();
    js_lit.dedup();
    // Literal record calls that share a dynamic prefix (the jQuery block
    // wraps a few methods explicitly) are covered by the prefix wrapper.
    js_lit.retain(|s| !js_dyn.iter().any(|p| s.starts_with(p)));
    let mut expected: Vec<&str> = rust
        .iter()
        .copied()
        .filter(|s| !js_dyn.iter().any(|p| s.starts_with(p)))
        .collect();
    expected.extend(["storage.setItem.name", "storage.setItem.value"]);
    expected.sort_unstable();
    assert_eq!(js_lit, expected, "instrumentation vs family sink drift");
}

/// Every declared family sink is actually wrapped somewhere in the
/// instrumentation source (the literal-name convention above).
#[test]
fn dom_family_sinks_are_wrapped() {
    let dynamic = ["element.setAttribute.", "history.", "jQuery."];
    for (family, sinks) in [
        ("xss", DOM_XSS_SINKS),
        ("js-injection", DOM_JS_INJECTION_SINKS),
        ("open-redirection", DOM_OPEN_REDIRECTION_SINKS),
        ("data-manipulation", DOM_DATA_MANIPULATION_SINKS),
        ("link-manipulation", DOM_LINK_MANIPULATION_SINKS),
        ("websocket-poisoning", DOM_WEBSOCKET_POISONING_SINKS),
        ("dos", DOM_DOS_SINKS),
        ("ajax-header", DOM_AJAX_HEADER_SINKS),
        ("storage", DOM_STORAGE_MANIPULATION_SINKS),
        ("json", DOM_JSON_INJECTION_SINKS),
        ("local-file-path", DOM_LOCAL_FILE_PATH_SINKS),
        ("xpath", DOM_XPATH_INJECTION_SINKS),
        ("document-domain", DOM_DOCUMENT_DOMAIN_SINKS),
        ("cookie", DOM_COOKIE_MANIPULATION_SINKS),
        ("web-message", DOM_WEB_MESSAGE_SINKS),
        ("prototype-pollution", DOM_PROTOTYPE_POLLUTION_SINKS),
    ] {
        for sink in sinks {
            // Dynamic-name sinks are pinned by the prefix assertion in
            // dom_sink_sets_match_the_instrumentation plus the live labs.
            if dynamic.iter().any(|p| sink.starts_with(p)) {
                continue;
            }
            let js = crate::crawl::DOM_INSTRUMENT_JS;
            assert!(
                js.contains(&format!("record(\"{sink}\"")) || js.contains(&format!("\"{sink}\")")),
                "{family} sink {sink} not wrapped"
            );
        }
    }
}

/// Token drift: the instrumentation keeps both token placeholders and
/// the provenance labels the Rust side reasons about, and
/// dom_instrument_js substitutes them distinctly.
#[test]
fn dom_probe_tokens_are_distinct_and_substituted() {
    let js = crate::crawl::DOM_INSTRUMENT_JS;
    for needle in [
        "%CANARY%",
        "%CANARY2%",
        "location.hash",
        "location.search",
        "location.hash+location.search",
        "unknown",
    ] {
        assert!(js.contains(needle), "instrumentation lost {needle}");
    }
    let out = crate::crawl::dom_instrument_js(
        "http://h/p?__proto__[wpSs]=wpSs",
        "__proto__[wpHh]=wpHh",
        "",
    );
    assert!(!out.contains("%CANARY%") && !out.contains("%CANARY2%"));
    assert!(out.contains("wpSs") && out.contains("wpHh"));
    // A probe URL without a query payload falls back to one token, which
    // the instrumentation reads as unattributable provenance.
    let legacy = crate::crawl::dom_instrument_js("http://h/p", "wpT0k", "");
    assert!(
        legacy.contains("var QTOKEN = \"wpT0k\";") && legacy.contains("var CANARY = \"wpT0k\";")
    );
}

#[test]
fn dom_cancelled_dispatch_preserves_cross_family_cached_findings_without_egress() {
    crate::test_checks();
    use std::sync::atomic::Ordering;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = crate::net::Shared::new();
    let raw = format!("GET /cached HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let baseline =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>void 0</script>".to_vec();
    let cx = ScanCtx {
        silent: Default::default(),
        shared: shared.clone(),
        entry: HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/cached".into(),
            ..Default::default()
        },
        req: raw.clone(),
        parts: util::parse_http(raw.as_bytes()),
        host: "127.0.0.1".into(),
        port,
        host_hdr: format!("127.0.0.1:{port}"),
        settings: Settings {
            speed: ScanSpeed::from_u8(0),
            accuracy: webprobe_variations::Accuracy::from_u8(0),
        },
        host_scope: crate::host_probe_state::experimental_scope(&shared),
        baseline: std::sync::Arc::new(Baseline {
            resp: Some(baseline.clone()),
            raw: baseline,
            body: "<script>void 0</script>".into(),
            elapsed_ms: 0,
        }),
        oob: vec![],
        smtp: vec![],
        item: 0,
        stored_report: false,
        http2_enabled: true,
        collect_gen: 0,
        point: String::new(),
    };
    let url = format!("http://127.0.0.1:{port}/cached");
    let hits = ["document.write", "document.cookie"]
        .into_iter()
        .map(|sink| crate::crawl::DomHit {
            source: "location.hash".into(),
            sink: sink.into(),
            source_value: "proven".into(),
            sink_value: "proven".into(),
            page_url: url.clone(),
        })
        .collect::<Vec<_>>();
    // Deterministic production merge sequence: confirmed snapshot, a shorter
    // successful snapshot, then an empty successful evaluation, then stop.
    let mut retained = Vec::new();
    let origin = crate::crawl::origin_of(&url).unwrap();
    crate::crawl::dom_merge_confirmed_hits(
        &mut retained,
        hits.clone(),
        &origin,
        "proven",
        "query",
        "stored",
    );
    crate::crawl::dom_merge_confirmed_hits(
        &mut retained,
        [hits[0].clone()],
        &origin,
        "proven",
        "query",
        "stored",
    );
    crate::crawl::dom_merge_confirmed_hits(
        &mut retained,
        Vec::new(),
        &origin,
        "proven",
        "query",
        "stored",
    );
    assert_eq!(retained.len(), 2);
    let outcome = webprobe_support::dedup::DomProbeOutcome {
        hits: retained,
        reflected: None,
        stored: "stored".into(),
        complete: false,
        cancelled: true,
        diagnostic: "cancelled after confirmed snapshot".into(),
        ..Default::default()
    };
    let cell = std::sync::OnceLock::new();
    cell.set(outcome).unwrap();
    cx.state()
        .dom_hits
        .lock()
        .insert(url.clone(), std::sync::Arc::new(cell));
    shared
        .scan
        .record_dom(webprobe_scan_state::scan_run::DomScanRecord {
            url,
            complete: false,
            cancelled: true,
            proven_hits: hits,
            diagnostic: "cancelled".into(),
        });
    let mut config = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !["active.dom-xss", "active.dom-cookie-manipulation"].contains(&id) {
            config.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = config;
    shared.scan.run().stop.store(true, Ordering::SeqCst);
    run_request_checks(&cx);
    let issues = shared.issues.lock();
    for name in [
        "Cross-site scripting (DOM-based)",
        "Cookie manipulation (DOM-based)",
    ] {
        assert!(
            issues
                .iter()
                .any(|i| i.name == name && i.detail.contains("incomplete")),
            "missing {name}"
        );
    }
    assert_eq!(shared.scan.dom_outcomes.lock()[0].proven_hits.len(), 2);
    assert!(
        listener.accept().is_err(),
        "cache-only dispatch must not send"
    );
    cx.state().dom_hits.lock().clear();
    assert!(dom_analysis_hits(&cx).hits.is_empty());
    assert!(
        cx.state().dom_hits.lock().is_empty(),
        "stopped cache miss must not initialize a cell"
    );
    assert!(listener.accept().is_err());
}

#[test]
fn dom_cancelled_dispatch_preserves_pollution_and_other_families_without_egress() {
    crate::test_checks();
    use std::sync::atomic::Ordering;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = crate::net::Shared::new();
    let raw = format!("GET /cached HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let baseline =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>void 0</script>".to_vec();
    let cx = ScanCtx {
        silent: Default::default(),
        shared: shared.clone(),
        entry: HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/cached".into(),
            ..Default::default()
        },
        req: raw.clone(),
        parts: util::parse_http(raw.as_bytes()),
        host: "127.0.0.1".into(),
        port,
        host_hdr: format!("127.0.0.1:{port}"),
        settings: Settings {
            speed: ScanSpeed::from_u8(0),
            accuracy: webprobe_variations::Accuracy::from_u8(0),
        },
        host_scope: crate::host_probe_state::experimental_scope(&shared),
        baseline: std::sync::Arc::new(Baseline {
            resp: Some(baseline.clone()),
            raw: baseline,
            body: "<script>void 0</script>".into(),
            elapsed_ms: 0,
        }),
        oob: vec![],
        smtp: vec![],
        item: 0,
        stored_report: false,
        http2_enabled: true,
        collect_gen: 0,
        point: String::new(),
    };
    let url = format!("http://127.0.0.1:{port}/cached");
    let hits = ["document.write", "document.cookie", "Object.prototype"]
        .into_iter()
        .map(|sink| crate::crawl::DomHit {
            source: "location.hash".into(),
            sink: sink.into(),
            source_value: "proven".into(),
            sink_value: "proven".into(),
            page_url: url.clone(),
        })
        .collect::<Vec<_>>();
    let outcome = webprobe_support::dedup::DomProbeOutcome {
        hits: hits.clone(),
        reflected: None,
        stored: "stored".into(),
        complete: false,
        cancelled: true,
        diagnostic: "cancelled after confirmed snapshot".into(),
        ..Default::default()
    };
    let cell = std::sync::OnceLock::new();
    cell.set(outcome).unwrap();
    cx.state()
        .dom_hits
        .lock()
        .insert(url.clone(), std::sync::Arc::new(cell));
    shared
        .scan
        .record_dom(webprobe_scan_state::scan_run::DomScanRecord {
            url,
            complete: false,
            cancelled: true,
            proven_hits: hits,
            diagnostic: "cancelled".into(),
        });
    let mut config = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if ![
            "active.dom-xss",
            "active.dom-cookie-manipulation",
            "active.dom-prototype-pollution",
        ]
        .contains(&id)
        {
            config.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = config;
    shared.scan.run().stop.store(true, Ordering::SeqCst);
    run_request_checks(&cx);
    let issues = shared.issues.lock();
    for name in [
        "Cross-site scripting (DOM-based)",
        "Cookie manipulation (DOM-based)",
        "Client-side prototype pollution",
    ] {
        assert!(
            issues
                .iter()
                .any(|i| i.name == name && i.detail.contains("incomplete")),
            "missing {name}"
        );
    }
    assert_eq!(shared.scan.dom_outcomes.lock()[0].proven_hits.len(), 3);
    assert!(
        listener.accept().is_err(),
        "cache-only dispatch must not send"
    );
    cx.state().dom_hits.lock().clear();
    assert!(dom_analysis_hits(&cx).hits.is_empty());
    assert!(
        cx.state().dom_hits.lock().is_empty(),
        "stopped cache miss must not initialize a cell"
    );
    assert!(listener.accept().is_err());
}

/// The extra pollution spellings keep the bracket token first, so the
/// query token the instrumentation attributes by is still the probe's.
#[test]
fn pollution_payload_keeps_the_attribution_token_first() {
    let p = pollution_payload("wpSs");
    assert!(p.starts_with("__proto__[wpSs]=wpSs&"));
    assert!(p.contains("constructor[prototype][wpSs]=wpSs") && p.ends_with("__proto__.wpSs=wpSs"));
    let out = crate::crawl::dom_instrument_js(
        &format!("http://h/p?q=1&{p}"),
        &pollution_payload("wpHh"),
        "",
    );
    assert!(out.contains(r#"var QTOKEN = "wpSs";"#), "query token");
}

#[test]
fn a_template_marker_shown_but_not_served_is_client_side_evaluation() {
    let outcome =
        |text: &str, served: bool, angular_scope: bool| webprobe_support::dedup::DomProbeOutcome {
            rendered_text: Some(text.to_string()),
            template: Some(webprobe_support::dedup::TemplateProbe {
                fragment: ("3383301".into(), "wpaaaaaawpbbbbbb".into()),
                query: ("2061612".into(), "wpccccccwpdddddd".into()),
                served,
                angular_scope,
            }),
            ..Default::default()
        };
    let product = |p: &str| TemplateEvidence::Product(p.into());
    let dropped = |j: &str| TemplateEvidence::CommentDropped(j.into());
    // An expression engine rendered the fragment's product: Firm evidence.
    assert_eq!(
        dom_template_hit(&outcome("hi 3383301 wpaaaaaatruewpbbbbbb", false, false)),
        Some((product("3383301"), "location.hash"))
    );
    // A logic-less engine dropped the comment of the query's marker.
    assert_eq!(
        dom_template_hit(&outcome("Hello guestwpccccccwpdddddd", false, false)),
        Some((dropped("wpccccccwpdddddd"), "the query string"))
    );
    // In an ng-app page the query's marker is Burp's check's case; the
    // fragment's still counts.
    assert_eq!(dom_template_hit(&outcome("2061612", false, true)), None);
    assert_eq!(
        dom_template_hit(&outcome("3383301", false, true)),
        Some((product("3383301"), "location.hash"))
    );
    // The marker left as text, or braces stripped one by one: nothing.
    assert_eq!(
        dom_template_hit(&outcome(
            "{{1851*1827}}wpaaaaaa{{!wp}}wpbbbbbb",
            false,
            false
        )),
        None
    );
    assert_eq!(
        dom_template_hit(&outcome("1851*1827wpaaaaaa!wpwpbbbbbb", false, false)),
        None
    );
    // The server sent it already: proves nothing about the browser.
    assert_eq!(dom_template_hit(&outcome("3383301", true, false)), None);
    // Extra checks off: no markers.
    assert_eq!(
        dom_template_hit(&webprobe_support::dedup::DomProbeOutcome {
            rendered_text: Some("3383301".into()),
            ..Default::default()
        }),
        None
    );
}

#[test]
fn a_value_the_server_returns_too_is_noted() {
    let hit = |source: &str, value: &str| crate::crawl::DomHit {
        source: source.into(),
        sink: "element.innerHTML".into(),
        source_value: value.into(),
        sink_value: value.into(),
        page_url: "http://h/p".into(),
    };
    let named = value_mark("wpSs");
    let hits = [
        hit("location.search", &named),
        hit("location.search", "__proto__[wpSs]=wpSs"),
        hit("location.hash", "wpHh"),
    ];
    let page = |body: &str| vec![format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes()];
    // A heading with the named value says nothing about the payload.
    let heading = page(&format!("<h1>{}</h1>", util::html_encode(&named)));
    assert_eq!(also_served(&hits, &heading, "wpSs"), [named]);
    let link = page("<a href='?__proto__[wpSs]=wpSs'>");
    assert_eq!(also_served(&hits, &link, "wpSs"), ["__proto__[wpSs]=wpSs"]);
    assert!(also_served(&hits, &page("<h1>Search</h1>"), "wpSs").is_empty());
}

#[test]
fn the_template_marker_is_appended_to_each_query_value() {
    assert_eq!(
        with_query_suffix("http://h/p?q=guest&x&=&b=1", "%7B%7B", &[]),
        "http://h/p?q=guest%7B%7B&x=%7B%7B&=%7B%7B&b=1%7B%7B"
    );
    assert_eq!(with_query_suffix("http://h/p", "%7B", &[]), "http://h/p");
    assert_eq!(
        with_query_suffix("http://h/p?id=5&q=a", "%7B", &[0]),
        "http://h/p?id=5&q=a%7B"
    );
}

/// What a value read from one named parameter must look like at a sink to
/// be evidence, against the same value encoded on the way.
#[test]
fn a_named_value_counts_only_where_it_arrived_unencoded() {
    let evidence = |sink: &str, value: &str| {
        named_value_evidence(
            &crate::crawl::DomHit {
                source: "location.search".into(),
                sink: sink.into(),
                source_value: String::new(),
                sink_value: value.into(),
                page_url: String::new(),
            },
            "wpabc",
        )
    };
    assert_eq!(value_mark("wpabc"), "wpabc0<1");
    // HTML: as it is, against the usual encoders and a stripped `<`.
    assert!(evidence("element.innerHTML", "<b>hellowpabc0<1</b>"));
    for encoded in [
        "hellowpabc0&lt;1",
        "hellowpabc0%3C1",
        "hellowpabc0\\u003c1",
        "hellowpabc01",
    ] {
        assert!(!evidence("element.innerHTML", encoded), "{encoded}");
        assert!(!evidence("document.write", encoded), "{encoded}");
        // The appended payload has nothing to encode: a hit with it counts
        // as it always did, next to a named value or alone.
        let whole = format!("?q={encoded}&__proto__[wpabc]=wpabc");
        assert!(evidence("element.innerHTML", &whole), "{whole}");
    }
    assert!(evidence("element.innerHTML", "wpabc"));
    // jQuery() reads a string that does not start with markup as a selector.
    assert!(!evidence("jQuery.init", "#tab-hellowpabc0<1"));
    assert!(evidence("jQuery.init", " <p>hellowpabc0<1</p>"));
    assert!(evidence("jQuery.html", "hellowpabc0<1"));
    // A URL: the destination, not an argument of it.
    for sink in ["location", "anchor.href", "xhr.open.url", "window.open"] {
        assert!(evidence(sink, "http://h/homewpabc0%3C1?x=1"), "{sink}");
        assert!(!evidence(sink, "/find?q=hellowpabc0%3C1"), "{sink}");
        assert!(!evidence(sink, "/find#hellowpabc0<1"), "{sink}");
    }
    // Other sinks, and other sources, are not judged here.
    assert!(evidence("eval", "f('hellowpabc0%3C1')"));
}

/// The query token is read from the payload, not from a bracket in the
/// page's own query.
#[test]
fn a_bracketed_parameter_name_is_not_the_query_token() {
    let out = crate::crawl::dom_instrument_js(
        &format!("http://h/p?f[x]=1&{}", pollution_payload("wpSs")),
        &pollution_payload("wpHh"),
        "",
    );
    assert!(out.contains(r#"var QTOKEN = "wpSs";"#), "query token");
}
