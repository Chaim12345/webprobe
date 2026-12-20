//! Stored DOM-based issues where the value never shows in an HTTP page:
//! a page that fetches stored values from a data endpoint and hands them to
//! a sink (`innerHTML`, `eval`, `document.cookie`, ...). The per-item DOM
//! probe only recognises its own stored token, submitted to the same URL,
//! so a value stored by one request and rendered by another page was never
//! seen.
//!
//! Run once a batch's items are audited and the stored tokens are back in
//! place (after the stored stage), and only with "stored DOM-based
//! variants" on: each GET page of the batch is loaded once more in the
//! instrumented browser, watching for any stored-input token at a sink. A
//! token found names the request and insertion point that stored it, and
//! the sink names the family; the family's "(stored DOM-based)" issue is
//! reported on that request and point.

use super::*;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Script pages loaded in the browser at most per batch.
const MAX_PAGES: usize = 60;

/// Plain requests at most per batch to find out whether a page without an
/// audited response runs scripts.
const MAX_PLAIN_REQUESTS: usize = 400;

/// Each DOM family's sinks, its stored issue and severity.
pub const STORED_DOM_FAMILIES: &[(&[&str], &str, &str)] = &[
    (
        DOM_XSS_SINKS,
        "Cross-site scripting (stored DOM-based)",
        "high",
    ),
    (
        DOM_JS_INJECTION_SINKS,
        "JavaScript injection (stored DOM-based)",
        "high",
    ),
    (
        DOM_OPEN_REDIRECTION_SINKS,
        "Open redirection (stored DOM-based)",
        "low",
    ),
    (
        DOM_DATA_MANIPULATION_SINKS,
        "DOM data manipulation (stored DOM-based)",
        "info",
    ),
    (
        DOM_LINK_MANIPULATION_SINKS,
        "Link manipulation (stored DOM-based)",
        "low",
    ),
    (
        DOM_WEBSOCKET_POISONING_SINKS,
        "WebSocket URL poisoning (stored DOM-based)",
        "high",
    ),
    (
        DOM_DOS_SINKS,
        "Denial of service (stored DOM-based)",
        "info",
    ),
    (
        DOM_AJAX_HEADER_SINKS,
        "Ajax request header manipulation (stored DOM-based)",
        "low",
    ),
    (
        DOM_STORAGE_MANIPULATION_SINKS,
        "HTML5 storage manipulation (stored DOM-based)",
        "info",
    ),
    (
        DOM_JSON_INJECTION_SINKS,
        "Client-side JSON injection (stored DOM-based)",
        "low",
    ),
    (
        DOM_LOCAL_FILE_PATH_SINKS,
        "Local file path manipulation (stored DOM-based)",
        "high",
    ),
    (
        DOM_XPATH_INJECTION_SINKS,
        "Client-side XPath injection (stored DOM-based)",
        "low",
    ),
    (
        DOM_DOCUMENT_DOMAIN_SINKS,
        "Document domain manipulation (stored DOM-based)",
        "medium",
    ),
    (
        DOM_COOKIE_MANIPULATION_SINKS,
        "Cookie manipulation (stored DOM-based)",
        "low",
    ),
    (
        DOM_WEB_MESSAGE_SINKS,
        "HTML5 web message manipulation (stored DOM-based)",
        "info",
    ),
];

/// The stored issue and severity of the first family `sink` belongs to.
pub fn stored_dom_family(sink: &str) -> Option<(&'static str, &'static str)> {
    stored_dom_families(sink).next()
}

/// The stored issue and severity of every family `sink` belongs to (an
/// XHR URL is both an Ajax request and a DOM data manipulation sink).
pub fn stored_dom_families(sink: &str) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
    STORED_DOM_FAMILIES
        .iter()
        .filter(move |(sinks, _, _)| sinks.contains(&sink))
        .map(|(_, issue, sev)| (*issue, *sev))
}

fn is_get(item: &webprobe_stored::stored::Item) -> bool {
    let m = item.req.split_whitespace().next().unwrap_or("");
    m.eq_ignore_ascii_case("GET")
}

/// The stage: see the module documentation.
pub fn run_dom_stored_stage(shared: &Arc<Shared>, collect_gen: u64) {
    let on = crate::scan_config::run_config(shared).lock().stored_dom;
    let run = shared.scan.run();
    if !on || !run.stored.has_tokens() || webprobe_support::paths::chromium().is_err() {
        return;
    }
    let stopped = || shared.scan.run().stop.load(Ordering::SeqCst);
    // The stored stage's own probes (stored input transformation, the
    // sweeps) run after it put the tokens back, and a short history (the
    // last 20 values, a single slot) loses them again. Each token's request
    // is sent once more, the same bytes as before, so the pages render the
    // tokens when the browser loads them.
    let mut storing: Vec<(String, u16, String)> = Vec::new();
    for (item, request) in run.stored.injections() {
        if stopped() {
            return;
        }
        if let Some(item) = run.stored.item(item) {
            let _ = send_one(shared, item.https, &item.host, item.port, &request);
            bump_progress(shared);
            storing.push((item.host.clone(), item.port, item_path(&item)));
        }
    }
    // Every injected point counts as storing in a full scan, so nearness
    // to them sorts nothing. The pairs the stored stage confirmed (a token
    // that came back on another page) name the parts of the site that
    // persist values: rank by those where there are any.
    let confirmed: Vec<(String, u16, String)> = run
        .stored
        .pairs()
        .into_iter()
        .filter(|pair| !pair.influence)
        .flat_map(|pair| [pair.item, pair.retrieval])
        .map(|item| (item.host.clone(), item.port, item_path(&item)))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if !confirmed.is_empty() {
        storing = confirmed;
    }
    // Only pages that run scripts can hand a value to a sink. The audited
    // response picks them out where the item has one; otherwise one plain
    // request does, before any browser starts. The browser cap applies to
    // script pages only: in a large batch the first pages are rarely the
    // ones that render stored values.
    let mut seen_urls = HashSet::new();
    let mut plain_requests = 0usize;
    let mut loads_data: HashSet<String> = HashSet::new();
    let mut pages: Vec<webprobe_stored::stored::Item> = run
        .stored
        .items()
        .into_iter()
        .filter(is_get)
        .filter(|page| seen_urls.insert(page.url()))
        .filter(|page| {
            if stopped() {
                return false;
            }
            let mut keep = |resp: &[u8]| {
                if fetches_data(resp) {
                    loads_data.insert(page.url());
                }
                runs_scripts(resp)
            };
            if let Some(resp) = page.entry.resp_raw.as_ref().filter(|r| !r.is_empty()) {
                return keep(resp);
            }
            if plain_requests >= MAX_PLAIN_REQUESTS {
                return false;
            }
            plain_requests += 1;
            let resp = send_one(
                shared,
                page.https,
                &page.host,
                page.port,
                page.req.as_bytes(),
            );
            bump_progress(shared);
            resp.is_some_and(|r| keep(&r))
        })
        .collect();
    // The cap keeps the pages nearest a storing request: a value stored
    // through `/sdm/comment` usually renders under `/sdm/`, not on the
    // first script page of an unrelated part of the site. The sort is
    // stable, so equally near pages keep their order.
    //
    // A stored value reaches a DOM sink through the markup (which the
    // stored stage already reads) or through data the page's scripts fetch
    // after it loads, so pages that fetch data go first.
    pages.sort_by_key(|page| {
        std::cmp::Reverse((loads_data.contains(&page.url()), nearness(page, &storing)))
    });
    pages.truncate(MAX_PAGES);
    // The audit's DOM analysis may have spent the run's browser budget;
    // these pages are bounded by MAX_PAGES and get their own allowance.
    shared.scan_dedup().dom_budget.allow_more(pages.len());
    shared.event(
        webprobe_support::diagnostics::Level::Info,
        "scan.stored_dom.started",
        "Scanner: stored DOM stage",
        &[
            webprobe_support::diagnostics::Field::Count("get_pages", seen_urls.len() as u64),
            webprobe_support::diagnostics::Field::Count("script_pages", pages.len() as u64),
        ],
    );
    let reported: webprobe_support::sync::Mutex<HashSet<(String, String, String)>> =
        Default::default();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers = PARALLEL_PROBES.min(pages.len());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(page) = pages.get(i) else { break };
                    if stopped() {
                        break;
                    }
                    let issues = probe_page(shared, page, &reported);
                    if !issues.is_empty() {
                        report(shared, collect_gen, issues);
                    }
                }
            });
        }
    });
}

/// A response whose scripts fetch data once the page has loaded: `fetch`,
/// `XMLHttpRequest`, jQuery's Ajax helpers, axios, a WebSocket or an
/// EventSource.
fn fetches_data(resp: &[u8]) -> bool {
    let p = util::parse_http(resp);
    let body = &resp[p.head_len.min(resp.len())..];
    [
        &b"fetch("[..],
        b"XMLHttpRequest",
        b"$.get",
        b"$.ajax",
        b"$.post",
        b"$.getJSON",
        b"axios",
        b"new WebSocket",
        b"new EventSource",
    ]
    .iter()
    .any(|needle| util::find_sub(body, needle).is_some())
}

/// An item's path without its query string.
fn item_path(item: &webprobe_stored::stored::Item) -> String {
    let path = util::parse_http(item.req.as_bytes()).path;
    path.split(['?', '#']).next().unwrap_or("").to_string()
}

/// How near a page is to the requests that stored tokens: the most leading
/// path segments it shares with one of them on the same host and port, plus
/// one for being on that host and port at all. Zero for other hosts.
fn nearness(page: &webprobe_stored::stored::Item, storing: &[(String, u16, String)]) -> usize {
    let path = item_path(page);
    storing
        .iter()
        .filter(|(h, p, _)| h.eq_ignore_ascii_case(&page.host) && *p == page.port)
        .map(|(_, _, s)| shared_segments(&path, s) + 1)
        .max()
        .unwrap_or(0)
}

/// Leading path segments two paths share (`/a/b/c` and `/a/b/d`: 2).
fn shared_segments(a: &str, b: &str) -> usize {
    a.split('/')
        .filter(|s| !s.is_empty())
        .zip(b.split('/').filter(|s| !s.is_empty()))
        .take_while(|(x, y)| x == y)
        .count()
}

/// Browsers run at once by the stage.
const PARALLEL_PROBES: usize = 4;

/// An HTML response with a script element.
fn runs_scripts(resp: &[u8]) -> bool {
    let p = util::parse_http(resp);
    let html = util::get_header(&p.headers, "content-type")
        .is_none_or(|ct| ct.to_ascii_lowercase().contains("html"));
    html && util::find_sub(&resp[p.head_len.min(resp.len())..], b"<script").is_some()
}

/// Load one page in the instrumented browser; the stored issues its sinks
/// show (once per issue, storing request and point).
fn probe_page(
    shared: &Arc<Shared>,
    page: &webprobe_stored::stored::Item,
    reported: &webprobe_support::sync::Mutex<HashSet<(String, String, String)>>,
) -> Vec<ScanIssue> {
    let run = shared.scan.run();
    let url = page.url();
    let canary = format!("__proto__[wp{0}]=wp{0}", rnd_letters(10));
    let probe = crate::crawl::dom_analysis_probe(
        shared,
        &url,
        &canary,
        &page.req,
        &page.host,
        page.port,
        page.https,
        webprobe_stored::stored::TOKEN_PREFIX,
        || Ok(()),
    );
    bump_progress(shared);
    let probe = match probe {
        Ok(probe) => probe,
        Err(e) => {
            tracing::warn!(
                target: "webprobe",
                event_code = "scan.stored_dom.page_failed",
                url = %url,
                error = %e.to_string().chars().take(300).collect::<String>(),
                "Scanner: stored DOM stage could not load a page"
            );
            return Vec::new();
        }
    };
    let origin = crate::crawl::origin_of(&url).unwrap_or_default();
    tracing::info!(
        target: "webprobe",
        event_code = "scan.stored_dom.page",
        url = %url,
        sink_hits = probe.hits.len(),
        stored_hits = probe.hits.iter().filter(|h| h.source == "stored").count(),
        "Scanner: stored DOM stage page"
    );
    let mut issues = Vec::new();
    for hit in probe
        .hits
        .iter()
        .filter(|h| h.source == "stored" && crate::crawl::same_origin(&h.page_url, &origin))
    {
        for (issue, sev) in stored_dom_families(&hit.sink) {
            for token in webprobe_stored::stored::find_tokens(hit.sink_value.as_bytes()) {
                let Some(stored) = run.stored.point_of(&token) else {
                    continue;
                };
                let key = (
                    issue.to_string(),
                    stored.item.url(),
                    stored.point.name.clone(),
                );
                if !reported.lock().insert(key) {
                    continue;
                }
                let detail = format!(
                    "The value <b>{}</b>, submitted in the {} of an earlier request, was later passed to <b>{}</b> by the page <b>{}</b>, which loads it without the value ever appearing in that page's HTML. The sink received <b>{}</b>.",
                    util::html_encode(&token),
                    stored.point.describe_short(false),
                    util::html_encode(&hit.sink),
                    util::html_encode(&url),
                    util::html_encode(&hit.sink_value)
                );
                let mut evidence = Vec::new();
                if !stored.injection.0.is_empty() {
                    evidence.push(ScanEvidence::new(
                        &stored.injection.0,
                        stored.injection.1.as_deref(),
                    ));
                }
                evidence.push(ScanEvidence::new(
                    page.req.as_bytes(),
                    probe.document_response.as_deref(),
                ));
                issues.push(
                    mk_point(
                        issue,
                        sev,
                        "Tentative",
                        &stored.item.entry,
                        &stored.point,
                        detail,
                    )
                    .with_evidence(evidence),
                );
            }
        }
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_family_sink_maps_to_its_stored_issues() {
        assert_eq!(
            stored_dom_family("element.innerHTML"),
            Some(("Cross-site scripting (stored DOM-based)", "high"))
        );
        assert_eq!(
            stored_dom_family("document.cookie").map(|f| f.0),
            Some("Cookie manipulation (stored DOM-based)")
        );
        assert_eq!(stored_dom_family("no.such.sink"), None);
        let mut sinks = HashSet::new();
        for (family, issue, _) in STORED_DOM_FAMILIES {
            assert!(issue.ends_with("(stored DOM-based)"));
            for s in *family {
                // The XHR URL is deliberately both an Ajax request and a
                // DOM data manipulation sink.
                assert!(
                    sinks.insert(*s) || *s == "xhr.open.url",
                    "{s} is in two families"
                );
            }
        }
        assert_eq!(
            stored_dom_families("xhr.open.url")
                .map(|f| f.0)
                .collect::<Vec<_>>(),
            [
                "DOM data manipulation (stored DOM-based)",
                "Ajax request header manipulation (stored DOM-based)"
            ]
        );
    }

    #[test]
    fn pages_nearest_a_storing_request_sort_first() {
        let page = |host: &str, port: u16, path: &str| webprobe_stored::stored::Item {
            entry: Default::default(),
            req: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            host: host.into(),
            port,
            https: false,
        };
        let storing = vec![("lab".to_string(), 3130, "/sdm/comment".to_string())];
        let mut pages = [
            page("lab", 3130, "/other/page"),
            page("elsewhere", 3130, "/sdm/view"),
            page("lab", 3131, "/sdm/view"),
            page("lab", 3130, "/sdm/view?id=1"),
            page("lab", 3130, "/sdm/comment"),
        ];
        pages.sort_by_key(|p| std::cmp::Reverse(nearness(p, &storing)));
        let order: Vec<String> = pages
            .iter()
            .map(|p| format!("{}:{}{}", p.host, p.port, item_path(p)))
            .collect();
        assert_eq!(
            order,
            [
                "lab:3130/sdm/comment",
                "lab:3130/sdm/view",
                "lab:3130/other/page",
                "elsewhere:3130/sdm/view",
                "lab:3131/sdm/view",
            ]
        );
        assert_eq!(shared_segments("/a/b/c", "/a/b/d"), 2);
        assert_eq!(shared_segments("/", "/a"), 0);
    }

    #[test]
    fn pages_that_fetch_data_are_recognised() {
        let page = |body: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}").into_bytes()
        };
        assert!(fetches_data(&page(
            "<script>fetch(\"/sdm/xss/data\")</script>"
        )));
        assert!(fetches_data(&page(
            "<script>var x = new XMLHttpRequest();</script>"
        )));
        assert!(!fetches_data(&page(
            "<script>document.body.innerHTML = window.name;</script>"
        )));
        // A header naming fetch is not the page's script.
        assert!(!fetches_data(
            b"HTTP/1.1 200 OK\r\nX-Note: fetch(\r\n\r\n<p>hi</p>"
        ));
    }
}
