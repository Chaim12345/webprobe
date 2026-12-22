//! S-04: static analysis findings as scanner issues, and the passive
//! checks that raise them (one per DOM issue family).
//!
//! The analysis runs once per response; the fifteen checks share the
//! result. They are switched on together by the scan setting "Use static
//! JavaScript analysis" (`ScanConfig::static_js`), which is off unless the
//! user turns it on, as Burp's `use_static_analysis` is.
//!
//! Severity and confidence follow Burp's rules for DOM issues (research
//! §1.5, R-13-dom-analysis §4): the family's values, Tentative for every
//! open redirection, for a jQuery `$()` sink and for an Ajax header set
//! from a cookie; local file path manipulation from a cookie is one step
//! lower.

use super::taint::{Finding, findings_from_literal_until, findings_until};
use super::{Deadline, Program, Unit, script_units, script_units_parsed};
use std::time::Duration;
use webprobe_support::issues::issue_type_id;

/// One DOM issue family's check: what the scanner registers.
#[derive(Clone, Copy, Debug)]
pub struct CheckDef {
    pub id: &'static str,
    pub name: &'static str,
    pub sev: &'static str,
    pub confidence: &'static str,
}

/// One finding, ready to be filed against the response it came from. This
/// module does not know the scanner's types: the caller adds the host,
/// path and evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticIssue {
    /// Index into [`CHECKS`].
    pub family: usize,
    pub name: String,
    pub sev: &'static str,
    pub confidence: &'static str,
    pub detail: String,
    /// Keeps issues of different source and sink pairs apart.
    pub ident: String,
}

/// The checks' ids start with this; the setting gates them as one.
pub const ID_PREFIX: &str = "passive.static-js.";

/// Scripts larger than this in total are not analysed.
const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

macro_rules! families {
    ($(($slug:literal, $name:literal, $sev:literal, $conf:literal, $phrase:literal)),* $(,)?) => {
        /// One check per DOM issue family, in Burp's family order.
        pub const CHECKS: &[CheckDef] = &[
            $(CheckDef {
                id: concat!("passive.static-js.", $slug),
                name: $name,
                sev: $sev,
                confidence: $conf,
            }),*
        ];
        /// What the issue detail calls each family.
        const PHRASES: &[&str] = &[$($phrase),*];
    };
}

families![
    (
        "xss",
        "Cross-site scripting (DOM-based)",
        "high",
        "Firm",
        "DOM-based cross-site scripting"
    ),
    (
        "javascript-injection",
        "JavaScript injection (DOM-based)",
        "high",
        "Firm",
        "DOM-based JavaScript injection"
    ),
    (
        "local-file-path",
        "Local file path manipulation (DOM-based)",
        "high",
        "Firm",
        "DOM-based local file path manipulation"
    ),
    (
        "websocket-url",
        "WebSocket URL poisoning (DOM-based)",
        "high",
        "Firm",
        "DOM-based WebSocket URL poisoning"
    ),
    (
        "xpath-injection",
        "Client-side XPath injection (DOM-based)",
        "low",
        "Firm",
        "DOM-based client-side XPath injection"
    ),
    (
        "json-injection",
        "Client-side JSON injection (DOM-based)",
        "low",
        "Firm",
        "DOM-based client-side JSON injection"
    ),
    (
        "open-redirection",
        "Open redirection (DOM-based)",
        "low",
        "Tentative",
        "DOM-based open redirection"
    ),
    (
        "cookie-manipulation",
        "Cookie manipulation (DOM-based)",
        "low",
        "Firm",
        "DOM-based cookie manipulation"
    ),
    (
        "ajax-header",
        "Ajax request header manipulation (DOM-based)",
        "low",
        "Firm",
        "DOM-based Ajax request header manipulation"
    ),
    (
        "denial-of-service",
        "Denial of service (DOM-based)",
        "info",
        "Firm",
        "DOM-based denial of service"
    ),
    (
        "web-message",
        "HTML5 web message manipulation (DOM-based)",
        "info",
        "Firm",
        "DOM-based HTML5 web message manipulation"
    ),
    (
        "storage",
        "HTML5 storage manipulation (DOM-based)",
        "info",
        "Firm",
        "DOM-based HTML5 storage manipulation"
    ),
    (
        "link-manipulation",
        "Link manipulation (DOM-based)",
        "low",
        "Firm",
        "DOM-based link manipulation"
    ),
    (
        "document-domain",
        "Document domain manipulation (DOM-based)",
        "medium",
        "Firm",
        "DOM-based document domain manipulation"
    ),
    (
        "data-manipulation",
        "DOM data manipulation (DOM-based)",
        "info",
        "Firm",
        "DOM-based data manipulation"
    ),
];

/// The index in [`CHECKS`] of the family a sink's base issue type names.
fn family_of(issue_type: u32) -> Option<usize> {
    CHECKS
        .iter()
        .position(|c| issue_type_id(c.name) == u64::from(issue_type))
}

fn lower(sev: &str) -> &'static str {
    match sev {
        "high" => "medium",
        "medium" => "low",
        _ => "info",
    }
}

fn snippet(code: &str, (start, end): (usize, usize)) -> String {
    const MAX: usize = 200;
    let text = code.get(start..end).unwrap_or_default();
    let mut cut = text.len().min(MAX);
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = webprobe_support::util::html_encode(&text[..cut]);
    if cut < text.len() {
        out.push_str("...");
    }
    out
}

/// Which variant of a family an analysis reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    /// From a built-in source of the page (`location.hash`, ...).
    Dom,
    /// From a value the scanner submitted that came back in the page.
    Reflected,
    /// From a value the scanner submitted earlier, in another request.
    Stored,
}

/// The issue name of a family's stored variant.
pub fn stored_name(dom_name: &str) -> String {
    dom_name.replace("(DOM-based)", "(stored DOM-based)")
}

/// The issue name of a family's reflected variant.
pub fn reflected_name(dom_name: &str) -> String {
    dom_name.replace("(DOM-based)", "(reflected DOM-based)")
}

fn issue(
    family: usize,
    program: &Program,
    units: &[Unit],
    finding: &Finding,
    variant: Variant,
) -> StaticIssue {
    let check = CHECKS[family];
    let (source, sink) = (finding.source, finding.sink);
    let cookie = source.flag == 1;
    let sev = if cookie && check.id.ends_with("local-file-path") {
        lower(check.sev)
    } else {
        check.sev
    };
    let tentative = sink.flag == 4
        || (cookie && check.id.ends_with("ajax-header"))
        || check.confidence == "Tentative";
    let mut detail = format!(
        "The application may be vulnerable to {}. Data is read from <b>{}</b> and passed to <b>{}</b>.",
        PHRASES[family],
        webprobe_support::util::html_encode(&source.display),
        webprobe_support::util::html_encode(&sink.display),
    );
    detail.push_str("<p>The value passes through this code:</p><ul>");
    for step in &finding.path {
        // Code of an external script is not in this response: say where.
        let file = program
            .locate(step.0, units)
            .and_then(|(unit, _)| units[unit].external.as_deref())
            .map(|url| format!(" in <b>{}</b>", webprobe_support::util::html_encode(url)))
            .unwrap_or_default();
        detail.push_str(&format!(
            "<li><code>{}</code>{file}</li>",
            snippet(&program.source, *step)
        ));
    }
    detail.push_str("</ul>");
    if cookie {
        detail.push_str("<p>The source is a cookie: exploiting this needs a way to set that cookie in the victim's browser.</p>");
    }
    if source.flag == 2 {
        detail.push_str("<p>The source is the window's name, which a page that opens or frames this one can set.</p>");
    }
    if sink.flag == 4 {
        detail.push_str(
            "<p>Whether this jQuery call runs injected markup depends on the jQuery version.</p>",
        );
    }
    detail.push_str("<p>Found by static analysis of the page's JavaScript: the code was read, not run, so the flow is not confirmed.</p>");
    StaticIssue {
        family,
        name: match variant {
            Variant::Dom => check.name.to_string(),
            Variant::Reflected => reflected_name(check.name),
            Variant::Stored => stored_name(check.name),
        },
        sev,
        confidence: if tentative {
            "Tentative"
        } else {
            check.confidence
        },
        detail,
        // One issue per source and sink pair on a page.
        ident: format!("static|{}|{}", source.display, sink.display),
    }
}

/// Burp's default `max_static_time_per_item`, in seconds.
pub const DEFAULT_SECONDS: u64 = 30;

/// Every static-analysis issue of `response`, with no time limit.
pub fn analyse(response: &[u8]) -> Vec<StaticIssue> {
    analyse_as(script_units(response), None, Deadline::none())
}

/// [`analyse`] within `budget`, counted from this call (so parsing is
/// inside it); issues found before it runs out are kept. A zero budget
/// analyses nothing, as Burp's gate on `max_static_time_per_item > 0`.
pub fn analyse_within(response: &[u8], budget: Duration) -> Vec<StaticIssue> {
    if budget.is_zero() {
        return Vec::new();
    }
    analyse_as(script_units(response), None, Deadline::after(budget))
}

/// [`analyse_within`] for a response already parsed (`parts` is
/// `util::parse_http(response)`; #1695).
pub fn analyse_within_parsed(
    response: &[u8],
    parts: &webprobe_support::util::HttpParts,
    budget: Duration,
) -> Vec<StaticIssue> {
    if budget.is_zero() {
        return Vec::new();
    }
    let deadline = Deadline::after(budget);
    analyse_as(
        script_units_parsed(response, parts, &mut |_| None),
        None,
        deadline,
    )
}

/// [`analyse_within`] for a page whose external scripts are known:
/// `external` is asked for each `<script src>` as written and gives the
/// script's absolute URL and text. They join the page's program in
/// document order, as long as all of it stays within the size limit (the
/// inline scripts come first; an external one that does not fit is left
/// out).
pub fn analyse_page(
    response: &[u8],
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
    budget: Duration,
) -> Vec<StaticIssue> {
    if budget.is_zero() {
        return Vec::new();
    }
    let deadline = Deadline::after(budget);
    analyse_as(page_units(response, external), None, deadline)
}

/// [`analyse_page`] for a response already parsed (`parts` is
/// `util::parse_http(response)`; #1695).
pub fn analyse_page_parsed(
    response: &[u8],
    parts: &webprobe_support::util::HttpParts,
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
    budget: Duration,
) -> Vec<StaticIssue> {
    if budget.is_zero() {
        return Vec::new();
    }
    let deadline = Deadline::after(budget);
    analyse_as(page_units_parsed(response, parts, external), None, deadline)
}

/// The units of a page with the external scripts that fit the size limit.
fn page_units(
    response: &[u8],
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
) -> Vec<Unit> {
    page_units_parsed(
        response,
        &webprobe_support::util::parse_http(response),
        external,
    )
}

fn page_units_parsed(
    response: &[u8],
    parts: &webprobe_support::util::HttpParts,
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
) -> Vec<Unit> {
    let mut size: usize = script_units_parsed(response, parts, &mut |_| None)
        .iter()
        .map(|u| u.text.len())
        .sum();
    script_units_parsed(response, parts, &mut |src| {
        let (url, text) = external(src)?;
        (size + text.len() <= MAX_SOURCE_BYTES).then(|| {
            size += text.len();
            (url, text)
        })
    })
}

/// The reflected-variant issues of `response`, the answer to a request in
/// which the scanner submitted `payload`: flows from a string of the
/// page's scripts equal to `payload` to a sink (research §3). No built-in
/// source is used, and nothing is executed.
pub fn analyse_reflected(response: &[u8], payload: &str, budget: Duration) -> Vec<StaticIssue> {
    analyse_reflected_page(response, payload, &mut |_| None, budget)
}

/// [`analyse_reflected`] with the page's external scripts (see
/// [`analyse_page`]): the value is often handed from an inline script to
/// a function of a script file.
pub fn analyse_reflected_page(
    response: &[u8],
    payload: &str,
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
    budget: Duration,
) -> Vec<StaticIssue> {
    if budget.is_zero() {
        return Vec::new();
    }
    let deadline = Deadline::after(budget);
    analyse_as(page_units(response, external), Some(payload), deadline)
}

/// The stored-variant issues of `response`, the answer to a later request
/// made after `payload` was submitted in another one (research §3: the
/// record with a submitting and a retrieving item is the stored variant).
/// The analysis is the reflected one.
pub fn analyse_stored(response: &[u8], payload: &str, budget: Duration) -> Vec<StaticIssue> {
    analyse_stored_page(response, payload, &mut |_| None, budget)
}

/// [`analyse_stored`] with the page's external scripts.
pub fn analyse_stored_page(
    response: &[u8],
    payload: &str,
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
    budget: Duration,
) -> Vec<StaticIssue> {
    if budget.is_zero() {
        return Vec::new();
    }
    let deadline = Deadline::after(budget);
    analyse_variant(
        page_units(response, external),
        Some((payload, Variant::Stored)),
        deadline,
    )
}

fn analyse_as(units: Vec<Unit>, payload: Option<&str>, deadline: Deadline) -> Vec<StaticIssue> {
    analyse_variant(units, payload.map(|p| (p, Variant::Reflected)), deadline)
}

fn analyse_variant(
    units: Vec<Unit>,
    payload: Option<(&str, Variant)>,
    deadline: Deadline,
) -> Vec<StaticIssue> {
    if units.is_empty() || units.iter().map(|u| u.text.len()).sum::<usize>() > MAX_SOURCE_BYTES {
        return Vec::new();
    }
    let program = Program::build(&units);
    let mut out: Vec<StaticIssue> = Vec::new();
    let (found, variant) = match payload {
        Some((payload, variant)) => (
            findings_from_literal_until(&program.source, payload, deadline, &program.unordered),
            variant,
        ),
        None => (
            findings_until(&program.source, deadline, &program.unordered),
            Variant::Dom,
        ),
    };
    for finding in found {
        let Some(family) = family_of(finding.sink.issue_type) else {
            continue;
        };
        let made = issue(family, &program, &units, &finding, variant);
        if !out
            .iter()
            .any(|i| i.family == family && i.ident == made.ident)
        {
            out.push(made);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(600);

    fn page(html: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{html}").into_bytes()
    }

    #[test]
    fn every_family_of_the_table_has_a_check_and_a_known_issue_type() {
        assert_eq!(CHECKS.len(), 15);
        assert_eq!(PHRASES.len(), CHECKS.len());
        for check in CHECKS {
            assert!(check.id.starts_with(ID_PREFIX));
            assert_ne!(issue_type_id(check.name), 0, "{}", check.name);
        }
        // Every sink of the table lands in a family.
        for d in super::super::tables::declarations() {
            if d.role == super::super::tables::Role::Sink {
                assert!(
                    family_of(d.issue_type).is_some(),
                    "{} {}",
                    d.member,
                    d.issue_type
                );
            }
        }
    }

    #[test]
    fn a_flow_becomes_an_issue_of_its_family() {
        let raw = page(
            "<script>var q = location.hash.substring(1);</script>\n\
             <div id=o></div>\n\
             <script>document.getElementById('o').innerHTML = '<b>' + q + '</b>';</script>",
        );
        let all = analyse(&raw);
        assert_eq!(all.len(), 1);
        let issue = &all[0];
        assert_eq!(CHECKS[issue.family].id, "passive.static-js.xss");
        assert_eq!(issue.name, "Cross-site scripting (DOM-based)");
        assert_eq!((issue.sev, issue.confidence), ("high", "Firm"));
        assert!(
            issue.detail.starts_with(
                "The application may be vulnerable to DOM-based cross-site scripting. Data is read from <b>location.hash</b> and passed to <b>the "
            ),
            "{}",
            issue.detail
        );
        assert!(issue.detail.contains("<code>location.hash</code>"));
        assert!(issue.detail.contains("not confirmed"));
    }

    #[test]
    fn confidence_and_severity_follow_the_source_and_sink() {
        // Every open redirection is Tentative.
        let all = analyse(&page(
            "<script>location = location.hash.substring(1);</script>",
        ));
        assert_eq!(all[0].name, "Open redirection (DOM-based)");
        assert_eq!(all[0].confidence, "Tentative");
        // A jQuery `$()` sink is Tentative even in the XSS family.
        let all = analyse(&page("<script>$(location.hash);</script>"));
        assert!(
            all.iter()
                .any(|i| i.confidence == "Tentative" && i.detail.contains("jQuery version"))
        );
        // A cookie source is said so.
        let all = analyse(&page("<script>document.write(document.cookie);</script>"));
        assert!(all[0].detail.contains("The source is a cookie"));
    }

    #[test]
    fn a_reflected_value_reaching_a_sink_is_the_reflected_variant() {
        let raw = page(
            "<script>var term = \"wpk3x9q2m1\"; document.getElementById('r').innerHTML = 'Results for ' + term;</script>",
        );
        let all = analyse_reflected(&raw, "wpk3x9q2m1", LONG);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "Cross-site scripting (reflected DOM-based)");
        assert_eq!((all[0].sev, all[0].confidence), ("high", "Firm"));
        assert!(
            all[0]
                .detail
                .contains("Data is read from <b>the value submitted in the request</b>")
        );
        // The same page has no base-variant flow, and another value is not found.
        assert!(analyse(&raw).is_empty());
        assert!(analyse_reflected(&raw, "somethingelse", LONG).is_empty());
        // The same flow when the value was submitted in an earlier request.
        let stored = analyse_stored(&raw, "wpk3x9q2m1", LONG);
        assert_eq!(stored.len(), all.len());
        assert_eq!(stored[0].name, stored_name(CHECKS[stored[0].family].name));
        assert!(stored[0].name.ends_with("(stored DOM-based)"));
        assert!(issue_type_id(&stored[0].name) != 0);
        assert!(analyse_stored(&raw, "wpk3x9q2m1", Duration::ZERO).is_empty());
        // The value handed to a function of an external script.
        let handed = page("<script src=app.js></script><script>render(\"wpk3x9q2m1\");</script>");
        let mut app = |_: &str| {
            Some((
                "http://shop.test/app.js".to_string(),
                "function render(v) { document.write(v); }".to_string(),
            ))
        };
        assert!(analyse_reflected(&handed, "wpk3x9q2m1", LONG).is_empty());
        let found = analyse_reflected_page(&handed, "wpk3x9q2m1", &mut app, LONG);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0]
                .detail
                .contains("in <b>http://shop.test/app.js</b>")
        );
        let found = analyse_stored_page(&handed, "wpk3x9q2m1", &mut app, LONG);
        assert_eq!(found.len(), 1);
        assert!(found[0].name.ends_with("(stored DOM-based)"));
        // Every family's reflected name is a known issue type.
        for check in CHECKS {
            assert_ne!(
                issue_type_id(&reflected_name(check.name)),
                0,
                "{}",
                reflected_name(check.name)
            );
        }
    }

    /// Measurement, not a check: `WEBPROBE_JS_BENCH=a.js:b.js cargo test
    /// -p webprobe-core --lib js_bench -- --ignored --nocapture` prints the
    /// time and the number of findings for each file.
    #[test]
    #[ignore = "measurement on files named in WEBPROBE_JS_BENCH"]
    fn js_bench() {
        let Some(list) = std::env::var_os("WEBPROBE_JS_BENCH") else {
            return;
        };
        for path in std::env::split_paths(&list) {
            let Ok(code) = std::fs::read(&path) else {
                continue;
            };
            let mut raw =
                b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n".to_vec();
            raw.extend_from_slice(&code);
            let started = std::time::Instant::now();
            let found = analyse(&raw);
            let mut by_family = std::collections::BTreeMap::<&str, usize>::new();
            for f in &found {
                *by_family.entry(CHECKS[f.family].id).or_default() += 1;
            }
            println!(
                "{:>9} bytes {:>8.1?} {:>4} issues {:?}  {}",
                code.len(),
                started.elapsed(),
                found.len(),
                by_family,
                path.display()
            );
        }
    }

    #[test]
    fn a_flow_across_an_external_script_is_one_issue_naming_the_file() {
        let raw = page("<script src=\"/js/util.js\"></script><script>show(location.hash)</script>");
        let lib = "function show(v) { document.write(v); }";
        assert!(
            analyse_within(&raw, LONG).is_empty(),
            "not without the file"
        );
        let mut external = |src: &str| {
            let url = crate::js_static::resolve("http://shop.test/p", src)?;
            Some((url, lib.to_string()))
        };
        let all = analyse_page(&raw, &mut external, LONG);
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].name, "Cross-site scripting (DOM-based)");
        assert!(
            all[0]
                .detail
                .contains("<code>v</code> in <b>http://shop.test/js/util.js</b>"),
            "{}",
            all[0].detail
        );
        assert!(
            all[0]
                .detail
                .contains("<li><code>location.hash</code></li>")
        );
        // A file that would take the program over the size limit is left
        // out; the page's own scripts are still analysed.
        let big =
            page("<script src=big.js></script><script>document.write(location.hash)</script>");
        let mut huge = |_: &str| {
            Some((
                "http://shop.test/big.js".to_string(),
                " ".repeat(MAX_SOURCE_BYTES),
            ))
        };
        assert_eq!(analyse_page(&big, &mut huge, LONG).len(), 1);
        assert!(analyse_page(&raw, &mut external, Duration::ZERO).is_empty());
    }

    #[test]
    fn page_order_decides_between_inline_scripts_but_not_for_handlers() {
        // The second block runs after the first: a real flow.
        let forward =
            page("<script>var x = location.hash;</script><script>document.write(x);</script>");
        assert_eq!(analyse(&forward).len(), 1);
        // The write ran before the value was read.
        let backward =
            page("<script>var x; document.write(x);</script><script>x = location.hash;</script>");
        assert!(analyse(&backward).is_empty(), "{:?}", analyse(&backward));
        // An event handler runs at any time after the page is read.
        let handler = page(
            "<a onclick=\"document.write(x)\">a</a><b onmouseover=\"x = location.hash\">b</b>",
        );
        assert_eq!(analyse(&handler).len(), 1);
    }

    #[test]
    fn a_spent_budget_stops_the_analysis_and_zero_runs_none() {
        let raw = page("<script>document.write(location.hash)</script>");
        assert_eq!(analyse_within(&raw, LONG).len(), 1);
        assert!(analyse_within(&raw, Duration::ZERO).is_empty());
        assert!(analyse_reflected(&raw, "x", Duration::ZERO).is_empty());
        // A deadline already behind us: the search stops at its first step.
        let program = Program::build(&script_units(&raw));
        let spent = Deadline::after(Duration::ZERO);
        assert!(spent.passed());
        assert!(findings_until(&program.source, spent, &[]).is_empty());
        assert_eq!(
            findings_until(&program.source, Deadline::none(), &[]).len(),
            1
        );
    }

    #[test]
    fn pages_without_a_flow_or_without_script_raise_nothing() {
        for html in [
            "<p>no script</p>",
            "<script>document.write('static');</script>",
            "<script>var h = location.hash; console.log(h);</script>",
        ] {
            assert!(analyse(&page(html)).is_empty(), "{html}");
        }
        assert!(analyse(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNG").is_empty());
    }
}
