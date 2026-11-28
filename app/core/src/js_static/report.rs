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
use super::{Deadline, Program, Unit, script_units};
use std::sync::Arc;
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
    let mut out = crate::util::html_encode(&text[..cut]);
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
}

/// The issue name of a family's reflected variant.
pub fn reflected_name(dom_name: &str) -> String {
    dom_name.replace("(DOM-based)", "(reflected DOM-based)")
}

fn issue(family: usize, program: &Program, finding: &Finding, variant: Variant) -> StaticIssue {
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
        crate::util::html_encode(&source.display),
        crate::util::html_encode(&sink.display),
    );
    detail.push_str("<p>The value passes through this code:</p><ul>");
    for step in &finding.path {
        detail.push_str(&format!(
            "<li><code>{}</code></li>",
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
    analyse_as(response, None, Deadline::none())
}

/// [`analyse`] within `budget`, counted from this call (so parsing is
/// inside it); issues found before it runs out are kept. A zero budget
/// analyses nothing, as Burp's gate on `max_static_time_per_item > 0`.
pub fn analyse_within(response: &[u8], budget: Duration) -> Vec<StaticIssue> {
    if budget.is_zero() {
        return Vec::new();
    }
    analyse_as(response, None, Deadline::after(budget))
}

/// The reflected-variant issues of `response`, the answer to a request in
/// which the scanner submitted `payload`: flows from a string of the
/// page's scripts equal to `payload` to a sink (research §3). No built-in
/// source is used, and nothing is executed.
pub fn analyse_reflected(response: &[u8], payload: &str, budget: Duration) -> Vec<StaticIssue> {
    if budget.is_zero() {
        return Vec::new();
    }
    analyse_as(response, Some(payload), Deadline::after(budget))
}

fn analyse_as(response: &[u8], payload: Option<&str>, deadline: Deadline) -> Vec<StaticIssue> {
    let units: Vec<Unit> = script_units(response);
    if units.is_empty() || units.iter().map(|u| u.text.len()).sum::<usize>() > MAX_SOURCE_BYTES {
        return Vec::new();
    }
    let program = Program::build(&units);
    let mut out: Vec<StaticIssue> = Vec::new();
    let (found, variant) = match payload {
        Some(payload) => (
            findings_from_literal_until(&program.source, payload, deadline),
            Variant::Reflected,
        ),
        None => (findings_until(&program.source, deadline), Variant::Dom),
    };
    for finding in found {
        let Some(family) = family_of(finding.sink.issue_type) else {
            continue;
        };
        let made = issue(family, &program, &finding, variant);
        if !out
            .iter()
            .any(|i| i.family == family && i.ident == made.ident)
        {
            out.push(made);
        }
    }
    out
}

type Cached = (u64, usize, Arc<Vec<StaticIssue>>);

/// The issues of family `family` for this response. The analysis of the
/// last response is kept, so the fifteen checks run it once between them
/// (and share the one `budget`).
pub fn family_issues(family: usize, response: &[u8], budget: Duration) -> Vec<StaticIssue> {
    static LAST: crate::sync::Mutex<Option<Cached>> = crate::sync::Mutex::new(None);
    let key = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        response.hash(&mut h);
        h.finish()
    };
    let all = {
        let mut last = LAST.lock();
        match last.as_ref() {
            Some((k, len, all)) if *k == key && *len == response.len() => Arc::clone(all),
            _ => {
                let all = Arc::new(analyse_within(response, budget));
                *last = Some((key, response.len(), Arc::clone(&all)));
                all
            }
        }
    };
    all.iter().filter(|i| i.family == family).cloned().collect()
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
        // The checks share one analysis and split it by family.
        assert_eq!(family_issues(issue.family, &raw, LONG).len(), 1);
        assert!(family_issues((issue.family + 1) % CHECKS.len(), &raw, LONG).is_empty());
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
    fn a_spent_budget_stops_the_analysis_and_zero_runs_none() {
        let raw = page("<script>document.write(location.hash)</script>");
        assert_eq!(analyse_within(&raw, LONG).len(), 1);
        assert!(analyse_within(&raw, Duration::ZERO).is_empty());
        assert!(analyse_reflected(&raw, "x", Duration::ZERO).is_empty());
        // A deadline already behind us: the search stops at its first step.
        let program = Program::build(&script_units(&raw));
        let spent = Deadline::after(Duration::ZERO);
        assert!(spent.passed());
        assert!(findings_until(&program.source, spent).is_empty());
        assert_eq!(findings_until(&program.source, Deadline::none()).len(), 1);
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
