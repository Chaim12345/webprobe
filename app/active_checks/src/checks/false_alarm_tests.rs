//! Error pages and reflections that the scanner used to report (#2243).

use super::scan_tests::pct_decode;
use super::tests::lab_serve;
use std::sync::atomic::Ordering;
use webprobe_engine_base::scan::{
    OS_UNIX, ScanSpeed, file_marker_baseline, file_marker_hits, leaves_its_context,
    run_sql_error_check,
};

#[test]
fn a_password_file_marker_starts_an_account_line() {
    let none = [false; 5];
    let hits = |body: &str| file_marker_hits(body, OS_UNIX, &none);
    // A traceback, a search path, a scoped name.
    assert!(hits("def f(_to_root: bool = False, from_bin: int = 0)").is_empty());
    assert!(hits("PATH=/usr/local/bin:/usr/bin:/usr/sbin:/sbin").is_empty());
    assert!(hits("Root::resolve failed in Bin::new").is_empty());
    assert_eq!(hits("root:x:0:0:root:/root:/bin/sh\n"), vec!["ROOT:"]);
    assert_eq!(
        hits(r#"{"file":"root:x:0:0::/root:/bin/sh\nbin:x:1:1::/bin:\nnobody:*:-2:-2::"}"#),
        vec!["ROOT:", "BIN:", "NOBODY:"]
    );
    // An entity put the file behind the element's text, and the page dropped
    // the line breaks.
    assert_eq!(
        hits("<b>textroot:x:0:0:root:/root:/bin/bashdaemon:x:1:1::/:/bin/shbin:x:2:2:bin:/bin:"),
        vec!["ROOT:", "BIN:"]
    );
    assert!(hits("xroot:x:0:0 of 5, sbin:y:1:2:3").is_empty());
    assert_eq!(hits("root:$6$salt$hash:19000:0:99999:7:::"), vec!["ROOT:"]);
    // Such text already on the page does not hide a file that is then read.
    let before = file_marker_baseline("_to_root: bool", OS_UNIX);
    assert_eq!(
        file_marker_hits("root:x:0:0::/root:/bin/sh", OS_UNIX, &before),
        vec!["ROOT:"]
    );
}

#[test]
fn an_sql_error_the_value_as_it_was_also_brings_is_not_reported() {
    let error = "You have an error in your SQL syntax; check the manual";
    // The page fails now and then: by the time it is asked again it does so
    // for the unchanged value too.
    let mut down = false;
    let failing = |payload: &str| {
        down |= payload.ends_with('\'');
        Some(if down { error } else { "ok" }.to_string())
    };
    assert!(run_sql_error_check("5", "ok", ScanSpeed::Normal, failing).is_none());
    // The unchanged value brings another database's error.
    let other = |payload: &str| {
        Some(match payload {
            "5" => "sqlite3.OperationalError: no such table: books".to_string(),
            p if p.ends_with('\'') && !p.ends_with("''") => error.to_string(),
            _ => "ok".to_string(),
        })
    };
    assert!(run_sql_error_check("5", "ok", ScanSpeed::Normal, other).is_none());
    // An error that does not come back with the same quote.
    let mut first = true;
    let once = |payload: &str| {
        let fails = payload.ends_with('\'') && std::mem::replace(&mut first, false);
        Some(if fails { error } else { "ok" }.to_string())
    };
    assert!(run_sql_error_check("5", "ok", ScanSpeed::Normal, once).is_none());
    // A database being rebuilt while the probes go out: the table is missing
    // whenever a quote happens to arrive, and there again for the next one.
    let rebuilt = |p: &str| {
        Some(if p.chars().filter(|c| *c == '\'').count() % 2 == 1 {
            "sqlite3.OperationalError: no such table: books".to_string()
        } else {
            "ok".to_string()
        })
    };
    assert!(run_sql_error_check("5", "ok", ScanSpeed::Thorough, rebuilt).is_none());
    // Two rebuilds at once.
    let twice = |p: &str| {
        Some(if p.ends_with('\'') && !p.ends_with("''") {
            "(sqlite3.OperationalError) table books already exists".to_string()
        } else {
            "ok".to_string()
        })
    };
    assert!(run_sql_error_check("5", "ok", ScanSpeed::Thorough, twice).is_none());
}

#[test]
fn a_reflection_counts_only_where_it_can_get_out() {
    let c = "wbabc123dom";
    let can = |body: String| leaves_its_context(&body, c);
    assert!(can(format!(r#"<input value="{c}"'<x">"#)));
    assert!(can(format!("<script>var q = '{c}\"'<x';</script>")));
    assert!(can(format!("<script>var q = \"{c}\"'&lt;x\";</script>")));
    assert!(can(format!(r#"<input value={c}&quot;&#39;&lt;x>"#)));
    // Encoded in the attribute, and text quoting the value elsewhere.
    assert!(!can(format!(
        r#"<input value="{c}&quot;&#39;&lt;x"><p>No results for "{c}"'&lt;x</p>"#
    )));
    assert!(!can(format!(r#"<script>var q = "{c}\"\'<x";</script>"#)));
    assert!(!can(format!(r#"<a href="/p?q={c}%22%27%3Cx">"#)));
    assert!(!can(format!(r#"<a href=/p?q={c}%22%27%3Cx>"#)));
    assert!(!can(format!(r#"<p>{c}"'<x</p>"#)));
}

#[test]
fn an_echo_of_the_injected_header_is_not_a_refusal() {
    use super::graphql::echoes_the_header;
    let local = "qwertyuiop";
    assert!(echoes_the_header(
        "[parameters: (1, 'book99\\nbcc: qwertyuiop@x.invalid')]",
        local
    ));
    assert!(echoes_the_header(
        "/s?email=a%0abcc%3a+qwertyuiop%40x.invalid",
        local
    ));
    assert!(echoes_the_header("bcc:%20qwertyuiop@x.invalid", local));
    assert!(!echoes_the_header(
        "550 relaying denied <qwertyuiop@x.invalid>",
        local
    ));
}

/// The reflected XSS findings, and those of the DOM probe, on a page that puts
/// what `show` makes of `q` into a quoted attribute.
/// `off`: a check that is switched off.
fn attribute_findings(show: fn(&str) -> String, off: &str) -> (usize, usize) {
    crate::test_checks();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_method, path, _raw| {
        let q = path
            .split_once("q=")
            .map_or("", |(_, v)| v.split('&').next().unwrap_or(""));
        let q = show(&String::from_utf8_lossy(&pct_decode(q)));
        let body = format!("<html><body><input value=\"{q}\"></body></html>");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    });
    // The probe is WebProbe's own, so it runs with the extra checks only.
    let shared = crate::net::Shared::in_memory();
    shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
    (crate::scan_config::run_config(&shared)
        .lock()
        .disabled_checks)
        .insert(off.to_string());
    let mut e = crate::net::HistEntry {
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/s?q=shoes".into(),
        ..Default::default()
    };
    e.req_raw = format!("GET /s?q=shoes HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        .into_bytes()
        .into();
    crate::scan::start_active_scan(shared.clone(), e, &[], &[]);
    let t0 = std::time::Instant::now();
    while shared.scan.is_busy() && t0.elapsed() < std::time::Duration::from_secs(120) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let issues = shared.issues.lock();
    let named = |name: &str| issues.iter().filter(|i| i.name.starts_with(name)).count();
    (
        named("Cross-site scripting (reflected)"),
        named("Active probe: DOM-based cross-site scripting (reflected)"),
    )
}

#[test]
fn the_dom_probe_reports_a_raw_quote_that_no_payload_of_the_xss_check_showed() {
    assert_eq!(attribute_findings(|q| q.to_string(), ""), (1, 0));
    // The quote ends the value, but none of the payloads passes as it is.
    let filtered = attribute_findings(|q| q.replace(['<', '=', '(', '`'], ""), "");
    assert_eq!(filtered, (0, 1));
    let encoded = attribute_findings(|q| q.replace('"', "&quot;").replace('<', "&lt;"), "");
    assert_eq!(encoded, (0, 0));
    // Nobody else looks into it with the XSS check off.
    let alone = attribute_findings(|q| q.to_string(), "active.xss-reflected");
    assert_eq!(alone, (0, 1));
}
