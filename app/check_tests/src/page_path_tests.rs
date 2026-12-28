//! The audit of a request that only works after a form was sent (#2259).

use std::sync::Arc;
use webprobe_core::sync::Mutex;

use crate::wsdl_tests::lab_serve;

struct Outcome {
    /// The addresses cross-site scripting was found on.
    scripting: Vec<String>,
    /// How often the first form, and the second one, was sent.
    first: usize,
    second: usize,
    events: Vec<String>,
}

/// Scan a site with two forms. The second is shown and works once after the
/// first, at `/{first}`, was sent; else it leads back to the start.
/// Not `stepwise`, it works at any time.
fn scan(first: &'static str, stepwise: bool, maintain: bool) -> Outcome {
    crate::test_checks();
    webprobe_core::register_runtime();
    // Whether the first form was sent, and how often both were.
    let state = Arc::new(Mutex::new((false, 0usize, 0usize)));
    let site = state.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, target, raw| {
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let path = target.split('?').next().unwrap_or(target);
        let mut state = site.lock();
        let back = ("302 Found", "Location: /\r\n", String::new());
        let (status, header, text) = match (method, path) {
            ("GET", "/") => ("200 OK", "", format!("<a href=/{first}>go</a>")),
            ("GET", p) if p.trim_start_matches('/') == first => (
                "200 OK",
                "",
                format!("<form method=post action=/{first}><input name=street></form>"),
            ),
            ("POST", p) if p.trim_start_matches('/') == first => {
                state.0 = true;
                state.1 += 1;
                ("302 Found", "Location: /note\r\n", String::new())
            }
            ("GET", "/note") if state.0 || !stepwise => (
                "200 OK",
                "",
                "<form method=post action=/note><input name=note></form>".to_string(),
            ),
            ("POST", "/note") => {
                state.2 += 1;
                if std::mem::take(&mut state.0) || !stepwise {
                    let note = (body.split('&'))
                        .find_map(|pair| pair.strip_prefix("note="))
                        .map(webprobe_core::util::url_decode)
                        .unwrap_or_default();
                    ("200 OK", "", format!("<p>noted {note}</p>"))
                } else {
                    back
                }
            }
            ("GET", "/note") => back,
            _ => ("404 Not Found", "", "no".to_string()),
        };
        format!(
            "HTTP/1.1 {status}\r\n{header}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !id.contains("xss") {
            cfg.disabled_checks.insert(id.into());
        }
    }
    cfg.crawl.strategy = "faster".into();
    cfg.maintain_session = maintain;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let mut scripting: Vec<String> = (shared.issues.lock().iter())
        .filter(|i| i.name.contains("scripting"))
        .map(|i| i.path.split('?').next().unwrap_or_default().to_string())
        .collect();
    scripting.sort();
    scripting.dedup();
    let events = shared.events.lock().iter().map(|l| l.to_string()).collect();
    let (_, first, second) = *state.lock();
    Outcome {
        scripting,
        first,
        second,
        events,
    }
}

fn said(got: &Outcome, code: &str) -> bool {
    got.events.iter().any(|l| l.contains(code))
}

#[test]
fn a_second_step_is_audited_after_its_first() {
    let got = scan("address", true, true);
    assert_eq!(
        got.scripting,
        ["/note"],
        "{} first, {} second; {:?}",
        got.first,
        got.second,
        got.events
    );
    assert!(said(&got, "scan.path.replayed"), "{:?}", got.events);
}

#[test]
fn a_form_that_may_cost_something_is_not_sent_again() {
    let (without, got) = (scan("pay", true, false), scan("pay", true, true));
    assert!(!said(&got, "scan.path.replayed"), "{:?}", got.events);
    assert!(said(&got, "scan.path.lost"), "{:?}", got.events);
    // A loaded machine moves the number of requests by a few.
    assert!(
        got.first.abs_diff(without.first) <= 4,
        "{} and {}",
        got.first,
        without.first
    );
}

#[test]
fn a_form_that_always_works_costs_no_steps() {
    let (without, got) = (scan("address", false, false), scan("address", false, true));
    assert_eq!(got.scripting, ["/note"]);
    assert!(!said(&got, "scan.path."), "{:?}", got.events);
    assert!(
        got.first.abs_diff(without.first) <= 4,
        "{} and {}",
        got.first,
        without.first
    );
}

/// A page that says "added" after a form works without it.
#[test]
fn a_message_after_a_form_is_no_step() {
    crate::test_checks();
    webprobe_core::register_runtime();
    // The basket's answer until it is loaded once after an addition.
    let state = Arc::new(Mutex::new((false, 0usize)));
    let site = state.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, target, _| {
        let mut state = site.lock();
        let (status, header, text) = match (method, target.split('?').next().unwrap_or(target)) {
            ("GET", "/") => (
                "200 OK",
                "",
                "<form method=post action=/basket/add><input name=item></form>".to_string(),
            ),
            ("POST", "/basket/add") => {
                state.0 = true;
                state.1 += 1;
                ("302 Found", "Location: /basket\r\n", String::new())
            }
            ("GET", "/basket") => {
                let added = std::mem::take(&mut state.0);
                let said = if added {
                    "<p class=flash id=flash>Item added</p>"
                } else {
                    ""
                };
                let many = state.1;
                (
                    "200 OK",
                    "",
                    format!("<title>Basket</title>{said}<p>{many} items</p>"),
                )
            }
            _ => ("404 Not Found", "", "no".to_string()),
        };
        format!(
            "HTTP/1.1 {status}\r\n{header}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        cfg.disabled_checks.insert(id.into());
    }
    cfg.crawl.strategy = "faster".into();
    cfg.maintain_session = true;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let events: Vec<String> = shared.events.lock().iter().map(|l| l.to_string()).collect();
    assert!(state.lock().1 > 0, "the form was not sent: {events:?}");
    assert!(
        !events.iter().any(|l| l.contains("scan.path.")),
        "{events:?}"
    );
}
