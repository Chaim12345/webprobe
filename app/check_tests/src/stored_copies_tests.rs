//! Stored input that shows only on a page the audit left out, because it
//! repeated others when the crawl saw it (#2259).

use std::sync::Arc;
use webprobe_core::sync::Mutex;

use crate::wsdl_tests::lab_serve;

/// Six pages that say the same until somebody writes; then the last one alone
/// shows it. The audit attacks the first three.
const PAGES: [&str; 6] = ["/art", "/books", "/cars", "/dance", "/earth", "/food"];

#[test]
fn a_script_stored_on_a_repeated_page_is_found() {
    crate::test_checks();
    webprobe_core::register_runtime();
    let written = Arc::new(Mutex::new(String::new()));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, target, raw| {
        let path = target.split('?').next().unwrap_or(target);
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let (status, text) = match (method, path) {
            ("GET", "/") => {
                let links = PAGES.map(|p| format!("<a href={p}>{}</a> ", &p[1..]));
                let form = "<form method=post action=/write><input name=text></form>";
                ("200 OK", format!("{}{form}", links.concat()))
            }
            ("POST", "/write") => {
                let text = (body.split('&')).find_map(|pair| pair.strip_prefix("text="));
                *written.lock() = webprobe_core::util::url_decode(text.unwrap_or_default());
                ("200 OK", "<p>Thank you</p>".to_string())
            }
            ("GET", page) if PAGES.contains(&page) => {
                let shown = if page == PAGES[5] {
                    written.lock().clone()
                } else {
                    String::new()
                };
                let empty = "<p>Nobody has written anything here so far.</p>".repeat(8);
                ("200 OK", format!("<h1>Board</h1>{empty}<div>{shown}</div>"))
            }
            _ => ("404 Not Found", "no".to_string()),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if !id.contains("xss") && !id.contains("returned-stored") {
            cfg.disabled_checks.insert(id.into());
        }
    }
    cfg.crawl.strategy = "faster".into();
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let events: Vec<String> = shared.events.lock().iter().map(|l| l.to_string()).collect();
    assert!(
        events.iter().any(|l| l.contains("scan.repeated_pages")),
        "the test needs pages that are left out: {events:?}"
    );
    let found: Vec<String> = (shared.issues.lock().iter())
        .map(|i| format!("{} {}", i.name, i.path))
        .collect();
    assert!(
        found.iter().any(|i| i.contains("scripting (stored)")),
        "{found:?} {events:?}"
    );
}
