//! What only an attacked page links to is crawled and audited (#2259).

use std::sync::{Arc, Mutex};

use crate::wsdl_tests::lab_serve;

/// The targets a scan requests of a small site: its one page with a
/// parameter answers a value that holds a `<` with an error page, which links
/// to `/hidden`. That page is as far from the start as the crawl goes, and
/// links on to `/deeper`.
fn requested() -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let shared = crate::net::Shared::in_memory();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen_in = seen.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, target, _| {
        seen_in.lock().unwrap().push(target.to_string());
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (status, text) = match path {
            "/" => ("200 OK", "<a href=/item?id=1>item</a>"),
            "/item" if query.contains('<') || query.contains("%3C") => {
                ("500 Internal Server Error", "<a href=/hidden?x=1>more</a>")
            }
            "/hidden" => ("200 OK", "<a href=/deeper>deeper</a>"),
            _ => ("200 OK", "<p>a page</p>"),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    cfg.crawl.max_depth = 2;
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    seen.lock().unwrap().clone()
}

#[test]
fn a_link_that_only_an_attacked_page_has_is_audited() {
    let seen = requested();
    let found = seen.iter().position(|t| t == "/hidden?x=1");
    let found = found.expect("crawled");
    // Checks send a `<` as it is or encoded.
    let attacked = |t: &String| t.contains('<') || t.contains("%3C");
    let later = &seen[found..];
    assert!(
        (later.iter()).any(|t| t.starts_with("/hidden?x=") && attacked(t)),
        "audited"
    );
    assert!(
        !(later.iter()).any(|t| t.starts_with("/item?id=") && attacked(t)),
        "what was audited is not audited again"
    );
    assert!(
        !seen.iter().any(|t| t.starts_with("/deeper")),
        "past the crawl's depth"
    );
}
