//! A signed-in crawl of an application whose pages for visitors nothing
//! links to: content discovery finds them.

use std::sync::Arc;
use webprobe_core::sync::Mutex;

use crate::wsdl_tests::lab_serve;

const LOGIN: &str = "<form method=post><input name=user><input type=password name=pw></form>\
    <a href=/join>join</a><a href=/settings>settings</a>";
const JOIN: &str = "<form method=post><input name=user><input type=password name=pw>\
    <input type=password name=again></form>";
const SETTINGS: &str = "<form method=post><input type=password name=old>\
    <input type=password name=new></form>";

/// The requests of a crawl, "METHOD path", the signed-in ones with " +".
fn crawl() -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, path, raw| {
        let signed_in = raw.contains("sid=1");
        let mark = if signed_in { " +" } else { "" };
        log.lock().push(format!("{method} {path}{mark}"));
        // As Express, which takes a path with and without the slash.
        let (status, text) = match (method, path.trim_end_matches('/')) {
            ("GET", "") => ("200 OK", "hello"),
            ("GET", "/login") => ("200 OK", LOGIN),
            ("GET", "/join") => ("200 OK", JOIN),
            ("GET", "/settings") if signed_in => ("200 OK", SETTINGS),
            ("POST", "/login" | "/join" | "/settings") => ("200 OK", "done"),
            _ => ("404 Not Found", "no"),
        };
        // As many applications, which hand a visitor a session of their own.
        let cookie = if signed_in {
            ""
        } else {
            "Set-Cookie: sid=visitor; Path=/\r\n"
        };
        format!(
            "HTTP/1.1 {status}\r\n{cookie}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    // Its requests for a GraphQL API are posts too.
    cfg.crawl.api_definitions = false;
    cfg.crawl.discover_content = true;
    let cookies = webprobe_core::crawl_login::SessionCookies("sid=1".into());
    cfg.crawl.session_cookies = Some(cookies);
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let seen = seen.lock();
    seen.clone()
}

/// The forms of such pages are submitted, and what would start another session
/// is sent without the scan's.
#[test]
fn the_forms_of_discovered_pages_are_submitted() {
    let seen = crawl();
    // Discovery finds these pages as directories.
    let posts: Vec<String> = (seen.iter())
        .filter(|r| r.starts_with("POST"))
        .map(|r| r.replace("/ ", " ").trim_end_matches('/').to_string())
        .collect();
    let named: Vec<&String> = (seen.iter())
        .filter(|r| {
            ["login", "join", "settings"]
                .iter()
                .any(|page| r.contains(page))
        })
        .collect();
    for form in ["POST /login", "POST /join", "POST /settings +"] {
        assert!(posts.iter().any(|r| r == form), "{form}: {named:?}");
    }
    assert_eq!(posts.len(), 3, "{named:?}");
}
