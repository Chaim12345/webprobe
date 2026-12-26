//! A scan that signs in also crawls what a visitor without a session sees.

use std::sync::Arc;
use webprobe_core::sync::Mutex;

use crate::wsdl_tests::lab_serve;

const PASSWORD: &str = "Visitor-test-1!";
const VISITOR: &str = "<form method=post action=/signin><input name=username>\
    <input type=password name=password></form><a href=/join>Join</a>";

/// The requests of a signed-in crawl, "METHOD path", the member's with " +".
fn crawl() -> Vec<String> {
    crate::test_checks();
    webprobe_core::register_runtime();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, path, raw| {
        let member = raw.contains("sid=member");
        let mark = if member { " +" } else { "" };
        log.lock().push(format!("{method} {path}{mark}"));
        let (mut status, mut head, mut text) = ("200 OK", "", "");
        match (method, path) {
            ("GET", "/") if member => text = "<a href=/account>account</a>",
            ("GET", "/") => text = VISITOR,
            // A member has nothing to join.
            ("GET", "/join") if member => (status, head) = ("302 Found", "Location: /\r\n"),
            ("GET", "/join") => text = "<a href=/join/terms>terms</a>",
            ("GET", "/join/terms") if !member => text = "terms",
            ("POST", "/signin") if raw.contains("username=ann") => {
                (status, head) = (
                    "302 Found",
                    "Set-Cookie: sid=member; Path=/\r\nLocation: /\r\n",
                );
            }
            ("GET", "/account") if member => text = "secret",
            _ => status = "404 Not Found",
        }
        format!(
            "HTTP/1.1 {status}\r\n{head}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    cfg.crawl.login = Some(webprobe_core::crawl_login::LoginCredentials {
        username: "ann".into(),
        password: PASSWORD.into(),
    });
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let seen = seen.lock();
    seen.clone()
}

#[test]
fn a_signed_in_scan_also_crawls_what_only_a_visitor_sees() {
    let seen = crawl();
    assert!(seen.iter().any(|r| r == "GET /account +"), "{seen:?}");
    assert!(seen.iter().any(|r| r == "GET /join/terms"), "{seen:?}");
}
