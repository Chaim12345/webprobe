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

/// The requests of a crawl with a supplied session, the member's with " +",
/// and whether a member's and a visitor's were ever answered at the same time.
fn crawl_with_cookie() -> (Vec<String>, bool) {
    #[derive(Default)]
    struct Site {
        seen: Vec<String>,
        /// Requests being answered: a visitor's, a member's.
        open: [usize; 2],
        together: bool,
    }
    crate::test_checks();
    webprobe_core::register_runtime();
    let site = Arc::new(Mutex::new(Site::default()));
    let at = site.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, path, raw| {
        let member = raw.contains("sid=member");
        {
            let mut site = at.lock();
            let mark = if member { " +" } else { "" };
            site.seen.push(format!("{method} {path}{mark}"));
            site.open[usize::from(member)] += 1;
            site.together |= site.open.iter().all(|n| *n > 0);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        at.lock().open[usize::from(member)] -= 1;
        let links = |kind: &str| -> String {
            (1..=6)
                .map(|n| format!("<a href=/{kind}/{n}>{n}</a>"))
                .collect()
        };
        let text = match path {
            "/" if member => links("member"),
            "/" => links("visitor"),
            _ => "nothing more".to_string(),
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "fastest".into();
    let cookies = webprobe_core::crawl_login::SessionCookies("sid=member".into());
    cfg.crawl.session_cookies = Some(cookies);
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let site = site.lock();
    (site.seen.clone(), site.together)
}

/// Side by side, and still apart: neither sends what is the other's.
#[test]
fn the_two_passes_do_not_share_a_session() {
    let (seen, together) = crawl_with_cookie();
    for n in 1..=6 {
        for of in [format!("GET /member/{n} +"), format!("GET /visitor/{n}")] {
            assert!(seen.contains(&of), "{of}: {seen:?}");
        }
    }
    let mixed: Vec<&String> = (seen.iter())
        .filter(|r| r.contains("/member/") || r.contains("/visitor/"))
        .filter(|r| r.contains("/member/") != r.ends_with(" +"))
        .collect();
    assert!(mixed.is_empty(), "{mixed:?}");
    assert!(together, "one pass waited for the other: {seen:?}");
}
