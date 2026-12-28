//! A supplied session that ends during a scan is noticed.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::wsdl_tests::lab_serve;

const ITEMS: usize = 40;
/// More than are audited side by side, and fewer than a whole audit attacks.
const MOST: usize = 30;

#[derive(Clone, Copy, PartialEq)]
enum Site {
    /// Ends the session at the first payload.
    Ends,
    /// Keeps the session.
    Keeps,
    /// Refuses one request for the account page and keeps the session.
    Hiccup,
    /// Shows everyone the same.
    Public,
}

#[derive(Clone, Copy, PartialEq)]
enum Supplied {
    Cookie,
    Token,
    Nothing,
}

struct Seen {
    events: Vec<String>,
    /// Payload requests per page.
    payloads: HashMap<String, usize>,
    /// Requests without the session.
    bare: usize,
}

fn scan(site: Site, supplied: Supplied) -> Seen {
    crate::test_checks();
    webprobe_core::register_runtime();
    #[derive(Default)]
    struct State {
        ended: bool,
        hiccup: bool,
        bare: usize,
        payloads: HashMap<String, usize>,
    }
    let state: Arc<Mutex<State>> = Arc::default();
    let inside = state.clone();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |_, target, raw| {
        let mut s = inside.lock().unwrap();
        let has = raw.contains("sid=mine") || raw.contains("Bearer mine");
        s.bare += usize::from(!has);
        let page = target.split('?').next().unwrap_or_default().to_string();
        let payload = ["%27", "%22", "%3C", "'", "<"]
            .iter()
            .any(|p| target.contains(p));
        if payload {
            *s.payloads.entry(page.clone()).or_default() += 1;
            s.ended |= site == Site::Ends;
        }
        let mut member = has && !s.ended || site == Site::Public;
        if site == Site::Hiccup && page == "/account" && !s.payloads.is_empty() && !s.hiccup {
            s.hiccup = true;
            member = false;
        }
        let private = page.starts_with("/m") || page == "/account";
        if private && !member {
            return "HTTP/1.1 302 Found\r\nLocation: /login?next=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string();
        }
        let mut text = format!("<title>{page}</title>");
        if page == "/" {
            text.push_str("<a href=/account>account</a>");
            for i in 0..ITEMS {
                text.push_str(&format!("<a href=/m{i}?q=1>m</a>"));
            }
            text.push_str("<a href=/open?q=1>open</a>");
        }
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    });
    let shared = crate::net::Shared::in_memory();
    let mut cfg = crate::scan_config::ScanConfig::default();
    cfg.crawl.strategy = "faster".into();
    // Without the browser.
    cfg.crawl.engine = "static".into();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.input-returned-reflected" {
            cfg.disabled_checks.insert(id.into());
        }
    }
    match supplied {
        Supplied::Cookie => {
            let cookies = webprobe_core::crawl_login::SessionCookies("sid=mine".into());
            cfg.crawl.session_cookies = Some(cookies);
        }
        Supplied::Token => shared.session.rules.lock().push(crate::net::SessionRule {
            enabled: true,
            name: "token".into(),
            action: "set header".into(),
            value: "Authorization: Bearer mine".into(),
            tools: vec!["Scanner".into()],
            ..Default::default()
        }),
        Supplied::Nothing => {}
    }
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_and_audit(&shared, &[format!("http://127.0.0.1:{port}/")], false);
    let events: Vec<String> = shared.events.lock().iter().map(|l| l.to_string()).collect();
    let s = state.lock().unwrap();
    Seen {
        events,
        payloads: s.payloads.clone(),
        bare: s.bare,
    }
}

fn said(seen: &Seen, code: &str) -> bool {
    seen.events.iter().any(|l| l.contains(code))
}

/// The member pages with a payload, in their query or after their name.
fn members_attacked(seen: &Seen) -> usize {
    let number = |p: &String| -> Option<usize> {
        let digits = p.strip_prefix("/m")?;
        let end = digits.find(|c: char| !c.is_ascii_digit());
        digits[..end.unwrap_or(digits.len())].parse().ok()
    };
    let pages: HashSet<usize> = seen.payloads.keys().filter_map(number).collect();
    pages.iter().filter(|n| **n < ITEMS).count()
}

#[test]
fn a_cookie_that_ends_is_noticed_and_public_pages_are_still_audited() {
    let seen = scan(Site::Ends, Supplied::Cookie);
    assert!(said(&seen, "scan.session.ended"), "{:?}", seen.events);
    // Those in progress when it ended, and no more.
    assert!(members_attacked(&seen) < MOST, "{:?}", seen.payloads);
    assert!(seen.payloads.contains_key("/open"), "{:?}", seen.payloads);
}

#[test]
fn a_token_of_a_rule_that_ends_is_noticed() {
    let seen = scan(Site::Ends, Supplied::Token);
    assert!(said(&seen, "scan.session.ended"), "{:?}", seen.events);
    // The rule sets the header of every request and says so once.
    let told = seen
        .events
        .iter()
        .filter(|l| l.contains("set Authorization"));
    assert!(told.count() <= 2, "{:?}", seen.events);
}

#[test]
fn a_session_that_holds_is_audited_to_the_end() {
    for site in [Site::Keeps, Site::Hiccup] {
        let seen = scan(site, Supplied::Cookie);
        assert!(!said(&seen, "scan.session."), "{:?}", seen.events);
        assert!(members_attacked(&seen) > MOST, "{:?}", seen.payloads);
    }
}

#[test]
fn a_session_that_makes_no_difference_is_said() {
    let seen = scan(Site::Public, Supplied::Cookie);
    assert!(said(&seen, "scan.session.unwatched"), "{:?}", seen.events);
    assert!(!said(&seen, "scan.session.ended"));
}

#[test]
fn a_scan_without_a_session_is_not_watched() {
    let seen = scan(Site::Keeps, Supplied::Nothing);
    assert!(!said(&seen, "scan.session."), "{:?}", seen.events);
    assert!(seen.bare > 0);
}
