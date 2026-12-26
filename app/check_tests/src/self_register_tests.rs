//! A scan with no login signs up for an account where the site lets it
//! (#2219).

use std::sync::Arc;
use webprobe_core::sync::Mutex;

use crate::wsdl_tests::lab_serve;

const LOGIN: &str = "<form method=post action=/login><input name=username>\
    <input type=password name=password></form><a href=/signup>Sign up</a>";
const SIGN_UP: &str = "<form method=post action=/signup><input type=hidden name=csrf value=t0k>\
    <input name=username maxlength=20><input name=email>\
    <input type=password name=password><input type=password name=verify></form>";
const HOME: &str = "<a href=/private>private</a>";

/// What the site answers to a sign-up.
#[derive(Clone, Copy, PartialEq)]
enum Answer {
    /// A new session and a redirect to it.
    Redirect,
    /// A new session and the signed-in page itself.
    Page,
    /// The form again.
    Refuse,
}

fn value<'a>(body: &'a str, name: &str) -> &'a str {
    body.split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or("")
}

/// The requests of a crawl, "METHOD path", the member's with " +", and the
/// sign-up events of the scan.
fn crawl(
    answer: Answer,
    set: impl FnOnce(&crate::net::Shared, &mut crate::scan_config::ScanConfig),
) -> (Vec<String>, Vec<&'static str>) {
    crate::test_checks();
    webprobe_core::register_runtime();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let account = Arc::new(Mutex::new(None::<(String, String)>));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, path, raw| {
        let member = raw.contains("sid=member");
        let mark = if member { " +" } else { "" };
        log.lock().push(format!("{method} {path}{mark}"));
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let mut head = String::new();
        let (mut status, mut text) = ("200 OK", "");
        let go = |to: &str, head: &mut String| {
            *head += &format!("Location: {to}\r\n");
            "302 Found"
        };
        match (method, path) {
            ("GET", "/") if member => text = HOME,
            ("GET", "/") => status = go("/login", &mut head),
            ("GET", "/login") => {
                // The token of the form is bound to this visitor cookie.
                if !member {
                    head += "Set-Cookie: sid=visitor; Path=/\r\n";
                }
                text = LOGIN;
            }
            ("GET", "/signup") => text = SIGN_UP,
            ("POST", "/signup") => {
                let (name, secret) = (value(body, "username"), value(body, "password"));
                let good = raw.contains("sid=visitor")
                    && value(body, "csrf") == "t0k"
                    && (1..=20).contains(&name.len())
                    && value(body, "email").contains("%40example.com")
                    && secret == value(body, "verify");
                if answer == Answer::Refuse || !good {
                    text = SIGN_UP;
                } else {
                    *account.lock() = Some((name.to_string(), secret.to_string()));
                    head += "Set-Cookie: sid=member; Path=/\r\n";
                    if answer == Answer::Redirect {
                        status = go("/", &mut head);
                    } else {
                        text = HOME;
                    }
                }
            }
            ("POST", "/login") => {
                let known = account.lock().clone().is_some_and(|(name, secret)| {
                    name == value(body, "username") && secret == value(body, "password")
                });
                if known {
                    head += "Set-Cookie: sid=member; Path=/\r\n";
                    status = go("/", &mut head);
                } else {
                    text = LOGIN;
                }
            }
            ("GET", "/private") if member => text = "secret",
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
    set(&shared, &mut cfg);
    *crate::scan_config::shared_config(&shared).lock() = cfg;
    crate::scan::crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
    let events = shared.events.lock();
    let sign_up = ["submitted", "failed", "skipped"]
        .into_iter()
        .filter(|what| {
            let code = format!("crawl.register.{what}");
            events.iter().any(|e| e.contains(&code))
        })
        .collect();
    let seen = seen.lock();
    (seen.clone(), sign_up)
}

#[test]
fn a_scan_with_no_login_signs_up_and_crawls_signed_in() {
    for answer in [Answer::Redirect, Answer::Page] {
        let (seen, events) = crawl(answer, |_, _| {});
        assert_eq!(events, ["submitted"], "{seen:?}");
        assert!(seen.iter().any(|r| r == "GET /private +"), "{seen:?}");
    }
}

#[test]
fn a_refused_sign_up_leaves_the_scan_signed_out() {
    let (seen, events) = crawl(Answer::Refuse, |_, _| {});
    assert_eq!(events, ["failed"], "{seen:?}");
    assert!(seen.iter().all(|r| !r.ends_with('+')), "{seen:?}");
}

#[test]
fn no_account_is_made_when_it_is_off_or_there_is_a_session() {
    let (seen, events) = crawl(Answer::Redirect, |_, cfg| cfg.crawl.self_register = false);
    assert!(events.is_empty(), "{seen:?}");
    let (seen, events) = crawl(Answer::Redirect, |_, cfg| {
        let cookies = webprobe_core::crawl_login::SessionCookies("sid=mine".into());
        cfg.crawl.session_cookies = Some(cookies);
    });
    assert!(events.is_empty(), "{seen:?}");
    let (seen, events) = crawl(Answer::Redirect, |shared, _| {
        let mut jar = shared.session.cookie_jar.lock();
        jar.apply_to.push("Scanner".into());
        assert!(jar.set_cookie("127.0.0.1", "/", "sid=mine; Path=/", 1_800_000_000));
    });
    assert_eq!(events, ["skipped"], "{seen:?}");
    let (seen, events) = crawl(Answer::Redirect, |shared, _| {
        shared.session.rules.lock().push(crate::net::SessionRule {
            enabled: true,
            name: "token".into(),
            action: "set header".into(),
            value: "Authorization: Bearer mine".into(),
            tools: vec!["Scanner".into()],
            ..Default::default()
        });
    });
    assert_eq!(events, ["skipped"], "{seen:?}");
}
