//! The audit of a form that carries a hidden token (#2224).

use std::collections::HashSet;
use std::sync::Arc;
use webprobe_core::sync::Mutex;

use crate::wsdl_tests::lab_serve;

#[derive(Clone, Copy, PartialEq)]
enum Token {
    /// New on every load and good for one request.
    SingleUse,
    /// New on every load; any that was handed out stays good.
    Reusable,
    /// The same on every load.
    Fixed,
    /// The form has none.
    Absent,
    /// One session: only the token handed out last is good, on any form.
    LatestOnly,
}

/// A value of a urlencoded body.
fn decoded(value: &str) -> String {
    let value = value.replace('+', " ");
    let mut out = Vec::new();
    let mut rest = value.as_bytes();
    while let [first, tail @ ..] = rest {
        let hex = tail.get(..2).and_then(|h| std::str::from_utf8(h).ok());
        match (first, hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(byte)) => {
                out.push(byte);
                rest = &tail[2..];
            }
            _ => {
                out.push(*first);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Outcome {
    /// The form targets cross-site scripting was found on.
    scripting: Vec<String>,
    /// Requests for the form's page, and requests the form's target took.
    pages: usize,
    posts: usize,
    refused: usize,
}

fn scan(kind: Token, maintain: bool) -> Outcome {
    crate::test_checks();
    webprobe_core::register_runtime();
    let good = Arc::new(Mutex::new(HashSet::<String>::new()));
    let seen = Arc::new(Mutex::new((0usize, 0usize, 0usize, 0usize)));
    let (tokens, count) = (good.clone(), seen.clone());
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lab_serve(l, move |method, path, raw| {
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let (status, text) = match (method, path.split('?').next().unwrap_or(path)) {
            ("GET", "/") if kind == Token::LatestOnly => (
                "200 OK",
                "<a href=/note>note</a> <a href=/memo>memo</a>".to_string(),
            ),
            ("GET", "/") => ("200 OK", "<a href=/note>note</a>".to_string()),
            ("GET", page @ ("/note" | "/memo")) => {
                let mut count = count.lock();
                count.0 += 1;
                let token = match kind {
                    Token::Fixed => "t0".into(),
                    _ => format!("t{}x{}", count.0, count.0 * 7919),
                };
                let mut tokens = tokens.lock();
                if kind == Token::LatestOnly {
                    tokens.clear();
                }
                tokens.insert(token.clone());
                let target = if page == "/note" { "/save" } else { "/keep" };
                let hidden = match kind {
                    Token::Absent => String::new(),
                    _ => format!("<input type=hidden name=token value={token}>"),
                };
                let form =
                    format!("<form method=post action={target}>{hidden}<input name=note></form>");
                ("200 OK", form)
            }
            ("POST", "/save" | "/keep") => {
                let value = |name: &str| {
                    (body.split('&'))
                        .filter_map(|pair| pair.split_once('='))
                        .find(|(n, _)| *n == name)
                        .map(|(_, v)| decoded(v))
                };
                let token = value("token").unwrap_or_default();
                let known = match kind {
                    Token::SingleUse | Token::LatestOnly => tokens.lock().remove(&token),
                    Token::Absent => true,
                    _ => tokens.lock().contains(&token),
                };
                let mut count = count.lock();
                count.1 += 1;
                if known {
                    let note = value("note").unwrap_or_default();
                    // As pages with a clock or a record number do.
                    (
                        "200 OK",
                        format!("<p>saved {note}</p><small>{}</small>", count.1),
                    )
                } else {
                    count.2 += 1;
                    ("403 Forbidden", "stale form".to_string())
                }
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
    let (pages, posts, refused, _) = *seen.lock();
    Outcome {
        scripting,
        pages,
        posts,
        refused,
    }
}

#[test]
fn a_form_with_a_single_use_token_is_audited() {
    let got = scan(Token::SingleUse, true);
    assert_eq!(
        got.scripting,
        ["/save"],
        "{} of {} posts refused, {} page loads",
        got.refused,
        got.posts,
        got.pages
    );
}

/// Two items audited side by side must not end each other's token.
#[test]
fn forms_that_share_one_current_token_are_both_audited() {
    let got = scan(Token::LatestOnly, true);
    assert_eq!(
        got.scripting,
        ["/keep", "/save"],
        "{} of {} posts refused",
        got.refused,
        got.posts
    );
}

#[test]
fn a_form_without_a_token_costs_no_page_load() {
    let (without, got) = (scan(Token::Absent, false), scan(Token::Absent, true));
    assert_eq!(got.scripting, ["/save"]);
    assert_eq!(got.pages, without.pages);
    // A loaded machine moves the number of posts by a few between two scans.
    assert!(
        got.posts.abs_diff(without.posts) <= 4,
        "{} posts, {} without",
        got.posts,
        without.posts
    );
}

#[test]
fn a_token_that_stays_good_costs_no_extra_page_loads() {
    for kind in [Token::Reusable, Token::Fixed] {
        let (without, got) = (scan(kind, false), scan(kind, true));
        assert_eq!(got.scripting, ["/save"]);
        // The one look, and no page before each post.
        assert!(
            got.pages <= without.pages + 3,
            "{} page loads, {} without, for {} posts",
            got.pages,
            without.pages,
            got.posts
        );
        // A value that never changes is looked at once, not for each item.
        if kind == Token::Fixed {
            assert!(got.pages <= without.pages + 1, "{} page loads", got.pages);
        }
    }
}
