//! An attack that follows redirections, and when it sends its baseline.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};
use webprobe_core::redirect_follow::FollowMode;
use webprobe_core::{intruder, intruder_run as run};

mod test_support;
use test_support::shared;

/// A site where /login leads to /step and that to /home, which shows the
/// cookies it was sent; /out leads to another site. What is posted ends with
/// the payload, and the answer shows the length it was sent with.
fn site() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = Vec::new();
            while !request.windows(4).any(|w| w == b"\r\n\r\n")
                || (request.starts_with(b"POST") && !request.ends_with(b"one"))
            {
                let mut buf = [0; 2048];
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            let path = text.split(' ').nth(1).unwrap_or_default();
            let cookie = text
                .lines()
                .find(|l| l.starts_with("Cookie:") || l.starts_with("Content-Length:"))
                .unwrap_or("none");
            let answer = if path.starts_with("/login") {
                "302 Found\r\nLocation: /step\r\nSet-Cookie: sid=abc; Path=/".to_string()
            } else if path == "/step" {
                "302 Found\r\nLocation: home".to_string()
            } else if path.starts_with("/out") {
                format!("302 Found\r\nLocation: http://localhost:{port}/home")
            } else {
                "200 OK".to_string()
            };
            let body = format!("{path} {cookie}");
            let _ = write!(
                stream,
                "HTTP/1.1 {answer}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

fn attack(port: u16, request: &str, settings: run::AttackSettings) -> Arc<run::RunState> {
    let text = format!("{request} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    attack_with(port, &text, settings)
}

fn attack_with(port: u16, text: &str, settings: run::AttackSettings) -> Arc<run::RunState> {
    let parsed = intruder::Template::parse(text).unwrap();
    let kind = intruder::AttackType::Sniper;
    let list = intruder::PayloadSource::SimpleList {
        items: vec!["one".into()],
    };
    let specs = intruder::resolve_specs(&parsed, kind, &[list]).unwrap();
    let target = ("127.0.0.1".into(), port, false);
    let state = run::start(shared(), text, kind, specs, target, settings).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while state.is_running() {
        assert!(Instant::now() < deadline, "the attack did not finish");
        std::thread::sleep(Duration::from_millis(5));
    }
    state
}

fn settings(follow: FollowMode) -> run::AttackSettings {
    run::AttackSettings {
        redirects: run::Redirects {
            follow,
            process_cookies: true,
        },
        baseline: run::Baseline::Never,
        ..Default::default()
    }
}

fn cell(state: &run::RunState, row: &run::ResultRow, column: &str) -> String {
    let columns = run::result_columns(state.shape(), &state.settings);
    let at = columns.iter().position(|c| c == column);
    row.cells(state.shape(), &state.settings)[at.expect(column)].clone()
}

/// "Update Content-Length header": on, the length is that of the body the
/// payload made; off, it is the one the template has.
#[test]
fn an_attack_sends_the_length_of_its_template_when_it_is_told_to() {
    let port = site();
    let text =
        format!("POST /form HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 1\r\n\r\nq=§x§");
    for (keep_content_length, length) in [(false, "5"), (true, "1")] {
        let settings = run::AttackSettings {
            keep_content_length,
            ..settings(FollowMode::Never)
        };
        let state = attack_with(port, &text, settings);
        let rows = state.snapshot_rows();
        let response = String::from_utf8_lossy(rows[0].response.as_deref().unwrap()).into_owned();
        let sent = format!("/form Content-Length: {length}");
        assert!(response.ends_with(&sent), "{sent}: {response}");
    }
}

#[test]
fn a_result_is_that_of_the_page_the_redirections_led_to() {
    let port = site();
    let state = attack(port, "GET /login?u=§x§", settings(FollowMode::OnSite));
    let row = &state.snapshot_rows()[0];
    assert_eq!((row.status.as_str(), row.redirects.len()), ("200", 2));
    assert_eq!(cell(&state, row, "Redirects followed"), "2");
    // The cookie of the first answer went along.
    let response = String::from_utf8_lossy(row.response.as_deref().unwrap());
    assert!(response.ends_with("/home Cookie: sid=abc"), "{response}");
    // Every exchange is there, in order.
    let target = state.target.clone();
    let lines: Vec<(String, String)> = (0..=2)
        .map(|n| {
            let (_, request, response) = row.exchange(n, &target);
            let first = |raw: &[u8]| {
                String::from_utf8_lossy(raw)
                    .lines()
                    .next()
                    .unwrap()
                    .to_string()
            };
            (first(request), first(response.unwrap()))
        })
        .collect();
    let line = |a: &str, b: &str| (format!("GET {a} HTTP/1.1"), format!("HTTP/1.1 {b}"));
    assert_eq!(
        lines,
        [
            line("/login?u=one", "302 Found"),
            line("/step", "302 Found"),
            line("/home", "200 OK"),
        ]
    );
    let xml = run::results_xml(&state.snapshot_rows(), state.shape(), &state.settings);
    assert_eq!(xml.matches("<request base64").count(), 3);
    assert_eq!(xml.matches("<response base64").count(), 3);
}

#[test]
fn redirections_are_followed_only_as_far_as_the_setting_allows() {
    let port = site();
    for (path, follow, followed) in [
        ("/login?u=§x§", FollowMode::Never, 0),
        ("/out?§x§", FollowMode::OnSite, 0),
        // Nothing is in scope.
        ("/login?u=§x§", FollowMode::InScope, 0),
        ("/login?u=§x§", FollowMode::Always, 2),
        ("/out?§x§", FollowMode::Always, 1),
    ] {
        let state = attack(port, &format!("GET {path}"), settings(follow));
        let row = &state.snapshot_rows()[0];
        assert_eq!(row.redirects.len(), followed, "{path} {follow:?}");
    }
}

#[test]
fn the_baseline_is_sent_when_the_user_asks() {
    let port = site();
    let numbers = |method: &str, baseline| {
        let state = attack(
            port,
            &format!("{method} /a?b=§x§&c=§y§"),
            run::AttackSettings {
                baseline,
                ..Default::default()
            },
        );
        let mut rows = state.snapshot_rows();
        rows.sort_by_key(|r| r.number);
        assert_eq!(state.progress().1, Some(rows.len()));
        let position = |row| cell(&state, row, "Position");
        rows.iter()
            .map(|r| (r.number, position(r)))
            .collect::<Vec<_>>()
    };
    let first = (0, String::new());
    let others = [(1, "1".to_string()), (2, "2".to_string())];
    use run::Baseline::*;
    assert_eq!(numbers("GET", SafeMethods)[0], first);
    assert_eq!(numbers("GET", Never), others);
    assert_eq!(numbers("DELETE", SafeMethods), others);
    assert_eq!(numbers("DELETE", Always)[0], first);
    assert_eq!(numbers("DELETE", Always)[1..], others);
}

#[test]
fn a_request_without_a_response_says_why() {
    let port = {
        let gone = TcpListener::bind("127.0.0.1:0").unwrap();
        gone.local_addr().unwrap().port()
    };
    let state = attack(port, "GET /?§x§", settings(FollowMode::Never));
    let row = &state.snapshot_rows()[0];
    assert!(row.error);
    let why = cell(&state, row, "Error");
    assert!(!why.is_empty() && why != "true", "{why}");
}
