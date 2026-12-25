//! #1695: how often the passive audit parses one exchange, and what one
//! exchange costs. This file holds one counting test on purpose: the counter
//! (`util::PARSE_HTTP_CALLS`) is process-wide, so nothing else may parse in
//! this test binary while it is read.
#![cfg(debug_assertions)]

use std::sync::atomic::Ordering;
use webprobe_engine_base::scan::passive_check_with;
use webprobe_scan_state::passive_state::PassiveState;
use webprobe_support::hist::HistEntry;
use webprobe_support::util::PARSE_HTTP_CALLS;

fn entry(req: &str, resp: Vec<u8>) -> HistEntry {
    let parts = webprobe_support::util::parse_http(req.as_bytes());
    HistEntry {
        id: 1,
        method: parts.method,
        host: "shop.example".into(),
        port: 443,
        https: true,
        path: parts.path,
        status: "200".into(),
        resp_len: resp.len(),
        req_raw: req.into(),
        resp_raw: Some(resp.into()),
        ..HistEntry::default()
    }
}

/// The exchange of the issue's measurement: a GET with a 1 KB response.
fn get_1k() -> HistEntry {
    let body = format!(
        "<html><head><title>t</title></head><body>{}</body></html>",
        "<p>hello world, plain text</p>".repeat(32)
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nServer: nginx\r\nSet-Cookie: sid=abc123; Path=/\r\n\r\n{body}",
        body.len()
    );
    entry(
        "GET /catalog/item?id=7&ref=home HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: bench\r\nAccept: */*\r\nCookie: sid=abc123\r\n\r\n",
        resp.into_bytes(),
    )
}

fn post_json() -> HistEntry {
    let body = r#"{"ok":true,"items":[{"id":1,"name":"a"},{"id":2,"name":"b"}]}"#;
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    entry(
        "POST /api/items HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nname=a&qty=12",
        resp.into_bytes(),
    )
}

/// A script response: the static JavaScript analysis reads it.
fn script() -> HistEntry {
    let body = "var a = document.getElementById('x'); a.textContent = 'hello';\n".repeat(8);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    entry(
        "GET /static/app.js HTTP/1.1\r\nHost: shop.example\r\n\r\n",
        resp.into_bytes(),
    )
}

/// The live audit's call: every check, with the project's cross-response
/// state (`scan::passive_check_live` adds only the configuration lookup,
/// extensions and BChecks).
fn audit(e: &HistEntry, state: &PassiveState) {
    std::hint::black_box(passive_check_with(e, &|_| true, Some(state)));
}

/// A GraphQL query and its answer.
fn graphql() -> HistEntry {
    let body = r#"{"data":{"viewer":{"login":"a"}}}"#;
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let query = r#"{"query":"{ viewer { login } }"}"#;
    entry(
        &format!(
            "POST /graphql HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{query}",
            query.len()
        ),
        resp.into_bytes(),
    )
}

/// A binary response under a text content type, and one with no content
/// type at all: the content-type checks read these.
fn misstated() -> HistEntry {
    let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n\x89PNG\r\n\x1a\n".to_vec();
    resp.extend_from_slice(&[0u8; 64]);
    entry("GET /logo HTTP/1.1\r\nHost: shop.example\r\n\r\n", resp)
}

fn no_content_type() -> HistEntry {
    entry(
        "GET /x HTTP/1.1\r\nHost: shop.example\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
    )
}

fn parses(e: &HistEntry) -> u64 {
    let state = PassiveState::default();
    let before = PARSE_HTTP_CALLS.load(Ordering::Relaxed);
    audit(e, &state);
    PARSE_HTTP_CALLS.load(Ordering::Relaxed) - before
}

#[test]
fn passive_audit_parses_each_message_once() {
    webprobe_passive_checks::register();
    let counts: Vec<(&str, u64)> = [
        ("GET 1 KB HTML", get_1k()),
        ("POST JSON", post_json()),
        ("script", script()),
        ("GraphQL", graphql()),
        ("misstated type", misstated()),
        ("no content type", no_content_type()),
    ]
    .iter()
    .map(|(name, e)| (*name, parses(e)))
    .collect();
    println!("parse_http calls per exchange: {counts:?}");
    // One parse of the response and one of the request (`PassiveCtx::new`).
    for (name, count) in counts {
        assert_eq!(count, 2, "{name}: the passive checks parse a message again");
    }
}

/// Timing of the passive audit of one exchange, single thread. Printed, not
/// asserted: `cargo test -p webprobe-engine-base --test passive_parse_count --
/// --ignored --nocapture` (add `--release` for a number without debug
/// overhead; the counting test above is debug-only).
#[test]
#[ignore = "timing loop, run by hand"]
fn passive_audit_time_per_exchange() {
    let e = get_1k();
    let state = PassiveState::default();
    for _ in 0..200 {
        audit(&e, &state);
    }
    let n = 5_000u32;
    let mut best = std::time::Duration::MAX;
    for _ in 0..5 {
        let t = std::time::Instant::now();
        for _ in 0..n {
            audit(&e, &state);
        }
        best = best.min(t.elapsed() / n);
    }
    println!("passive audit, GET 1 KB HTML: best of 5 rounds {best:?} per exchange");
}
