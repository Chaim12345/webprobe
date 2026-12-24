//! Unit tests for connection-header rewriting, keep-alive reuse decisions
//! and request cookie replacement.

use super::*;

fn text(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap()
}

#[test]
fn set_connection_replaces_every_connection_header_with_one() {
    let req = b"GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nAccept: */*\r\nconnection: Upgrade\r\n\r\n";
    assert_eq!(
        text(set_connection(req, "close")),
        "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    );
}

#[test]
fn set_connection_adds_the_header_when_absent_and_keeps_the_body() {
    let req = b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc";
    assert_eq!(
        text(set_connection(req, "keep-alive")),
        "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nabc"
    );
}

#[test]
fn set_connection_does_not_touch_similarly_named_headers() {
    let req = b"GET / HTTP/1.1\r\nProxy-Connection: x\r\nX-Connection: y\r\n\r\n";
    let out = text(set_connection(req, "close"));
    assert!(out.contains("Proxy-Connection: x\r\n"));
    assert!(out.contains("X-Connection: y\r\n"));
    assert!(out.ends_with("Connection: close\r\n\r\n"));
}

/// Everything but the `Connection` value goes out as written (#1821).
#[test]
fn set_connection_keeps_every_other_byte() {
    let raw = b"GET /caf\xE9 HTTP/1.1\nX-Name: Jos\xE9\nConnection: Keep-Alive\n\n\xFF\r\n";
    assert_eq!(set_connection(raw, "keep-alive"), raw, "nothing to change");
    assert_eq!(
        set_connection(raw, "close"),
        b"GET /caf\xE9 HTTP/1.1\nX-Name: Jos\xE9\nConnection: close\n\n\xFF\r\n"
    );
    assert_eq!(
        set_connection(b"GET /\xE9 HTTP/1.1\nHost: h\n\n", "close"),
        b"GET /\xE9 HTTP/1.1\nHost: h\nConnection: close\n\n"
    );
}

#[test]
fn set_connection_keeps_the_other_names_in_the_header() {
    let with = |lines: &str| format!("GET / HTTP/1.1\r\n{lines}Host: h\r\n\r\n");
    for (value, before, after) in [
        (
            "close",
            "Connection: close, X-Real-IP\r\n",
            "Connection: close, X-Real-IP\r\n",
        ),
        (
            "keep-alive",
            "Connection: close, X-Real-IP\r\n",
            "Connection: keep-alive, X-Real-IP\r\n",
        ),
        (
            "close",
            "Connection: X-A,\r\n X-B\r\n",
            "Connection: close, X-A, X-B\r\n",
        ),
        (
            "close",
            "Connection: Upgrade, HTTP2-Settings\r\n",
            "Connection: close\r\n",
        ),
        // A second header keeps its names and loses what contradicts.
        (
            "close",
            "Connection: close\r\nconnection: X-A\r\nConnection: keep-alive, X-B\r\n",
            "Connection: close\r\nconnection: X-A\r\nConnection: X-B\r\n",
        ),
    ] {
        assert_eq!(
            text(set_connection(with(before).as_bytes(), value)),
            with(after),
            "{value} on {before:?}"
        );
    }
}

#[test]
fn http_1_0_reuse_needs_an_explicit_keep_alive() {
    assert!(!response_headers_allow_reuse(
        b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi"
    ));
    assert!(response_headers_allow_reuse(
        b"HTTP/1.0 200 OK\r\nConnection: Keep-Alive\r\nContent-Length: 2\r\n\r\nhi"
    ));
}

#[test]
fn http_1_1_reuse_is_allowed_unless_the_response_says_close() {
    assert!(response_headers_allow_reuse(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
    ));
    assert!(!response_headers_allow_reuse(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi"
    ));
    assert!(!response_headers_allow_reuse(
        b"HTTP/1.1 200 OK\r\nconnection: Close\r\nContent-Length: 2\r\n\r\nhi"
    ));
}

#[test]
fn header_check_does_not_judge_body_framing() {
    // Body framing is decided by the authoritative read_message outcome, not
    // here: a short chunked body or a too-long Content-Length is still
    // "headers allow reuse".
    assert!(response_headers_allow_reuse(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n"
    ));
    assert!(response_headers_allow_reuse(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi"
    ));
}

#[test]
fn bodyless_statuses_pass_the_header_check() {
    assert!(response_headers_allow_reuse(
        b"HTTP/1.1 204 No Content\r\n\r\n"
    ));
    assert!(response_headers_allow_reuse(
        b"HTTP/1.1 304 Not Modified\r\n\r\n"
    ));
}
