//! `request_convert_body` and the issue-recording side of `discover_params`,
//! against a local server.

use std::io::{Read, Write};
use std::sync::mpsc;

use serde_json::{Value, json};

use crate::net::Shared;

/// Answers every request and hands each one, head and body, to the test.
fn server() -> (u16, mpsc::Receiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    webprobe_support::util::spawn_contained("convert-test-server", move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let Ok(n @ 1..) = s.read(&mut buf) else { break };
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if body.len() >= length {
                        break;
                    }
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&got).into_owned());
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            );
        }
    });
    (port, rx)
}

fn content(out: &Value) -> Value {
    assert_eq!(out["ok"], true, "{out}");
    out["content"].as_str().unwrap().parse().unwrap()
}

#[test]
fn a_converted_repeater_request_is_sent_with_its_new_type_and_length() {
    let (port, rx) = server();
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    let call = |name: &str, args: Value| {
        super::catalog::call(
            &shared,
            1,
            "test",
            "goal",
            std::slice::from_ref(&origin),
            name,
            args,
        )
    };
    let request = format!(
        "POST /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\nConnection: close\r\n\r\na[b]=12"
    );
    let id = content(&call(
        "repeater_create",
        json!({"host": "127.0.0.1", "port": port, "request": request}),
    ))["id"]
        .as_u64()
        .unwrap();
    let done = content(&call("request_convert_body", json!({"id": id, "to": "json"})));
    assert_eq!(done["updated_tab"], id, "{done}");
    let sent = call("repeater_send", json!({"id": id}));
    assert_eq!(sent["ok"], true, "{sent}");
    let seen = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
    assert!(seen.contains("Content-Type: application/json\r\n"), "{seen}");
    assert!(seen.contains("Content-Length: 16\r\n"), "{seen}");
    assert!(seen.ends_with(r#"{"a":{"b":"12"}}"#), "{seen}");

    let refused = call(
        "request_convert_body",
        json!({"request": "GET / HTTP/1.1\r\n\r\n", "to": "xml"}),
    );
    assert_eq!(refused["ok"], false, "{refused}");
}

#[test]
fn discover_params_records_what_it_finds_as_an_issue() {
    let (port, _rx) = server();
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    // The server answers the same whatever it is sent: nothing to record.
    let out = content(&super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "discover_params",
        json!({"url": format!("{origin}/a"), "location": "cookie", "words": ["debug"]}),
    ));
    assert_eq!(out["issues_recorded"], 0, "{out}");
    assert!(shared.issues.lock().is_empty());
}
