// The tests of `conversion_tags::tests` that go through the tools.

use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::net::Shared;
use crate::tool_settings;

/// Answers every request and hands each one to the test.
fn server() -> (u16, mpsc::Receiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    webprobe_support::util::spawn_contained("tags-test-server", move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = s.read(&mut buf) {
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
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (port, rx)
}

fn tagged_post(port: u16) -> String {
    format!(
        "POST /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 40\r\nConnection: close\r\n\r\nv=<@base64-encode>hello</@base64-encode>"
    )
}

fn tool(shared: &std::sync::Arc<Shared>, port: u16, name: &str, args: Value) -> Value {
    let origin = format!("http://127.0.0.1:{port}");
    crate::agent::artex::catalog::call(
        shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        name,
        args,
    )
}

#[test]
fn the_agent_repeater_send_expands_only_with_the_switch_on() {
    let (port, rx) = server();
    let shared = Shared::in_memory();
    let send = || {
        tool(
            &shared,
            port,
            "repeater_send",
            json!({"host": "127.0.0.1", "port": port, "request": tagged_post(port)}),
        )
    };
    assert_eq!(send()["ok"], true);
    let seen = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(
        seen.ends_with("v=<@base64-encode>hello</@base64-encode>"),
        "{seen}"
    );

    let set = tool(
        &shared,
        port,
        "settings_set",
        json!({"repeater_expand_tags": true}),
    );
    assert_eq!(set["ok"], true, "{set}");
    assert!(switched_on(&shared, TagTool::Repeater));
    assert!(!switched_on(&shared, TagTool::Intruder));
    let sent = send();
    assert_eq!(sent["ok"], true, "{sent}");
    let seen = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(seen.contains("Content-Length: 10\r\n"), "{seen}");
    assert!(seen.ends_with("\r\n\r\nv=aGVsbG8="), "{seen}");
    let rows = shared.history.proxied_snapshot();
    assert!(
        rows.iter()
            .any(|e| e.note.as_deref().is_some_and(|n| n.ends_with(MARK))),
        "the history row is marked"
    );

    let bad = tool(
        &shared,
        port,
        "repeater_send",
        json!({"host": "127.0.0.1", "port": port, "request": "GET /<@nope> HTTP/1.1\r\n\r\n"}),
    );
    assert_eq!(bad["ok"], false, "{bad}");
    assert!(bad.to_string().contains("unknown conversion tag"), "{bad}");
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
}

#[test]
fn the_tags_expand_tool_converts_text_without_sending() {
    let shared = Shared::in_memory();
    let done = tool(
        &shared,
        1,
        "tags_expand",
        json!({"text": "a <@base64-encode>hi</@base64-encode>"}),
    );
    assert_eq!(done["ok"], true, "{done}");
    let content: Value = done["content"].as_str().unwrap().parse().unwrap();
    assert_eq!(content["result"], "a aGk=");
    let bad = tool(&shared, 1, "tags_expand", json!({"text": "<@md5>"}));
    assert_eq!(bad["ok"], false, "{bad}");
}

#[test]
fn the_tools_define_list_use_and_remove_a_tag() {
    let shared = Shared::in_memory();
    let call = |name: &str, args: Value| {
        let done = tool(&shared, 1, name, args);
        let content = done["content"].as_str().unwrap_or_default().to_string();
        (
            done["ok"] == true,
            content.parse::<Value>().unwrap_or(Value::String(content)),
        )
    };
    let (ok, defined) = call(
        "conversion_tags_edit",
        json!({"action": "set", "name": "sign", "params": ["key"],
               "body": "<@hmac-md5($key)>$input</@hmac-md5>", "note": "request signature"}),
    );
    assert!(ok, "{defined}");
    let (ok, listed) = call("conversion_tags_edit", json!({"action": "list"}));
    assert!(ok, "{listed}");
    assert_eq!(listed["tags"][0]["use"], "<@sign('key')>text</@sign>");
    assert_eq!(listed["tags"][0]["note"], "request signature");
    let with_arguments = listed["tags_with_arguments"].to_string();
    assert!(
        with_arguments
            .contains("<@aes-encrypt('key','AES/CBC/PKCS5Padding','iv')>text</@aes-encrypt>")
    );
    assert!(with_arguments.contains("<@uppercase>text</@uppercase>"));

    let (ok, expanded) = call(
        "tags_expand",
        json!({"text": "<@sign(Jefe)>what do ya want for nothing?</@sign>"}),
    );
    assert!(ok, "{expanded}");
    assert_eq!(expanded["result"], "750c783e6ab0b503eaa86e310a5db738");

    // What cannot be used is not saved.
    for (name, body, why) in [
        ("md5", "$input", "built-in tag"),
        ("again", "<@again>$input</@again>", "uses itself"),
        ("bad", "<@nope>$input</@nope>", "unknown conversion tag"),
    ] {
        let (ok, refused) = call(
            "conversion_tags_edit",
            json!({"action": "set", "name": name, "body": body}),
        );
        assert!(!ok && refused.to_string().contains(why), "{refused}");
    }
    assert_eq!(tool_settings::get(&shared).custom_tags.len(), 1);
    let (ok, removed) = call(
        "conversion_tags_edit",
        json!({"action": "remove", "name": "SIGN"}),
    );
    assert!(ok, "{removed}");
    assert!(tool_settings::get(&shared).custom_tags.is_empty());
    let (ok, _) = call("tags_expand", json!({"text": "<@sign(k)>x</@sign>"}));
    assert!(!ok);
}
