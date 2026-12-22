use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::Duration;

#[cfg(feature = "agent")]
use serde_json::{Value, json};

use super::*;
use crate::tool_settings::{self, ToolSettings};

fn out(input: &str) -> String {
    String::from_utf8(expand(input.as_bytes()).unwrap().into_owned()).unwrap()
}

fn refused(input: &str) -> TagError {
    match expand(input.as_bytes()) {
        Ok(got) => panic!("expanded to {got:?}"),
        Err(e) => e,
    }
}

fn switch(shared: &Shared, repeater: bool, intruder: bool) {
    tool_settings::set(
        shared,
        ToolSettings {
            repeater_expand_tags: repeater,
            intruder_expand_tags: intruder,
            ..tool_settings::get(shared)
        },
    );
}

#[test]
fn each_kind_of_tag_converts_its_text() {
    assert_eq!(out("<@base64-encode>hi</@base64-encode>"), "aGk=");
    assert_eq!(out("<@base64-decode>aGk=</@base64-decode>"), "hi");
    assert_eq!(out("<@url-decode>a%20b</@url-decode>"), "a b");
    assert_eq!(out("<@html-decode>&lt;</@html-decode>"), "<");
    assert_eq!(out("<@rot13>abc</@rot13>"), "nop");
    assert_eq!(
        out("<@md5>abc</@md5>"),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    assert_eq!(
        out("<@hash:SHA-1>abc</@hash:SHA-1>"),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(out("<@BASE64-ENCODE>hi</@base64-encode>"), "aGk=");
}

#[test]
fn every_decoder_operation_has_a_tag_under_its_own_name() {
    let ops = decoder_ops::OP_NAMES
        .iter()
        .map(|(_, op)| *op)
        .chain(decoder_ops::hash_menu_ops());
    for op in ops {
        let name = name_of(op);
        assert_eq!(decoder_ops::parse_op(&name), Some(op), "{name}");
        let text = wrap(op, "");
        assert!(parse(text.as_bytes()).is_ok(), "{text}");
    }
}

#[test]
fn nested_tags_are_converted_innermost_first() {
    assert_eq!(
        out("a=<@base64-encode>x<@rot13>abc</@rot13>y</@base64-encode>&b=<@rot13>z</@rot13>"),
        "a=eG5vcHk=&b=m"
    );
}

#[test]
fn text_outside_tags_is_left_as_it_is() {
    let plain: &[u8] = b"GET /a<@ b</@ c<@1 \xff HTTP/1.1\r\n\r\n";
    assert!(matches!(expand(plain).unwrap(), Cow::Borrowed(b) if b == plain));
    assert!(!has_tags(plain));
    let mixed: &[u8] = b"\xff%41<@rot13>a</@rot13>\x00+";
    assert_eq!(expand(mixed).unwrap().as_ref(), b"\xff%41n\x00+");
}

#[test]
fn an_extra_at_sign_writes_text_that_looks_like_a_tag() {
    assert_eq!(out("<@@md5>x</@@md5>"), "<@md5>x</@md5>");
    assert_eq!(out("<@@@md5>"), "<@@md5>");
    assert_eq!(
        out("<@base64-encode><@@a></@base64-encode>"),
        "PEBhPg=="
    );
    for text in ["<@md5>", "</@x", "<@@y", "<@", "a<@!b"] {
        let escaped = escape(text.as_bytes());
        assert_eq!(expand(&escaped).unwrap().as_ref(), text.as_bytes(), "{text}");
    }
}

#[test]
fn an_operation_with_an_argument_in_brackets_is_refused() {
    assert!(matches!(
        refused("<@base64-encode(url)>a</@base64-encode>"),
        TagError::Argument { .. }
    ));
}

#[test]
fn errors_say_what_is_wrong_and_where() {
    assert_eq!(
        refused("a\nbc<@nope>x</@nope>").to_string(),
        "unknown conversion tag <@nope> at line 2, column 3"
    );
    assert_eq!(
        refused("<@md5>x").to_string(),
        "conversion tag <@md5> at line 1, column 1 is never closed"
    );
    assert!(matches!(refused("x</@md5>"), TagError::Unopened { .. }));
    assert!(matches!(
        refused("<@md5>x</@sha1>"),
        TagError::Mismatched { .. }
    ));
    assert!(matches!(refused("<@md5 x"), TagError::Unfinished { .. }));
    assert!(matches!(
        refused("<@base64-decode>!!</@base64-decode>"),
        TagError::Failed { .. }
    ));
}

#[test]
fn nesting_and_converted_size_are_bounded() {
    let deep = |n: usize| {
        format!(
            "{}x{}",
            "<@rot13>".repeat(n),
            "</@rot13>".repeat(n)
        )
    };
    assert!(expand(deep(MAX_DEPTH).as_bytes()).is_ok());
    assert!(matches!(
        refused(&deep(MAX_DEPTH + 1)),
        TagError::TooDeep { .. }
    ));
    // 1 MiB grows fourfold a level: the third level passes the limit.
    let grown = format!(
        "{}{}{}",
        "<@ascii-hex-encode>".repeat(3),
        "a".repeat(1 << 20),
        "</@ascii-hex-encode>".repeat(3)
    );
    assert!(matches!(refused(&grown), TagError::TooLarge { .. }));
}

#[test]
fn the_hook_does_nothing_until_the_tools_switch_is_on() {
    let shared = Shared::in_memory();
    let request = b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\n<@rot13>abc</@rot13>";
    let off = prepare(&shared, TagTool::Repeater, request, true).unwrap();
    assert!(matches!(off, Cow::Borrowed(_)));
    switch(&shared, false, true);
    let other = prepare(&shared, TagTool::Repeater, request, true).unwrap();
    assert!(matches!(other, Cow::Borrowed(_)));
    switch(&shared, true, false);
    let on = prepare(&shared, TagTool::Repeater, request, true).unwrap();
    assert_eq!(
        on.as_ref(),
        b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nnop"
    );
    let kept = prepare(&shared, TagTool::Repeater, request, false).unwrap();
    assert_eq!(
        kept.as_ref(),
        b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nnop"
    );
}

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

#[cfg(feature = "agent")]
fn tagged_post(port: u16) -> String {
    format!(
        "POST /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 1\r\nConnection: close\r\n\r\nv=<@base64-encode>hello</@base64-encode>"
    )
}

#[cfg(feature = "agent")]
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

#[cfg(feature = "agent")]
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
    assert!(seen.ends_with("v=<@base64-encode>hello</@base64-encode>"), "{seen}");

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
fn an_intruder_attack_converts_the_payload_inside_a_tag() {
    use crate::intruder_run::{AttackSettings, RetryConfig};
    use webprobe_intruder::intruder::{self, AttackType, PayloadSource};

    let (port, rx) = server();
    let template = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 1\r\nConnection: close\r\n\r\nv=<@base64-encode>§x§</@base64-encode>"
    );
    for on in [false, true] {
        let shared = Shared::in_memory();
        switch(&shared, false, on);
        let specs = intruder::resolve_specs(
            &Template::parse(&template).unwrap(),
            AttackType::Sniper,
            &[PayloadSource::SimpleList {
                items: vec!["hello".into()],
            }],
        )
        .unwrap();
        let mut settings = AttackSettings::default();
        settings.pool.max_concurrent = 1;
        settings.retry = RetryConfig {
            retries: 0,
            pause_ms: 0,
        };
        let _run = crate::intruder_run::start(
            shared,
            &template,
            AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            settings,
        )
        .unwrap();
        // A POST has no baseline request: only the payload's.
        let (body, length) = if on {
            ("v=aGVsbG8=", 10)
        } else {
            ("v=<@base64-encode>hello</@base64-encode>", 40)
        };
        let seen = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(seen.ends_with(&format!("\r\n\r\n{body}")), "{seen}");
        assert!(
            seen.contains(&format!("Content-Length: {length}\r\n")),
            "{seen}"
        );
    }
}

#[test]
fn a_payload_is_never_read_as_a_tag_and_a_bad_template_does_not_start() {
    let shared = Shared::in_memory();
    switch(&shared, false, true);
    let template = Template::parse("a=§x§&b=<@rot13>§y§</@rot13>").unwrap();
    let placed = place_payloads(
        &shared,
        &template,
        &[Some(b"<@md5>".as_slice()), Some(b"</@rot13>".as_slice())],
    );
    assert_eq!(
        prepare(&shared, TagTool::Intruder, &placed, false)
            .unwrap()
            .as_ref(),
        b"a=<@md5>&b=</@ebg13>"
    );
    let bad = Template::parse("a=<@md5>§x§").unwrap();
    assert!(matches!(
        check_template(&shared, &bad),
        Err(TagError::Unclosed { .. })
    ));
    switch(&shared, false, false);
    assert!(check_template(&shared, &bad).is_ok());
}

#[cfg(feature = "agent")]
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
