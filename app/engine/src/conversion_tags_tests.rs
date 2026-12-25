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
    assert_eq!(out("<@md5>abc</@md5>"), "900150983cd24fb0d6963f7d28e17f72");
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
    assert_eq!(out("<@base64-encode><@@a></@base64-encode>"), "PEBhPg==");
    for text in ["<@md5>", "</@x", "<@@y", "<@", "a<@!b"] {
        let escaped = escape(text.as_bytes());
        assert_eq!(
            expand(&escaped).unwrap().as_ref(),
            text.as_bytes(),
            "{text}"
        );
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
    let deep = |n: usize| format!("{}x{}", "<@rot13>".repeat(n), "</@rot13>".repeat(n));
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
        "POST /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 40\r\nConnection: close\r\n\r\nv=<@base64-encode>hello</@base64-encode>"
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

// ---------- Tags with arguments ----------

fn bytes(input: &str) -> Vec<u8> {
    expand(input.as_bytes()).unwrap().into_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn reason(input: &str) -> String {
    refused(input).to_string()
}

/// RFC 4231 section 4.2 and 4.3 (SHA-2) and RFC 2202 sections 2 and 3 (MD5,
/// SHA-1): test cases 1 and 2 of each, read from the RFCs.
#[test]
fn keyed_hashes_match_the_rfc_test_cases() {
    let twenty = "0b".repeat(20);
    for (tag, key, want) in [
        (
            "hmac-sha256",
            twenty.as_str(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            "hmac-sha384",
            twenty.as_str(),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        ),
        (
            "hmac-sha512",
            twenty.as_str(),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        (
            "hmac-sha1",
            twenty.as_str(),
            "b617318655057264e28bc0b6fb378c8ef146be00",
        ),
        (
            "hmac-md5",
            &"0b".repeat(16),
            "9294727a3638bb1c13f48ef8158bfc9d",
        ),
    ] {
        assert_eq!(
            out(&format!("<@{tag}(hex:{key})>Hi There</@{tag}>")),
            want,
            "{tag}"
        );
    }
    let text = "what do ya want for nothing?";
    for (tag, want) in [
        (
            "hmac-sha256",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            "hmac-sha384",
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
        ),
        (
            "hmac-sha512",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        ("hmac-sha1", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
        ("hmac-md5", "750c783e6ab0b503eaa86e310a5db738"),
    ] {
        assert_eq!(
            out(&format!("<@{tag}('Jefe')>{text}</@{tag}>")),
            want,
            "{tag}"
        );
    }
    // "raw" gives the bytes, for another tag to encode.
    assert_eq!(
        out(
            "<@base64-encode><@hmac-md5(Jefe,raw)>what do ya want for nothing?</@hmac-md5></@base64-encode>"
        ),
        "dQx4PmqwtQPqqG4xCl23OA=="
    );
    assert!(reason("<@hmac-md5(k,b64)>x</@hmac-md5>").contains("hex or raw"));
}

/// AES-CBC: RFC 3602 section 4, cases 1 and 2. AES-ECB: FIPS 197 appendix
/// C.1 and C.3. AES-GCM: RFC 7520 section 5.6 (figures 72 and 130 to 135),
/// whose additional data is the token's protected header.
#[test]
fn aes_matches_the_published_vectors() {
    let cbc = |key: &str, iv: &str, plain: &str| {
        hex(&bytes(&format!(
            "<@aes-encrypt(hex:{key},'AES/CBC/NoPadding',hex:{iv})>{plain}</@aes-encrypt>"
        )))
    };
    assert_eq!(
        cbc(
            "06a9214036b8a15b512e03d534120006",
            "3dafba429d9eb430b422da802c9fac41",
            "Single block msg"
        ),
        "e353779c1079aeb82708942dbe77181a"
    );
    let two_blocks = "<@ascii-hex-decode>000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f</@ascii-hex-decode>";
    let key = "c286696d887c9aa0611bbb3e2025a45a";
    let iv = "562e17996d093d28ddb3ba695a2e6f58";
    let case_2 = "d296cd94c2cccf8a3a863028b5e1dc0a7586602d253cfff91b8266bea6d61ab1";
    assert_eq!(cbc(key, iv, two_blocks), case_2);
    // With padding the same blocks come first, and one block of padding after.
    let padded = hex(&bytes(&format!(
        "<@aes-encrypt(hex:{key},CBC,hex:{iv})>{two_blocks}</@aes-encrypt>"
    )));
    assert!(padded.starts_with(case_2) && padded.len() == 96, "{padded}");
    assert_eq!(
        out(&format!(
            "<@aes-decrypt(hex:{key},'AES/CBC/NoPadding',hex:{iv})><@ascii-hex-decode>e353779c1079aeb82708942dbe77181a</@ascii-hex-decode></@aes-decrypt>"
        ).replace(key, "06a9214036b8a15b512e03d534120006").replace(iv, "3dafba429d9eb430b422da802c9fac41")),
        "Single block msg"
    );

    let block = "<@ascii-hex-decode>00112233445566778899aabbccddeeff</@ascii-hex-decode>";
    for (key, want) in [
        (
            "000102030405060708090a0b0c0d0e0f",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ] {
        let made = bytes(&format!(
            "<@aes-encrypt(hex:{key},'AES/ECB/NoPadding')>{block}</@aes-encrypt>"
        ));
        assert_eq!(hex(&made), want);
    }

    let quote = "You can trust us to stick with you through thick and thin\u{2013}to the bitter end. And you can trust us to keep any secret of yours\u{2013}closer than you keep it yourself. But you cannot trust us to let you face trouble alone, and go off without a word. We are your friends, Frodo.";
    let args = "base64:XctOhJAkA-pD9Lh7ZgW_2A,'AES/GCM/NoPadding',base64:refa467QzzKx6QAB,eyJhbGciOiJkaXIiLCJraWQiOiI3N2M3ZTJiOC02ZTEzLTQ1Y2YtODY3Mi02MTdiNWI0NTI0M2EiLCJlbmMiOiJBMTI4R0NNIn0";
    let ciphertext = "JW_i_f52hww_ELQPGaYyeAB6HYGcR559l9TYnSovc23XJoBcW29rHP8yZOZG7YhLpT1bjFuvZPjQS-m0IFtVcXkZXdH_lr_FrdYt9HRUYkshtrMmIUAyGmUnd9zMDB2n0cRDIHAzFVeJUDxkUwVAE7_YGRPdcqMyiBoCO-FBdE-Nceb4h3-FtBP-c_BIwCPTjb9o0SbdcdREEMJMyZBH8ySWMVi1gPD9yxi-aQpGbSv_F9N4IZAxscj5g-NJsUPbjk29-s7LJAGb15wEBtXphVCgyy53CoIKLHHeJHXex45Uz9aKZSRSInZI-wjsY0yu3cT4_aQ3i1o-tiE-F8Ios61EKgyIQ4CWao8PFMj8TTnp";
    let tag = "vbb32Xvllea2OtmHAdccRQ";
    use base64::Engine;
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let sealed = bytes(&format!("<@aes-encrypt({args})>{quote}</@aes-encrypt>"));
    let (c, t) = sealed.split_at(sealed.len() - 16);
    assert_eq!(url.encode(c), ciphertext);
    assert_eq!(url.encode(t), tag);
    let standard = base64::engine::general_purpose::STANDARD.encode(&sealed);
    assert_eq!(
        out(&format!(
            "<@aes-decrypt({args})><@base64-decode>{standard}</@base64-decode></@aes-decrypt>"
        )),
        quote
    );
}

#[test]
fn aes_says_what_is_wrong_with_its_arguments() {
    let run = |args: &str| {
        reason(&format!(
            "<@aes-encrypt({args})>0123456789abcdef</@aes-encrypt>"
        ))
    };
    assert!(run("short").contains("16, 24 or 32 bytes, not 5"));
    assert!(run("0123456789abcdef,CBC,short").contains("vector of 16 bytes, not 5"));
    assert!(run("0123456789abcdef,CTR").contains("CBC, ECB or GCM"));
    assert!(run("0123456789abcdef,'AES/GCM/PKCS5Padding'").contains("padding"));
    assert!(run("0123456789abcdef,ECB,0123456789abcdef").contains("no initialization vector"));
    assert!(run("0123456789abcdef,GCM,short").contains("12 bytes"));
    assert!(run("hex:zz").contains("not hex"));
    assert!(
        reason("<@aes-encrypt(0123456789abcdef,'AES/ECB/NoPadding')>abc</@aes-encrypt>")
            .contains("not whole blocks")
    );
    let wrong = "<@aes-decrypt(0123456789abcdeX,ECB)><@aes-encrypt(0123456789abcdef,ECB)>secret</@aes-encrypt></@aes-decrypt>";
    assert!(reason(wrong).contains("padding is wrong"));
    // The default is CBC with padding, and it reads back.
    let round = "<@aes-decrypt(0123456789abcdef,CBC,fedcba9876543210)><@aes-encrypt(0123456789abcdef,CBC,fedcba9876543210)>secret</@aes-encrypt></@aes-decrypt>";
    assert_eq!(out(round), "secret");
}

#[test]
fn arguments_are_quoted_text_or_bare_words() {
    assert_eq!(out("<@replace('a b', \"c,d\")>xa by</@replace>"), "xc,dy");
    assert_eq!(out(r"<@replace('\'', '\x41\n')>it's</@replace>"), "itA\ns");
    assert_eq!(out("<@replace( a , b )>banana</@replace>"), "bbnbnb");
    assert_eq!(out("<@REPEAT(3)>ab</@repeat>"), "ababab");
    assert_eq!(out("<@substring(2,4)>abcdef</@substring>"), "cd");
    assert_eq!(out("<@substring(4)>abcdef</@substring>"), "ef");
    assert_eq!(out("<@substring(9,2)>abcdef</@substring>"), "");
    assert_eq!(
        out("<@uppercase>aB</@uppercase><@lowercase()>aB</@lowercase>"),
        "ABab"
    );
    assert_eq!(out("<@length>h\u{e9}</@length>"), "3");
    assert_eq!(hex(&bytes("<@xor(hex:ff00)>\x0f\x0f\x0f</@xor>")), "f00ff0");
    // A key that begins like a prefix is written with text: in front.
    assert_eq!(hex(&bytes("<@xor('text:hex:')>\0\0\0</@xor>")), "686578");

    assert_eq!(
        reason("<@repeat>x</@repeat>"),
        "the arguments of conversion tag <@repeat> at line 1, column 1 cannot be read: it takes 1 argument, and none is given"
    );
    assert!(reason("<@replace(a)>x</@replace>").contains("takes 2 arguments, and 1 is given"));
    assert!(
        reason("<@hmac-md5(a,b,c)>x</@hmac-md5>")
            .contains("takes 1 to 2 arguments, and 3 are given")
    );
    assert!(reason("<@repeat('3)>x</@repeat>").contains("quoted argument is not closed"));
    assert!(reason("<@repeat(3 4)>x</@repeat>").contains("separated by commas"));
    assert!(reason(r"<@replace('\q',a)>x</@replace>").contains("backslash"));
    assert!(reason("<@repeat(x)>a</@repeat>").contains("not a whole number"));
    assert!(matches!(
        refused("<@repeat(3)x</@repeat>"),
        TagError::Unfinished { .. }
    ));
    assert!(matches!(
        refused("<@uppercase>x</@lowercase>"),
        TagError::Mismatched { .. }
    ));
    // A Decoder operation still takes none.
    assert!(matches!(
        refused("<@md5()>x</@md5>"),
        TagError::Argument { .. }
    ));
}

#[test]
fn the_jwt_tag_signs_its_text_as_claims() {
    use base64::Engine;
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let token = out(r#"<@jwt(HS256,'secret')>{"sub":"alice"}</@jwt>"#);
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(
        url.decode(parts[0]).unwrap(),
        br#"{"alg":"HS256","typ":"JWT"}"#
    );
    assert_eq!(url.decode(parts[1]).unwrap(), br#"{"sub":"alice"}"#);
    let parsed = webprobe_support::jwt::Jwt::parse(&token).unwrap();
    assert_eq!(
        webprobe_support::jwt::weak_secret(&parsed, ["no", "secret"]),
        Some("secret".to_string())
    );
    assert!(out("<@jwt(none)>{}</@jwt>").ends_with('.'));
    assert!(reason("<@jwt(RS256,k)>{}</@jwt>").contains("HS256, HS384, HS512 or none"));
}

#[test]
fn a_result_over_the_limit_is_refused_before_it_is_made() {
    let started = std::time::Instant::now();
    assert!(reason("<@repeat(99999999999)>abcdefgh</@repeat>").contains("16 MiB limit"));
    let nested = "<@repeat(4096)><@repeat(4096)><@repeat(4096)>a</@repeat></@repeat></@repeat>";
    assert!(reason(nested).contains("16 MiB"));
    assert!(started.elapsed() < Duration::from_secs(5));
}

// ---------- The user's own tags ----------

fn tag(name: &str, params: &[&str], body: &str) -> CustomTag {
    CustomTag {
        name: name.into(),
        params: params.iter().map(|p| (*p).to_string()).collect(),
        body: body.into(),
        note: String::new(),
    }
}

fn with(library: &Library, input: &str) -> Result<String, String> {
    expand_with(input.as_bytes(), library)
        .map(|out| String::from_utf8_lossy(&out).into_owned())
        .map_err(|e| e.to_string())
}

#[test]
fn a_tag_is_defined_from_other_tags_with_its_text_and_arguments() {
    let library = Library::new(&[
        tag(
            "sign",
            &["key"],
            "<@base64-encode><@hmac-md5($key,raw)>$input</@hmac-md5></@base64-encode>",
        ),
        tag(
            "price",
            &["currency", "cents"],
            "$currency $input.$cents costs $$5",
        ),
        // Tags may use tags defined after them.
        tag(
            "twice",
            &[],
            "<@shout>$input</@shout><@shout>$input</@shout>",
        ),
        tag("shout", &[], "<@uppercase>$input</@uppercase>!"),
    ]);
    assert!(library.problems().is_empty(), "{:?}", library.problems());
    assert_eq!(
        with(
            &library,
            "s=<@sign('Jefe')>what do ya want for nothing?</@sign>"
        )
        .unwrap(),
        "s=dQx4PmqwtQPqqG4xCl23OA=="
    );
    assert_eq!(
        with(&library, "<@price(EUR, 50)>12</@price>").unwrap(),
        "EUR 12.50 costs $5"
    );
    assert_eq!(
        with(&library, "<@Twice>a<@rot13>b</@rot13></@twice>").unwrap(),
        "AO!AO!"
    );
    // Without the library the names mean nothing.
    assert!(matches!(
        refused("<@shout>a</@shout>"),
        TagError::Unknown { .. }
    ));
    let e = with(&library, "<@sign>x</@sign>").unwrap_err();
    assert!(e.contains("takes 1 argument, and none is given"), "{e}");
    assert_eq!(
        wrap_custom(&tag("price", &["currency", "cents"], ""), "12"),
        "<@price('currency','cents')>12</@price>"
    );
}

#[test]
fn text_and_arguments_put_into_a_definition_are_never_read_as_tags() {
    let library = Library::new(&[tag("wrap", &["a"], "[$a|$input]")]);
    // What looks like a tag in the argument or the text stays text: only
    // the request's own tags and the definition's are tags.
    assert_eq!(
        with(
            &library,
            "<@wrap('<@md5>x</@md5>')><@@rot13>y</@@rot13> $input $a</@wrap>"
        )
        .unwrap(),
        "[<@md5>x</@md5>|<@rot13>y</@rot13> $input $a]"
    );
    // A dollar in a request is only a dollar.
    assert_eq!(out("$input $$ <@rot13>$a</@rot13>"), "$input $$ $n");
}

#[test]
fn a_definition_that_cannot_be_used_is_named_and_the_others_work() {
    let library = Library::new(&[
        tag("ok", &[], "<@rot13>$input</@rot13>"),
        tag("md5", &[], "$input"),
        tag("hmac-sha256", &[], "$input"),
        tag("1st", &[], "$input"),
        tag("ok", &[], "again"),
        tag("open", &[], "<@rot13>$input"),
        tag("stranger", &[], "<@nobody>$input</@nobody>"),
        tag("params", &["input"], "$input"),
        tag("same", &["a", "a"], "$a"),
        tag("arg", &["a"], "<@repeat($b)>$input</@repeat>"),
        tag("me", &[], "<@me>$input</@me>"),
        tag("ping", &[], "<@pong>$input</@pong>"),
        tag("pong", &[], "<@ping>$input</@ping>"),
    ]);
    let problems: std::collections::HashMap<String, String> =
        library.problems().into_iter().collect();
    assert_eq!(with(&library, "<@ok>abc</@ok>").unwrap(), "nop");
    assert!(library.problem("ok").is_none());
    assert_eq!(problems.len(), 12, "{problems:?}");
    assert!(problems["ok"].contains("defined twice"));
    assert!(problems["md5"].contains("built-in tag"));
    assert!(problems["hmac-sha256"].contains("built-in tag"));
    assert!(problems["1st"].contains("starts with a letter"));
    assert!(problems["open"].contains("never closed"));
    assert!(problems["stranger"].contains("unknown conversion tag <@nobody>"));
    assert!(problems["params"].contains("cannot name an argument"));
    assert!(problems["same"].contains("two arguments are named a"));
    assert!(problems["arg"].contains("$b is not a parameter"));
    assert_eq!(problems["me"], "it uses itself");
    assert_eq!(problems["ping"], "it uses itself through <@pong>");
    assert_eq!(problems["pong"], "it uses itself through <@ping>");
    let e = with(&library, "a\n <@ping>x</@ping>").unwrap_err();
    assert_eq!(
        e,
        "conversion tag <@ping> at line 2, column 2 failed: its definition cannot be used: it uses itself through <@pong>"
    );
    // A failure inside a definition names both places.
    let library = Library::new(&[tag("unb64", &[], "<@base64-decode>$input</@base64-decode>")]);
    let e = with(&library, "<@unb64>!!</@unb64>").unwrap_err();
    assert!(
        e.starts_with("conversion tag <@unb64> at line 1, column 1 failed: in its definition, conversion tag <@base64-decode> at line 1, column 1 failed:"),
        "{e}"
    );
}

/// A file from someone else may define tags that multiply work. They are
/// read without being run, and running them stops at the limits.
#[test]
fn tags_that_multiply_work_stop_at_the_limits() {
    let ten = |inner: &str| format!("<@{inner}>$input</@{inner}>").repeat(10);
    let mut tags = vec![tag("t0", &[], "<@rot13>$input</@rot13>")];
    for level in 1..=8 {
        tags.push(tag(
            &format!("t{level}"),
            &[],
            &ten(&format!("t{}", level - 1)),
        ));
    }
    // Ten to the eighth uses of rot13, and a megabyte doubled twelve times.
    tags.push(tag("double", &[], "$input$input"));
    let started = std::time::Instant::now();
    let library = Library::new(&tags);
    assert!(library.problems().is_empty(), "{:?}", library.problems());
    assert_eq!(with(&library, "<@t2>a</@t2>").unwrap().len(), 100);
    let e = with(&library, "x<@t8>a</@t8>").unwrap_err();
    assert_eq!(
        e,
        "the conversion tags at line 1, column 2 take more than 10000 steps"
    );
    let megabyte = "a".repeat(1 << 20);
    let doubled = format!(
        "{}{megabyte}{}",
        "<@double>".repeat(12),
        "</@double>".repeat(12)
    );
    let e = with(&library, &doubled).unwrap_err();
    assert!(e.contains("over the 16 MiB limit"), "{e}");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );

    // Custom tags in one another are as deep as tags in a request may be.
    let mut chain = vec![tag("c0", &[], "$input")];
    for level in 1..=MAX_DEPTH {
        chain.push(tag(
            &format!("c{level}"),
            &[],
            &format!("<@c{0}>$input</@c{0}>", level - 1),
        ));
    }
    let library = Library::new(&chain);
    assert_eq!(
        with(&library, &format!("<@c{0}>a</@c{0}>", MAX_DEPTH - 1)).unwrap(),
        "a"
    );
    let e = with(&library, &format!("\n<@c{0}>a</@c{0}>", MAX_DEPTH)).unwrap_err();
    assert_eq!(
        e,
        "conversion tags at line 2, column 1 are nested more than 16 deep"
    );
}

#[test]
fn the_projects_tags_are_read_from_a_file_without_running_and_used_by_a_send() {
    let shared = Shared::in_memory();
    // A project or options file is JSON: a tag in it is three strings.
    let file = serde_json::json!({"project_options": {"misc": {
        "repeater_expand_conversion_tags": true,
        "conversion_tags": [
            {"name": "sign", "params": ["key"], "body": "<@hmac-md5($key)>$input</@hmac-md5>"},
            {"name": "bomb", "body": "<@repeat(99999999)>$input</@repeat>"},
            {"name": "loop", "body": "<@loop>$input</@loop>"},
            {"name": "sign", "body": "second"},
            {"body": "no name", "script": "os.system('id')", "language": "python"}
        ]
    }}});
    let mut settings = tool_settings::get(&shared);
    let mut notes = Vec::new();
    assert!(tool_settings::apply_options(
        &file,
        &mut settings,
        &mut notes
    ));
    assert_eq!(settings.custom_tags.len(), 5);
    assert!(notes.is_empty(), "{notes:?}");
    tool_settings::set(&shared, settings.clone());
    // Reading them ran nothing; the ones that cannot be used are named.
    let problems = library(&shared).problems();
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert!(problems.contains(&("loop".to_string(), "it uses itself".to_string())));

    let request = b"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\ns=<@sign(Jefe)>what do ya want for nothing?</@sign>";
    let sent = prepare(&shared, TagTool::Repeater, request, true).unwrap();
    assert_eq!(
        sent.as_ref(),
        b"POST / HTTP/1.1\r\nContent-Length: 34\r\n\r\ns=750c783e6ab0b503eaa86e310a5db738"
    );
    let bomb = b"<@bomb>aaaaaaaa</@bomb>";
    let e = prepare(&shared, TagTool::Repeater, bomb, true).unwrap_err();
    assert!(e.to_string().contains("16 MiB limit"), "{e}");
    // The same library serves until the definitions change.
    assert!(Arc::ptr_eq(&library(&shared), &library(&shared)));
    settings.custom_tags.truncate(1);
    tool_settings::set(&shared, settings.clone());
    assert!(prepare(&shared, TagTool::Repeater, bomb, true).is_err());
    assert!(library(&shared).problems().is_empty());

    // The tags go out with the project's options and come back.
    let mut tree = serde_json::json!({});
    tool_settings::add_options(&mut tree, &settings);
    assert_eq!(tree["misc"]["conversion_tags"][0]["name"], "sign");
    let saved = serde_json::to_string(&settings).unwrap();
    let back: ToolSettings = serde_json::from_str(&saved).unwrap();
    assert_eq!(back.custom_tags, settings.custom_tags);
    // A project saved before there were custom tags has none.
    let old: ToolSettings = serde_json::from_str(r#"{"repeater_expand_tags":true}"#).unwrap();
    assert!(old.custom_tags.is_empty() && old.repeater_expand_tags);
}

#[cfg(feature = "agent")]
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
