//! The vectors are published ones: HMAC-SHA-256 from RFC 4231, section 4.3
//! (test case 2), and Base64 from RFC 4648, section 10.

use std::io::{Read, Write};

use webprobe_analysis::rules::{CompiledMrRules, MessageContext, MrRule, MrScope};

use super::*;
use crate::conversion_tag_defs::CustomTag;
use crate::net::{Macro, SendContext, SessionRule, apply_session_rules_for};
use crate::tool_settings::{self, ToolSettings};

/// RFC 4231, test case 2.
const KEY: &str = "Jefe";
const DATA: &str = "what do ya want for nothing?";
const HMAC: &str = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
/// RFC 4648, section 10: BASE64("foobar").
const FOOBAR: &str = "Zm9vYmFy";

/// A shared state with the user's tag `sign`, which holds a key, and the
/// switches as given.
fn shared(match_replace: bool, session_rules: bool, intruder: bool) -> Arc<Shared> {
    let shared = Shared::in_memory();
    tool_settings::set(
        &shared,
        ToolSettings {
            match_replace_expand_tags: match_replace,
            session_rules_expand_tags: session_rules,
            intruder_expand_tags: intruder,
            custom_tags: vec![CustomTag {
                name: "sign".into(),
                body: format!("<@hmac-sha256('{KEY}')>$input</@hmac-sha256>"),
                ..CustomTag::default()
            }],
            ..tool_settings::get(&shared)
        },
    );
    shared
}

/// HMAC-SHA-256 of `text` under the key of the user's tag, as hex.
fn hmac_hex(text: &str) -> String {
    webprobe_support::jwt::hmac_named("sha256", KEY.as_bytes(), text.as_bytes())
        .map(|mac| mac.iter().map(|b| format!("{b:02x}")).collect())
        .unwrap()
}

fn rule(scope: MrScope, regex: bool, match_: &str, replacement: &str) -> MrRule {
    MrRule {
        match_: match_.into(),
        replacement: replacement.into(),
        is_regex: regex,
        ..MrRule::new(scope)
    }
}

/// `request` after `rules`, as the proxy applies them.
fn replaced(shared: &Shared, rules: Vec<MrRule>, request: &str) -> String {
    let ctx = MessageContext {
        host: "h.test",
        port: 80,
        secure: false,
        request: None,
    };
    let tags = rule_tags(shared);
    let made = tags.as_ref().map(|t| t as &dyn Replacements);
    String::from_utf8(CompiledMrRules::new(rules).apply_made(request.as_bytes(), &ctx, made))
        .unwrap()
}

fn logged(shared: &Shared) -> Vec<String> {
    let events = shared.events.lock().clone();
    events.iter().map(|e| format!("{e:?}")).collect()
}

#[test]
fn a_replacement_is_as_written_until_the_user_switches_tags_on_for_the_rules() {
    let request = "GET / HTTP/1.1\r\nHost: h.test\r\nX-Sig: old\r\n\r\n";
    let rules = || {
        vec![rule(
            MrScope::RequestHeader,
            false,
            "X-Sig: old",
            &format!("X-Sig: <@sign>{DATA}</@sign>"),
        )]
    };
    // The Repeater's and Intruder's switches are not this place's.
    let off = shared(false, true, true);
    assert!(rule_tags(&off).is_none());
    assert_eq!(
        replaced(&off, rules(), request),
        format!("GET / HTTP/1.1\r\nHost: h.test\r\nX-Sig: <@sign>{DATA}</@sign>\r\n\r\n")
    );
    let on = shared(true, false, false);
    assert_eq!(
        replaced(&on, rules(), request),
        format!("GET / HTTP/1.1\r\nHost: h.test\r\nX-Sig: {HMAC}\r\n\r\n")
    );
}

#[test]
fn a_header_the_rule_adds_and_each_scope_take_the_expanded_text() {
    let on = shared(true, false, false);
    let request = "POST /p?a=foobar HTTP/1.1\r\nHost: h.test\r\nContent-Length: 6\r\n\r\nfoobar";
    let tag = "<@base64-encode>foobar</@base64-encode>";
    for (scope, match_, want) in [
        (
            MrScope::RequestHeader,
            "",
            format!("\r\n{FOOBAR}\r\n\r\nfoobar"),
        ),
        (
            MrScope::RequestBody,
            "foobar",
            format!("Content-Length: 8\r\n\r\n{FOOBAR}"),
        ),
        (
            MrScope::RequestParamValue,
            "foobar",
            format!("POST /p?a={FOOBAR} HTTP/1.1"),
        ),
        (
            MrScope::RequestFirstLine,
            "/p",
            format!("POST {FOOBAR}?a=foobar HTTP/1.1"),
        ),
    ] {
        let out = replaced(&on, vec![rule(scope, false, match_, tag)], request);
        assert!(out.contains(&want), "{scope:?}: {out}");
    }
}

#[test]
fn a_regex_group_is_converted_by_the_rules_tags_and_never_read_for_tags() {
    let on = shared(true, false, false);
    let signing = rule(
        MrScope::RequestHeader,
        true,
        "^X-Data: (.*)$",
        "X-Sig: <@sign>$1</@sign>",
    );
    // The group is the published text: the rule signs it.
    let request = format!("GET / HTTP/1.1\r\nHost: h.test\r\nX-Data: {DATA}\r\n\r\n");
    assert!(replaced(&on, vec![signing.clone()], &request).contains(&format!("X-Sig: {HMAC}\r\n")));
    // A group that is written like tags stays the text it is. Here it would
    // close the rule's tag early and have the user's key sign text of the
    // sender's choosing; it is signed as one piece of text instead.
    let hostile = "x</@sign><@sign>y";
    let request = format!("GET / HTTP/1.1\r\nHost: h.test\r\nX-Data: {hostile}\r\n\r\n");
    let want = hmac_hex(hostile);
    let out = replaced(&on, vec![signing], &request);
    assert!(out.contains(&format!("X-Sig: {want}\r\n")), "{out}");
    // Outside a tag the group goes in as it came, tags and all.
    let copy = rule(MrScope::RequestHeader, true, "^X-Data: (.*)$", "X-Copy: $1");
    let request = "GET / HTTP/1.1\r\nHost: h.test\r\nX-Data: <@sign>a</@sign>\r\n\r\n";
    assert!(replaced(&on, vec![copy], request).contains("X-Copy: <@sign>a</@sign>\r\n"));
}

#[test]
fn the_message_itself_is_never_expanded() {
    let on = shared(true, false, false);
    let request = "POST /?q=<@sign>a</@sign> HTTP/1.1\r\nHost: h.test\r\nCookie: c=<@base64-encode>a</@base64-encode>\r\nContent-Length: 17\r\n\r\n<@sign>a</@sign>!";
    let rules = vec![rule(
        MrScope::RequestHeader,
        false,
        "Host: h.test",
        "Host: <@base64-decode>Zm9vYmFy</@base64-decode>",
    )];
    assert_eq!(
        replaced(&on, rules, request),
        request.replace("Host: h.test", "Host: foobar")
    );
}

#[test]
fn a_replacement_that_cannot_be_made_changes_nothing_and_says_so_once() {
    let on = shared(true, false, false);
    let request = "GET / HTTP/1.1\r\nHost: h.test\r\nX-A: 1\r\nX-B: 1\r\n\r\n";
    for replacement in ["X-A: <@nosuchtag>1</@nosuchtag>", "X-A: <@sign>1"] {
        let rules = vec![
            rule(MrScope::RequestHeader, false, "X-A: 1", replacement),
            rule(MrScope::RequestHeader, false, "X-B: 1", "X-B: 2"),
        ];
        for _ in 0..3 {
            // The rule after the broken one still works.
            assert_eq!(
                replaced(&on, rules.clone(), request),
                request.replace("X-B: 1", "X-B: 2")
            );
        }
    }
    let said: Vec<String> = logged(&on)
        .into_iter()
        .filter(|line| line.contains("changed nothing"))
        .collect();
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said.iter()
            .all(|line| line.contains("request rule 1, matching")),
        "{said:?}"
    );
    // A group that the rule's tag cannot convert: that match is left alone.
    let decode = rule(
        MrScope::RequestHeader,
        true,
        "^X-A: (.*)$",
        "X-A: <@ascii-hex-decode>$1</@ascii-hex-decode>",
    );
    let request = "GET / HTTP/1.1\r\nHost: h.test\r\nX-A: zz\r\n\r\n";
    assert_eq!(replaced(&on, vec![decode], request), request);
}

fn session_rule(action: &str, value: &str) -> SessionRule {
    SessionRule {
        action: action.into(),
        value: value.into(),
        tools: vec!["Scanner".into()],
        ..SessionRule::new()
    }
}

/// `request` after the session rules, as the scanner sends it.
fn sent(shared: &Shared, request: &str) -> String {
    let ctx = SendContext::capture();
    let out = apply_session_rules_for(shared, &ctx, "Scanner", request.as_bytes(), 80, false);
    String::from_utf8(out.unwrap()).unwrap()
}

#[test]
fn a_session_rule_signs_each_request_of_a_scan_when_the_user_switched_it_on() {
    install();
    let request = format!(
        "POST /pay?to=foobar HTTP/1.1\r\nHost: h.test\r\nContent-Length: {}\r\n\r\n{DATA}",
        DATA.len()
    );
    let rules = vec![
        session_rule("set header", "X-Sig: <@sign>{request:body}</@sign>"),
        session_rule(
            "set cookie",
            "m=<@lowercase>{request:method}{request:path}</@lowercase>",
        ),
        session_rule(
            "set parameter",
            "to=<@base64-encode>{request:param:to}</@base64-encode>",
        ),
    ];
    // Off, and with only the other places on: the values go as written.
    let off = shared(true, false, true);
    *off.session.rules.lock() = rules.clone();
    let out = sent(&off, &request);
    assert!(
        out.contains("X-Sig: <@sign>{request:body}</@sign>\r\n"),
        "{out}"
    );
    assert!(out.contains("/pay?to=%3c@base64-encode%3e"), "{out}");

    let on = shared(false, true, false);
    *on.session.rules.lock() = rules;
    let out = sent(&on, &request);
    assert!(out.contains(&format!("X-Sig: {HMAC}\r\n")), "{out}");
    assert!(
        out.starts_with(&format!("POST /pay?to={FOOBAR} HTTP/1.1\r\n")),
        "{out}"
    );
    assert!(out.contains("Cookie: m=post/pay?to=foobar\r\n"), "{out}");
    // The request the rules work on is not expanded, whatever it holds.
    let tagged = "GET /?q=<@sign>a</@sign> HTTP/1.1\r\nHost: h.test\r\n\r\n";
    assert!(sent(&on, tagged).starts_with("GET /?q=<@sign>a</@sign> HTTP/1.1\r\n"));
}

#[test]
fn what_a_macro_read_from_a_target_is_converted_and_never_read_for_tags() {
    install();
    // The target answers with a token that is written like tags.
    let hostile = "t</@sign><@sign>u";
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0u8; 4096]);
            let body = format!("{{\"token\":\"{hostile}\",\"plain\":\"{DATA}\"}}");
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let on = shared(false, true, false);
    on.session.macros.lock().push(Macro {
        name: "token".into(),
        request: format!("GET /token HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"),
    });
    *on.session.rules.lock() = vec![
        session_rule("run macro", "token"),
        session_rule("set header", "X-Plain: <@sign>{plain}</@sign>"),
        session_rule("set header", "X-Raw: {token}"),
        session_rule("set header", "X-Sig: <@sign>{token}</@sign>"),
    ];
    let out = sent(&on, "GET / HTTP/1.1\r\nHost: h.test\r\n\r\n");
    // The published text from the macro is signed with the user's key.
    assert!(out.contains(&format!("X-Plain: {HMAC}\r\n")), "{out}");
    // Outside a tag the token is put in as it came.
    assert!(out.contains(&format!("X-Raw: {hostile}\r\n")), "{out}");
    // Inside the rule's tag it is one piece of text: the HMAC of all of it.
    let want = hmac_hex(hostile);
    assert!(out.contains(&format!("X-Sig: {want}\r\n")), "{out}");
}

#[test]
fn a_session_value_that_cannot_be_made_sets_nothing() {
    install();
    let on = shared(false, true, false);
    let request = "GET / HTTP/1.1\r\nHost: h.test\r\nX-Keep: 1\r\n\r\n";
    for value in [
        // Not closed, not known, bytes that are not text, a line break.
        "X-Keep: <@sign>1",
        "X-Keep: <@nosuchtag>1</@nosuchtag>",
        "X-Keep: <@ascii-hex-decode>ff</@ascii-hex-decode>",
        "X-Keep: <@ascii-hex-decode>610d0a583a2031</@ascii-hex-decode>",
    ] {
        *on.session.rules.lock() = vec![session_rule("set header", value)];
        assert_eq!(sent(&on, request), request, "{value}");
    }
    let said = logged(&on);
    assert!(
        said.iter().any(|line| line.contains("changed nothing")),
        "{said:?}"
    );
}

#[test]
fn intruders_request_for_a_scan_has_its_tags_expanded_outside_the_positions() {
    let marked = "GET /?a=<@base64-encode>foobar</@base64-encode>&b=\u{a7}1\u{a7} HTTP/1.1\nHost: h.test\n\n";
    let off = shared(true, true, false);
    assert_eq!(marked_template(&off, marked).unwrap(), marked);
    let on = shared(false, false, true);
    assert_eq!(
        marked_template(&on, marked).unwrap(),
        format!("GET /?a={FOOBAR}&b=\u{a7}1\u{a7} HTTP/1.1\nHost: h.test\n\n")
    );
    // A position inside a tag: the scan would place its payload unconverted.
    let inside =
        "GET /?a=<@base64-encode>\u{a7}1\u{a7}</@base64-encode> HTTP/1.1\nHost: h.test\n\n";
    let why = marked_template(&on, inside).unwrap_err().0;
    assert!(why.contains("inside a conversion tag"), "{why}");
    // A tag may not make a position of its own.
    let makes =
        "GET /?a=<@url-decode>%C2%A7</@url-decode>&b=\u{a7}1\u{a7} HTTP/1.1\nHost: h.test\n\n";
    assert!(marked_template(&on, makes).is_err());
}

/// The replacement of a signing rule holds its key: the event log names the
/// rule by its place and comment, and quotes nothing of the replacement.
#[test]
fn the_event_log_names_a_rule_and_never_quotes_its_replacement() {
    let on = shared(true, false, false);
    let request = "GET / HTTP/1.1\r\nHost: h.test\r\nX-A: 1\r\n\r\n";
    let mut broken = rule(
        MrScope::RequestHeader,
        false,
        "X-A: 1",
        "X-A: <@hmac-sha256('s3cret-key')>1</@hmac-sha256><@nosuchtag>",
    );
    assert_eq!(replaced(&on, vec![broken.clone()], request), request);
    broken.comment = "sign the user".into();
    assert_eq!(
        replaced(
            &on,
            vec![rule(MrScope::RequestHeader, false, "no", "no"), broken],
            request
        ),
        request
    );
    let said = logged(&on).join("\n");
    assert!(said.contains("request rule 1, matching"), "{said}");
    assert!(
        said.contains("request rule 2 (\\\"sign the user\\\")"),
        "{said}"
    );
    assert!(
        said.contains("unknown conversion tag <@nosuchtag>"),
        "{said}"
    );
    assert!(
        !said.contains("s3cret-key") && !said.contains("hmac"),
        "{said}"
    );
}

/// Outside the body a tag may not make a line break out of text from
/// elsewhere: that would add a header line to the request.
#[test]
fn a_tag_does_not_add_a_line_to_the_head_of_the_request() {
    let on = shared(true, false, false);
    // "a\r\nX-Evil: 1" as hex, in a header the browser sent.
    let request = "POST /?p=610d0a583a31 HTTP/1.1\r\nHost: h.test\r\nX-Hex: 610d0a582d4576696c3a2031\r\nContent-Length: 12\r\n\r\n610d0a583a31";
    for (scope, match_) in [
        (MrScope::RequestHeader, "^X-Hex: (.*)$"),
        (MrScope::RequestParamValue, "^(.*)$"),
        (MrScope::RequestFirstLine, "(610d0a583a31)"),
    ] {
        let decode = rule(
            scope,
            true,
            match_,
            "<@ascii-hex-decode>$1</@ascii-hex-decode>",
        );
        assert_eq!(replaced(&on, vec![decode], request), request, "{scope:?}");
    }
    // A rule without a tag is not checked: with the switch on it changes
    // a message as it does with the switch off. Here a parameter of a form
    // body holds a raw line break, and the rule keeps it.
    let form = "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\nnote=a\nb";
    let keep = || vec![rule(MrScope::RequestParamValue, true, "(?s)^(.*)$", "[$1]")];
    let off = shared(false, false, false);
    let plain = replaced(&off, keep(), form);
    assert!(plain.ends_with("note=[a\nb]"), "{plain}");
    assert_eq!(replaced(&on, keep(), form), plain);
    // In the body a line break is only a byte of the body.
    let decode = rule(
        MrScope::RequestBody,
        true,
        "^(.*)$",
        "<@ascii-hex-decode>$1</@ascii-hex-decode>",
    );
    assert!(replaced(&on, vec![decode], request).ends_with("\r\n\r\na\r\nX:1"));
    let said = logged(&on).join("\n");
    assert!(said.contains("holds a line break"), "{said}");
}

/// What all the matches of one message convert is within one size limit.
#[test]
fn the_size_limit_is_for_the_whole_message() {
    let on = shared(true, false, false);
    // Each match converts 1 MiB; the limit is 16 MiB.
    let big = "a".repeat(1 << 20);
    let request = |lines: usize| {
        let body = format!("{big}\n").repeat(lines);
        format!(
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let upper = || {
        vec![rule(
            MrScope::RequestBody,
            true,
            "(?m)^(a+)$",
            "<@uppercase>$1</@uppercase>",
        )]
    };
    let few = replaced(&on, upper(), &request(3));
    assert!(few.ends_with(&format!("{}\n", "A".repeat(1 << 20))));
    let many = request(20);
    assert_eq!(replaced(&on, upper(), &many), many);
    assert!(logged(&on).join("\n").contains("MiB limit"));
}

/// Not a test of behaviour: how long a body rule with 100,000 matches in
/// 1 MB takes. Run with `--ignored --nocapture` to read the time.
#[test]
#[ignore = "a measurement, run by hand"]
fn measure_a_body_rule_with_many_matches() {
    let on = shared(true, false, false);
    let body = "id=12345\n".repeat(110_000);
    let request = format!(
        "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let rules = vec![rule(
        MrScope::RequestBody,
        true,
        "id=([0-9]+)",
        "id=<@base64-encode>$1</@base64-encode>",
    )];
    let started = std::time::Instant::now();
    let out = replaced(&on, rules, &request);
    eprintln!(
        "{} matches in {:?}",
        out.matches("id=MTIzNDU=").count(),
        started.elapsed()
    );
}

#[test]
fn a_response_rule_converts_with_its_tags_and_never_reads_those_of_the_response() {
    let on = shared(true, false, false);
    let off = shared(false, true, true);
    let response = "HTTP/1.1 200 OK\r\nX-A: foobar\r\nContent-Length: 34\r\n\r\n\
                    foobar <@base64-encode>a</@base64-encode>";
    let rules = || {
        vec![
            rule(
                MrScope::ResponseHeader,
                true,
                "^X-A: (.*)$",
                "X-A: <@base64-encode>$1</@base64-encode>",
            ),
            rule(
                MrScope::ResponseBody,
                true,
                "^foobar",
                "<@sign>$0</@sign><@ascii-hex-decode>0d0a</@ascii-hex-decode>",
            ),
        ]
    };
    let out = replaced(&on, rules(), response);
    assert!(out.contains(&format!("X-A: {FOOBAR}\r\n")), "{out}");
    let body = format!(
        "{}\r\n <@base64-encode>a</@base64-encode>",
        hmac_hex("foobar")
    );
    assert!(out.ends_with(&format!("\r\n\r\n{body}")), "{out}");
    assert!(
        out.contains(&format!("Content-Length: {}\r\n", body.len())),
        "{out}"
    );
    assert!(replaced(&off, rules(), response).contains("X-A: <@base64-encode>foobar</"));
    // A line break in the head is refused, and the event log names the list.
    let split = rule(
        MrScope::ResponseHeader,
        false,
        "X-A: foobar",
        "X-A: <@ascii-hex-decode>610d0a62</@ascii-hex-decode>",
    );
    assert_eq!(replaced(&on, vec![split], response), response);
    let said = logged(&on);
    assert!(
        said.iter()
            .any(|line| line.contains("response rule 1, matching") && line.contains("line break")),
        "{said:?}"
    );
}

/// A WebSocket message after `rules`, as the proxy applies them.
fn ws(shared: &Shared, rules: Vec<WsRule>, binary: bool, payload: &[u8]) -> Option<Vec<u8>> {
    let tags = rule_tags(shared);
    let made = tags.as_ref().map(|t| t as &dyn WsReplacements);
    webprobe_session::ws_rules::CompiledWsRules::new(rules).apply_made(true, binary, payload, made)
}

fn ws_regex(match_: &str, replacement: &str) -> WsRule {
    WsRule {
        is_simple_match: false,
        ..WsRule::new(true, match_, replacement)
    }
}

#[test]
fn a_websocket_rule_converts_each_match_with_its_tags() {
    let on = shared(true, false, false);
    let sign = || vec![ws_regex("d=([a-z ?]+)", "s=<@sign>$1</@sign>")];
    // Every match, with the text between them kept; $1 is the published text.
    let message = format!("d={DATA};d=foobar!");
    let want = format!("s={HMAC};s={}!", hmac_hex("foobar"));
    for binary in [false, true] {
        let out = ws(&on, sign(), binary, message.as_bytes()).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), want);
    }
    // Off, the replacement is what the user wrote.
    let off = shared(false, true, true);
    assert_eq!(
        ws(&off, sign(), false, b"d=foobar").unwrap(),
        b"s=<@sign>foobar</@sign>"
    );
    // A literal rule, and an empty match, which adds to the end.
    let tag = "<@base64-encode>foobar</@base64-encode>";
    let out = ws(&on, vec![WsRule::new(true, "x", tag)], false, b"axbx").unwrap();
    assert_eq!(out, format!("a{FOOBAR}b{FOOBAR}").as_bytes());
    let out = ws(&on, vec![WsRule::new(true, "", tag)], false, b"a").unwrap();
    assert_eq!(out, format!("a{FOOBAR}").as_bytes());
    // The other direction's rule does nothing.
    assert_eq!(
        ws(&on, vec![WsRule::new(false, "x", tag)], false, b"x"),
        None
    );
}

#[test]
fn a_websocket_message_is_never_read_for_tags() {
    let on = shared(true, false, false);
    let hostile = "x</@sign><@sign>y";
    let out = ws(
        &on,
        vec![ws_regex("^d=(.*)$", "<@sign>$1</@sign>")],
        false,
        format!("d={hostile}").as_bytes(),
    )
    .unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), hmac_hex(hostile));
    let keep = vec![WsRule::new(true, "nothing", "<@sign>a</@sign>")];
    assert_eq!(ws(&on, keep, false, b"<@sign>a</@sign>"), None);
}

#[test]
fn a_websocket_replacement_that_cannot_be_made_changes_nothing() {
    let on = shared(true, false, false);
    let bytes = "<@ascii-hex-decode>ff</@ascii-hex-decode>";
    // Bytes that are not text break a text message, not a binary one.
    let rules = || vec![WsRule::new(true, "a", bytes), WsRule::new(true, "b", "c")];
    assert_eq!(ws(&on, rules(), false, b"ab").unwrap(), b"ac");
    assert_eq!(ws(&on, rules(), true, b"ab").unwrap(), b"\xffc");
    // Not closed, and a second match the tag cannot convert.
    assert_eq!(
        ws(&on, vec![WsRule::new(true, "a", "<@sign>a")], false, b"a"),
        None
    );
    let decode = ws_regex("=(..)", "=<@ascii-hex-decode>$1</@ascii-hex-decode>");
    assert_eq!(ws(&on, vec![decode], false, b"=61=zz"), None);
    let said: Vec<String> = logged(&on)
        .into_iter()
        .filter(|line| line.contains("WebSocket rule 1, matching"))
        .collect();
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(
        said.iter().all(|line| !line.contains("<@sign>a")),
        "{said:?}"
    );
}
