use super::*;
use crate::net::{
    SessionRule, Shared, apply_session_rules, audit_of, jar_request, session_request, tool_scope,
};

fn rule(action: &str, value: &str, tool: &str) -> SessionRule {
    SessionRule {
        action: action.into(),
        value: value.into(),
        tools: vec![tool.into()],
        ..SessionRule::new()
    }
}

fn replacing(pattern: &str, regex: bool, with: &str) -> SessionRule {
    let mut rule = rule(MATCH_REPLACE, with, "Scanner");
    rule.check = pattern.into();
    rule.check_how.regex = regex;
    rule
}

/// `request` as the Scanner sends it with `rules`.
fn sent(rules: Vec<SessionRule>, request: &str) -> String {
    let shared = Shared::in_memory();
    *shared.session.rules.lock() = rules;
    sent_by(&shared, request)
}

fn sent_by(shared: &Shared, request: &str) -> String {
    let _tool = tool_scope("Scanner");
    let ctx = SendContext::capture();
    let built = request.as_bytes();
    let out = jar_request(shared, &ctx, "h", false, built);
    let out = session_request(shared, &ctx, built, ("h", 80, false), out).unwrap();
    String::from_utf8(out.into_owned()).unwrap()
}

const FORM: &str = "application/x-www-form-urlencoded";

fn post(target: &str, kind: &str, cookie: &str, body: &str) -> String {
    let kind = if kind.is_empty() {
        String::new()
    } else {
        format!("Content-Type: {kind}\r\n")
    };
    format!(
        "POST {target} HTTP/1.1\r\nHost: h\r\nCookie: {cookie}\r\n{kind}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// "If the named parameter or cookie is not already present in the request":
/// what is there is changed in its place, and only then is one added.
#[test]
fn a_value_is_updated_where_it_is_and_added_only_where_it_is_not() {
    let add = |action: &str, request: &str| sent(vec![rule(action, "t=n w", "Scanner")], request);
    for (action, _) in SET_VALUES {
        assert_eq!(
            add(action, &post("/?t=1", FORM, "t=2; a=b", "x=1&t=3")),
            post("/?t=n+w", FORM, "t=n w; a=b", "x=1&t=n+w"),
            "{action}"
        );
        assert_eq!(
            add(action, &post("/?q=1", FORM, "t=2", "x=1")),
            post("/?q=1", FORM, "t=n w", "x=1"),
            "{action}"
        );
    }
    let without = post("/?q=1", FORM, "a=b", "x=1");
    assert_eq!(add("update parameter or cookie", &without), without);
    let url = "update or add URL parameter";
    assert_eq!(add(url, &without), post("/?q=1&t=n+w", FORM, "a=b", "x=1"));
    for (target, want) in [("/", "/?t=n+w"), ("/?", "/?t=n+w"), ("/a#f", "/a?t=n+w#f")] {
        assert_eq!(
            add(url, &post(target, FORM, "a=b", "x=1")),
            post(want, FORM, "a=b", "x=1")
        );
    }
    assert_eq!(
        add("update or add cookie", &without),
        post("/?q=1", FORM, "a=b; t=n w", "x=1")
    );
    let body = "update or add body parameter";
    assert_eq!(add(body, &without), post("/?q=1", FORM, "a=b", "x=1&t=n+w"));
    assert_eq!(
        add(body, &post("/", FORM, "a=b", "")),
        post("/", FORM, "a=b", "t=n+w")
    );
    // Not a form: nothing a form field could be put in.
    for (kind, text) in [
        ("application/json", "{\"x\":1}"),
        ("multipart/form-data; boundary=b", "--b--\r\n"),
        ("", "raw"),
    ] {
        let request = post("/", kind, "a=b", text);
        assert_eq!(add(body, &request), request);
    }
    // A request with no body gets one.
    let out = add(body, "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(
        out.contains(&format!("Content-Type: {FORM}\r\n"))
            && out.contains("Content-Length: 5\r\n")
            && out.ends_with("\r\n\r\nt=n+w"),
        "{out}"
    );
}

#[test]
fn update_header_adds_none() {
    let request = "GET / HTTP/1.1\r\nHost: h\r\nx-key: old\r\n\r\n";
    let out = sent(
        vec![
            rule(UPDATE_HEADER, "X-Key: new", "Scanner"),
            rule(UPDATE_HEADER, "X-None: new", "Scanner"),
        ],
        request,
    );
    assert_eq!(out, "GET / HTTP/1.1\r\nHost: h\r\nX-Key: new\r\n\r\n");
}

/// Burp: "It can target any part of the request", and it "doesn't take into
/// account the Parameter scope setting".
#[test]
fn a_match_is_replaced_in_every_part_of_the_request() {
    let request = post("/v1/a", FORM, "v1=1", "k=v1");
    assert_eq!(
        sent(vec![replacing("v1", false, "ver-2$1")], &request),
        post("/ver-2$1/a", FORM, "ver-2$1=1", "k=ver-2$1")
    );
    let mut groups = replacing(r"([a-z])=(v\d)", true, "$2=$1");
    groups.named_params = vec!["not in the request".into()];
    assert_eq!(
        sent(vec![groups], &request),
        post("/v1/a", FORM, "v1=1", "v1=k")
    );
    // Case does not count, as in the Proxy's rules.
    assert_eq!(
        sent(vec![replacing("V1", false, "w")], &request),
        post("/w/a", FORM, "w=1", "k=w")
    );
    // An empty or a broken pattern does nothing.
    for (pattern, regex) in [("", false), ("", true), ("(", true)] {
        assert_eq!(
            sent(vec![replacing(pattern, regex, "x")], &request),
            request
        );
    }
}

/// An expression with `.` takes a line and not its end, and a header line
/// that is left empty goes whole: neither ends the head early.
#[test]
fn a_replaced_or_emptied_header_leaves_the_others_where_they_are() {
    let with = |lines: &str, body: &str| format!("POST / HTTP/1.1\r\nHost: h\r\n{lines}\r\n{body}");
    let one = |pattern: &str, regex: bool, to: &str, request: &str| {
        sent(vec![replacing(pattern, regex, to)], request)
    };
    for body in ["", "a\r\nX-Key: b\r\nc"] {
        let length = format!("Content-Length: {}\r\n", body.len());
        for (before, after) in [("", length.as_str()), (length.as_str(), "")] {
            let request = with(&format!("{before}X-Key: old\r\n{after}"), body);
            // Once in the head and, at the start of a line, once in the body.
            for pattern in ["X-Key: .*", "(?m)^X-Key: .*$"] {
                let body = body.replace("X-Key: b", "X-Key: 1");
                assert_eq!(
                    one(pattern, true, "X-Key: 1", &request),
                    with(&format!("{before}X-Key: 1\r\n{after}"), &body),
                    "{pattern}"
                );
            }
            let gone = with(&format!("{before}{after}"), body);
            assert_eq!(one("X-Key: old", false, "", &request), gone);
            assert_eq!(one("X-Key: o.*", true, "", &request), gone);
            // In two matches that lie side by side.
            assert!(!one("X-Key: |old", true, "", &request).contains("old"));
        }
    }
    let request = with("X-A: 1\r\nX-B: 2\r\nCookie: c=1\r\n", "");
    assert_eq!(
        one(r"X-[AB]: \d", true, "", &request),
        with("Cookie: c=1\r\n", "")
    );
    assert_eq!(
        one("1", false, "", &request),
        with("X-A: \r\nX-B: 2\r\nCookie: c=\r\n", "").replace("HTTP/1.1", "HTTP/.")
    );
}

/// Whatever a check put in stays, in every place it can be.
#[test]
fn no_rule_changes_an_audits_payload() {
    let base = post("/p/v1?id=v1&o=v1", FORM, "sid=v1", "id=v1&o=v1")
        .replace("Host: h\r\n", "Host: h\r\nX-In: v1\r\nX-Out: v1\r\n");
    let _audit = audit_of(base.as_bytes());
    let all = || {
        vec![
            replacing("v1", false, "NEW"),
            rule("set header", "X-In: SET", "Scanner"),
            rule("set parameter", "id=SET", "Scanner"),
        ]
    };
    let replace_only = || vec![replacing("v1", false, "NEW")];
    // Nothing of the scan's in it: the rules decide.
    let out = sent(all(), &base);
    assert!(!out.contains("v1") && out.contains("X-In: SET"), "{out}");
    assert!(out.contains("/p/NEW?id=SET&o=NEW") && out.ends_with("id=SET&o=NEW"));

    let edit = |from: &str, to: &str| {
        let out = base.replacen(from, to, 1);
        String::from_utf8(webprobe_support::util::update_content_length(
            out.as_bytes(),
        ))
        .unwrap()
    };
    // In a header.
    let out = sent(all(), &edit("X-In: v1", "X-In: v1'\"<v1"));
    assert!(out.contains("X-In: v1'\"<v1\r\nX-Out: NEW\r\n"), "{out}");
    // In the query, and the same name in the body.
    let out = sent(all(), &edit("id=v1&o=v1 HTTP", "id=v1'v1&o=v1 HTTP"));
    assert!(out.contains("?id=v1'v1&o=NEW HTTP"), "{out}");
    // In the body, where the query's parameter of that name is unchanged.
    let probe = edit("\r\n\r\nid=v1", "\r\n\r\nid=v1'v1");
    let out = sent(all(), &probe);
    assert!(out.ends_with("id=v1'v1&o=NEW"), "{out}");
    let body = out.split_once("\r\n\r\n").unwrap().1.len();
    assert!(
        out.contains(&format!("Content-Length: {body}\r\n")),
        "{out}"
    );
    // A header the check left out, or made up.
    let out = sent(all(), &edit("X-In: v1\r\n", "X-New: v1\r\n"));
    assert!(
        out.contains("X-New: v1\r\n") && !out.contains("X-In"),
        "{out}"
    );
    // A value the check cut out: no match reaches over the place.
    let out = sent(
        vec![replacing("id=&o", false, "NEW")],
        &edit("\r\n\r\nid=v1", "\r\n\r\nid="),
    );
    assert!(out.ends_with("\r\n\r\nid=&o=v1"), "{out}");
    // An earlier rule's change is no payload.
    let mut twice = replace_only();
    twice.push(rule("set header", "X-Out: again", "Scanner"));
    assert!(sent(twice, &base).contains("X-Out: again\r\n"));
}

/// The jar goes before the rules: what it refreshed is not a payload.
#[test]
fn a_cookie_the_jar_refreshed_can_still_be_set_in_an_audit() {
    let shared = Shared::in_memory();
    {
        let mut jar = shared.session.cookie_jar.lock();
        jar.apply_to = vec!["Scanner".into()];
        jar.set_cookie("h", "/", "sid=jar", 0);
    }
    *shared.session.rules.lock() = vec![rule("set cookie", "sid=rule", "Scanner")];
    let base = "GET / HTTP/1.1\r\nHost: h\r\nCookie: sid=old\r\n\r\n";
    let _audit = audit_of(base.as_bytes());
    assert_eq!(sent_by(&shared, base), base.replace("old", "rule"));
    let probe = base.replace("old", "'");
    assert_eq!(sent_by(&shared, &probe), probe);
}

/// Burp's jar rule can name the Proxy; it is off unless the user says so.
#[test]
fn the_jar_serves_the_proxy_when_told_to() {
    let shared = Shared::in_memory();
    let request = b"GET / HTTP/1.1\r\nHost: h\r\nCookie: sid=old; own=1\r\n\r\n";
    shared
        .session
        .cookie_jar
        .lock()
        .set_cookie("h", "/", "sid=jar", 0);
    let out = |shared: &Shared| {
        String::from_utf8(apply_session_rules(shared, request, 80, false).unwrap()).unwrap()
    };
    assert_eq!(out(&shared).as_bytes(), request);
    let serve = |tool: &str| shared.session.cookie_jar.lock().apply_to = vec![tool.into()];
    serve("Proxy");
    let from_jar = "GET / HTTP/1.1\r\nHost: h\r\nCookie: sid=jar; own=1\r\n\r\n";
    assert_eq!(out(&shared), from_jar);
    // The rules come after it.
    *shared.session.rules.lock() = vec![rule("set cookie", "sid=rule", "Proxy")];
    assert_eq!(out(&shared), from_jar.replace("sid=jar", "sid=rule"));
}

/// An extension's own request has no tool of the suite; the jar and the
/// rules know it as Extensions, and only when they name it.
#[test]
fn the_jar_and_the_rules_can_serve_an_extensions_own_requests() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let head = format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: got=1; Path=/\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&buf[..n]);
        }
    });
    let shared = Shared::in_memory();
    (shared.session.cookie_jar.lock()).set_cookie("127.0.0.1", "/", "sid=jar", 0);
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let send = |ctx: &SendContext| {
        let up =
            crate::net::send_raw_with(&shared, ctx, "127.0.0.1", port, request.as_bytes(), None);
        String::from_utf8(up.resp.unwrap()).unwrap()
    };
    let own = SendContext {
        extension_send: true,
        ..SendContext::capture()
    };
    let has_got = || {
        let jar = shared.session.cookie_jar.lock();
        jar.cookies.iter().any(|c| c.name == "got")
    };
    *shared.session.rules.lock() = vec![rule("set header", "X-Rule: 1", "Repeater")];
    let plain = send(&own);
    assert!(
        !plain.contains("sid=jar") && !plain.contains("X-Rule"),
        "{plain}"
    );
    assert!(!has_got());

    {
        let mut jar = shared.session.cookie_jar.lock();
        jar.apply_to = vec!["Extensions".into()];
        jar.update_from = vec!["Extensions".into()];
    }
    shared.session.rules.lock()[0].tools = vec!["Extensions".into()];
    let out = send(&own);
    assert!(
        out.contains("sid=jar") && out.contains("X-Rule: 1"),
        "{out}"
    );
    assert!(has_got());
    // Not a macro's or a check's request, nor one of no tool at all.
    for ctx in [own.clone().for_session(), SendContext::capture()] {
        let out = send(&ctx);
        assert!(!out.contains("sid=jar") && !out.contains("X-Rule"), "{out}");
    }
}
