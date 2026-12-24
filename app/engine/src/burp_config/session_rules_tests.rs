use super::*;
use crate::net::{SendContext, apply_session_rules_for};

/// A file as Burp writes one: its own jar rule, a macro rule in the shape
/// PortSwigger's Replicator extension loads into Burp, and the actions of
/// which only the key names are known.
fn file() -> Value {
    let macros = json!({"macros": [
        {"description": "Get a token", "serial_number": 1234567890123i64, "items": []},
    ]});
    let whole = |mut rule: Value| {
        for (k, v) in [
            ("enabled", json!(true)),
            ("exclude_from_scope", json!([])),
            ("include_in_scope", json!([])),
            ("named_params", json!([])),
            ("restrict_scope_to_named_params", json!(false)),
            ("tools_scope", json!(["Target", "Scanner", "Repeater"])),
            ("url_scope", json!("all")),
            ("url_scope_advanced_mode", json!(false)),
        ] {
            if rule.get(k).is_none() {
                rule[k] = v;
            }
        }
        rule
    };
    let run = json!({
        "enabled": true, "invoke_extension_action": false, "macro_serial_number": 1234567890123i64,
        "match_cookies": "all_except", "match_params": "all_except",
        "tolerate_url_mismatch": false, "type": "run_macro",
        "update_with_cookies": true, "update_with_params": true,
    });
    let mut no_cookies = run.clone();
    no_cookies["update_with_cookies"] = json!(false);
    no_cookies["all_params_except"] = json!(["id"]);
    json!({"project_options": {"sessions": {"macros": macros, "session_handling_rules": {"rules": [
        whole(json!({"description": "Use cookies from Burp's cookie jar", "tools_scope": ["Scanner"],
            "actions": [{"enabled": true, "match_cookies": "all_except", "type": "use_cookies"}]})),
        whole(json!({"description": "Token for the API", "url_scope": "custom",
            "include_in_scope": [{"enabled": true, "include_subdomains": false, "prefix": "https://app.test/api"}],
            "exclude_from_scope": [{"enabled": true, "include_subdomains": false, "prefix": "https://app.test/api/login"}],
            "actions": [
                {"enabled": true, "match_cookies": "all_except", "type": "use_cookies"},
                no_cookies]})),
        whole(json!({"description": "By fields", "url_scope": "custom", "enabled": false,
            "url_scope_advanced_mode": true, "tools_scope": ["Repeater"],
            "include_in_scope": [{"enabled": true, "file": "^/a.*", "host": "^app\\.test$", "port": "^443$", "protocol": "https"}],
            "restrict_scope_to_named_params": true, "named_params": ["csrf"],
            "actions": [run]})),
    ]}}}})
}

#[test]
fn burps_rules_are_read_and_written_back() {
    let shared = Shared::in_memory();
    let mut notes = Vec::new();
    assert_eq!(apply_session_rules(&file(), &shared, &mut notes), Some(2));
    assert!(notes.is_empty(), "{notes:?}");
    // The macros of the file are loaded beside its rules.
    shared.session.macros.lock().push(Macro {
        name: "Get a token".into(),
        request: String::new(),
    });
    let rules = shared.session.rules.lock().clone();
    let got: Vec<_> = (rules.iter())
        .map(|r| (&*r.name, &*r.action, &*r.value, r.enabled))
        .collect();
    assert_eq!(
        got,
        [
            ("Token for the API", "use cookie jar", "", true),
            ("Token for the API", "run macro", "Get a token", true),
            ("By fields", "run macro", "Get a token", false),
        ]
    );
    assert_eq!(rules[1].cookies, NameFilter::none());
    assert!(!rules[1].params.admits("id") && rules[1].params.admits("csrf"));
    assert_eq!(rules[2].named_params, ["csrf"]);

    let mut tree = json!({});
    let jar = ["Scanner".to_string()];
    assert!(add_session_rules(&mut tree, &jar, &rules).is_empty());
    let ours = &tree["sessions"]["session_handling_rules"]["rules"];
    let source = file();
    let theirs = section(&source, "session_handling_rules").unwrap()["rules"].clone();
    // The serial number is WebProbe's own; the disabled rule's action says
    // off as well.
    let mut want = theirs;
    for at in ["/1/actions/1", "/2/actions/0"] {
        want.pointer_mut(at).unwrap()["macro_serial_number"] = json!(macro_serial("Get a token"));
    }
    want.pointer_mut("/2/actions/0").unwrap()["enabled"] = json!(false);
    assert_eq!(ours, &want);

    // Loading it again replaces the rules of the same names, and a rule of
    // the user's own stays.
    shared.session.rules.lock().insert(0, SessionRule::new());
    apply_session_rules(&file(), &shared, &mut notes);
    assert_eq!(shared.session.rules.lock().len(), 4);
    assert_eq!(shared.session.rules.lock()[0].name, "New session rule");

    // A project file keeps the scope.
    for rule in &rules {
        let saved = crate::project::ProjectSessionRule::of(rule);
        let text = serde_json::to_string(&saved).unwrap();
        let back: crate::project::ProjectSessionRule = serde_json::from_str(&text).unwrap();
        let back = back.to_rule();
        assert_eq!(url_scope_json(&back.urls), url_scope_json(&rule.urls));
        assert_eq!(
            (&back.cookies, &back.params, &back.named_params),
            (&rule.cookies, &rule.params, &rule.named_params)
        );
    }
}

/// #1862: rules without a name are not one rule. A file's leave the ones
/// that are there alone, and loading it again does not add them twice.
#[test]
fn unnamed_rules_do_not_replace_each_other() {
    let shared = Shared::in_memory();
    shared.session.rules.lock().push(SessionRule {
        name: String::new(),
        value: "X-Own: 1".into(),
        ..SessionRule::new()
    });
    let mut tree = file();
    let rules = "/project_options/sessions/session_handling_rules/rules";
    for rule in tree.pointer_mut(rules).unwrap().as_array_mut().unwrap() {
        rule["description"] = json!("");
    }
    let actions = || -> Vec<String> {
        let rules = shared.session.rules.lock();
        rules.iter().map(|r| r.action.clone()).collect()
    };
    let want = ["set header", "use cookie jar", "run macro", "run macro"];
    for _ in 0..2 {
        assert_eq!(
            apply_session_rules(&tree, &shared, &mut Vec::new()),
            Some(2)
        );
        assert_eq!(actions(), want);
    }
    assert_eq!(shared.session.rules.lock()[0].value, "X-Own: 1");
}

/// What cannot be read is named, and never widens a rule.
#[test]
fn unreadable_rules_and_actions_are_named() {
    let shared = Shared::in_memory();
    let rule = |name: &str, scope: Value, actions: Value| {
        let mut r = json!({"description": name, "enabled": true, "actions": actions,
                           "tools_scope": ["Repeater", "Extensions"], "url_scope": "all"});
        for (k, v) in scope.as_object().unwrap() {
            r[k] = v.clone();
        }
        r
    };
    let tree = json!({"sessions": {"session_handling_rules": {"rules": [
        rule("moon", json!({"url_scope": "moon"}), json!([{"type": "use_cookies"}])),
        rule("unnamed", json!({"restrict_scope_to_named_params": true}), json!([{"type": "use_cookies", "match_cookies": "specified", "specified_cookies": ["a"]}])),
        rule("mixed", json!({}), json!([
            {"type": "some_check", "look_for": "log in", "match_type": "literal", "macro_serial_number": 0},
            {"type": "x", "name": "X-Test", "value": "1", "add_if_not_present": true},
            {"type": "y", "name": "csrf", "value": "2", "add_as": "body"},
            {"type": "z", "action_name": "Sign"},
            {"type": "run_macro", "macro_serial_number": 99},
        ])),
    ]}}});
    let mut notes = Vec::new();
    assert_eq!(apply_session_rules(&tree, &shared, &mut notes), Some(1));
    let rules = shared.session.rules.lock().clone();
    let got: Vec<_> = rules.iter().map(|r| (&*r.action, &*r.value)).collect();
    assert_eq!(
        got,
        [
            ("set header", "X-Test: 1"),
            ("set parameter", "csrf=2"),
            ("invoke extension", "Sign"),
        ]
    );
    for part in [
        "`moon`",
        "names none",
        "`some_check`",
        "run_macro: its macro",
        "Extensions",
    ] {
        assert!(notes.iter().any(|n| n.contains(part)), "{part}: {notes:#?}");
    }
    // None of these has a known form in Burp's file.
    let notes = add_session_rules(&mut json!({}), &[], &rules);
    assert_eq!(notes.len(), 3, "{notes:?}");
    // A scope that cannot be read back selects nothing.
    assert!(matches!(url_scope_from(&Value::Null), UrlScope::Own(s) if !s.in_scope("http://a/")));
}

/// The rules at work: a macro's cookies, parameters and custom parameters reach the request the
/// rule's scope takes, and no other.
#[test]
fn a_rule_from_a_file_keeps_the_token_fresh_in_its_scope() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for i in 1..=2 {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).unwrap();
            let body = format!("<body data-t=\"fresh{i}\"><input name=\"id\" value=\"9\">");
            write!(
                s,
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid=s{i}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let shared = Shared::in_memory();
    shared.session.macros.lock().push(Macro {
        name: "Get a token".into(),
        request: format!(
            "### capture=csrf:data-t=\"(\\w+)\"\nGET /token HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"
        ),
    });
    let mut tree = file();
    let rules = "/project_options/sessions/session_handling_rules/rules";
    let base = format!("http://127.0.0.1:{port}/api");
    let list = tree.pointer_mut(rules).unwrap();
    list[1]["include_in_scope"][0]["prefix"] = json!(base);
    list[1]["exclude_from_scope"][0]["prefix"] = json!(format!("{base}/login"));
    list[2] = json!(null);
    let run = &mut list[1]["actions"][1];
    run["update_with_cookies"] = json!(true);
    apply_session_rules(&tree, &shared, &mut Vec::new());
    let send = |tool: &str, path: &str| {
        let req = format!("GET {path}?csrf=old&id=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let ctx = SendContext::capture();
        let out = apply_session_rules_for(&shared, &ctx, tool, req.as_bytes(), port, false);
        String::from_utf8(out.unwrap()).unwrap()
    };
    let out = send("Repeater", "/api/save");
    assert!(out.starts_with("GET /api/save?csrf=fresh1&id=1 "), "{out}");
    assert!(out.contains("Cookie: sid=s1\r\n"), "{out}");
    for (tool, path) in [
        ("Repeater", "/api/login"),
        ("Repeater", "/other"),
        ("Intruder", "/api/save"),
    ] {
        let out = send(tool, path);
        assert!(
            out.contains("?csrf=old&id=1") && !out.contains("Cookie"),
            "{out}"
        );
    }
    // Only requests with the parameter the rule names.
    for r in shared.session.rules.lock().iter_mut() {
        r.named_params = vec!["token".into()];
    }
    assert!(send("Repeater", "/api/save").contains("csrf=old"));
    for r in shared.session.rules.lock().iter_mut() {
        r.named_params = vec!["csrf".into()];
    }
    assert!(send("Repeater", "/api/save").contains("csrf=fresh2"));
    server.join().unwrap();
}

/// #1862: "After running the macro, invoke a Burp extension action handler"
/// is a rule of its own, right behind the macro's and with its scope.
#[test]
fn an_extension_action_after_a_macro_is_a_rule_behind_it() {
    let shared = Shared::in_memory();
    let mut tree = file();
    let rules = "/project_options/sessions/session_handling_rules/rules";
    let run = &mut tree.pointer_mut(rules).unwrap()[1]["actions"][1];
    run["invoke_extension_action"] = json!(true);
    run["extension_action"] = json!("Sign");
    let mut notes = Vec::new();
    apply_session_rules(&tree, &shared, &mut notes);
    assert!(notes.is_empty(), "{notes:?}");
    let rules = shared.session.rules.lock().clone();
    let got: Vec<_> = rules.iter().map(|r| (&*r.action, &*r.value)).collect();
    assert_eq!(
        got[1..3],
        [("run macro", "Get a token"), ("invoke extension", "Sign")]
    );
    assert_eq!(
        (&rules[1].name, &rules[1].tools),
        (&rules[2].name, &rules[2].tools)
    );
    assert_eq!(
        url_scope_json(&rules[1].urls),
        url_scope_json(&rules[2].urls)
    );
}
