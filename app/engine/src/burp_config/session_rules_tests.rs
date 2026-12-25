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
                           "tools_scope": ["Repeater", "Burp AI"], "url_scope": "all"});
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
            ("update parameter or cookie", "csrf=2"),
            ("invoke extension", "Sign"),
        ]
    );
    for part in [
        "`moon`",
        "names none",
        "`some_check`",
        "run_macro: its macro",
        "Burp AI",
    ] {
        assert!(notes.iter().any(|n| n.contains(part)), "{part}: {notes:#?}");
    }
    // What Burp has no action for is left out and named.
    let mut rules = rules;
    rules[0].value = "X-Test: {token}".into();
    rules[1].action = "use cookie".into();
    let mut tree = json!({});
    let notes = add_session_rules(&mut tree, &[], &rules);
    assert_eq!(notes.len(), 2, "{notes:?}");
    let out = &tree["sessions"]["session_handling_rules"]["rules"];
    assert_eq!(out[0]["actions"][0]["type"], "invoke_extension", "{out}");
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

/// Burp's own export of a project with every action.
fn whole_export() -> Value {
    let export = include_str!(
        "../../../../qa/burp-captures-2026-12-24/macro-custom-params/project-options.json"
    );
    serde_json::from_str(export).unwrap()
}

/// The export through the two functions the desktop and `webprobe-headless`
/// read a `--config-file` with.
#[test]
fn a_whole_burp_export_loads() {
    use crate::burp_config::{HttpOptions, ProxyListener};
    use webprobe_support::intercept_rules::Kind;
    let tree = whole_export();
    let shared = Shared::in_memory();
    let (mut listener, mut http) = (ProxyListener::default(), HttpOptions::default());
    let mut notes = Vec::new();
    crate::burp_config::apply_project_options(&tree, &mut listener, &mut http, &mut notes);
    assert_eq!((listener.port, listener.running), (6573, true));
    let others: Vec<_> = (listener.others.iter())
        .map(|l| (&*l.bind, l.port, l.enabled))
        .collect();
    assert_eq!(others, [("127.0.0.1", 6574, false)]);

    crate::burp_config::apply_proxy_message_options(&tree, &shared, &mut notes);
    let responses = shared.intercept.response_rules.lock().rules();
    assert!(responses.enabled);
    assert_eq!(responses.rules.len(), 6);
    let own = &responses.rules[5];
    assert!(own.enabled && !own.negate && own.kind == Kind::DomainName);
    assert_eq!(own.condition, "^api\\.");
    {
        let macros = shared.session.macros.lock();
        assert_eq!((macros.len(), &*macros[0].name), (1, "Login"));
        let steps = crate::macros::parse(&macros[0].request);
        assert_eq!((steps.len(), steps[0].capture.len()), (2, 4));
    }
    let mut names: Vec<_> = (shared.session.rules.lock().iter())
        .map(|r| r.name.clone())
        .collect();
    names.dedup();
    assert_eq!(names, ["Rule 1", "Rule 2", "Rule 3"], "{notes:#?}");
}

/// Burp's own export with every action
/// (qa/burp-captures-2026-12-24/macro-custom-params): it loads with the note
/// a difference needs, and is written back in the same shape.
#[test]
fn every_burp_action_loads_and_saves_back_in_its_shape() {
    let tree = whole_export();
    let shared = Shared::in_memory();
    let mut notes = Vec::new();
    crate::burp_config::apply_macros(
        section(&tree, "macros").unwrap(),
        &mut shared.session.macros.lock(),
        &mut notes,
    );
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(apply_session_rules(&tree, &shared, &mut notes), Some(3));
    for part in [
        "`prompt_for_browser_recovery` is not supported",
        "not every 10",
        "Burp AI",
        "the response to its own request",
        "a post-request macro after a session check",
    ] {
        assert!(notes.iter().any(|n| n.contains(part)), "{part}: {notes:#?}");
    }
    for part in ["set_param", "set_header", "match_and_replace", "Extensions"] {
        assert!(
            !notes.iter().any(|n| n.contains(part)),
            "{part}: {notes:#?}"
        );
    }
    let rules = shared.session.rules.lock().clone();
    let of =
        |name: &str| -> Vec<&SessionRule> { rules.iter().filter(|r| r.name == name).collect() };
    let actions = |name: &str| -> Vec<(String, String)> {
        let rules = of(name).into_iter();
        rules.map(|r| (r.action.clone(), r.value.clone())).collect()
    };
    let pair = |a: &str, v: &str| (a.to_string(), v.to_string());
    assert_eq!(
        actions("Rule 1"),
        [
            pair("update or add URL parameter", "lang=en"),
            pair("use cookie jar", ""),
            pair("check session", "Login"),
            pair("run macro", "Login"),
            pair("post-request macro", "Login"),
            pair("set header", "X-Api: k1"),
            pair(MATCH_REPLACE, "v9"),
            pair("check session", BROWSER_RECOVERY),
        ]
    );
    let (first, second) = (of("Rule 1")[2], of("Rule 1")[7]);
    let replace = of("Rule 1")[6];
    assert_eq!((&*replace.check, replace.check_how.regex), ("v[0-9]", true));
    assert!(replace.tools.iter().any(|t| t == "Extensions"));
    assert_eq!(
        (&*first.check, first.check_invalid_on_match),
        ("login", true)
    );
    assert_eq!(
        first.check_how,
        SessionCheck {
            in_headers: false,
            in_body: false,
            in_redirect: true,
            stop_if_valid: true,
            ..SessionCheck::default()
        }
    );
    assert_eq!(
        (&*second.check, second.check_invalid_on_match),
        ("Welcome", false)
    );
    assert_eq!(
        second.check_how,
        SessionCheck {
            regex: true,
            case_sensitive: true,
            by_macro: "Login".into(),
            stop_if_valid: true,
            ..SessionCheck::default()
        }
    );
    // Burp's word for its target scope.
    assert!(of("Rule 2").iter().all(|r| r.urls == UrlScope::Target));
    assert_eq!(
        actions("Rule 2")[..4],
        [
            pair("update or add cookie", "ck=1"),
            pair("update or add body parameter", "bp=2"),
            pair("update parameter or cookie", "only=3"),
            pair(UPDATE_HEADER, "X-Only: 4"),
        ]
    );
    assert_eq!(
        actions("Rule 3"),
        [
            pair("invoke extension", "Sign request"),
            pair("run macro", "Login"),
            pair("invoke extension", "Sign request"),
        ]
    );

    let mut out = json!({});
    assert!(add_session_rules(&mut out, &[], &rules).is_empty());
    let ours = section(&out, "session_handling_rules").unwrap()["rules"].clone();
    let theirs = &section(&tree, "session_handling_rules").unwrap()["rules"];
    // Burp's actions with what the notes above name changed.
    let serial = json!(macro_serial("Login"));
    let as_ours = |action: &Value| -> Vec<Value> {
        let mut a = action.clone();
        for at in [
            "/macro_serial_number",
            "/run_macro_action/macro_serial_number",
        ] {
            if let Some(n) = a.pointer_mut(at) {
                *n = serial.clone();
            }
        }
        match text(action, "type") {
            "prompt_for_browser_recovery" => return Vec::new(),
            "run_post_request_macro" => a["pass_back"] = json!("current_response"),
            "validate_session" => a["validate_every_num_requests"] = json!(false),
            "run_macro" => {
                a["invoke_extension_action"] = json!(false);
                let handler = a.as_object_mut().unwrap().remove("extension_action");
                if let Some(name) = handler {
                    let after =
                        json!({"action_name": name, "enabled": true, "type": "invoke_extension"});
                    return vec![a, after];
                }
            }
            _ => {}
        }
        vec![a]
    };
    assert_eq!(ours.as_array().unwrap().len(), 3);
    for (n, ours) in ours.as_array().unwrap().iter().enumerate() {
        let theirs = &theirs[n + 1];
        let want = theirs["actions"].as_array().unwrap();
        let want: Vec<Value> = want.iter().flat_map(as_ours).collect();
        assert_eq!(ours["actions"], json!(want), "rule {}", n + 1);
        for key in [
            "description",
            "enabled",
            "include_in_scope",
            "exclude_from_scope",
            "url_scope",
            "url_scope_advanced_mode",
            "named_params",
            "restrict_scope_to_named_params",
        ] {
            assert_eq!(ours[key], theirs[key], "rule {} {key}", n + 1);
        }
    }

    // A project file from before Burp's word was known still has its scope.
    assert!(url_scope_from(&json!({"url_scope": "target"})) == UrlScope::Target);
}

/// A check that cannot be made as Burp makes it does not become another one.
#[test]
fn a_session_check_that_cannot_be_read_is_left_out() {
    let shared = Shared::in_memory();
    let check = |more: Value| {
        let mut action = json!({"type": "validate_session", "look_for": "(", "match_type": "regex",
            "inspect_response_body": true, "match_indicates": "invalid",
            "perform_action_if_invalid": true, "action": "run_macro",
            "run_macro_action": {"macro_serial_number": 5}});
        for (k, v) in more.as_object().unwrap() {
            action[k] = v.clone();
        }
        action
    };
    let tree = json!({"sessions": {"session_handling_rules": {"rules": [{
    "description": "checks", "enabled": true, "url_scope": "all", "tools_scope": ["Repeater"],
    "actions": [
        check(json!({})),
        check(json!({"match_type": "literal", "validation_action": "run_macro",
                     "macro_serial_number": 4})),
        check(json!({"match_type": "literal"})),
    ]}]}}});
    let mut notes = Vec::new();
    apply_session_rules(&tree, &shared, &mut notes);
    let rules = shared.session.rules.lock().clone();
    assert_eq!(rules.len(), 1, "{notes:#?}");
    // Its macro is not there: it checks, and leaves the request alone.
    assert_eq!((&*rules[0].check, &*rules[0].value), ("(", ""));
    assert_eq!(rules[0].cookies, NameFilter::none());
    assert_eq!(notes.len(), 3, "{notes:#?}");
}

/// #2098: an "apply authentication" rule goes through a settings file
/// without its secrets, keeps them when the file comes back, and does not
/// hand them to a file that sends them elsewhere.
#[test]
fn an_authentication_rule_goes_through_a_file_without_its_secrets() {
    use crate::authn::Credential;
    const SECRET: &str = "secret-of-the-test";
    let shared = Shared::in_memory();
    let file = |token_url: &str, password: &str| {
        json!({"sessions": {"session_handling_rules": {"rules": [{
            "description": "log in", "enabled": true, "tools_scope": ["Scanner"],
            "url_scope": "all",
            "actions": [{"type": "authentication", "enabled": true, "label": "id server",
                "authentication_type": "oauth2_password", "token_url": token_url,
                "client_id": "app", "username": "ann", "password": password,
            }],
        }]}}})
    };
    let password = || match &shared.session.rules.lock()[..] {
        [
            SessionRule {
                auth: Some(auth), ..
            },
        ] => match &auth.method {
            Credential::OAuth2(c) => c.password.clone(),
            other => panic!("{other:?}"),
        },
        _ => panic!("not the one rule"),
    };
    let mut notes = Vec::new();
    let first = file("https://id.test/token", SECRET);
    assert_eq!(apply_session_rules(&first, &shared, &mut notes), Some(1));
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(
        shared.session.rules.lock()[0].action,
        crate::net::AUTH_ACTION
    );
    assert_eq!(password(), SECRET);

    let mut exported = json!({});
    let rules = shared.session.rules.lock().clone();
    let said = add_session_rules(&mut exported, &[], &rules).join("\n");
    assert!(said.contains("secrets of its authentication are left out"));
    assert!(!exported.to_string().contains(SECRET), "{exported}");
    assert_eq!(apply_session_rules(&exported, &shared, &mut notes), Some(1));
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(password(), SECRET, "the same rule keeps them");

    let elsewhere = file("https://evil.test/token", "");
    apply_session_rules(&elsewhere, &shared, &mut notes);
    assert!(notes.join("\n").contains("secrets were not kept"));
    assert_eq!(password(), "");

    // The project file has the whole rule, and one from before opens.
    let rule = &rules[0];
    let saved = serde_json::to_value(crate::project::ProjectSessionRule::of(rule)).unwrap();
    let read: crate::project::ProjectSessionRule = serde_json::from_value(saved.clone()).unwrap();
    assert!(read.to_rule() == *rule);
    let mut before = saved;
    before.as_object_mut().unwrap().remove("auth");
    let read: crate::project::ProjectSessionRule = serde_json::from_value(before).unwrap();
    assert!(read.auth.is_none());

    let broken = json!({"sessions": {"session_handling_rules": {"rules": [{
        "description": "b", "url_scope": "all", "tools_scope": ["Scanner"], "actions": [{"type": "authentication",
        "authentication_type": "kerberos", "password": SECRET}]}]}}});
    notes.clear();
    apply_session_rules(&broken, &shared, &mut notes);
    let said = notes.join("\n");
    assert!(
        said.contains("could not be read") && !said.contains(SECRET),
        "{said}"
    );
}

/// #2098: Burp's rule with an action of every kind becomes a rule for each,
/// and goes back as the one rule it was, without the secrets.
#[test]
fn burps_rule_with_every_kind_of_authentication_is_read() {
    let file: Value = serde_json::from_str(include_str!(
        "../../../../qa/burp-captures-2026-12-25/burp-2026.12.4/apply-authentication.json"
    ))
    .unwrap();
    let shared = Shared::in_memory();
    let mut notes = Vec::new();
    assert_eq!(apply_session_rules(&file, &shared, &mut notes), Some(1));
    let rules = shared.session.rules.lock().clone();
    assert_eq!(rules.len(), 9, "{notes:?}");
    assert!(rules.iter().all(|r| r.enabled && r.auth.is_some()));
    let mut out = json!({});
    add_session_rules(&mut out, &[], &rules);
    let path = "/sessions/session_handling_rules/rules";
    let written = out.pointer(path).and_then(Value::as_array).unwrap();
    assert_eq!(written.len(), 1, "{out}");
    let before = file
        .pointer(&format!("/project_options{path}/0/actions"))
        .unwrap();
    let before = before.as_array().unwrap();
    let after = written[0]["actions"].as_array().unwrap();
    assert_eq!(after.len(), before.len());
    for (before, after) in before.iter().zip(after) {
        assert_eq!(before["label"], after["label"]);
        assert_eq!(before["authentication_type"], after["authentication_type"]);
        let keys = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
        assert_eq!(keys(before), keys(after));
    }
    let text = out.to_string();
    for secret in [
        "<token>",
        "<password>",
        "<secret>",
        "<client_secret>",
        "<private_key>",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
}

/// #2111: a settings file names an action of the library.
#[test]
fn an_action_of_the_library_is_read_by_its_name() {
    let at = std::env::temp_dir().join(format!("wp-saved-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    let library = Library::at(at.clone());
    let from = SessionRule {
        action: "run macro".into(),
        value: "log in".into(),
        ..SessionRule::new()
    };
    let item = SavedAction::of(&from, false);
    library.save(Kind::SessionAction, "login", &item).unwrap();
    let mut notes = Vec::new();
    let serials = [(1, "log in".to_string())];
    let rule = saved_action(&library, "login", &serials, &mut notes).unwrap();
    assert_eq!(
        (rule.action.as_str(), rule.value.as_str()),
        ("run macro", "log in")
    );
    assert!(notes.is_empty(), "{notes:?}");
    assert!(saved_action(&library, "login", &[], &mut notes).is_some());
    assert!(saved_action(&library, "other", &serials, &mut notes).is_none());
    let _ = std::fs::remove_dir_all(&at);
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes[0].contains("no macro") && notes[1].contains("skipped"));
}
