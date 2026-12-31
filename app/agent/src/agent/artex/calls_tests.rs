//! What a catalog call leaves for the next one (#1842).

use std::sync::Arc;

use serde_json::{Value, json};

use crate::net::{ScopeRule, Shared};

fn call(shared: &Arc<Shared>, task: u64, origins: &[String], tool: &str, args: Value) -> Value {
    super::catalog::call(shared, task, "test", "goal", origins, tool, args)
}

/// The tool's own answer; the call must have worked.
fn answer(shared: &Arc<Shared>, tool: &str, args: Value) -> Value {
    let out = call(shared, 0, &[], tool, args);
    assert_eq!(out["ok"], true, "{tool}: {out}");
    serde_json::from_str(out["content"].as_str().unwrap()).unwrap()
}

fn exchange(shared: &Shared, host: &str, response: &str) -> u64 {
    let id = shared.history.max_id() + 1;
    shared.history.push(webprobe_support::hist::HistEntry {
        id,
        host: host.into(),
        port: 80,
        method: "GET".into(),
        path: "/".into(),
        req_raw: format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(response.as_bytes().to_vec().into()),
        ..Default::default()
    });
    id
}

/// Answers every request; after a wait of `delay` milliseconds.
fn server(delay: u64) -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = s.read(&mut [0u8; 65536]);
                std::thread::park_timeout(std::time::Duration::from_millis(delay));
                let _ = s.write_all(
                    b"HTTP/1.1 404 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
                );
            });
        }
    });
    port
}

#[test]
fn the_graph_of_a_task_outlives_the_call() {
    let shared = Shared::in_memory();
    answer(&shared, "record_fact", json!({"summary": "nginx"}));
    assert_eq!(answer(&shared, "list_facts", json!({}))["total"], 1);
    let finding = json!({"name": "XSS", "severity": "high", "detail": "d", "evidence": "e"});
    let id = answer(&shared, "report_finding", finding)["finding_id"].clone();
    let listed = answer(&shared, "list_findings", json!({}));
    assert_eq!(listed["findings"][0]["severity"], "high", "{listed}");
    let node = answer(&shared, "node_detail", json!({"id": id}));
    assert_eq!(node["severity"], "high", "{node}");
    let refused = call(
        &shared,
        0,
        &[],
        "report_finding",
        json!({"name": "XSS", "severity": "huge", "detail": "d", "evidence": "e"}),
    );
    assert_eq!(refused["ok"], false, "{refused}");

    // Another task has its own, and so has another project.
    let other = call(&shared, 5, &[], "list_facts", json!({}));
    assert!(other["content"].as_str().unwrap().contains("\"total\":0"));
    super::calls::forget_graphs(&shared);
    assert_eq!(answer(&shared, "list_facts", json!({}))["total"], 0);
}

#[test]
fn findings_write_cites_any_exchange_in_the_calls_origins() {
    let shared = Shared::in_memory();
    let inside = exchange(&shared, "in.test", "HTTP/1.1 200 OK\r\n\r\n");
    let outside = exchange(&shared, "out.test", "HTTP/1.1 200 OK\r\n\r\n");
    let write = |origins: &[String], id: u64| {
        let args = json!({"name": "n", "severity": "low", "host": "in.test", "path": "/",
            "evidence": [id]});
        call(&shared, 0, origins, "findings_write", args)["ok"] == true
    };
    let origins = ["http://in.test/".to_string()];
    assert!(write(&origins, inside));
    assert!(!write(&origins, outside));
    assert!(write(&[], outside), "no origins, no bound");
    assert!(!write(&[], 99), "no such exchange");
    assert_eq!(shared.issues.lock().len(), 2);
}

#[test]
fn a_running_call_is_listed_and_can_be_cancelled() {
    let shared = Shared::in_memory();
    let port = server(20);
    let origin = format!("http://127.0.0.1:{port}/");
    let busy = shared.clone();
    let running = std::thread::spawn(move || {
        let words: Vec<String> = (0..50_000).map(|i| format!("w{i}")).collect();
        let args = json!({"url": origin, "words": words, "threads": 2});
        call(&busy, 0, &[origin], "discover_content", args)
    });
    let started = std::time::Instant::now();
    let id = loop {
        let status = answer(&shared, "scan_status", json!({}));
        if let Some(row) = status["calls"].as_array().unwrap().first() {
            assert_eq!(row["tool"], "discover_content", "{status}");
            break row["call"].clone();
        }
        assert!(started.elapsed().as_secs() < 30, "the call never started");
        std::thread::yield_now();
    };
    answer(&shared, "scan_cancel", json!({"call": id}));
    let out = running.join().unwrap();
    assert_eq!(out["ok"], true, "{out}");
    let status = answer(&shared, "scan_status", json!({}));
    assert_eq!(status["calls"], json!([]));
    let gone = call(&shared, 0, &[], "scan_cancel", json!({"call": id}));
    assert_eq!(gone["ok"], false, "{gone}");
    let nothing = call(&shared, 0, &[], "scan_cancel", json!({}));
    assert_eq!(nothing["ok"], false, "{nothing}");
}

#[test]
fn scope_tools_say_what_counts() {
    let shared = Shared::in_memory();
    let origins = ["http://a.test:8080/".to_string()];
    let listed = call(&shared, 0, &origins, "scope_list", json!({}));
    let listed: Value = serde_json::from_str(listed["content"].as_str().unwrap()).unwrap();
    assert_eq!(listed["rules"][0]["port"], "^8080$", "{listed}");

    let plain = answer(&shared, "scope_add", json!({"pattern": "http://a.test/"}));
    assert_eq!(plain["note"], Value::Null, "{plain}");
    let port = json!({"pattern": "http://a.test:8080/"});
    let noted = answer(&shared, "scope_add", port);
    let note = noted["note"].as_str().unwrap();
    assert!(note.contains("scope_add_urls"), "{note}");
}

/// Turning advanced scope control on keeps what the simple rules excluded.
#[test]
fn scope_add_urls_takes_the_simple_rules_along() {
    let shared = Shared::in_memory();
    let rule = |pattern: &str, include: bool, is_regex: bool| ScopeRule {
        enabled: true,
        include,
        pattern: pattern.into(),
        is_regex,
    };
    for simple in [
        rule("http://a.test/", true, false),
        rule("^http://b", true, true),
        rule("/logout", false, false),
        rule("http://a.test/Admin", false, false),
        rule("private", false, false),
    ] {
        shared.scope.lock().push(simple);
    }
    let urls = json!({"urls": ["http://a.test:8080/"]});
    let out = answer(&shared, "scope_add_urls", urls.clone());
    assert_eq!(out["simple_rules_left_out"], json!(["^http://b"]), "{out}");
    let inside = |url: &str| shared.scope.lock().in_scope(url);
    assert!(inside("http://a.test/"));
    assert!(inside("http://a.test:8080/x"));
    for out in [
        "http://a.test/logout",
        "http://a.test:8080/app/logout",
        "http://a.test:8080/admin/users",
        "http://a.test:8080/private",
        "http://b.test/",
    ] {
        assert!(!inside(out), "{out}");
    }
    let rules = shared.scope.lock().advanced_rules().len();
    let again = answer(&shared, "scope_add_urls", urls);
    assert_eq!(again["note"], Value::Null, "{again}");
    assert_eq!(shared.scope.lock().advanced_rules().len(), rules);

    // An exclude that cannot be kept: refused, and nothing changes.
    let shared = Shared::in_memory();
    shared.scope.lock().push(rule("lo.out$", false, true));
    let urls = json!({"urls": ["http://a.test:8080/"]});
    let refused = call(&shared, 0, &[], "scope_add_urls", urls);
    assert_eq!(refused["ok"], false, "{refused}");
    assert!(refused["content"].as_str().unwrap().contains("lo.out$"));
    assert!(!shared.scope.lock().advanced_mode());
}

#[test]
fn repeater_send_shows_a_request_with_its_own_answer() {
    let shared = Shared::in_memory();
    let port = server(0);
    let origin = format!("http://127.0.0.1:{port}/");
    let request = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let made = answer(
        &shared,
        "repeater_create",
        json!({"host": "127.0.0.1", "port": port, "request": request("/first")}),
    );
    let at = shared.repeaters.lock().len() - 1;
    shared.repeaters.lock()[at].response = Some(b"HTTP/1.1 200 OK\r\n\r\nold".to_vec().into());
    let args = json!({"id": made["id"], "request": request("/second")});
    let refused = call(
        &shared,
        0,
        &["http://other.test/".into()],
        "repeater_send",
        args.clone(),
    );
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["sends"], 0, "{refused}");
    {
        let tab = &shared.repeaters.lock()[at];
        assert!(tab.request.contains("/first") && tab.response.is_some());
    }
    let sent = call(&shared, 0, &[origin], "repeater_send", args);
    assert_eq!(sent["ok"], true, "{sent}");
    let tab = &shared.repeaters.lock()[at];
    assert!(tab.request.contains("/second"));
    assert!(tab.response.as_deref().unwrap().ends_with(b"no"));
}

/// A tab made of a request that was sent before shows what came back.
#[test]
fn a_new_repeater_tab_shows_the_answer_the_history_has() {
    let shared = Shared::in_memory();
    let port = server(0);
    let origin = format!("http://127.0.0.1:{port}/");
    let request = format!("GET /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let args = json!({"host": "127.0.0.1", "port": port, "request": request});
    let before = answer(&shared, "repeater_create", args.clone());
    assert!(before["response_from_history"].is_null(), "{before}");
    let sent = call(&shared, 0, &[origin], "send_one", args.clone());
    assert_eq!(sent["ok"], true, "{sent}");
    let made = answer(&shared, "repeater_create", args);
    assert!(made["response_from_history"].is_u64(), "{made}");
    let tabs = shared.repeaters.lock();
    let tab = tabs.last().unwrap();
    assert!(tab.response.as_deref().unwrap().ends_with(b"no"));
}

/// The Target scope stops a send the call's origins allow: an error, and no
/// request is counted.
#[test]
fn a_send_the_target_scope_refuses_is_an_error() {
    let shared = Shared::in_memory();
    let port = server(0);
    let origin = format!("http://127.0.0.1:{port}/");
    answer(&shared, "scope_add", json!({"pattern": origin}));
    let args = json!({"host": "127.0.0.1", "port": port,
        "request": format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")});
    let out = call(
        &shared,
        0,
        std::slice::from_ref(&origin),
        "send_one",
        args.clone(),
    );
    assert_eq!(out["ok"], false, "{out}");
    assert_eq!(out["sends"], 0, "{out}");
    answer(&shared, "scope_add_urls", json!({"urls": [origin]}));
    let out = call(&shared, 0, &[origin], "send_one", args);
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["sends"], 1, "{out}");
}

#[test]
fn compare_looks_at_the_bodies_and_the_scope() {
    let shared = Shared::in_memory();
    let page = |date: &str, body: &str| format!("HTTP/1.1 200 OK\r\nDate: {date}\r\n\r\n{body}");
    let a = exchange(&shared, "in.test", &page("1", "same"));
    let b = exchange(&shared, "in.test", &page("2", "same"));
    let c = exchange(&shared, "out.test", &page("1", "sane"));
    let same = answer(&shared, "compare", json!({"a": a, "b": b}));
    assert_eq!(same["same_body"], true, "{same}");
    assert_eq!(same["same_response"], false, "{same}");
    let differs = answer(&shared, "compare", json!({"a": a, "b": c}));
    assert_eq!(differs["first_diff"]["offset"], 2, "{differs}");
    let origins = ["http://in.test/".to_string()];
    let refused = call(&shared, 0, &origins, "compare", json!({"a": a, "b": c}));
    assert_eq!(refused["ok"], false, "{refused}");
}

#[test]
fn a_call_without_an_id_never_repeats_one() {
    let body = json!({"choices": [{"message": {"tool_calls": [
        {"function": {"name": "send_one", "arguments": "{}"}},
        {"id": "", "function": {"name": "send_one", "arguments": "{}"}},
    ]}}]})
    .to_string();
    let mut ids: Vec<String> = (0..2)
        .flat_map(|_| super::model::parse_reply(&body).unwrap().calls)
        .map(|call| call.id)
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 4);
}

/// #2025: the agent sets a signing rule and reads the rules back; the
/// answer never has the scheme's secret.
#[test]
fn a_signing_rule_is_set_and_listed_without_its_secret() {
    let shared = Shared::in_memory();
    let rule = |key: &str| {
        json!({
            "description": "sign the API",
            "enabled": true,
            "tools_scope": ["Scanner", "Repeater"],
            "url_scope": "all",
            "actions": [{"type": "sign_request", "enabled": true, "signing": {
                "scheme": "edgegrid", "client_token": "akab-c", "access_token": "akab-a",
                "client_secret": key, "headers_to_sign": ["X-A"],
            }}],
        })
    };
    let set = call(
        &shared,
        0,
        &[],
        "session_rules_set",
        json!({"rules": [rule("edge-value-of-the-test")]}),
    );
    assert_eq!(set["ok"], true, "{set}");
    assert!(!set.to_string().contains("edge-value-of-the-test"), "{set}");
    {
        let rules = shared.session.rules.lock();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, crate::net::SIGN_ACTION);
        let Some(crate::signing::Signing::EdgeGrid(edge)) = &rules[0].sign else {
            panic!("no EdgeGrid scheme")
        };
        assert_eq!(edge.client_secret, "edge-value-of-the-test");
        assert_eq!(edge.headers_to_sign, ["X-A"]);
    }
    let listed = call(&shared, 0, &[], "session_rules_get", json!({}));
    let text = listed.to_string();
    assert!(
        text.contains("sign_request") && text.contains("edgegrid"),
        "{text}"
    );
    assert!(!text.contains("edge-value-of-the-test"), "{text}");
    assert!(!text.contains("akab-c"), "{text}");

    // What was listed, sent back, changes the rule and keeps its secret.
    let listed = answer(&shared, "session_rules_get", json!({}));
    let mut changed = listed["rules"][0].clone();
    changed["tools_scope"] = json!(["Repeater"]);
    answer(&shared, "session_rules_set", json!({"rules": [changed]}));
    {
        let rules = shared.session.rules.lock();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].tools, ["Repeater"]);
        let Some(crate::signing::Signing::EdgeGrid(edge)) = &rules[0].sign else {
            panic!("no EdgeGrid scheme")
        };
        assert_eq!(edge.client_secret, "edge-value-of-the-test");
        assert_eq!(edge.client_token, "akab-c");
    }
    // Rules that cannot be read change nothing, the removal included,
    // and the call fails.
    let mut unreadable = rule("k");
    unreadable["actions"][0]["signing"]["scheme"] = json!("kerberos");
    let failed = call(
        &shared,
        0,
        &[],
        "session_rules_set",
        json!({"rules": [unreadable], "remove": ["sign the API"]}),
    );
    assert_eq!(failed["ok"], false, "{failed}");
    assert!(
        failed.to_string().contains("nothing was changed"),
        "{failed}"
    );
    assert_eq!(shared.session.rules.lock().len(), 1);
    // A wider scope does not get the secret of the rule it replaces.
    let mut wider = answer(&shared, "session_rules_get", json!({}))["rules"][0].clone();
    wider["tools_scope"] = json!(["Repeater", "Proxy"]);
    let set = answer(&shared, "session_rules_set", json!({"rules": [wider]}));
    assert!(set["notes"].to_string().contains("were not kept"), "{set}");
    {
        let rules = shared.session.rules.lock();
        assert!(rules[0].sign.as_ref().is_some_and(|s| s.lacks_secrets()));
    }
    let removed = answer(
        &shared,
        "session_rules_set",
        json!({"remove": ["sign the API"]}),
    );
    assert_eq!(removed["removed"], 1, "{removed}");
    assert!(shared.session.rules.lock().is_empty());
}

/// #2098: an agent's call that is held to some hosts cannot have a token
/// asked for at another one, where the rule's password would go.
#[test]
fn an_authentication_rule_is_held_to_the_calls_hosts() {
    let shared = Shared::in_memory();
    let rule = |token_url: &str| {
        json!({"rules": [{
            "description": "log in", "enabled": true, "tools_scope": ["Scanner"],
            "url_scope": "all",
            "actions": [
                {"type": "authentication", "enabled": true, "authentication_type": "bearer",
                 "token_source": "fetched", "token_request_url": token_url},
                {"type": "authentication", "enabled": true, "client_id": "app",
                 "authentication_type": "oauth2_client_credentials", "token_url": token_url},
            ],
        }]})
    };
    let origins = ["https://app.test/".to_string()];
    let set = |token_url| call(&shared, 0, &origins, "session_rules_set", rule(token_url));
    for elsewhere in ["https://evil.test/token", "https://{host}/token", ""] {
        let answer = set(elsewhere);
        assert_eq!(answer["ok"], false, "{answer}");
        assert!(shared.session.rules.lock().is_empty());
    }
    assert_eq!(set("https://app.test/token")["ok"], true);
    assert_eq!(shared.session.rules.lock().len(), 2);
}
