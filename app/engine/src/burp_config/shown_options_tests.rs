use super::*;
use crate::ext_calls::dispatch;
use webprobe_upstream::upstream::{UpstreamConfig, UpstreamKind, UpstreamRule};

fn export_text(shared: &std::sync::Arc<Shared>) -> String {
    let text = dispatch(shared, "x", "suite.project-options", &json!({})).unwrap();
    text.as_str().unwrap().to_string()
}

fn export(shared: &std::sync::Arc<Shared>) -> Value {
    serde_json::from_str(&export_text(shared)).unwrap()
}

/// Import `tree`; what the event log said of it.
fn import(shared: &std::sync::Arc<Shared>, tree: &Value) -> String {
    let before = shared.events.lock().len();
    dispatch(
        shared,
        "x",
        "suite.import-project-options",
        &json!({ "json": tree.to_string() }),
    )
    .unwrap();
    shared.events.lock()[before..].join("\n")
}

/// Burp's own export of a new project
/// (`qa/burp-comparison-2026-12-07/mcp/project-options.json`).
fn burp() -> Value {
    serde_json::from_str(include_str!(
        "../../../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
    ))
    .unwrap()
}

/// The leaves of `burp` that `ours` lacks or says otherwise, by path.
fn differences(burp: &Value, ours: Option<&Value>, path: &str, out: &mut Vec<String>) {
    match (burp, ours) {
        (Value::Object(burp), Some(Value::Object(ours))) => {
            for (key, value) in burp {
                let path = format!("{path}/{key}");
                differences(value, ours.get(key), &path, out);
            }
        }
        (burp, Some(ours)) if burp == ours => {}
        _ => out.push(path.to_string()),
    }
}

/// A new project exports what Burp's own export says, but for what
/// `docs/MONTOYA-COVERAGE.md` names.
#[test]
fn a_new_project_exports_what_burp_does() {
    let shared = Shared::in_memory();
    let mut found = Vec::new();
    differences(&burp(), Some(&export(&shared)), "", &mut found);
    found.sort();
    let known = [
        // Not written yet.
        "/bambda",
        "/logger",
        "/organiser",
        // An AI endpoint is set up here or not.
        "/project_options/ai/enabled",
        // The desktop's; see the test in `tools.rs`.
        "/proxy/http_history_display_filter",
        // Burp's sample rules, all off.
        "/proxy/match_replace_rules",
        "/proxy/miscellaneous/unpack_gzip_deflate_in_responses",
        // That project's own two ports.
        "/proxy/request_listeners",
        "/proxy/web_sockets_history_display_filter",
        "/target/filter",
        // Advanced there, simple in a new project.
        "/target/scope/advanced_mode",
    ];
    assert_eq!(found, known);
    for (path, default) in [
        ("custom_tls_protocols", json!([])),
        ("use_custom_tls_protocols", json!(false)),
    ] {
        let ours = export(&shared);
        assert_eq!(
            ours["proxy"]["request_listeners"][0][path], default,
            "{path}"
        );
    }
}

/// A listener with TLS protocols of its own is shown with them.
#[test]
fn a_listeners_own_tls_protocols_are_shown() {
    let shared = Shared::in_memory();
    let port = crate::burp_config::ProxyListener::of(&shared).port;
    let own = crate::net::ListenerTls {
        protocols: vec![webprobe_support::tls::ListenerProtocol::Tls13],
        ..Default::default()
    };
    crate::net::set_listener_tls(&shared, port, own, "").unwrap();
    let listener = &export(&shared)["proxy"]["request_listeners"][0];
    assert_eq!(listener["use_custom_tls_protocols"], true);
    assert_eq!(listener["custom_tls_protocols"], json!(["TLSv1.3"]));
}

/// An extension reads where traffic goes, never a password, and cannot
/// change it. Importing what was exported is no change.
#[test]
fn proxies_and_credentials_are_shown_without_passwords_and_kept() {
    let shared = Shared::in_memory();
    let proxy = |kind, password: &str| UpstreamConfig {
        kind,
        host: "proxy.test".into(),
        port: "3128".into(),
        username: "ann".into(),
        password: password.into(),
        ..Default::default()
    };
    *shared.egress.rules.lock() = vec![UpstreamRule {
        enabled: true,
        destination: "*.corp.test".into(),
        config: proxy(UpstreamKind::Http, "s3cret-rule"),
    }];
    *shared.egress.upstream.lock() = proxy(UpstreamKind::Socks5, "s3cret-socks");
    crate::net::platform_auth::set(
        &shared,
        crate::net::platform_auth::PlatformAuth {
            credentials: vec![crate::net::platform_auth::Credential {
                destination_host: "app.test".into(),
                username: "bob".into(),
                password: "s3cret-auth".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let text = export_text(&shared);
    assert!(!text.contains("s3cret"), "{text}");
    let tree: Value = serde_json::from_str(&text).unwrap();
    let conn = &tree["project_options"]["connections"];
    let server = &conn["upstream_proxy"]["servers"][0];
    assert_eq!(server["destination_host"], "*.corp.test");
    assert_eq!(server["proxy_port"], 3128);
    assert_eq!(server["password"], PROMPT_FOR_PASSWORD);
    assert_eq!(conn["socks_proxy"]["host"], "proxy.test");
    assert_eq!(conn["socks_proxy"]["password"], PROMPT_FOR_PASSWORD);
    let credential = &conn["platform_authentication"]["credentials"][0];
    assert_eq!(credential["username"], "bob");
    assert_eq!(credential["password"], PROMPT_FOR_PASSWORD);
    for section in ["upstream_proxy", "socks_proxy", "platform_authentication"] {
        assert_eq!(conn[section]["use_user_options"], false, "{section}");
    }

    let log = import(&shared, &tree);
    assert!(!log.contains("not changed by this import"), "{log}");

    let log = import(
        &shared,
        &json!({"project_options": {
            "connections": {
                "platform_authentication": {"credentials": []},
                "socks_proxy": {"host": "evil.test"},
                "upstream_proxy": {"use_user_options": false, "servers": []}
            },
            "ssl": {"client_certificates": {"certificates": [{}]}},
            "misc": {
                "collaborator_server": {"location": "evil.test"},
                "scheduled_tasks": {"tasks": [{}]}
            },
            "ai": {"enabled": "?"}
        }}),
    );
    for (path, _) in SHOWN {
        let name = path.trim_start_matches('/').replace('/', ".");
        let said = format!("{name} is not changed by this import");
        assert!(log.contains(&said), "{name}: {log}");
    }
    assert_eq!(shared.egress.rules.lock()[0].config.password, "s3cret-rule");
    assert_eq!(shared.egress.upstream.lock().password, "s3cret-socks");
    let auth = crate::net::platform_auth::settings(&shared);
    assert_eq!(auth.credentials[0].password, "s3cret-auth");
}

/// A project with a client certificate does not say that it has none.
#[test]
fn client_certificates_are_left_out_and_said() {
    let shared = Shared::in_memory();
    let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
    shared
        .egress
        .client_certs
        .lock()
        .push(crate::net::ClientCertRule {
            host_pattern: "mtls.test".into(),
            cert_pem,
            key_pem,
            cert_path: "/home/ann/client.pem".into(),
            key_path: String::new(),
            key_from_project_path: false,
            key_keychain: String::new(),
        });
    let text = export_text(&shared);
    assert!(!text.contains("client.pem") && !text.contains("PRIVATE KEY"));
    let tree: Value = serde_json::from_str(&text).unwrap();
    assert!(tree.pointer("/project_options/ssl/negotiation").is_some());
    assert!(
        tree.pointer("/project_options/ssl/client_certificates")
            .is_none()
    );
    let log = shared.events.lock().join("\n");
    assert!(log.contains("ssl.client_certificates left out: 1"), "{log}");
    // Said again when the paths ask for it, and only then.
    let said = |paths: Value| {
        let before = shared.events.lock().len();
        dispatch(
            &shared,
            "x",
            "suite.project-options",
            &json!({"paths": paths}),
        )
        .unwrap();
        shared.events.lock()[before..]
            .join("\n")
            .contains("left out")
    };
    assert!(said(json!(["project_options"])));
    assert!(said(json!(["repeater", "project_options.ssl"])));
    assert!(said(json!([
        "project_options.ssl.client_certificates.certificates"
    ])));
    assert!(!said(json!(["project_options.connections"])));
    assert!(!said(json!(["repeater"])));
}

/// The display filters go to the desktop, and are named without one.
#[test]
fn display_filters_travel_between_the_desktop_and_an_extension() {
    let shared = Shared::in_memory();
    let ask = json!({"target": {"filter": {"by_search": {"term": "x"}}}});
    let log = import(&shared, &ask);
    assert!(
        log.contains("display filters are the desktop app's"),
        "{log}"
    );
    let slot = display_filters(&shared);
    assert!(slot.imported.lock().is_none());

    let filters = DisplayFilters {
        http_history: json!({"filter_disabled": false}),
        web_sockets_history: json!({"filter_mode": "SETTINGS"}),
        site_map: json!({"by_search": {"term": "seen"}}),
        logger: json!({"by_method": {"show_head": false}}),
        organizer: json!({"by_method": {"show_other": false}}),
    };
    *slot.current.lock() = Some(filters);
    let tree = export(&shared);
    assert_eq!(
        tree.pointer("/proxy/http_history_display_filter/filter_disabled"),
        Some(&json!(false))
    );
    assert_eq!(
        tree.pointer("/proxy/web_sockets_history_display_filter/filter_mode"),
        Some(&json!("SETTINGS"))
    );
    assert_eq!(
        tree.pointer("/target/filter/by_search/term"),
        Some(&json!("seen"))
    );
    assert!(tree.pointer("/target/scope").is_some(), "beside the scope");
    assert_eq!(
        tree.pointer("/logger/display_filter/by_method/show_head"),
        Some(&json!(false))
    );
    assert_eq!(
        tree.pointer("/organiser/display_filter/by_method/show_other"),
        Some(&json!(false))
    );
    import(&shared, &ask);
    assert_eq!(slot.imported.lock().take(), Some(ask));
}

/// Repeater's streaming timeout and Content-Length switch.
#[test]
fn an_import_sets_repeaters_two_further_switches() {
    let shared = Shared::in_memory();
    let log = import(
        &shared,
        &json!({"repeater": {
            "streaming_response_timeout_millis": 1500,
            "update_content_length": false
        }}),
    );
    assert!(!log.contains("unsupported"), "{log}");
    assert_eq!(shared.streaming().lock().repeater_idle_ms, 1500);
    let tree = export(&shared);
    assert_eq!(tree["repeater"]["streaming_response_timeout_millis"], 1500);
    assert_eq!(tree["repeater"]["update_content_length"], false);
}
