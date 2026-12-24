use super::*;
use crate::net::NetworkOptions;

const ID: &str = "0f1e2d3c-4b5a-4968-8776-655443322110";
const OTHER: &str = "1f1e2d3c-4b5a-4968-8776-655443322110";

fn json<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
    serde_json::from_value(value).unwrap()
}

fn upstream() -> serde_json::Value {
    serde_json::json!({
        "kind": "Http", "host": "proxy.example", "port": "3128", "username": "", "password": ""
    })
}

/// A project with one of everything [`risks`] lists.
fn loaded() -> ProjectData {
    let mut data = ProjectData::new_project();
    data.upstream = json(upstream());
    data.upstream_rules = json(serde_json::json!([
        {"enabled": true, "destination": "*", "config": upstream()}
    ]));
    data.hostname_resolution =
        json(serde_json::json!([{"hostname": "bank.example", "ip_address": "192.0.2.1"}]));
    data.proxy.listener_all_interfaces = true;
    data.proxy.listeners = json(serde_json::json!([
        {"bind": "0.0.0.0", "port": 9001}, {"bind": "127.0.0.1", "port": 9002}
    ]));
    data.proxy.redirects = vec![(9002, "elsewhere.example".into(), 443)];
    data.match_response = json(serde_json::json!([{
        "enabled": true, "kind": "response", "match_text": "a", "replacement": "b",
        "comment": "", "is_regex": false
    }]));
    data.proxy.ws_match_replace_rules = json(serde_json::json!([{
        "enabled": true, "rule_type": "client_to_server", "string_match": "a", "string_replace": "b"
    }]));
    data.proxy
        .response_modification
        .remove_secure_flag_from_cookies = true;
    data.session_rules = vec![session("run macro"), session("use cookie jar")];
    data.proxy.client_certificates =
        json(serde_json::json!([{"host": "*", "certificate_pem": "", "key_path": "/a/key"}]));
    data.proxy.embed_client_keys = true;
    data.network = Some(NetworkOptions {
        custom_ca_certificates: vec![webprobe_support::tls::CustomCa {
            name: "ca".into(),
            pem: String::new(),
        }],
        ..Default::default()
    });
    data.collaborator.server = Some("collab.example".into());
    data.tool_settings.browser_without_sandbox = true;
    data.tasks.scans = json(serde_json::json!([
        {"name": "going on"}, {"name": "done", "ended": "finished"}
    ]));
    data.tasks.live_tasks = json(serde_json::json!([{
        "id": 3, "kind": "Audit", "proxy": true, "repeater": false, "intruder": false,
        "url_scope": "Everything", "skip_duplicates": true, "active": true
    }]));
    data
}

fn session(action: &str) -> crate::project::ProjectSessionRule {
    json(serde_json::json!({
        "enabled": true, "name": action, "action": action, "match_text": "", "value": "m"
    }))
}

#[test]
fn a_new_project_has_nothing_to_ask_about() {
    assert!(risks(&ProjectData::new_project()).is_empty());
    let mut data = ProjectData::new_project();
    data.collaborator.server = Some(webprobe_collab::interactsh::DEFAULT_SERVERS[0].into());
    data.session_rules = vec![session("use cookie jar")];
    data.proxy.listeners =
        json(serde_json::json!([{"bind": "::1", "port": 1}, {"bind": "localhost", "port": 2}]));
    assert!(
        risks(&data).is_empty(),
        "what an own project has by default"
    );
}

#[test]
fn everything_that_acts_by_itself_is_listed_and_held_back() {
    let mut data = loaded();
    assert_eq!(
        risks(&data),
        [
            Risk::UpstreamProxy,
            Risk::HostnameOverrides,
            Risk::NetworkListeners,
            Risk::ListenerRedirects,
            Risk::MatchReplace,
            Risk::WebSocketRules,
            Risk::ResponseModification,
            Risk::SessionRules,
            Risk::ClientCertificates,
            Risk::SavedClientKeys,
            Risk::CustomCa,
            Risk::CollaboratorServer,
            Risk::BrowserSandbox,
            Risk::Tasks,
        ]
    );
    hold_back(&mut data);
    assert!(risks(&data).is_empty());
    // Rules stay to be looked at, and what is harmless stays as it was.
    assert_eq!(data.match_response.len(), 1);
    assert_eq!(data.upstream_rules[0].destination, "*");
    let on: Vec<bool> = data.session_rules.iter().map(|rule| rule.enabled).collect();
    assert_eq!(on, [false, true]);
    let running: Vec<bool> = data.proxy.listeners.iter().map(|l| l.running).collect();
    assert_eq!(running, [false, true]);
    let paused: Vec<bool> = data.tasks.scans.iter().map(|task| task.paused).collect();
    assert_eq!(paused, [true, false], "an ended task does not go on anyway");
}

#[test]
fn a_project_is_known_by_its_path_and_its_id() {
    let dir = std::env::temp_dir().join(format!("wp-trust-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (here, copy) = (dir.join("a.json"), dir.join("b.json"));
    for file in [&here, &copy] {
        std::fs::write(file, "{}").unwrap();
    }
    assert!(!is_known(&here, ID));
    note(&here, ID);
    assert!(is_known(&here, ID));
    assert!(is_known(&dir.join(".").join("a.json"), &ID.to_uppercase()));
    assert!(!is_known(&copy, ID), "a copy somewhere else");
    assert!(!is_known(&here, OTHER), "another project in its place");
    // The list on disk says the same to the next process.
    let list = read(&known_file().unwrap());
    assert!(list.contains(&Known::new(&here, ID)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_project_from_before_the_list_is_known_whatever_its_id() {
    let before: Known = json(serde_json::json!({"path": "/p/a.json"}));
    let after = Known {
        id: Some(ID.into()),
        ..before.clone()
    };
    assert!(before.covers(&after));
    assert!(!after.covers(&before));
}
