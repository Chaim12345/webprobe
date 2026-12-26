// Tests of `agent::artex::tests` that run real checks, and the helpers they use.

use crate::net::Shared;
use serde_json::json;

/// The lifecycle/utility tools are listed in the catalog and dispatch
/// through the single `execute` path: a scan task is queued, listed and
/// cancelled; Decoder runs an operation; a scope rule is added and removed;
/// a Repeater tab is created and deleted; project save/open round-trips.
#[test]
fn ops_tools_cover_scan_decode_scope_repeater_and_project() {
    crate::test_checks();
    let shared = Shared::in_memory();
    let call = |name: &str, args: serde_json::Value| {
        webprobe_core::agent::artex::catalog::call(&shared, 1, "test", "goal", &[], name, args)
    };

    // Settings round-trip. Before any task is started: a task puts its own
    // copy of the scanner settings in force when its thread runs, which
    // under load can be after a later `settings_set`.
    let set = call(
        "settings_set",
        json!({"speed": 2, "concurrency": 3, "keep_alive": true, "reuse_connections": false, "parallel_timing": true, "desync_checks": true, "write_methods": true}),
    );
    assert_eq!(set["ok"], true, "{set}");
    let settings = set["content"]
        .as_str()
        .unwrap()
        .parse::<serde_json::Value>()
        .unwrap();
    assert_eq!(settings["speed"], 2);
    assert_eq!(settings["concurrency"], 3);
    assert_eq!(settings["keep_alive"], true);
    assert_eq!(settings["reuse_connections"], false);
    assert_eq!(settings["parallel_timing"], true);
    assert_eq!(settings["desync_checks"], true);
    assert_eq!(settings["write_methods"], true);
    assert!(crate::scan_config::keep_alive(&shared));
    let set = call(
        "settings_set",
        json!({"disabled_checks": ["client-side-desync"]}),
    );
    assert_eq!(set["ok"], true, "{set}");
    assert!(
        !crate::scan_config::shared_config(&shared)
            .lock()
            .check_enabled("active.client-side-desync")
    );
    let bad = call(
        "settings_set",
        json!({"disabled_checks": ["no-such-check"]}),
    );
    assert_eq!(bad["ok"], false, "{bad}");
    let set = call("settings_set", json!({"disabled_checks": []}));
    assert_eq!(set["ok"], true, "{set}");

    // The new tools are advertised alongside the probe tools.
    let listed = webprobe_core::agent::artex::catalog::list();
    let names: Vec<&str> = listed["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in [
        "scan_start",
        "api_operations",
        "api_scan_start",
        "crawl_start",
        "discover_content",
        "discover_params",
        "scan_ports",
        "discover_vhosts",
        "identify_technologies",
        "js_recon",
        "fuzz",
        "bypass_forbidden",
        "smuggling_probe",
        "enumerate_subdomains",
        "recon",
        "scan_status",
        "crawl_live_status",
        "scan_pause",
        "scan_resume",
        "scan_cancel",
        "scan_remove",
        "scan_rename",
        "proxy_status",
        "intercept_set",
        "intercept_list",
        "intercept_release",
        "project_save",
        "project_open",
        "decode",
        "repeater_create",
        "repeater_send",
        "repeater_delete",
        "scope_add",
        "scope_remove",
        "session_rules_get",
        "session_rules_set",
        "settings_get",
        "settings_set",
    ] {
        assert!(names.contains(&expected), "catalog missing {expected}");
    }

    // API operations from an inline Postman collection, nothing sent.
    let listed = call(
        "api_operations",
        json!({
            "definition": r#"{"info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
              "variable": [{"key": "base", "value": "http://example.com"}],
              "item": [{"name": "me", "request": {"method": "GET", "url": "{{base}}/me",
                "header": [{"key": "Authorization", "value": "Bearer {{token}}"}]}}]}"#,
            "workspace": {"disabled": []}
        }),
    );
    assert_eq!(listed["ok"], true, "{listed}");
    let body: serde_json::Value = listed["content"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        body["operations"][0]["url"], "http://example.com/me",
        "{body}"
    );
    assert_eq!(body["unresolved"], json!(["token"]), "{body}");
    let bad = call("api_operations", json!({}));
    assert_eq!(bad["ok"], false, "{bad}");

    // Scan lifecycle.
    let started = call(
        "scan_start",
        json!({"urls": ["http://example.com/"], "name": "t"}),
    );
    assert_eq!(started["ok"], true, "{started}");
    let task_id = started["content"]
        .as_str()
        .unwrap()
        .parse::<serde_json::Value>()
        .unwrap()["task_id"]
        .as_u64()
        .unwrap();
    let status = call("scan_status", json!({"id": task_id}));
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(
        status["content"]
            .as_str()
            .unwrap()
            .parse::<serde_json::Value>()
            .unwrap()["kind"],
        "crawl_audit"
    );
    let paused = call("scan_pause", json!({"id": task_id}));
    assert_eq!(paused["ok"], true, "{paused}");
    let resumed = call("scan_resume", json!({"id": task_id}));
    assert_eq!(resumed["ok"], true, "{resumed}");
    let renamed = call("scan_rename", json!({"id": task_id, "name": "renamed"}));
    assert_eq!(renamed["ok"], true, "{renamed}");
    let status = call("scan_status", json!({"id": task_id}));
    assert!(
        status["content"].as_str().unwrap().contains("renamed"),
        "{status}"
    );
    let blank = call("scan_rename", json!({"id": task_id, "name": " "}));
    assert_eq!(blank["ok"], false, "{blank}");
    let cancelled = call("scan_cancel", json!({"id": task_id}));
    assert_eq!(cancelled["ok"], true, "{cancelled}");

    // Crawl task and status of every task.
    let crawl = call("crawl_start", json!({"urls": ["http://example.com/"]}));
    assert_eq!(crawl["ok"], true, "{crawl}");
    let all = call("scan_status", json!({}));
    assert_eq!(all["ok"], true, "{all}");
    let total = all["content"]
        .as_str()
        .unwrap()
        .parse::<serde_json::Value>()
        .unwrap()["total"]
        .as_u64()
        .unwrap();
    assert!(total >= 2, "{all}");

    // Proxy/intercept status and toggle.
    let proxy = call("proxy_status", json!({}));
    assert_eq!(proxy["ok"], true, "{proxy}");
    let on = call("intercept_set", json!({"on": true}));
    assert_eq!(on["ok"], true, "{on}");
    let listed_items = call("intercept_list", json!({}));
    assert_eq!(listed_items["ok"], true, "{listed_items}");
    let off = call("intercept_set", json!({"on": false}));
    assert_eq!(off["ok"], true, "{off}");

    // Decoder.
    let decoded = call(
        "decode",
        json!({"ops": "base64-decode", "input": "aGVsbG8="}),
    );
    assert_eq!(decoded["ok"], true, "{decoded}");
    assert_eq!(
        decoded["content"]
            .as_str()
            .unwrap()
            .parse::<serde_json::Value>()
            .unwrap()["result"],
        "hello"
    );
    let encoded = call("encode", json!({"ops": "base64-encode", "input": "hello"}));
    assert_eq!(encoded["ok"], true, "{encoded}");
    assert_eq!(
        encoded["content"]
            .as_str()
            .unwrap()
            .parse::<serde_json::Value>()
            .unwrap()["result"],
        "aGVsbG8="
    );
    let bad = call("decode", json!({"ops": "no-such-op", "input": "x"}));
    assert_eq!(bad["ok"], false, "{bad}");

    // Scope add/remove.
    let added = call(
        "scope_add",
        json!({"pattern": "example.com", "include": true}),
    );
    assert_eq!(added["ok"], true, "{added}");
    assert!(
        shared
            .scope
            .lock()
            .entries()
            .iter()
            .any(|rule| rule.pattern == "example.com")
    );
    let removed = call("scope_remove", json!({"pattern": "example.com"}));
    assert_eq!(removed["ok"], true, "{removed}");
    assert!(
        !shared
            .scope
            .lock()
            .entries()
            .iter()
            .any(|rule| rule.pattern == "example.com")
    );

    // Repeater create/delete.
    let created = call(
        "repeater_create",
        json!({
            "host": "example.com",
            "port": 80,
            "request": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        }),
    );
    assert_eq!(created["ok"], true, "{created}");
    let tab_id = created["content"]
        .as_str()
        .unwrap()
        .parse::<serde_json::Value>()
        .unwrap()["id"]
        .as_u64()
        .unwrap();
    // `Shared` opens with one default Repeater tab (Burp parity).
    assert_eq!(shared.repeaters.lock().len(), 2);
    let deleted = call("repeater_delete", json!({"id": tab_id}));
    assert_eq!(deleted["ok"], true, "{deleted}");
    assert_eq!(shared.repeaters.lock().len(), 1);

    // Project save/open round-trip.
    let path = std::env::temp_dir().join("artex-ops-test.wp");
    let saved = call("project_save", json!({"path": path.to_string_lossy()}));
    assert_eq!(saved["ok"], true, "{saved}");
    assert!(path.exists());
    let opened = call("project_open", json!({"path": path.to_string_lossy()}));
    assert_eq!(opened["ok"], true, "{opened}");
    let _ = std::fs::remove_file(&path);
}
