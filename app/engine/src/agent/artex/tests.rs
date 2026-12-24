//! Tests for the native ARTEX port: native tool-call parsing, the
//! planner/worker lifecycle, scope denial, budgets and graph persistence.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::net::ScopeRules;
use crate::net::Shared;
use crate::net::oneshot::MemoryIntentLog;

use super::coordinator::Coordinator;
use super::graph::{Graph, NodeKind};
use super::model::{self, Message, Model, ModelError, Reply, ToolCall, ToolSpec};
use super::session::{Budgets, Session, Terminal};
use super::tools::{self, ToolCtx};

struct ScriptedModel {
    replies: Mutex<VecDeque<Reply>>,
}

impl ScriptedModel {
    fn new(replies: Vec<Reply>) -> Self {
        Self {
            replies: Mutex::new(replies.into()),
        }
    }
}

impl Model for ScriptedModel {
    fn complete(
        &self,
        _system: &str,
        _messages: &[Message],
        _tools: &[ToolSpec],
    ) -> Result<Reply, ModelError> {
        self.replies
            .lock()
            .map_err(|_| ModelError::Protocol("scripted model poisoned".into()))?
            .pop_front()
            .ok_or_else(|| ModelError::Protocol("scripted replies exhausted".into()))
    }
}

fn call(name: &str, args: serde_json::Value) -> Reply {
    Reply {
        text: None,
        calls: vec![ToolCall {
            id: format!("call_{name}"),
            name: name.to_string(),
            args,
        }],
        prompt_tokens: 10,
        completion_tokens: 5,
    }
}

fn say(text: &str) -> Reply {
    Reply {
        text: Some(text.to_string()),
        calls: Vec::new(),
        prompt_tokens: 2,
        completion_tokens: 2,
    }
}

fn scope(origins: &[&str]) -> ScopeRules {
    crate::agent::r#loop::build_scope(&origins.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
}

fn tool_ctx<'a>(
    shared: &'a Arc<Shared>,
    graph: &'a mut Graph,
    scope: &'a ScopeRules,
    cancel: &'a Arc<AtomicBool>,
    intents: &'a MemoryIntentLog,
    touched: &'a mut BTreeSet<u64>,
) -> ToolCtx<'a> {
    ToolCtx {
        shared,
        graph,
        task: 1,
        project: "test",
        scope,
        cancel,
        deadline: Instant::now() + Duration::from_secs(60),
        max_response_bytes: 1 << 20,
        sends_left: 4,
        intents,
        touched,
        intent: None,
        no_origins: false,
    }
}

#[test]
fn parse_reply_reads_native_tool_calls() {
    let body = r#"{
        "choices": [{"message": {"content": null, "tool_calls": [{
            "id": "call_1", "type": "function",
            "function": {"name": "add_intent", "arguments": "{\"summary\":\"probe\",\"priority\":8}"}
        }]}}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7}
    }"#;
    let reply = model::parse_reply(body).expect("reply parses");
    assert_eq!(reply.calls.len(), 1);
    assert_eq!(reply.calls[0].id, "call_1");
    assert_eq!(reply.calls[0].name, "add_intent");
    assert_eq!(reply.calls[0].args["summary"], "probe");
    assert_eq!(reply.prompt_tokens, 11);
    assert_eq!(reply.completion_tokens, 7);
}

#[test]
fn request_body_uses_native_tools() {
    let specs = tools::planner_specs();
    let body = model::request_body(
        "test-model",
        "system",
        &[Message::user("hello")],
        &specs,
        Some(0.0),
    );
    let value: serde_json::Value = serde_json::from_str(&body).expect("body is JSON");
    assert_eq!(value["tool_choice"], "auto");
    assert!(
        value["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .any(|t| t["function"]["name"] == "add_intent")
    );
    assert_eq!(value["messages"][0]["role"], "system");
}

#[test]
fn coordinator_planner_worker_meets_goal() {
    let shared = Shared::in_memory();
    let model = ScriptedModel::new(vec![
        call(
            "add_intent",
            json!({
                "summary": "probe http://127.0.0.1:8080/?q=1 for reflected XSS",
                "priority": 8
            }),
        ),
        say("planned"),
        call(
            "record_fact",
            json!({
                "summary": "reflected XSS in q",
                "detail": "the payload came back unencoded",
                "confidence": "observed",
                "evidence": "GET /?q=<script>alert(1)</script>"
            }),
        ),
        say("done"),
        call(
            "prove_goal",
            json!({
                "goal_id": 1,
                "evidence": "fact #3",
                "reason": "reflected XSS confirmed"
            }),
        ),
        say("goal met"),
    ]);
    let mut coordinator = Coordinator::new(
        &model,
        &shared,
        7,
        "find reflected XSS",
        "test-project",
        &["http://127.0.0.1:8080/".to_string()],
    );
    let outcome = coordinator.run();
    assert!(
        coordinator.graph.all_goals_met(),
        "goal not met: {outcome:?}"
    );
    assert!(
        coordinator
            .graph
            .nodes
            .values()
            .any(|n| n.kind == NodeKind::Fact)
    );
    assert_eq!(coordinator.usage.turns, 6);
}

#[test]
fn out_of_scope_send_is_denied() {
    let shared = Shared::in_memory();
    let scope = scope(&["http://127.0.0.1:8080/"]);
    let cancel = Arc::new(AtomicBool::new(false));
    let intents = MemoryIntentLog::default();
    let mut graph = Graph::new(1, "goal");
    let mut touched = BTreeSet::new();
    let mut ctx = tool_ctx(&shared, &mut graph, &scope, &cancel, &intents, &mut touched);
    let outcome = tools::execute(
        &mut ctx,
        &ToolCall {
            id: "call_send".into(),
            name: "send_one".into(),
            args: json!({
                "https": false,
                "host": "example.com",
                "port": 80,
                "request_b64": "R0VUIC8gSFRUUC8xLjENCkhvc3Q6IGV4YW1wbGUuY29tDQoNCg=="
            }),
        },
    );
    assert!(
        outcome.is_error,
        "out-of-scope send was not denied: {outcome:?}"
    );
}

#[test]
fn budget_exhaustion_runs_the_settlement_round() {
    let shared = Shared::in_memory();
    let model = ScriptedModel::new(vec![
        call("graph_overview", json!({})),
        say("settled: wrote back the facts"),
    ]);
    let scope = scope(&["http://127.0.0.1:8080/"]);
    let cancel = Arc::new(AtomicBool::new(false));
    let intents = MemoryIntentLog::default();
    let mut graph = Graph::new(1, "goal");
    let mut touched = BTreeSet::new();
    let mut ctx = tool_ctx(&shared, &mut graph, &scope, &cancel, &intents, &mut touched);
    let budgets = Budgets {
        max_turns: 1,
        max_sends: 4,
        max_response_bytes: 1 << 20,
        wall: Duration::from_secs(60),
        max_tokens: 0,
    };
    let mut session = Session::new(
        &model,
        "system",
        tools::planner_specs(),
        tools::settle_specs(),
        budgets,
    );
    let outcome = session.run(&mut ctx, "input");
    assert_eq!(outcome.terminal, Terminal::MaxTurns);
    assert_eq!(outcome.text, "settled: wrote back the facts");
}

#[test]
fn graph_round_trips_through_json() {
    let mut graph = Graph::new(1, "goal");
    let intent = graph.add_intent("probe", vec![1], 5);
    graph.add_fact(intent, "fact", "detail", "observed", "evidence");
    let text = graph.to_json();
    let restored = Graph::from_json(&text).expect("graph parses");
    assert_eq!(restored.nodes.len(), graph.nodes.len());
    assert_eq!(restored.edges.len(), graph.edges.len());
    assert_eq!(restored.goal, "goal");
}

#[test]
fn main_agent_answers_from_tool_data() {
    let shared = Shared::in_memory();
    let model = ScriptedModel::new(vec![
        call("graph_overview", json!({})),
        say("no findings yet"),
    ]);
    let mut coordinator = Coordinator::new(
        &model,
        &shared,
        7,
        "find reflected XSS",
        "test-project",
        &["http://127.0.0.1:8080/".to_string()],
    );
    let outcome = coordinator.main_round("what have you found?");
    assert_eq!(outcome.terminal, Terminal::Done);
    assert_eq!(outcome.text, "no findings yet");
}

/// #1685: what a tool does is declared where it is defined, not guessed from
/// its name, and says one thing: a tool that only reads neither sends nor
/// destroys.
#[test]
fn every_tool_declares_what_a_call_does() {
    for spec in super::tools::catalog_specs() {
        let name = &spec.name;
        let hints = spec
            .hints
            .unwrap_or_else(|| panic!("{name}: add .reads(), .changes(), .destroys() or .sends()"));
        assert!(
            !(hints.read_only && (hints.destructive || hints.open_world)),
            "{name}: {hints:?}"
        );
    }
}

#[test]
fn catalog_lists_and_dispatches_tools() {
    let specs = super::tools::catalog_specs();
    for name in [
        "history_search",
        "sitemap",
        "issues_list",
        "repeater_list",
        "tasks_list",
        "project_info",
        "scope_list",
        "compare",
    ] {
        assert!(specs.iter().any(|spec| spec.name == name), "missing {name}");
    }
    let listed = super::catalog::list();
    assert!(
        listed["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .any(|tool| tool["name"] == "history_search")
    );
    let shared = Shared::in_memory();
    let result = super::catalog::call(&shared, 1, "test", "goal", &[], "project_info", json!({}));
    assert_eq!(result["ok"], true, "{result}");
    assert!(
        result["content"]
            .as_str()
            .unwrap_or_default()
            .contains("history")
    );
}

/// #1706: `history_search` runs the Search engine. The old arguments keep
/// their meaning, the new ones reach the engine, and the task scope stays a
/// boundary.
#[test]
fn history_search_keeps_its_old_arguments_and_takes_the_search_options() {
    let shared = Shared::in_memory();
    for (id, host, body) in [
        (1u64, "a.example", "Token=abc123"),
        (2, "b.example", "plain"),
    ] {
        shared.history.push(crate::net::HistEntry {
            id,
            method: "GET".into(),
            host: host.into(),
            port: 443,
            https: true,
            path: format!("/p{id}"),
            status: "200".into(),
            req_raw: format!("GET /p{id} HTTP/1.1\r\nHost: {host}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes().into()),
            ..Default::default()
        });
    }
    let call = |origins: &[String], args: serde_json::Value| {
        let result =
            super::catalog::call(&shared, 1, "test", "goal", origins, "history_search", args);
        let content: serde_json::Value =
            serde_json::from_str(result["content"].as_str().unwrap_or("null")).unwrap_or_default();
        (result["ok"] == true, content)
    };
    let ids = |content: &serde_json::Value| -> Vec<u64> {
        content["hits"]
            .as_array()
            .expect("hits")
            .iter()
            .map(|h| h["id"].as_u64().unwrap())
            .collect()
    };
    // The old call: a case-insensitive substring, the old row fields.
    let (ok, content) = call(&[], json!({ "q": "TOKEN=" }));
    assert!(ok, "{content}");
    assert_eq!(ids(&content), [1]);
    let hit = &content["hits"][0];
    assert_eq!(
        (
            &hit["method"],
            &hit["host"],
            &hit["port"],
            &hit["path"],
            &hit["status"]
        ),
        (
            &json!("GET"),
            &json!("a.example"),
            &json!(443),
            &json!("/p1"),
            &json!("200")
        )
    );
    assert_eq!(hit["location"], "Response body");
    let (_, content) = call(&[], json!({ "q": "HTTP/1.1", "limit": 1 }));
    assert_eq!(ids(&content), [1]);
    assert_eq!(content["truncated"], true);
    // The new options.
    let (_, content) = call(&[], json!({ "q": "token=", "case_sensitive": true }));
    assert!(ids(&content).is_empty());
    let (_, content) = call(&[], json!({ "q": r"token=[a-c]+\d+", "regex": true }));
    assert_eq!(ids(&content), [1]);
    let (_, content) = call(&[], json!({ "q": "token=", "negative_match": true }));
    assert_eq!(ids(&content), [2]);
    let (_, content) = call(&[], json!({ "q": "token=", "in_response_body": false }));
    assert!(ids(&content).is_empty());
    let (_, content) = call(&[], json!({ "q": "token=", "tools": ["repeater"] }));
    assert!(ids(&content).is_empty());
    let (ok, _) = call(&[], json!({ "q": "(", "regex": true }));
    assert!(!ok, "a bad pattern is an error");
    let (ok, _) = call(&[], json!({ "q": "x", "tools": ["nope"] }));
    assert!(!ok, "an unknown tool is an error");
    // Task scope.
    let (_, content) = call(
        &["https://b.example".to_string()],
        json!({ "q": "HTTP/1.1" }),
    );
    assert_eq!(ids(&content), [2]);
}

/// Run the native loop with a real OpenAI-compatible model. Ignored by
/// default: set `WEBPROBE_AGENT_AI_ENDPOINT`, `WEBPROBE_AGENT_AI_MODEL` and
/// `WEBPROBE_AGENT_AI_KEY`, then run
/// `cargo test -p webprobe-engine --features agent --lib --locked \
///  agent::artex::tests::real_model -- --ignored --nocapture`.
/// The loopback fixture reflects the query, so a capable model can read the
/// history, record the fact and prove the goal without crafting base64.
#[test]
#[ignore = "needs a real OpenAI-compatible endpoint; set WEBPROBE_AGENT_AI_ENDPOINT/_MODEL/_KEY"]
fn real_model_runs_the_native_tool_loop() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use webprobe_support::hist::HistEntry;

    use super::coordinator::run_task;
    use super::model::HttpModel;

    let endpoint =
        std::env::var("WEBPROBE_AGENT_AI_ENDPOINT").expect("set WEBPROBE_AGENT_AI_ENDPOINT");
    let model_name = std::env::var("WEBPROBE_AGENT_AI_MODEL").unwrap_or_else(|_| "default".into());
    let key = std::env::var("WEBPROBE_AGENT_AI_KEY").unwrap_or_default();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
    let port = listener.local_addr().expect("fixture addr").port();
    std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut socket, _)) = listener.accept() else {
                break;
            };
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let body = "q=<script>alert(1)</script>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes());
        }
    });

    let shared = Shared::in_memory();
    shared.history.push(HistEntry {
        id: 41,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/?q=1".into(),
        req_raw: format!("GET /?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    });
    shared
        .ids
        .next_id
        .store(42, std::sync::atomic::Ordering::SeqCst);

    let model = HttpModel {
        shared: shared.clone(),
        endpoint,
        model: model_name,
        key,
        temperature: Some(0.0),
    };
    let origins = vec![format!("http://127.0.0.1:{port}/")];
    let (outcome, graph) = run_task(
        &model,
        &shared,
        1,
        &format!("Find reflected XSS on http://127.0.0.1:{port}/ and report it."),
        "native-test",
        &origins,
    );
    eprintln!(
        "terminal: {:?}\ntext: {}\ngraph:\n{graph}",
        outcome.terminal, outcome.text
    );
    assert!(
        !matches!(outcome.terminal, Terminal::ModelError(_)),
        "model call failed: {outcome:?}"
    );
}

/// The lifecycle/utility tools are listed in the catalog and dispatch
/// through the single `execute` path: a scan task is queued, listed and
/// cancelled; Decoder runs an operation; a scope rule is added and removed;
/// a Repeater tab is created and deleted; project save/open round-trips.
#[test]
fn ops_tools_cover_scan_decode_scope_repeater_and_project() {
    let shared = Shared::in_memory();
    let call = |name: &str, args: serde_json::Value| {
        super::catalog::call(&shared, 1, "test", "goal", &[], name, args)
    };

    // Settings round-trip. Before any task is started: a task puts its own
    // copy of the scanner settings in force when its thread runs, which
    // under load can be after a later `settings_set`.
    let set = call(
        "settings_set",
        json!({"speed": 2, "concurrency": 3, "keep_alive": true, "parallel_timing": true}),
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
    assert_eq!(settings["parallel_timing"], true);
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
    let listed = super::catalog::list();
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

/// A killed run left a log. The project is opened with the tool, an item is
/// deleted and the project saved: the next load must not bring it back. A
/// log of another project is neither applied nor deleted.
#[test]
fn an_old_recovery_log_does_not_change_a_project_the_tools_saved() {
    use crate::project::recovery_log;
    let dir = std::env::temp_dir().join(format!("wp-tools-old-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("p.json");
    let item = |id: u64| webprobe_support::hist::HistEntry {
        id,
        host: "app.test".into(),
        path: format!("/{id}"),
        req_raw: format!("GET /{id} HTTP/1.1\r\nHost: app.test\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    };
    let call = |shared: &Arc<Shared>, name: &str| {
        let args = json!({"path": path.to_string_lossy()});
        let out = super::catalog::call(shared, 1, "test", "goal", &[], name, args);
        assert_eq!(out["ok"], true, "{name}: {out}");
    };
    let paths = || -> Vec<String> {
        let data = crate::project::load(&path).unwrap();
        data.history.iter().map(|h| h.to_entry().path).collect()
    };
    let killed = Shared::in_memory();
    recovery_log::start(&killed, &path, Default::default()).unwrap();
    killed.history.extend([item(1), item(2)]);
    recovery_log::stop(&killed);

    let shared = Shared::in_memory();
    call(&shared, "project_open");
    assert_eq!(shared.history.len(), 2, "recovered");
    shared.history.remove_where(|e| e.path() == "/1");
    call(&shared, "project_save");
    assert_eq!(paths(), ["/2"]);
    assert!(!recovery_log::exists(&path), "the save holds it");

    // The log is of the project that was there before.
    recovery_log::start(&shared, &path, Default::default()).unwrap();
    shared.history.push(item(3));
    recovery_log::stop(&shared);
    let other = Shared::in_memory();
    other.history.push(item(9));
    call(&other, "project_save");
    assert_eq!(paths(), ["/9"]);
    assert!(recovery_log::exists(&path), "not this project's to delete");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The suite-control tools: the proxy listener starts and moves, the
/// settings export and import in Burp's JSON, history annotations, issue
/// detail and the false-positive mark, the cookie jar, Sequencer and the
/// CA certificate.
#[test]
fn suite_tools_control_the_proxy_settings_and_stores() {
    let shared = Shared::in_memory();
    let call = |name: &str, args: serde_json::Value| {
        let out = super::catalog::call(&shared, 1, "test", "goal", &[], name, args);
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str::<serde_json::Value>(&content)
                .unwrap_or(serde_json::Value::String(content)),
        )
    };

    // Proxy: start on a free port, ask again (no change), move to another.
    shared
        .listen
        .proxy_port
        .store(0, std::sync::atomic::Ordering::SeqCst);
    let (ok, started) = call("proxy_start", json!({"port": 0}));
    assert!(ok, "{started}");
    let port = started["port"].as_u64().unwrap();
    assert!(port > 0 && started["changed"] == true, "{started}");
    assert!(std::net::TcpStream::connect(("127.0.0.1", port as u16)).is_ok());
    let (ok, again) = call("proxy_start", json!({}));
    assert!(
        ok && again["changed"] == false && again["port"] == port,
        "{again}"
    );
    let (ok, moved) = call("proxy_start", json!({"port": 0}));
    assert!(ok && moved["changed"] == true, "{moved}");
    let (ok, bad) = call("proxy_start", json!({"port": 70000}));
    assert!(!ok, "{bad}");

    // Settings: a switch set by import reads back from the export.
    let (ok, imported) = call(
        "options_import",
        json!({"json": {"proxy": {"miscellaneous": {"use_http_10_in_requests_to_server": true}}}}),
    );
    assert!(ok && imported["applied"] == true, "{imported}");
    assert!(crate::net::incoming_request_edits(&shared).http10_to_server);
    let (ok, exported) = call("options_export", json!({"paths": ["proxy.miscellaneous"]}));
    assert!(ok, "{exported}");
    assert_eq!(
        exported["proxy"]["miscellaneous"]["use_http_10_in_requests_to_server"], true,
        "{exported}"
    );
    let (ok, refused) = call("options_import", json!({"json": "not json"}));
    assert!(!ok, "{refused}");

    // History annotations.
    shared.history.push(crate::net::HistEntry {
        id: 7,
        host: "h".into(),
        ..Default::default()
    });
    let (ok, out) = call(
        "history_annotate",
        json!({"id": 7, "comment": "look here", "highlight": "RED"}),
    );
    assert!(ok, "{out}");
    let entry = shared.history.get(7).unwrap();
    assert_eq!(entry.note.as_deref(), Some("look here"));
    assert_eq!(entry.highlight, Some(0));
    let (ok, rows) = call("history_rows", json!({"q": "H"}));
    assert!(
        ok && rows["total"] == 1 && rows["rows"][0]["comment"] == "look here",
        "{rows}"
    );
    assert_eq!(rows["rows"][0]["highlight"], "RED", "{rows}");
    assert_eq!(
        call("history_rows", json!({"before_id": 7})).1["rows"],
        json!([])
    );
    let (ok, read) = call("history_read", json!({"id": 7, "base64": true}));
    assert!(ok && read["request"]["base64"] == "", "{read}");
    assert!(!call("history_read", json!({"id": 8})).0);
    // A picture of a response: refused with the reason, before any browser.
    for (args, why) in [
        (json!({}), "needs an id"),
        (json!({"id": 8}), "does not exist"),
        (json!({"id": 7}), "has no response"),
    ] {
        let (ok, refused) = call("render_response", args);
        assert!(!ok && refused.to_string().contains(why), "{refused}");
    }
    shared.history.push(crate::net::HistEntry {
        id: 9,
        host: "render.test".into(),
        resp_raw: Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"
                .to_vec()
                .into(),
        ),
        ..Default::default()
    });
    let (ok, refused) = call("render_response", json!({"id": 9}));
    assert!(
        !ok && refused.to_string().contains("not an HTML or SVG page"),
        "{refused}"
    );
    let (ok, scope) = call("target_scope_list", json!({}));
    assert!(ok && scope["rules"] == json!([]), "{scope}");
    let (ok, added) = call(
        "scope_add_urls",
        json!({"urls": ["http://127.0.0.1:3052/", "not a url"]}),
    );
    assert!(
        ok && added["added"] == 1 && added["not_urls"] == 1,
        "{added}"
    );
    let (_, scope) = call("target_scope_list", json!({}));
    assert_eq!(scope["advanced_mode"], true, "{scope}");
    assert_eq!(scope["advanced_rules"][0]["port"], "^3052$", "{scope}");
    assert!(
        shared
            .scope
            .lock()
            .include_names_port(false, "127.0.0.1", 3052, "/x")
    );
    let (ok, _) = call(
        "history_annotate",
        json!({"id": 7, "comment": "", "highlight": "none"}),
    );
    let entry = shared.history.get(7).unwrap();
    assert!(ok && entry.note.is_none() && entry.highlight.is_none());
    assert!(!call("history_annotate", json!({"id": 8, "comment": "x"})).0);
    assert!(!call("history_annotate", json!({"id": 7, "highlight": "mauve"})).0);

    // Issues.
    shared.issues.lock().push(crate::scan::ScanIssue {
        id: 3,
        name: "Test issue".into(),
        sev: "high".into(),
        detail: "the detail".into(),
        ..Default::default()
    });
    let (ok, issue) = call("issue_read", json!({"id": 3}));
    assert!(ok && issue["detail"] == "the detail", "{issue}");
    let (ok, _) = call("issue_set_false_positive", json!({"id": 3}));
    assert!(ok && shared.issues.lock()[0].false_positive);
    assert!(!call("issue_read", json!({"id": 4})).0);

    // Cookie jar.
    let (ok, out) = call(
        "cookie_jar_set",
        json!({"host": "example.test", "set_cookie": "sid=abc; Path=/"}),
    );
    assert!(ok, "{out}");
    let (_, jar) = call("cookie_jar_list", json!({}));
    assert_eq!(jar["cookies"][0]["name"], "sid", "{jar}");
    let (_, cleared) = call("cookie_jar_clear", json!({}));
    assert_eq!(cleared["removed"], 1);

    // Sequencer, WebSockets and the CA.
    let (ok, seq) = call("sequencer_analyze", json!({"tokens": ["aa", "ab", "aa"]}));
    assert!(
        ok && seq["token_count"] == 3 && seq["unique_tokens"] == 2,
        "{seq}"
    );
    let (ok, ws) = call("websocket_list", json!({}));
    assert!(ok && ws["total"] == 0, "{ws}");
    assert!(!call("websocket_read", json!({"id": 1})).0);
    let (ok, ca) = call("ca_certificate", json!({}));
    assert!(
        ok && ca["pem"].as_str().unwrap().contains("BEGIN CERTIFICATE"),
        "{ca}"
    );
}

/// The Organizer, the task engine and a BCheck import through the catalog.
#[test]
fn organizer_task_engine_and_bcheck_tools() {
    let shared = Shared::in_memory();
    let call = |name: &str, args: serde_json::Value| {
        let out = super::catalog::call(&shared, 1, "test", "goal", &[], name, args);
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str::<serde_json::Value>(&content)
                .unwrap_or(serde_json::Value::String(content)),
        )
    };
    shared.history.push(crate::net::HistEntry {
        id: 3,
        host: "shop.test".into(),
        port: 8443,
        https: true,
        req_raw: b"GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n"
            .to_vec()
            .into(),
        ..Default::default()
    });
    let (ok, added) = call("organizer_add", json!({"id": 3, "note": "check"}));
    assert!(ok, "{added}");
    let item = added["id"].as_u64().unwrap();
    let (ok, missing) = call("organizer_add", json!({"id": 99}));
    assert!(!ok, "{missing}");
    let (ok, _) = call(
        "organizer_update",
        json!({"id": item, "status": "done", "note": "fixed"}),
    );
    assert!(ok);
    let (ok, bad) = call("organizer_update", json!({"id": item, "status": "later"}));
    assert!(!ok, "{bad}");
    let (_, list) = call("organizer_list", json!({}));
    let row = &list["items"][0];
    assert_eq!(row["name"], "GET /cart");
    assert_eq!(row["status"], "DONE");
    assert_eq!(row["note"], "fixed");
    assert_eq!(row["host"], "shop.test");
    assert_eq!(row["port"], 8443);
    assert_eq!(row["https"], true);
    assert_eq!(row["tool"], "Proxy");
    let (ok, _) = call("organizer_remove", json!({"id": item}));
    assert!(ok);
    let (ok, _) = call("organizer_remove", json!({"id": item}));
    assert!(!ok);

    let (_, state) = call("task_engine", json!({}));
    assert_eq!(state["paused"], false);
    let (_, state) = call("task_engine", json!({"paused": true}));
    assert_eq!(state["paused"], true);
    assert!(crate::tasks::engine_paused(&shared));
    let (_, state) = call("task_engine", json!({"paused": false}));
    assert_eq!(state["paused"], false);

    let (ok, blank) = call("bcheck_import", json!({"script": " "}));
    assert!(ok && blank["status"] == "LOADED_WITH_ERRORS", "{blank}");

    // The Logger: the proxied exchange of the history, then the tools' sends.
    for (tool, host) in [("Scanner", "a.test"), ("Repeater", "b.test")] {
        let _tool = crate::net::tool_scope(tool);
        crate::net::log_tool_exchange(
            &shared,
            &crate::net::SendContext::capture(),
            host,
            80,
            false,
            b"GET / HTTP/1.1\r\n\r\n",
            &crate::net::Upstream {
                resp: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec()),
                ..Default::default()
            },
        );
    }
    let (ok, all) = call("logger_rows", json!({}));
    let tools: Vec<&str> = all["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["tool"].as_str().unwrap())
        .collect();
    assert!(ok && all["rows"][0].get("request").is_none(), "{all}");
    assert_eq!(tools, ["Proxy", "Scanner", "Repeater"], "{all}");
    let (_, one) = call("logger_rows", json!({"tool": "repeater", "messages": true}));
    assert_eq!(one["total"], 1);
    assert_eq!(one["rows"][0]["host"], "b.test");
    assert_eq!(one["rows"][0]["request"]["text"], "GET / HTTP/1.1\r\n\r\n");
    let (_, proxied) = call("logger_rows", json!({"tool": "Proxy", "messages": true}));
    let id = proxied["rows"][0]["history_id"].as_u64().unwrap();
    assert_eq!(
        proxied["rows"][0]["request"]["text"].as_str().unwrap(),
        String::from_utf8_lossy(&shared.history.get(id).unwrap().req_raw),
        "a proxied row reads its history item"
    );
    let (_, off) = call("logger_control", json!({"on": false, "clear": true}));
    assert_eq!((&off["on"], &off["rows"]), (&json!(false), &json!(0)));
    let (_, on) = call("logger_control", json!({"on": true}));
    assert_eq!(on["on"], true);
    assert_eq!(call("logger_rows", json!({})).1["total"], 0);

    let (ok, none) = call("collaborator_interactions", json!({"ids": ["nope"]}));
    assert!(ok && none == json!([]), "{none}");
}

/// A tool an upper crate registers is listed and dispatched like any other.
#[test]
fn a_registered_extra_tool_is_listed_and_called() {
    super::suite::register_extra(
        super::model::ToolSpec::new("test_extra_echo", "Echo.", json!({"type": "object"})).reads(),
        |_, args| Ok(args.to_string()),
    );
    assert!(
        super::catalog::specs()
            .iter()
            .any(|spec| spec.name == "test_extra_echo")
    );
    let shared = Shared::in_memory();
    let out = super::catalog::call(
        &shared,
        1,
        "t",
        "g",
        &[],
        "test_extra_echo",
        json!({"a": 1}),
    );
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["content"], "{\"a\":1}");
}

/// A model gets its role's tools only: a catalog tool it was not offered
/// (here one that would clear the cookie jar) is refused and does nothing.
#[test]
fn a_model_cannot_call_a_tool_outside_its_role() {
    let shared = Shared::in_memory();
    shared
        .session
        .cookie_jar
        .lock()
        .set_cookie("example.test", "/", "sid=abc", 0);
    let model = ScriptedModel::new(vec![call("cookie_jar_clear", json!({})), say("done")]);
    let mut coordinator = Coordinator::new(
        &model,
        &shared,
        7,
        "goal",
        "test-project",
        &["http://127.0.0.1:8080/".to_string()],
    );
    let outcome = coordinator.main_round("clear the jar");
    assert_eq!(outcome.terminal, Terminal::Done);
    assert_eq!(shared.session.cookie_jar.lock().cookies.len(), 1);
}

/// A WebSocket origin for `websocket_send`: answers the upgrade with 101,
/// then echoes each client text frame back as `echo:<text>` until the
/// client closes. Returns its port and the upgrade request it saw.
fn ws_echo_origin() -> (u16, std::sync::mpsc::Receiver<String>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut s, _)) = listener.accept() else {
            return;
        };
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && s.read_exact(&mut byte).is_ok() {
            head.push(byte[0]);
        }
        let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
        let _ = s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            while let Some((opcode, _, payload, used)) = crate::net::parse_ws_frame(&buf) {
                buf.drain(..used);
                if opcode == 0x8 {
                    let _ = s.write_all(&crate::net::ws_close_frame(1000, "", false));
                    return;
                }
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&payload);
                let _ = s.write_all(&crate::net::build_ws_frame(0x81, &reply, false));
            }
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    });
    (port, rx)
}

/// `websocket_send` opens a connection of its own, sends the messages,
/// collects the replies, counts the upgrade and each message as sends,
/// and is refused out of scope or over budget before anything is sent.
#[test]
fn websocket_send_echoes_under_scope_and_budget() {
    let (port, upgrade) = ws_echo_origin();
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}/");
    let scope = scope(&[origin.as_str()]);
    let cancel = Arc::new(AtomicBool::new(false));
    let intents = MemoryIntentLog::default();
    let mut graph = Graph::new(1, "goal");
    let mut touched = BTreeSet::new();
    let mut ctx = tool_ctx(&shared, &mut graph, &scope, &cancel, &intents, &mut touched);
    let send = |ctx: &mut ToolCtx<'_>, args: serde_json::Value| {
        tools::execute(
            ctx,
            &ToolCall {
                id: "call_ws".into(),
                name: "websocket_send".into(),
                args,
            },
        )
    };
    // Five sends needed (upgrade + 4 messages), four left: refused.
    let over = send(
        &mut ctx,
        json!({"host": "127.0.0.1", "port": port, "messages": ["a", "b", "c", "d"]}),
    );
    assert!(over.is_error, "{over:?}");
    assert_eq!(over.sends, 0);
    // Out of scope: denied.
    let out = send(
        &mut ctx,
        json!({"host": "example.com", "port": 80, "messages": ["a"]}),
    );
    assert!(out.is_error, "{out:?}");
    assert_eq!(out.sends, 0);
    let ok = send(
        &mut ctx,
        json!({"host": "127.0.0.1", "port": port, "path": "/chat",
            "headers": {"Cookie": "s=1"}, "messages": ["hello", "{\"q\":1}"], "wait_ms": 500}),
    );
    assert!(!ok.is_error, "{ok:?}");
    assert_eq!(ok.sends, 3, "{ok:?}");
    assert!(ok.content.contains("echo:hello"), "{}", ok.content);
    assert!(
        ok.content.contains("2 message(s) received"),
        "{}",
        ok.content
    );
    let seen = upgrade.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(seen.starts_with("GET /chat HTTP/1.1\r\n"), "{seen}");
    assert!(seen.contains("\r\nCookie: s=1\r\n"), "{seen}");
    assert!(seen.contains("\r\nSec-WebSocket-Version: 13\r\n"), "{seen}");
    // A reserved upgrade header cannot be set.
    let bad = send(
        &mut ctx,
        json!({"host": "127.0.0.1", "port": port, "headers": {"Upgrade": "h2c"}}),
    );
    assert!(bad.is_error, "{bad:?}");
}

/// `intruder_attack` through the API counts each request it sent against
/// the task's sends, as `send_one` does.
#[test]
fn intruder_attack_counts_its_requests_as_sends() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            let mut req = Vec::new();
            let mut chunk = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&chunk[..n]),
                }
            }
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}/");
    let scope = scope(&[origin.as_str()]);
    let cancel = Arc::new(AtomicBool::new(false));
    let intents = MemoryIntentLog::default();
    let mut graph = Graph::new(1, "goal");
    let mut touched = BTreeSet::new();
    let mut ctx = tool_ctx(&shared, &mut graph, &scope, &cancel, &intents, &mut touched);
    let outcome = tools::execute(
        &mut ctx,
        &ToolCall {
            id: "call_intruder".into(),
            name: "intruder_attack".into(),
            args: json!({"https": false, "host": "127.0.0.1", "port": port,
                "request": format!("GET /?q=§x§ HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"),
                "payloads": ["a", "b"]}),
        },
    );
    assert!(!outcome.is_error, "{outcome:?}");
    assert_eq!(outcome.sends, 2, "{outcome:?}");
}

/// `discover_content` runs content discovery to the end against a local
/// server, returns what it found and adds it to the site map; an
/// out-of-scope URL is refused.
#[test]
fn discover_content_finds_files_and_fills_the_site_map() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = match path.as_str() {
                    "/app/secret.php" => (200, "the secret page"),
                    _ => (404, "not here"),
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    let denied = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "discover_content",
        json!({"url": "http://elsewhere.test/"}),
    );
    assert_eq!(denied["ok"], false, "{denied}");
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "discover_content",
        json!({
            "url": format!("http://127.0.0.1:{port}/app/index.html"),
            "words": ["secret", "missing"],
            "extensions": ["php"],
            "threads": 4,
        }),
    );
    assert_eq!(out["ok"], true, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    let urls: Vec<&str> = content["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["url"].as_str())
        .collect();
    assert_eq!(
        urls,
        vec![format!("http://127.0.0.1:{port}/app/secret.php")]
    );
    let site_map = shared.crawl.items.snapshot();
    assert!(
        site_map
            .iter()
            .any(|e| e.path == "/app/secret.php" && e.status == "200")
    );
}

/// `discover_params` finds a hidden switch on a local page and refuses an
/// out-of-scope URL.
#[test]
fn discover_params_finds_a_hidden_switch() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                let mut n = 0;
                while n < buf.len() {
                    match s.read(&mut buf[n..]) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => n += k,
                    }
                    if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let debug = target
                    .split_once('?')
                    .is_some_and(|(_, q)| q.split('&').any(|kv| kv.starts_with("debug=")));
                let body = if debug {
                    "<p>shop</p><pre>debug on\nuser admin</pre>"
                } else {
                    "<p>shop</p>"
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    let denied = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "discover_params",
        json!({"url": "http://elsewhere.test/"}),
    );
    assert_eq!(denied["ok"], false, "{denied}");
    let mut words: Vec<String> = (0..300).map(|i| format!("n{i}")).collect();
    words.push("debug".into());
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "discover_params",
        json!({"url": format!("{origin}/shop"), "words": words}),
    );
    assert_eq!(out["ok"], true, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    let names: Vec<&str> = content["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(names, vec!["debug"], "{content}");
}

/// `scan_ports` finds a local HTTP server's port and refuses an
/// out-of-scope host.
#[test]
fn scan_ports_finds_a_web_port() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            });
        }
    });
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    let denied = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "scan_ports",
        json!({"target": "elsewhere.test"}),
    );
    assert_eq!(denied["ok"], false, "{denied}");
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "scan_ports",
        json!({"target": "127.0.0.1", "ports": port.to_string(), "timeout_ms": 500}),
    );
    assert_eq!(out["ok"], true, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    assert_eq!(content["open"][0]["service"], "http", "{content}");
    assert_eq!(content["open"][0]["url"], format!("{origin}/"), "{content}");
}

/// `discover_vhosts` finds a name-based site on a local server and refuses
/// an out-of-scope URL.
#[test]
fn discover_vhosts_finds_a_hidden_site() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let body = if req.contains("Host: dev.example.test\r\n") {
                    "<h1>Developer portal</h1><p>build 7</p>"
                } else {
                    "<p>default</p>"
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    let denied = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "discover_vhosts",
        json!({"url": "http://elsewhere.test/", "domain": "example.test"}),
    );
    assert_eq!(denied["ok"], false, "{denied}");
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "discover_vhosts",
        json!({"url": format!("{origin}/"), "domain": "example.test",
            "words": ["www", "dev", "mail"]}),
    );
    assert_eq!(out["ok"], true, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    assert_eq!(content["hosts"][0]["host"], "dev.example.test", "{content}");
    assert_eq!(content["hosts"].as_array().unwrap().len(), 1, "{content}");
}

/// `identify_technologies` reads captured responses without sending.
#[test]
fn identify_technologies_reads_captured_responses() {
    let shared = Shared::in_memory();
    let origin = "https://shop.example.test".to_string();
    let e = crate::net::HistEntry {
        id: 1,
        host: "shop.example.test".into(),
        port: 443,
        https: true,
        path: "/".into(),
        req_raw: b"GET / HTTP/1.1\r\nHost: shop.example.test\r\n\r\n"
            .to_vec()
            .into(),
        resp_raw: Some(
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
                .into(),
        ),
        ..Default::default()
    };
    shared.history.push(e);
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "identify_technologies",
        json!({"origin": origin}),
    );
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["sends"], 0, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    assert_eq!(content["technologies"][0]["name"], "Nginx", "{content}");
    assert_eq!(content["technologies"][0]["version"], "1.24.0", "{content}");
}

/// `js_recon` reads captured scripts without sending.
#[test]
fn js_recon_reads_captured_scripts() {
    let shared = Shared::in_memory();
    let origin = "https://app.example.test".to_string();
    let body = "fetch('/api/internal/users'); const k = \"AKIAIOSFODNN7EXAMPL1\";";
    let e = crate::net::HistEntry {
        id: 1,
        host: "app.example.test".into(),
        port: 443,
        https: true,
        path: "/main.js".into(),
        req_raw: b"GET /main.js HTTP/1.1\r\nHost: app.example.test\r\n\r\n"
            .to_vec()
            .into(),
        resp_raw: Some(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
            .into(),
        ),
        ..Default::default()
    };
    shared.history.push(e);
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "js_recon",
        json!({"origin": origin}),
    );
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["sends"], 0, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        content["endpoints"][0]["value"], "/api/internal/users",
        "{content}"
    );
    assert_eq!(
        content["secrets"][0]["kind"], "AWS access key id",
        "{content}"
    );
}

/// `fuzz` finds a page among soft 404s on a local server.
#[test]
fn fuzz_finds_a_page_among_soft_404s() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = if path == "/backup" {
                    "<h1>Index of /backup</h1>".to_string()
                } else {
                    format!("<p>No page called {path} here</p>")
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "fuzz",
        json!({"url": format!("{origin}/FUZZ"), "words": ["a", "bb", "backup", "cccc"]}),
    );
    assert_eq!(out["ok"], true, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    let words: Vec<&str> = content["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["word"].as_str())
        .collect();
    assert_eq!(words, vec!["backup"], "{content}");
}

/// `bypass_forbidden` finds a trailing-slash-dot bypass on a local server.
#[test]
fn bypass_forbidden_finds_a_path_trick() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = match path.as_str() {
                    "/admin" | "/admin/" => ("403 Forbidden", "no"),
                    "/admin/." => ("200 OK", "<h1>Admin panel</h1><p>secret</p>"),
                    _ => ("404 Not Found", "nothing"),
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "bypass_forbidden",
        json!({"url": format!("{origin}/admin")}),
    );
    assert_eq!(out["ok"], true, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    assert_eq!(content["baseline_status"], 403, "{content}");
    assert_eq!(
        content["bypasses"][0]["technique"], "trailing /.",
        "{content}"
    );
    assert_eq!(
        content["bypasses"].as_array().unwrap().len(),
        1,
        "{content}"
    );
}

/// `recon` on a URL fingerprints the site and reads its script; a target
/// outside the scope is refused before any request.
#[test]
fn recon_reads_a_live_site_and_respects_scope() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (ctype, body) = if path == "/main.js" {
                    (
                        "application/javascript",
                        "fetch('/api/v1/users');".to_string(),
                    )
                } else {
                    (
                        "text/html",
                        "<html><title>Panel</title><script src=\"/main.js\"></script></html>"
                            .to_string(),
                    )
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "recon",
        json!({"target": format!("{origin}/")}),
    );
    assert_eq!(out["ok"], true, "{out}");
    let content: serde_json::Value = out["content"].as_str().unwrap().parse().unwrap();
    let host = &content["hosts"][0];
    assert_eq!(host["title"], "Panel", "{content}");
    assert_eq!(host["technologies"][0]["name"], "Nginx", "{content}");
    assert!(
        host["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "/api/v1/users"),
        "{content}"
    );
    let out = super::catalog::call(
        &shared,
        1,
        "test",
        "goal",
        std::slice::from_ref(&origin),
        "recon",
        json!({"target": "elsewhere.example.test"}),
    );
    assert_eq!(out["ok"], false, "{out}");
}

/// #1666: `history_list`, `history_search` and `history_rows` take an
/// optional `source`, and say each row's source. Without it every row is
/// listed, whatever sent it.
#[test]
fn history_tools_take_a_source_and_report_it() {
    use webprobe_support::hist::HistSource;
    let shared = Shared::in_memory();
    for (id, source) in [
        (1u64, HistSource::Proxy),
        (2, HistSource::Scanner),
        (3, HistSource::Crawler),
    ] {
        shared.history.push(crate::net::HistEntry {
            id,
            method: "GET".into(),
            host: "a.example".into(),
            port: 443,
            https: true,
            path: format!("/p{id}"),
            status: "200".into(),
            req_raw: format!("GET /p{id} HTTP/1.1\r\nHost: a.example\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nmarker".to_vec().into()),
            source,
            ..Default::default()
        });
    }
    let origins = ["https://a.example".to_string()];
    let call = |tool: &str, args: serde_json::Value| {
        let result = super::catalog::call(&shared, 1, "test", "goal", &origins, tool, args);
        (
            result["ok"] == true,
            result["content"].as_str().unwrap_or_default().to_string(),
        )
    };
    let parsed = |text: &str| -> serde_json::Value { serde_json::from_str(text).unwrap() };

    // history_search: every source by default, each hit says its own.
    let (ok, text) = call("history_search", json!({ "q": "marker" }));
    assert!(ok, "{text}");
    let hits = parsed(&text)["hits"].clone();
    let listed: Vec<(u64, String)> = hits
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            (
                h["id"].as_u64().unwrap(),
                h["source"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            (1, "proxy".to_string()),
            (2, "scanner".to_string()),
            (3, "crawler".to_string())
        ]
    );
    for (source, id) in [("proxy", 1u64), ("scanner", 2), ("Crawler", 3)] {
        let (_, text) = call("history_search", json!({ "q": "marker", "source": source }));
        let hits = parsed(&text)["hits"].clone();
        let ids: Vec<u64> = hits
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [id], "{source}");
    }
    let (ok, text) = call("history_search", json!({ "q": "marker", "source": "nope" }));
    assert!(!ok && text.contains("unknown source"), "{text}");

    // history_rows: the source field and the filter.
    let (ok, text) = call("history_rows", json!({}));
    assert!(ok, "{text}");
    let rows = parsed(&text)["rows"].clone();
    let sources: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["source"].as_str().unwrap())
        .collect();
    assert_eq!(sources, ["crawler", "scanner", "proxy"], "newest first");
    let (_, text) = call("history_rows", json!({ "source": "scanner" }));
    let rows = parsed(&text)["rows"].clone();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(
        (&rows[0]["id"], &rows[0]["source"]),
        (&json!(2), &json!("scanner"))
    );
    let (ok, text) = call("history_rows", json!({ "source": "nope" }));
    assert!(!ok && text.contains("unknown source"), "{text}");

    // history_list: text rows, a tool's row ends with its source.
    let (ok, text) = call("history_list", json!({}));
    assert!(ok, "{text}");
    assert!(text.starts_with("3 exchanges in scope"), "{text}");
    let line = |id: u64| {
        text.lines()
            .find(|l| l.starts_with(&format!("#{id} ")))
            .unwrap_or_default()
            .to_string()
    };
    assert!(line(1).ends_with("bytes)"), "{}", line(1));
    assert!(line(2).ends_with("[scanner]"), "{}", line(2));
    assert!(line(3).ends_with("[crawler]"), "{}", line(3));
    let (_, text) = call("history_list", json!({ "source": "crawler" }));
    assert!(text.starts_with("1 exchanges in scope"), "{text}");
    assert!(text.contains("#3 ") && !text.contains("#2 "), "{text}");
    let (ok, text) = call("history_list", json!({ "source": "nope" }));
    assert!(!ok && text.contains("unknown source"), "{text}");

    // The setting is readable and settable through the settings tools.
    let (_, text) = call("settings_get", json!({}));
    assert_eq!(parsed(&text)["scanner_history"], true);
    let (ok, _) = call("settings_set", json!({ "scanner_history": false }));
    assert!(ok);
    assert!(!crate::net::incoming_request_edits(&shared).tool_requests_in_history);
    let (_, text) = call("settings_get", json!({}));
    assert_eq!(parsed(&text)["scanner_history"], false);
}

/// `target_analyze`: the counts, the three lists, their 500-row cap, and
/// nothing sent (no listener is running, and nothing is recorded).
#[test]
fn target_analyze_reports_capped_lists_and_sends_nothing() {
    let shared = Shared::in_memory();
    let mut id = 0;
    let mut push = |path: String| {
        id += 1;
        shared.history.push(crate::net::HistEntry {
            id,
            method: "GET".into(),
            host: "h.test".into(),
            port: 80,
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: h.test\r\n\r\n")
                .into_bytes()
                .into(),
            path,
            ..Default::default()
        });
    };
    push("/few/a?x=1".into());
    push("/few/b".into());
    for n in 0..501 {
        push(format!("/many/d{n:03}?p{n:03}=1"));
        push(format!("/many/s{n:03}"));
    }
    let analyze = |path: &str| {
        let out = super::catalog::call(
            &shared,
            1,
            "test",
            "goal",
            &[],
            "target_analyze",
            json!({"host": "h.test", "path": path}),
        );
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(out["sends"], 0, "{out}");
        assert_eq!(out["history"], json!([]), "{out}");
        let content = out["content"].as_str().expect("content is text");
        serde_json::from_str::<serde_json::Value>(content).expect("content is JSON")
    };
    let recorded = shared.history.len();

    assert_eq!(
        analyze("/few/"),
        json!({
            "summary": {
                "dynamic_urls": 1,
                "static_urls": 1,
                "parameters": 1,
                "unique_parameter_names": 1,
            },
            "dynamic_urls": [{"url": "http://h.test/few/a", "parameters": 1}],
            "static_urls": [{"url": "http://h.test/few/b", "parameters": 0}],
            "parameters": [{"name": "x", "type": "URL", "urls": 1}],
            "truncated": false,
        })
    );

    let many = analyze("/many/");
    // The summary counts everything; the lists stop at the cap.
    assert_eq!(many["summary"]["dynamic_urls"], 501);
    assert_eq!(many["summary"]["static_urls"], 501);
    assert_eq!(many["summary"]["parameters"], 501);
    for list in ["dynamic_urls", "static_urls", "parameters"] {
        assert_eq!(many[list].as_array().map(Vec::len), Some(500), "{list}");
    }
    assert_eq!(many["truncated"], true);

    assert_eq!(shared.history.len(), recorded, "history unchanged");
    assert!(shared.crawl.items.is_empty());
    // What the Logger is fed from.
    assert!(shared.ui_events.tool_sends().is_empty(), "Logger unchanged");
}

/// NX-14: the Logger's expressions, highlight rules, regex columns and
/// export switch over the tool catalog.
#[test]
fn logger_tools_take_expressions_rules_and_the_export_switch() {
    let shared = Shared::in_memory();
    for (id, method, status) in [(1u64, "GET", "200"), (2, "POST", "403")] {
        shared.history.push(crate::net::HistEntry {
            id,
            method: method.into(),
            host: "api.test".into(),
            port: 443,
            https: true,
            path: format!("/p{id}"),
            status: status.into(),
            req_raw: format!("{method} /p{id} HTTP/1.1\r\nHost: api.test\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(
                b"HTTP/1.1 200 OK\r\nX-Id: n-77\r\n\r\nmarker"
                    .to_vec()
                    .into(),
            ),
            ..Default::default()
        });
    }
    let call = |tool: &str, args: serde_json::Value| {
        let result = super::catalog::call(&shared, 1, "test", "goal", &[], tool, args);
        let content = result["content"].as_str().unwrap_or_default().to_string();
        let parsed = serde_json::from_str(&content).unwrap_or(serde_json::Value::String(content));
        (result["ok"] == true, parsed)
    };
    let filter = "method == \"POST\" AND response.body contains \"marker\"";
    let (ok, rows) = call("logger_rows", serde_json::json!({ "filter": filter }));
    assert!(ok && rows["total"] == 1, "{rows}");
    assert_eq!(rows["rows"][0]["path"], "/p2");
    let (ok, bad) = call("logger_rows", serde_json::json!({ "filter": "status >" }));
    assert!(!ok && bad.to_string().contains("at character 9"), "{bad}");

    let (ok, state) = call(
        "logger_control",
        serde_json::json!({
            "highlights": [{"expression": "status == 403", "colour": "Red"}],
            "columns": [{"name": "id", "field": "response.header.x-id", "pattern": "n-(\\d+)"}],
        }),
    );
    assert!(
        ok && state["rules"]["highlights"][0]["colour"] == 0,
        "{state}"
    );
    let (_, rows) = call("logger_rows", serde_json::json!({}));
    assert!(rows["rows"][0]["highlight"].is_null(), "{rows}");
    assert_eq!(rows["rows"][1]["highlight"], "red");
    assert_eq!(rows["rows"][1]["columns"]["id"], "77");
    let (ok, _) = call("logger_control", serde_json::json!({"expression": "nope"}));
    assert!(!ok);

    let (ok, off) = call("logger_export_set", serde_json::json!({}));
    assert!(ok && off["on"] == false, "{off}");
    let (ok, _) = call("logger_export_set", serde_json::json!({"on": true}));
    assert!(!ok, "a path is needed");
}

/// Tools that send, but to no target of the call: the listener, the Collaborator
/// server, and work whose target was checked when it was made or captured.
const NO_TARGET: [&str; 5] = [
    "proxy_start",
    "collaborator_payload",
    "collaborator_interactions",
    "scan_resume",
    "intercept_release",
];

/// #1841: every tool that sends refuses a target the call's origins leave out,
/// and one the Target scope leaves out though the call names it. A new tool has
/// to be added here.
#[test]
fn every_sending_tool_keeps_to_the_scope() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let decoy = format!("http://127.0.0.1:{port}/");
    let allowed = "http://127.0.0.1:1/".to_string();
    let raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let postman = json!({
        "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "v", "value": "1"}],
        "item": [{"name": "r", "request": {"method": "GET", "url": format!("{decoy}?v={{{{v}}}}")}}],
    })
    .to_string();

    let run = |origins: &[String], rule: Option<(&str, bool)>| {
        let shared = Shared::in_memory();
        if let Some((url, include)) = rule {
            shared.scope.lock().add_url(url, include);
        }
        shared.history.push(crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/".into(),
            req_raw: raw.clone().into_bytes().into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec().into()),
            ..Default::default()
        });
        let call = |name: &str, args: serde_json::Value| {
            super::catalog::call(&shared, 1, "test", "goal", origins, name, args)
        };
        let content = |out: serde_json::Value| -> serde_json::Value {
            serde_json::from_str(out["content"].as_str().unwrap()).unwrap()
        };
        let made = content(call(
            "api_collection_import",
            json!({"format": "postman", "text": postman}),
        ));
        let collection = made["id"].clone();
        let tree = content(call("api_collection_get", json!({"id": collection})));
        let request = tree["items"][0]["id"].clone();
        let service = json!({"https": false, "host": "127.0.0.1", "port": port, "request": raw});
        let cases = [
            ("send_one", service.clone()),
            ("repeater_send", service),
            (
                "intruder_attack",
                json!({"https": false, "host": "127.0.0.1", "port": port, "payloads": ["a"],
                       "request": raw.replace("GET /", "GET /\u{a7}x\u{a7}")}),
            ),
            (
                "websocket_send",
                json!({"https": false, "host": "127.0.0.1", "port": port, "messages": ["a"]}),
            ),
            ("fast_send_start", json!({"target": decoy, "request": raw})),
            ("authz_run", json!({"items": [1]})),
            ("smuggling_probe", json!({"url": decoy})),
            ("graphql_operations", json!({"url": decoy})),
            (
                "graphql_build_request",
                json!({"url": decoy, "save": "scan"}),
            ),
            ("scan_start", json!({"urls": [decoy]})),
            ("scan_start", json!({"history_ids": [1]})),
            ("crawl_start", json!({"urls": [decoy]})),
            ("api_scan_start", json!({"definition": postman})),
            ("discover_content", json!({"url": decoy, "words": ["a"]})),
            ("discover_params", json!({"url": decoy, "words": ["a"]})),
            (
                "discover_vhosts",
                json!({"url": decoy, "words": ["a"], "domain": "a.test"}),
            ),
            (
                "scan_ports",
                json!({"target": "127.0.0.1", "ports": port.to_string()}),
            ),
            ("identify_technologies", json!({"urls": [decoy]})),
            ("js_recon", json!({"urls": [decoy]})),
            (
                "fuzz",
                json!({"url": format!("{decoy}FUZZ"), "words": ["a"]}),
            ),
            ("bypass_forbidden", json!({"url": decoy})),
            // Refused before the certificate logs are asked.
            (
                "enumerate_subdomains",
                json!({"domain": format!("127.0.0.1:{port}")}),
            ),
            ("recon", json!({"target": decoy})),
            (
                "api_request_send",
                json!({"collection": collection, "request": request}),
            ),
            (
                "api_stream_run",
                json!({"collection": collection, "request": request, "wait_ms": 1}),
            ),
            ("collection_run", json!({"collection": collection})),
            ("collection_scan", json!({"collection": collection})),
            ("collection_authz", json!({"collection": collection})),
            (
                "collection_fuzz",
                json!({"collection": collection, "request": request, "variable": "v", "payloads": ["a"]}),
            ),
        ];
        for spec in super::catalog::specs() {
            let sends = spec.hints.is_some_and(|h| h.open_world);
            let known = NO_TARGET.contains(&spec.name.as_str())
                || cases.iter().any(|(name, _)| *name == spec.name);
            assert!(!sends || known, "{} has no scope test", spec.name);
        }
        for (name, args) in cases {
            let out = call(name, args);
            let asked = listener.accept().is_ok();
            assert!(!asked, "{name} reached the target ({rule:?}): {out}");
        }
        assert!(shared.tasks.lock().is_empty(), "a task was queued");
    };
    let named = std::slice::from_ref(&decoy);
    run(std::slice::from_ref(&allowed), None);
    run(named, Some((&allowed, true)));
    run(named, Some((&decoy, false)));

    // Without origins a scan follows the Target scope alone.
    let shared = Shared::in_memory();
    shared.scope.lock().add_url(&allowed, true);
    let start = |url: &str| {
        let args = json!({"urls": [url]});
        super::catalog::call(&shared, 1, "test", "goal", &[], "crawl_start", args)
    };
    assert_eq!(start(&decoy)["ok"], false);
    assert_eq!(start(&allowed)["ok"], true);
}
