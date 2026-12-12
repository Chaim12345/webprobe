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
    shared: &'a Shared,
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
