//! MCP (Model Context Protocol) stdio server for WebProbe's tool catalog.
//! It uses the same dispatch as the REST API, the headless CLI and the native
//! agent, so no capability is gated to the desktop UI.
//!
//! A session's tools run in a [`Backend`]: this process's own session
//! ([`serve_stdio`]), or a running instance reached over its REST API
//! (`webprobe-headless mcp --api URL`), so an agent can drive the desktop
//! app a person is watching.
//!
//! For an agent that meets the server cold it also returns `instructions`
//! on initialize, tool annotations (read only, destructive, sends traffic),
//! the tool's JSON answer as `structuredContent`, and a few prompts that
//! spell out the common workflows.

use std::io::{self, BufRead, Write};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::agent::artex::catalog::Caller;
use crate::agent_access::{self, Connection};
use crate::net::Shared;

/// Where an MCP session's tools run.
pub trait Backend {
    /// The catalog: `{"tools": [{name, description, parameters, annotations}]}`.
    fn list(&self) -> Value;
    /// One call's outcome: `{"ok": bool, "content": String, ...}`.
    fn call(&self, name: &str, arguments: Value, origins: &[String], project: &str) -> Value;
}

/// This process's own session.
pub struct Local<'a>(pub &'a Arc<Shared>);

impl Backend for Local<'_> {
    fn list(&self) -> Value {
        agent_access::list(self.0, &Connection::Local)
    }
    fn call(&self, name: &str, arguments: Value, origins: &[String], project: &str) -> Value {
        let caller = Caller {
            task: 0,
            project,
            goal: "mcp tool call",
            origins,
            cancel: Arc::default(),
        };
        agent_access::run(self.0, &Connection::Local, &caller, name, arguments)
    }
}

/// What an agent is told on initialize.
pub const INSTRUCTIONS: &str = "WebProbe is a web security testing suite (proxy, crawler, scanner, repeater, intruder). \
Work in this order: 1. scope_add_urls with the target's URLs (and include=false for paths that must not be touched); \
2. for a signed-in target, cookie_jar_set with the session cookie; 3. crawl_start or scan_start; \
4. poll scan_status, then read issues_list and issue_read; 5. project_save (a name ending in .wpdb is a SQLite project) and report_write. \
Tools marked readOnlyHint change nothing. Tools marked openWorldHint send requests to the target: only call them for hosts the user put in scope. \
Tool answers are JSON in structuredContent. Never put secrets in a tool name or a report; pass them only as arguments. \
prompts/list has step-by-step workflows.";

/// The protocol revisions this server speaks, newest first. What it sends
/// (tools with annotations, prompts, `structuredContent` beside the text) is
/// valid in each of them.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// The revision to answer initialize with: the client's when this server
/// speaks it, otherwise the newest one it does (the client then decides).
fn negotiated_version(request: &Value) -> &'static str {
    let asked = request
        .get("params")
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    match asked {
        // A client that names no revision predates negotiation.
        None => "2024-11-05",
        Some(v) => PROTOCOL_VERSIONS
            .iter()
            .copied()
            .find(|known| *known == v)
            .unwrap_or(PROTOCOL_VERSIONS[0]),
    }
}

/// The workflows offered as prompts: name, description, text.
const PROMPTS: [(&str, &str, &str); 4] = [
    (
        "scan-signed-in-app",
        "Crawl and audit a web application with an existing session cookie",
        "1. scope_add_urls {urls:[BASE]}. 2. scope_add_urls {urls:[paths that change or delete data, sign-out], include:false}. \
3. cookie_jar_set {host, set_cookie:\"name=value; Path=/; Secure\"} with the cookie the user gave you. \
4. scan_start {name, urls:[BASE and the API URLs you know]}. 5. Every 30 s: scan_status {id}; stop when state is Finished. \
6. issues_list, then issue_read for each issue above Information. 7. project_save {path:\"NAME.wpdb\"} and report_write {path:\"NAME.html\"}. \
Report severity, confidence, URL and the evidence request for each issue; say which paths were excluded.",
    ),
    (
        "recon-target",
        "Map a target before testing: technologies, JavaScript endpoints, content",
        "1. scope_add_urls {urls:[BASE]}. 2. identify_technologies {urls:[BASE]}. 3. js_recon {urls:[BASE]} and list the endpoints it finds. \
4. crawl_start {urls:[BASE]}, poll scan_status, then sitemap. 5. discover_content only if the user allows brute forcing. \
Report hosts, endpoints by method, anything that answers without a session, and what was not covered.",
    ),
    (
        "triage-issues",
        "Review scanner issues and separate real findings from noise",
        "1. issues_list. 2. For each issue: issue_read, then history_read on its evidence. 3. Re-send the evidence request with send_one or repeater_send to confirm it still behaves the same. \
4. issue_set_false_positive for the ones that do not reproduce, with the reason. Report only what you re-proved, with the request and response that prove it.",
    ),
    (
        "replay-and-compare",
        "Send one request with variations and compare the answers",
        "1. history_search or history_list to find the base request. 2. repeater_create from it. 3. repeater_send with one change at a time (remove the cookie, change an id, change the method). \
4. compare the responses. Report status, length and the differing part for each variation, and which variation the server refused.",
    ),
];

/// Serve MCP requests from stdin until EOF, in this process's session.
pub fn serve_stdio(shared: &Arc<Shared>) -> io::Result<()> {
    serve_stdio_with(&Local(shared))
}

/// Serve MCP requests from stdin until EOF. One JSON-RPC 2.0 message per
/// line; responses go to stdout.
pub fn serve_stdio_with(backend: &dyn Backend) -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout();
    let mut line = Vec::new();
    // By bytes: a line that is not UTF-8 is a parse error, not the end.
    while stdin.read_until(b'\n', &mut line)? > 0 {
        if let Some(response) = answer_line(backend, &line) {
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
        line.clear();
    }
    Ok(())
}

/// The answer to one line: a message, or a batch of them (part of the older
/// protocol revisions), whose answers go back in one array.
fn answer_line(backend: &dyn Backend, line: &[u8]) -> Option<Value> {
    if line.trim_ascii().is_empty() {
        return None;
    }
    let batch = match serde_json::from_slice(line) {
        // JSON-RPC 2.0: a line that is not JSON gets a parse error, so a
        // client waiting on it is not left without an answer.
        Err(_) => return Some(refusal(Value::Null, -32700, "parse error")),
        Ok(Value::Array(batch)) => batch,
        Ok(message) => return handle_with(backend, &message),
    };
    if batch.is_empty() {
        return Some(refusal(Value::Null, -32600, "invalid request"));
    }
    let answers: Vec<Value> = batch
        .iter()
        .filter_map(|message| handle_with(backend, message))
        .collect();
    (!answers.is_empty()).then_some(Value::Array(answers))
}

fn refusal(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// One JSON-RPC message in, one response out, in this process's session.
pub fn handle(shared: &Arc<Shared>, request: &Value) -> Option<Value> {
    handle_with(&Local(shared), request)
}

/// One JSON-RPC message in, one response out. Notifications return `None`, and
/// so does an answer: this server asks its client nothing.
pub fn handle_with(backend: &dyn Backend, request: &Value) -> Option<Value> {
    let id = request.get("id").cloned();
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        let answer = request.get("result").is_some() || request.get("error").is_some();
        return (!answer).then(|| refusal(id.unwrap_or(Value::Null), -32600, "invalid request"));
    };
    if method.starts_with("notifications/") {
        return None;
    }
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": negotiated_version(request),
            "capabilities": {"tools": {}, "prompts": {}},
            "serverInfo": {"name": "webprobe", "version": env!("CARGO_PKG_VERSION")},
            "instructions": INSTRUCTIONS,
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
                    "tools": backend
                        .list()
                        .get("tools")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .map(|tool| {
                            let name = tool.get("name").and_then(Value::as_str).unwrap_or_default();
                            json!({
                                "name": name,
                                "description": tool.get("description").cloned().unwrap_or(Value::Null),
                                "inputSchema": tool
                                    .get("parameters")
                                    .or_else(|| tool.get("inputSchema"))
                                    .cloned()
                                    .unwrap_or_else(|| json!({"type": "object"})),
                                // A WebProbe too old to declare them says nothing.
                                "annotations": tool
                                    .get("annotations")
                                    .cloned()
                                    .unwrap_or_else(|| {
        crate::agent::artex::catalog::annotations(None)
        }),
                            })
                        })
                        .collect::<Vec<_>>(),
                })),
        "tools/call" => call_tool(backend, request.get("params")),
        "prompts/list" => Ok(json!({
            "prompts": PROMPTS
                .iter()
                .map(|(name, description, _)| json!({"name": name, "description": description}))
                .collect::<Vec<_>>(),
        })),
        "prompts/get" => {
            let wanted = request
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            match PROMPTS.iter().find(|(name, _, _)| *name == wanted) {
                Some((_, description, text)) => Ok(json!({
                    "description": description,
                    "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
                })),
                None => Err((
                    -32602,
                    "invalid params",
                    format!("no prompt named {wanted:?}"),
                )),
            }
        }
        other => Err((-32601, "method not found", other.to_string())),
    };
    let id = id?;
    Some(match result {
        Ok(value) => json!({"jsonrpc": "2.0", "id": id, "result": value}),
        Err((code, message, detail)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message, "data": detail},
        }),
    })
}

fn call_tool(
    backend: &dyn Backend,
    params: Option<&Value>,
) -> Result<Value, (i64, &'static str, String)> {
    let params = params.cloned().unwrap_or_else(|| json!({}));
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err((-32602, "invalid params", "tools/call needs a name".into()));
    };
    let mut arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let origins: Vec<String> = arguments
        .get("_origins")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let project = arguments
        .get("_project")
        .and_then(Value::as_str)
        .unwrap_or("mcp")
        .to_string();
    if let Some(object) = arguments.as_object_mut() {
        object.remove("_origins");
        object.remove("_project");
    }
    let outcome = backend.call(name, arguments, &origins, &project);
    let is_error = !outcome.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let text = outcome
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let mut result = json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    });
    // A tool's answer is JSON more often than not: hand it over parsed too,
    // so a client does not decode a string inside a string.
    if let Ok(parsed @ Value::Object(_)) = serde_json::from_str::<Value>(&text) {
        result["structuredContent"] = parsed;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_list_and_call_project_info() {
        let shared = Shared::in_memory();
        let listed = handle(
            &shared,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .expect("tools/list response");
        assert!(
            listed["result"]["tools"]
                .as_array()
                .expect("tools")
                .iter()
                .any(|tool| tool["name"] == "project_info")
        );
        let called = handle(
            &shared,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "project_info", "arguments": {}}
            }),
        )
        .expect("tools/call response");
        assert_eq!(called["result"]["isError"], false);
    }
}

#[cfg(test)]
mod agent_surface_tests {
    use super::*;

    #[test]
    fn initialize_tells_an_agent_how_to_start_and_offers_prompts() {
        let shared = Shared::in_memory();
        let init = handle(
            &shared,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        )
        .expect("initialize");
        assert!(
            init["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("scope_add_urls")
        );
        assert!(init["result"]["capabilities"]["prompts"].is_object());
        let prompts = handle(
            &shared,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"}),
        )
        .expect("prompts/list");
        assert!(
            prompts["result"]["prompts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "scan-signed-in-app")
        );
        let got = handle(
            &shared,
            &json!({"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "triage-issues"}}),
        )
        .expect("prompts/get");
        assert!(
            got["result"]["messages"][0]["content"]["text"]
                .as_str()
                .unwrap()
                .contains("issues_list")
        );
        let missing = handle(
            &shared,
            &json!({"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {"name": "nope"}}),
        )
        .expect("prompts/get");
        assert_eq!(missing["error"]["code"], -32602);
    }

    #[test]
    fn initialize_answers_with_a_revision_the_client_can_use() {
        let shared = Shared::in_memory();
        let ask = |v: Option<&str>| {
            let params = v.map_or(json!({}), |v| json!({"protocolVersion": v}));
            handle(
                &shared,
                &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}),
            )
            .expect("initialize")["result"]["protocolVersion"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(ask(Some("2025-06-18")), "2025-06-18");
        assert_eq!(ask(Some("2025-03-26")), "2025-03-26");
        assert_eq!(ask(Some("2024-11-05")), "2024-11-05");
        assert_eq!(ask(Some("2099-01-01")), "2025-06-18");
        assert_eq!(ask(None), "2024-11-05");
    }

    /// A client that turns tool schemas into typed function signatures
    /// (code-calling agents) needs every tool to be a plain object schema
    /// whose required names are declared properties, and a name that is a
    /// valid identifier.
    #[test]
    fn every_tool_schema_is_a_plain_object_a_code_client_can_type() {
        let shared = Shared::in_memory();
        let listed = handle(
            &shared,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .expect("tools/list");
        for tool in listed["result"]["tools"].as_array().unwrap() {
            let name = tool["name"].as_str().unwrap();
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                    && name.chars().next().is_some_and(|c| c.is_ascii_lowercase()),
                "{name}: not an identifier"
            );
            let schema = &tool["inputSchema"];
            assert_eq!(schema["type"], "object", "{name}: schema type");
            let properties = schema.get("properties").and_then(Value::as_object);
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for r in required {
                    let r = r.as_str().expect("required name");
                    assert!(
                        properties.is_some_and(|p| p.contains_key(r)),
                        "{name}: required {r} is not a property"
                    );
                }
            }
            for (key, prop) in properties.into_iter().flatten() {
                assert!(
                    prop.get("type").is_some()
                        || prop.get("enum").is_some()
                        || prop.get("anyOf").is_some(),
                    "{name}.{key}: property has no type"
                );
            }
            assert!(
                !tool["description"].as_str().unwrap_or_default().is_empty(),
                "{name}: no description"
            );
        }
    }

    #[test]
    fn tools_carry_annotations_and_answers_come_parsed() {
        let shared = Shared::in_memory();
        let listed = handle(
            &shared,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .expect("tools/list");
        let tools = listed["result"]["tools"].as_array().unwrap();
        for (name, read_only, destructive, open_world) in [
            ("issues_list", true, false, false),
            ("scan_start", false, false, true),
            ("cookie_jar_clear", false, true, false),
            ("cookie_jar_set", false, false, false),
            ("api_collections_list", true, false, false),
            ("api_collection_import", false, false, false),
            ("api_collection_export", false, false, false),
            ("api_collection_delete", false, true, false),
            ("api_request_send", false, false, true),
            ("graphql_operations", false, false, true),
            // Writes over the file at its path.
            ("project_save", false, true, false),
            ("settings_set", false, false, false),
            // What was held goes on to the server.
            ("intercept_release", false, false, true),
            ("bcheck_import", false, false, false),
        ] {
            let tool = tools.iter().find(|t| t["name"] == name).expect(name);
            let hints = &tool["annotations"];
            assert_eq!(hints["readOnlyHint"], read_only, "{name}");
            assert_eq!(hints["destructiveHint"], destructive, "{name}");
            assert_eq!(hints["openWorldHint"], open_world, "{name}");
        }
        assert!(tools.iter().all(|t| t["inputSchema"].is_object()));
        let called = handle(
            &shared,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "project_info", "arguments": {}}}),
        )
        .expect("tools/call");
        assert!(called["result"]["structuredContent"].is_object());
    }

    struct Fixed;
    impl Backend for Fixed {
        fn list(&self) -> Value {
            json!({"tools": [{"name": "remote_only", "description": "d", "parameters": {"type": "object"}}]})
        }
        fn call(&self, name: &str, _: Value, origins: &[String], project: &str) -> Value {
            json!({"ok": name == "remote_only", "content": format!("{{\"origins\":{},\"project\":\"{project}\"}}", origins.len())})
        }
    }

    /// Every line that needs an answer gets one (#1801).
    #[test]
    fn batches_and_broken_lines_are_answered() {
        let answer = |line: &[u8]| answer_line(&Fixed, line);
        let code = |line: &[u8]| answer(line).expect("an answer")["error"]["code"].clone();
        assert_eq!(code(b"{\"id\": \xff}\n"), -32700, "not UTF-8");
        assert_eq!(code(b"nope"), -32700);
        assert_eq!(code(b"[]"), -32600);
        assert_eq!(code(b"5"), -32600);
        let no_method = answer(br#"{"jsonrpc":"2.0","id":7}"#).expect("an answer");
        assert_eq!(no_method["id"], 7);
        assert_eq!(no_method["error"]["code"], -32600);
        for quiet in [
            &b"  \n"[..],
            br#"{"jsonrpc":"2.0","id":7,"result":{}}"#,
            br#"[{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
        ] {
            assert_eq!(answer(quiet), None);
        }
        let batch = answer(
            br#"[{"id":1,"method":"ping"},{"method":"notifications/x"},{"id":2,"method":"ping"}]"#,
        )
        .expect("an answer");
        let ids: Vec<_> = (batch.as_array().unwrap().iter())
            .map(|a| &a["id"])
            .collect();
        assert_eq!(ids, [1, 2]);
    }

    #[test]
    fn another_backend_serves_its_own_catalog_and_calls() {
        let listed = handle_with(
            &Fixed,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .expect("tools/list");
        assert_eq!(listed["result"]["tools"][0]["name"], "remote_only");
        let hints = &listed["result"]["tools"][0]["annotations"];
        assert_eq!(hints["readOnlyHint"], false, "undeclared: ask first");
        assert_eq!(hints["destructiveHint"], true);
        let called = handle_with(
            &Fixed,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "remote_only", "arguments": {"_origins": ["https://a.test"], "_project": "p"}}}),
        )
        .expect("tools/call");
        assert_eq!(called["result"]["isError"], false);
        assert_eq!(called["result"]["structuredContent"]["origins"], 1);
        assert_eq!(called["result"]["structuredContent"]["project"], "p");
    }
}
