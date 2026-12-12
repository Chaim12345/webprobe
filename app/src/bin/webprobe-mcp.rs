//! Minimal MCP (Model Context Protocol) stdio server for WebProbe's tool
//! catalog. It uses the same dispatch as the REST API, the headless CLI and
//! the native agent, so no capability is gated to the desktop UI.
//!
//! Build with `--features agent` and run `webprobe-mcp`. Speak JSON-RPC 2.0
//! one message per line: `initialize`, `tools/list`, `tools/call`.
//!
//! `tools/call` accepts the tool's own arguments plus two optional keys:
//! `_origins` (an array of origin URLs that build the task scope) and
//! `_project` (a project name for the audit trail). Both are stripped
//! before the tool runs.

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

fn main() {
    let shared = webprobe_core::net::Shared::in_memory();
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let id = request.get("id").cloned();
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            continue;
        };
        if method == "notifications/initialized" || method.starts_with("notifications/") {
            continue;
        }
        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "webprobe", "version": env!("CARGO_PKG_VERSION")},
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({
                "tools": webprobe_core::agent::artex::catalog::specs()
                    .iter()
                    .map(|spec| json!({
                        "name": spec.name,
                        "description": spec.description,
                        "inputSchema": spec.parameters,
                    }))
                    .collect::<Vec<_>>(),
            })),
            "tools/call" => call_tool(&shared, request.get("params")),
            other => Err((-32601, "method not found", other.to_string())),
        };
        if id.is_none() {
            continue;
        }
        let response = match result {
            Ok(value) => json!({"jsonrpc": "2.0", "id": id, "result": value}),
            Err((code, message, detail)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": code, "message": message, "data": detail},
            }),
        };
        let _ = writeln!(stdout, "{response}");
        let _ = stdout.flush();
    }
}

fn call_tool(
    shared: &webprobe_core::net::Shared,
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
    let outcome = webprobe_core::agent::artex::catalog::call(
        shared,
        0,
        &project,
        "mcp tool call",
        &origins,
        name,
        arguments,
    );
    let is_error = !outcome.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let text = outcome
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }))
}
