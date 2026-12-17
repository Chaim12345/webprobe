//! MCP (Model Context Protocol) stdio server for WebProbe's tool catalog.
//! It uses the same dispatch as the REST API, the headless CLI and the native
//! agent, so no capability is gated to the desktop UI.

use std::io::{self, BufRead, Write};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::net::Shared;

/// Serve MCP requests from stdin until EOF. One JSON-RPC 2.0 message per
/// line; responses go to stdout.
pub fn serve_stdio(shared: &Arc<Shared>) -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(response) = handle(shared, &request) {
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

/// One JSON-RPC message in, one response out. Notifications return `None`.
pub fn handle(shared: &Arc<Shared>, request: &Value) -> Option<Value> {
    let id = request.get("id").cloned();
    let method = request.get("method")?.as_str()?;
    if method.starts_with("notifications/") {
        return None;
    }
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "webprobe", "version": env!("CARGO_PKG_VERSION")},
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": crate::agent::artex::catalog::specs()
                .iter()
                .map(|spec| json!({
                    "name": spec.name,
                    "description": spec.description,
                    "inputSchema": spec.parameters,
                }))
                .collect::<Vec<_>>(),
        })),
        "tools/call" => call_tool(shared, request.get("params")),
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
    shared: &Arc<Shared>,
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
    let outcome = crate::agent::artex::catalog::call(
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
