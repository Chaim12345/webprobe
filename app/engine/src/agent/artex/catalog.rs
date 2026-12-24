//! The tool catalog shared by every entry point: the native agent, the
//! REST API, the MCP server and the headless CLI all list and invoke the
//! same tools, so no capability is gated to the desktop UI.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::net::Shared;
use crate::net::oneshot::MemoryIntentLog;

use super::graph::Graph;
use super::model::{ToolCall, ToolHints, ToolSpec};
use super::tools::{self, ToolCtx};

/// Every tool, deduplicated by name.
pub fn specs() -> Vec<ToolSpec> {
    tools::catalog_specs()
}

/// A tool's hints as MCP names them. One that declares none is taken to do
/// everything, so a client that asks before risky calls asks for it.
pub fn annotations(hints: Option<ToolHints>) -> Value {
    let hints = hints.unwrap_or(ToolHints {
        read_only: false,
        destructive: true,
        open_world: true,
    });
    json!({
        "readOnlyHint": hints.read_only,
        "destructiveHint": hints.destructive,
        "openWorldHint": hints.open_world,
    })
}

/// The catalog as JSON: name, description, JSON Schema parameters and what a
/// call does.
pub fn list() -> Value {
    json!({
        "tools": specs()
            .iter()
            .map(|spec| json!({
                "name": spec.name,
                "description": spec.description,
                "parameters": spec.parameters,
                "annotations": annotations(spec.hints),
            }))
            .collect::<Vec<_>>(),
    })
}

/// Invoke one tool by name. This is the single dispatch path behind the
/// REST endpoint, the MCP server and the CLI.
pub fn call(
    shared: &Arc<Shared>,
    task: u64,
    project: &str,
    goal: &str,
    origins: &[String],
    name: &str,
    args: Value,
) -> Value {
    let scope = crate::agent::r#loop::build_scope(origins);
    let mut graph = Graph::new(task, goal);
    let cancel = Arc::new(AtomicBool::new(false));
    let intents = MemoryIntentLog::default();
    let mut touched = BTreeSet::new();
    let mut ctx = ToolCtx {
        shared,
        graph: &mut graph,
        task,
        project,
        scope: &scope,
        cancel: &cancel,
        deadline: Instant::now() + Duration::from_secs(60),
        max_response_bytes: 1 << 20,
        sends_left: 16,
        intents: &intents,
        touched: &mut touched,
        intent: None,
        no_origins: origins.is_empty(),
    };
    let outcome = tools::execute(
        &mut ctx,
        &ToolCall {
            id: format!("api-{name}"),
            name: name.to_string(),
            args,
        },
    );
    json!({
        "ok": !outcome.is_error,
        "tool": name,
        "content": outcome.content,
        "sends": outcome.sends,
        "history": outcome.history,
    })
}
