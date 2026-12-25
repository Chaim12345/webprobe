//! The tool catalog shared by every entry point: the native agent, the
//! REST API, the MCP server and the headless CLI all list and invoke the
//! same tools, so no capability is gated to the desktop UI.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::net::oneshot::MemoryIntentLog;
use crate::net::{ScopeRules, Shared};

use super::calls;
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

/// Invoke one tool by name, for a caller with no way to stop it (see
/// [`run`]).
pub fn call(
    shared: &Arc<Shared>,
    task: u64,
    project: &str,
    goal: &str,
    origins: &[String],
    name: &str,
    args: Value,
) -> Value {
    let caller = Caller {
        task,
        project,
        goal,
        origins,
        cancel: Arc::new(AtomicBool::new(false)),
    };
    run(shared, &caller, name, args)
}

/// Who makes a catalog call, and with what bounds.
pub struct Caller<'a> {
    /// Calls with the same value share one exploration graph.
    pub task: u64,
    pub project: &'a str,
    pub goal: &'a str,
    /// The hosts the sending tools may reach.
    pub origins: &'a [String],
    /// Set it to stop the call.
    pub cancel: Arc<AtomicBool>,
}

/// Invoke one tool by name. This is the single dispatch path behind the
/// REST endpoint, the MCP server and the CLI.
pub fn run(shared: &Arc<Shared>, caller: &Caller<'_>, name: &str, args: Value) -> Value {
    let Caller {
        task,
        project,
        goal,
        origins,
        cancel,
    } = caller;
    // One that is left out would leave the call with fewer limits, or none.
    let unread = |origin: &&String| crate::net::AdvancedScopeRule::from_url(origin, true).is_none();
    if let Some(origin) = origins.iter().find(unread) {
        return json!({
            "ok": false,
            "tool": name,
            "content": format!("the origin {origin} is not a URL such as https://host:port/"),
            "sends": 0,
            "history": [],
        });
    }
    let scope = crate::agent::r#loop::build_scope(origins);
    let intents = MemoryIntentLog::default();
    let mut touched = BTreeSet::new();
    if name == "findings_write" {
        touched = citable(shared, &scope, &args);
    }
    let _listed = calls::begin(shared, name, *task, cancel);
    // Locked for the graph tools only: they are quick, others may take
    // minutes.
    let kept = tools::uses_graph(name).then(|| calls::graph(shared, *task, goal));
    let mut locked = kept.as_ref().map(|graph| graph.lock());
    let mut none = Graph::new(*task, *goal);
    let mut ctx = ToolCtx {
        shared,
        graph: locked.as_deref_mut().unwrap_or(&mut none),
        task: *task,
        project,
        scope: &scope,
        origins,
        cancel,
        deadline: Instant::now() + Duration::from_secs(60),
        max_response_bytes: 1 << 20,
        sends_left: 16,
        intents: &intents,
        touched: &mut touched,
        intent: None,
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

/// The evidence a `findings_write` over the API may cite. An agent's
/// finding rests on the exchanges its own task saw. An API caller has no
/// such journal: the exchange must be in the origins it named, if any.
fn citable(shared: &Shared, scope: &ScopeRules, args: &Value) -> BTreeSet<u64> {
    let ids = args.get("evidence").and_then(Value::as_array);
    ids.into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .filter(|id| {
            shared.history.get(*id).is_some_and(|e| {
                !scope.has_includes() || scope.in_scope_exchange(e.https, &e.host, e.port, &e.path)
            })
        })
        .collect()
}
