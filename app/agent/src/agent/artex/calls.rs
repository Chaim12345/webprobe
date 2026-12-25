//! What outlives one catalog call (#1842): the graph each API task writes
//! to, and the calls that are running now, so that another call can list
//! and stop them.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use serde_json::{Value, json};
use webprobe_support::sync::Mutex;

use crate::net::Shared;

use super::graph::Graph;

/// The state the catalog keeps between calls.
#[derive(Clone, Default)]
struct Calls(Arc<Inner>);

#[derive(Default)]
struct Inner {
    /// By the call's `task` value.
    graphs: Mutex<BTreeMap<u64, Arc<Mutex<Graph>>>>,
    running: Mutex<BTreeMap<u64, Running>>,
    last_id: AtomicU64,
}

struct Running {
    tool: String,
    task: u64,
    started: Instant,
    cancel: Arc<AtomicBool>,
}

fn calls(shared: &Shared) -> Calls {
    shared.tool_state.get_or_insert()
}

/// The graph of API task `task`, made with `goal` on first use.
pub fn graph(shared: &Shared, task: u64, goal: &str) -> Arc<Mutex<Graph>> {
    calls(shared)
        .0
        .graphs
        .lock()
        .entry(task)
        .or_insert_with(|| Arc::new(Mutex::new(Graph::new(task, goal))))
        .clone()
}

/// Forget every API task's graph: another project was opened.
pub fn forget_graphs(shared: &Shared) {
    calls(shared).0.graphs.lock().clear();
}

/// A call on the list of running ones for as long as this lives.
pub struct Listed {
    calls: Calls,
    id: u64,
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.calls.0.running.lock().remove(&self.id);
    }
}

/// Put a call on the list of running ones; `cancel` stops it.
pub fn begin(shared: &Shared, tool: &str, task: u64, cancel: &Arc<AtomicBool>) -> Listed {
    let calls = calls(shared);
    let id = calls.0.last_id.fetch_add(1, Ordering::Relaxed) + 1;
    calls.0.running.lock().insert(
        id,
        Running {
            tool: tool.to_string(),
            task,
            started: Instant::now(),
            cancel: cancel.clone(),
        },
    );
    Listed { calls, id }
}

/// The running calls, oldest first, without `asking`, the tool that asks.
pub fn running(shared: &Shared, asking: &str) -> Vec<Value> {
    calls(shared)
        .0
        .running
        .lock()
        .iter()
        .filter(|(_, call)| call.tool != asking)
        .map(|(id, call)| {
            json!({
                "call": id,
                "tool": call.tool,
                "task": call.task,
                "seconds": call.started.elapsed().as_secs(),
            })
        })
        .collect()
}

/// Tell a running call to stop. Its tool's name, or `None` when no such
/// call is running.
pub fn cancel(shared: &Shared, id: u64) -> Option<String> {
    let calls = calls(shared);
    let running = calls.0.running.lock();
    let call = running.get(&id)?;
    call.cancel.store(true, Ordering::SeqCst);
    Some(call.tool.clone())
}
