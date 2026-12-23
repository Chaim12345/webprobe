//! Montoya's request execution engine (`createRequestEngine`), the part that
//! is WebProbe's: pools, runs, pace and numbers. The extension's objects and
//! the calls into its handlers are in `EngineRun.java`.
//!
//! The bridge gives every pool, run and request its number, so nothing here
//! can be spoken of before it is known there. Its frames are taken by the
//! reader thread in the order they were written and none of them waits:
//!
//! - `engine.pool` a pool, named once before its first use
//! - `engine.run`, `engine.add` (requests, in lots), `engine.start`
//! - `engine.item` the answer to `engine.next`; `engine.ack` an answer has
//!   been taken in, and the response handler told of it has returned
//! - calls `engine.queue`, `engine.control` (pause, resume, cancel),
//!   `engine.stats` and `engine.stop-all`
//!
//! and back come `engine.next`, `engine.result`, `engine.unsent` and one
//! `engine.done` for each run.

use std::collections::HashMap;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_support::ext::HttpService;
use webprobe_support::sync::Mutex;
use webprobe_support::util::{b64_decode, spawn_contained};

use crate::ext_send_pool::SendPool;
use crate::resource_pool::{NamedPool, ScanPermit};

mod pool;
mod run;
#[cfg(test)]
mod tests;

use run::{Job, Plan, Run, Tools};

/// What a send came to.
pub struct Answer {
    /// What the bridge is told: `raw` and what goes with it, or `error`.
    pub reply: Value,
    /// The start of the response, its status line at least; empty when
    /// nothing came back.
    pub head: Vec<u8>,
}

impl Answer {
    pub fn failed(why: &str) -> Self {
        Answer {
            reply: json!({"error": why}),
            head: Vec::new(),
        }
    }
}

/// What the engines need of WebProbe.
pub trait Host: Send + Sync {
    /// The project's resource pool of this name.
    fn pool(&self, name: &str) -> Option<NamedPool>;
    /// Send one request as `Http.sendRequest` does, waiting at most
    /// `timeout` for each piece of the response.
    fn send(&self, svc: &HttpService, raw: &[u8], timeout: Duration) -> Answer;
}

#[derive(Default)]
struct State {
    pools: pool::Pools,
    runs: HashMap<u64, Arc<Run>>,
    /// The places workers hold, by the lease id the bridge chose.
    leases: HashMap<u64, Option<ScanPermit>>,
    /// The extension is unloading: a run that starts now sends nothing.
    unloading: bool,
    /// The sidecar is gone.
    closed: bool,
}

/// The request engines of one extension.
#[derive(Clone)]
pub struct Engines {
    tools: Tools,
    state: Arc<Mutex<State>>,
}

impl Engines {
    pub fn new(
        host: Option<Arc<dyn Host>>,
        sends: SendPool,
        back: mpsc::Sender<String>,
    ) -> Self {
        Engines {
            tools: Tools { host, sends, back },
            state: Arc::default(),
        }
    }

    /// The run a frame is about; None once it has ended.
    fn run(&self, msg: &Value) -> Option<Arc<Run>> {
        let id = msg["run"].as_u64()?;
        self.state.lock().runs.get(&id).cloned()
    }

    /// Take a one-way `engine.*` frame.
    pub fn frame(&self, kind: &str, msg: &Value) {
        match kind {
            "engine.pool" => self.state.lock().pools.add(msg),
            "engine.run" => self.open(msg),
            "engine.release" => {
                let lease = msg["lease"].as_u64().unwrap_or(0);
                // Given back after the lock: a waiter wakes at once.
                let place = self.state.lock().leases.remove(&lease);
                drop(place);
            }
            _ => {
                let Some(run) = self.run(msg) else { return };
                match kind {
                    "engine.add" => {
                        run.add(jobs(msg));
                    }
                    "engine.start" => {
                        if self.state.lock().unloading {
                            run.cancel();
                        }
                        run.start();
                    }
                    "engine.item" if msg["later"] == true => run.not_now(),
                    "engine.item" => run.sourced(jobs(msg).pop()),
                    "engine.ack" => run.taken(msg["i"].as_u64().unwrap_or(0)),
                    _ => {}
                }
            }
        }
    }

    fn open(&self, msg: &Value) {
        let Some(id) = msg["run"].as_u64() else {
            return;
        };
        let mut state = self.state.lock();
        if state.closed {
            return;
        }
        let plan = Plan {
            id,
            pool: state.pools.get(msg["pool"].as_u64().unwrap_or(0)),
            retries: msg["retries"].as_u64().unwrap_or(0),
            deadline: msg["deadlineNanos"].as_u64().map(Duration::from_nanos),
            source: msg["source"] == true,
            handler: msg["handler"] == true,
        };
        // The runs know the state only weakly, or neither would go.
        let runs = Arc::downgrade(&self.state);
        let over = move || {
            if let Some(state) = runs.upgrade() {
                state.lock().runs.remove(&id);
            }
        };
        let run = Run::new(plan, self.tools.clone(), Box::new(over));
        state.runs.insert(id, run);
    }

    /// Whether `call` answers this operation.
    pub fn answers(op: &str) -> bool {
        matches!(
            op,
            "engine.queue" | "engine.control" | "engine.stats" | "engine.stop-all"
                | "engine.acquire" | "engine.turn"
        )
    }

    /// Answer a call about a run, at once and in turn with the frames. For
    /// a run that has ended `engine.queue` is false and `engine.stats` null:
    /// the bridge has been sent its end.
    pub fn call(&self, msg: &Value) {
        let args = &msg["args"];
        let run = self.run(args);
        let result = match msg["op"].as_str() {
            Some("engine.queue") => run.is_some_and(|run| run.add(jobs(args))).into(),
            Some("engine.stats") => run.map_or(Value::Null, |run| run.stats()),
            Some("engine.control") => {
                if let Some(run) = run {
                    match args["do"].as_str() {
                        Some("pause") => run.pause(),
                        Some("resume") => run.resume(),
                        Some("cancel") => run.cancel(),
                        _ => {}
                    }
                }
                Value::Null
            }
            Some("engine.stop-all") => {
                self.state.lock().unloading = true;
                for run in self.all() {
                    run.cancel();
                }
                Value::Null
            }
            Some("engine.acquire" | "engine.turn") => return self.wait(msg),
            _ => Value::Null,
        };
        let line = json!({"type": "sent", "sid": msg["sid"], "result": result});
        let _ = self.tools.back.send(line.to_string());
    }

    fn all(&self) -> Vec<Arc<Run>> {
        self.state.lock().runs.values().cloned().collect()
    }

    /// Answer `engine.acquire` {pool, lease, waitMs} and `engine.turn`
    /// {pool, waitMs}: true once granted, false when the wait ran out. For
    /// the scheduler that is still the bridge's.
    fn wait(&self, msg: &Value) {
        let sid = msg["sid"].as_u64().unwrap_or(0);
        let args = &msg["args"];
        let until = Instant::now() + Duration::from_millis(args["waitMs"].as_u64().unwrap_or(0));
        let lease = args["lease"].as_u64().unwrap_or(0);
        let place = msg["op"] == "engine.acquire";
        let pool = args["pool"].as_u64().unwrap_or(0);
        let pool = self.state.lock().pools.get(pool);
        let engines = self.clone();
        spawn_contained("ext_engine", move || {
            let gave_up = || Instant::now() >= until || engines.state.lock().closed;
            let host = engines.tools.host.as_deref();
            let granted = if place {
                pool.place(host, gave_up)
                    .is_ok_and(|place| engines.lease(lease, place))
            } else {
                pool.turn(host, gave_up).is_ok()
            };
            let line = json!({"type": "sent", "sid": sid, "result": granted});
            let _ = engines.tools.back.send(line.to_string());
        });
    }

    /// Keep a place for the bridge; not once the sidecar is gone, or nobody
    /// would give it back.
    fn lease(&self, lease: u64, place: Option<ScanPermit>) -> bool {
        let mut state = self.state.lock();
        if !state.closed {
            state.leases.insert(lease, place);
        }
        !state.closed
    }

    /// The sidecar is gone: nothing more starts, and every place in a pool
    /// is free again once the answers on the wire are in.
    pub fn close(&self) {
        let held = {
            let mut state = self.state.lock();
            state.closed = true;
            std::mem::take(&mut state.leases)
        };
        drop(held);
        for run in self.all() {
            run.abandon();
        }
    }
}

/// The requests of a frame: {items: [{i, raw, host, port, secure}]}. One
/// without a host has no service to go to.
fn jobs(msg: &Value) -> Vec<Job> {
    let items = msg["items"].as_array().map(Vec::as_slice).unwrap_or_default();
    items
        .iter()
        .map(|item| Job {
            i: item["i"].as_u64().unwrap_or(0),
            svc: item["host"].as_str().map(|host| {
                let port = item["port"].as_u64().and_then(|p| u16::try_from(p).ok());
                HttpService::new(host, port.unwrap_or(0), item["secure"] == true)
            }),
            raw: item["raw"]
                .as_str()
                .and_then(|raw| b64_decode(raw).ok())
                .unwrap_or_default(),
        })
        .collect()
}
