//! Montoya's request execution engine (`createRequestEngine`), the part that
//! is WebProbe's.
//!
//! MX-1: the resource pools. The bridge names a pool once (`engine.pool`),
//! and its workers ask for a place in it and for the turn its throttle
//! gives. Both asks wait a moment at most and are repeated by the bridge, so
//! a cancelled run stops asking.

use std::collections::HashMap;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_support::sync::Mutex;
use webprobe_support::util::spawn_contained;

use crate::resource_pool::{NamedPool, ScanPermit};

mod pool;
#[cfg(test)]
mod tests;

/// What the engines need of WebProbe.
pub trait Host: Send + Sync {
    /// The project's resource pool of this name.
    fn pool(&self, name: &str) -> Option<NamedPool>;
}

#[derive(Default)]
struct State {
    pools: pool::Pools,
    /// The places workers hold, by the lease id the bridge chose.
    leases: HashMap<u64, Option<ScanPermit>>,
    /// The sidecar is gone.
    closed: bool,
}

/// The request engines of one extension.
#[derive(Clone)]
pub struct Engines {
    host: Option<Arc<dyn Host>>,
    state: Arc<Mutex<State>>,
}

impl Engines {
    pub fn new(host: Option<Arc<dyn Host>>) -> Self {
        Engines {
            host,
            state: Arc::default(),
        }
    }

    /// Take a one-way `engine.*` frame, in the order they were written.
    pub fn frame(&self, kind: &str, msg: &Value) {
        match kind {
            "engine.pool" => self.state.lock().pools.add(msg),
            "engine.release" => {
                let lease = msg["lease"].as_u64().unwrap_or(0);
                // Given back after the lock: a waiter wakes at once.
                let place = self.state.lock().leases.remove(&lease);
                drop(place);
            }
            _ => {}
        }
    }

    /// Whether `call` answers this operation.
    pub fn answers(op: &str) -> bool {
        matches!(op, "engine.acquire" | "engine.turn")
    }

    /// Answer `engine.acquire` {pool, lease, waitMs} and `engine.turn`
    /// {pool, waitMs}: true once granted, false when the wait ran out.
    pub fn call(&self, msg: &Value, back: mpsc::Sender<String>) {
        let sid = msg["sid"].as_u64().unwrap_or(0);
        let args = &msg["args"];
        let until = Instant::now() + Duration::from_millis(args["waitMs"].as_u64().unwrap_or(0));
        let lease = args["lease"].as_u64().unwrap_or(0);
        let place = msg["op"] == "engine.acquire";
        let pool = self
            .state
            .lock()
            .pools
            .get(args["pool"].as_u64().unwrap_or(0));
        let engines = self.clone();
        spawn_contained("ext_engine", move || {
            let gave_up = || Instant::now() >= until || engines.state.lock().closed;
            let host = engines.host.as_deref();
            let granted = if place {
                pool.place(host, gave_up)
                    .is_ok_and(|place| engines.lease(lease, place))
            } else {
                pool.turn(host, gave_up).is_ok()
            };
            let _ = back.send(json!({"type": "sent", "sid": sid, "result": granted}).to_string());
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

    /// The sidecar is gone: every place it held is free again.
    pub fn close(&self) {
        let held = {
            let mut state = self.state.lock();
            state.closed = true;
            std::mem::take(&mut state.leases)
        };
        drop(held);
    }
}
