//! The resource pools of an extension's request engines.

use std::collections::HashMap;
use std::sync::{Arc, Condvar};
use std::time::{Duration, Instant};

use serde_json::Value;
use webprobe_support::sync::Mutex;

use super::Host;
use crate::resource_pool::{NamedPool, PoolClock, ScanPermit, ScanPermitsSlot};

/// The pool an engine uses when its options name none, one for each
/// extension.
pub const DEFAULT_POOL: u64 = 0;
/// Requests the default pool sends at once.
const DEFAULT_LIMIT: usize = 4;
/// How long a wait goes on before it looks again whether it is still wanted.
const LOOK_AGAIN: Duration = Duration::from_millis(100);

/// The wait for a place or a turn was given up.
#[derive(Debug, PartialEq, Eq)]
pub struct GaveUp;

#[derive(Clone)]
enum Places {
    /// So many at once, shared by every pool made from the same limit.
    Own(ScanPermitsSlot, usize),
    /// No limit but the engine's own workers.
    Free,
    /// The project's pool of this name, shared with the Scanner.
    Named(String),
}

/// A `ResourcePool` as its engines use it.
#[derive(Clone)]
pub struct Pool {
    places: Places,
    /// The time between two starts, if the pool has a throttle.
    turns: Option<Arc<Turns>>,
}

/// The clock of a throttled pool.
struct Turns {
    every: Duration,
    clock: Mutex<PoolClock>,
    waiting: Condvar,
}

impl Pool {
    /// A place under the pool's limit (None when it has none to give
    /// back), waiting until `gave_up` says so.
    pub fn place(
        &self,
        host: Option<&dyn Host>,
        gave_up: impl Fn() -> bool,
    ) -> Result<Option<ScanPermit>, GaveUp> {
        match &self.places {
            Places::Free => Ok(None),
            Places::Own(permits, limit) => permits
                .acquire_within(|| *limit, gave_up)
                .map(Some)
                .ok_or(GaveUp),
            Places::Named(name) => {
                let named = |name: &str| host.and_then(|h| h.pool(name));
                // A pool deleted meanwhile limits nothing any more.
                let Some(NamedPool { permits, limit, .. }) = named(name) else {
                    return Ok(None);
                };
                let limit = || named(name).map_or(limit, |p| p.limit);
                permits
                    .acquire_within(limit, gave_up)
                    .map(Some)
                    .ok_or(GaveUp)
            }
        }
    }

    /// Requests at once under the pool's limit, None when it sets none.
    pub fn limit(&self, host: Option<&dyn Host>) -> Option<usize> {
        match &self.places {
            Places::Own(_, limit) => Some(*limit),
            Places::Free => None,
            Places::Named(name) => {
                let pool = host.and_then(|h| h.pool(name))?;
                let limited = pool.state.options().concurrent_request_limit_enabled;
                limited.then_some(pool.limit)
            }
        }
    }

    /// An answer came: its status may make a pool of the project back off.
    pub fn answered(&self, host: Option<&dyn Host>, head: &[u8]) {
        if let Places::Named(name) = &self.places
            && let Some(pool) = host.and_then(|h| h.pool(name))
        {
            pool.state.observe(head);
        }
    }

    /// Wait until the pool lets the next request start. A wait that was
    /// given up takes no turn.
    pub fn turn(&self, host: Option<&dyn Host>, gave_up: impl Fn() -> bool) -> Result<(), GaveUp> {
        if let Places::Named(name) = &self.places {
            if let Some(pool) = host.and_then(|h| h.pool(name)) {
                pool.state.wait_for_start(&gave_up);
            }
            return if gave_up() { Err(GaveUp) } else { Ok(()) };
        }
        let Some(turns) = &self.turns else {
            return Ok(());
        };
        let mut clock = turns.clock.lock();
        loop {
            if gave_up() {
                return Err(GaveUp);
            }
            let wait = clock.take_start(Instant::now(), Some(turns.every));
            if wait.is_zero() {
                return Ok(());
            }
            clock = turns
                .waiting
                .wait_timeout(clock, wait.min(LOOK_AGAIN))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// The pools of one extension, by the ids the bridge gave them.
pub struct Pools {
    pools: HashMap<u64, Pool>,
    /// The places of each limit: `withThrottle` and `withMaxRetries` give a
    /// new pool on the places of the old one.
    places: HashMap<u64, ScanPermitsSlot>,
}

impl Default for Pools {
    fn default() -> Self {
        let default = Pool {
            places: Places::Own(ScanPermitsSlot::default(), DEFAULT_LIMIT),
            turns: None,
        };
        Pools {
            pools: HashMap::from([(DEFAULT_POOL, default)]),
            places: HashMap::new(),
        }
    }
}

impl Pools {
    /// `engine.pool` {pool, name} or {pool, places, limit, throttleNanos}.
    pub fn add(&mut self, msg: &Value) {
        let Some(id) = msg["pool"].as_u64().filter(|id| *id != DEFAULT_POOL) else {
            return;
        };
        let places = if let Some(name) = msg["name"].as_str() {
            Places::Named(name.to_string())
        } else if let Some(limit) = msg["limit"].as_u64() {
            let shared = self
                .places
                .entry(msg["places"].as_u64().unwrap_or(id))
                .or_default();
            Places::Own(
                shared.clone(),
                usize::try_from(limit).unwrap_or(usize::MAX).max(1),
            )
        } else {
            Places::Free
        };
        let every = Duration::from_nanos(msg["throttleNanos"].as_u64().unwrap_or(0));
        let turns = (!every.is_zero()).then(|| {
            Arc::new(Turns {
                every,
                clock: Mutex::default(),
                waiting: Condvar::new(),
            })
        });
        self.pools.insert(id, Pool { places, turns });
    }

    /// The pool `id`, the default one if the bridge never named it.
    pub fn get(&self, id: u64) -> Pool {
        let pool = self
            .pools
            .get(&id)
            .or_else(|| self.pools.get(&DEFAULT_POOL));
        pool.cloned().unwrap_or(Pool {
            places: Places::Free,
            turns: None,
        })
    }
}
