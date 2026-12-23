//! The resource pools of an extension's request engines.

use std::collections::{HashMap, VecDeque};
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
    /// Who starts next, for a pool that may space its starts.
    line: Option<Arc<Line>>,
}

/// The requests waiting for a turn, first come first served, and the clock of
/// a throttle. For a pool of the project the clock is the project's; the line
/// orders the extension's own requests before it.
#[derive(Default)]
struct Line {
    /// The time between two starts; zero when the clock is the project's.
    every: Duration,
    state: Mutex<LineState>,
    moved: Condvar,
}

#[derive(Default)]
struct LineState {
    clock: PoolClock,
    last: u64,
    waiting: VecDeque<u64>,
}

/// A request's place in the line, left when this is dropped.
pub struct Ticket {
    line: Arc<Line>,
    number: u64,
}

impl Ticket {
    /// Wait to be first, then for the clock.
    fn wait(&self, gave_up: &impl Fn() -> bool) -> Result<(), GaveUp> {
        loop {
            // Asked without the line's lock: it may take locks of its own.
            if gave_up() {
                return Err(GaveUp);
            }
            let mut s = self.line.state.lock();
            let wait = if s.waiting.front() != Some(&self.number) {
                LOOK_AGAIN
            } else if self.line.every.is_zero() {
                return Ok(());
            } else {
                s.clock.take_start(Instant::now(), Some(self.line.every))
            };
            if wait.is_zero() {
                return Ok(());
            }
            drop(self.line.moved.wait_timeout(s, wait.min(LOOK_AGAIN)));
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.line
            .state
            .lock()
            .waiting
            .retain(|number| *number != self.number);
        self.line.moved.notify_all();
    }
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

    /// Stand in line for a turn; None when the pool has no pace to keep. It
    /// does not wait, so it can be done where the order is decided.
    pub fn line_up(&self) -> Option<Ticket> {
        let line = self.line.as_ref()?;
        let mut s = line.state.lock();
        s.last += 1;
        let number = s.last;
        s.waiting.push_back(number);
        Some(Ticket {
            line: Arc::clone(line),
            number,
        })
    }

    /// Wait until the pool lets the request with this ticket start, in the
    /// order the tickets were given out. A wait that was given up takes no
    /// turn. `gave_up` must take no lock: a pool of the project asks it with
    /// its clock held.
    pub fn turn(
        &self,
        host: Option<&dyn Host>,
        ticket: Option<Ticket>,
        gave_up: impl Fn() -> bool,
    ) -> Result<(), GaveUp> {
        let Some(ticket) = ticket else {
            return Ok(());
        };
        ticket.wait(&gave_up)?;
        if let Places::Named(name) = &self.places
            && let Some(pool) = host.and_then(|h| h.pool(name))
        {
            pool.state.wait_for_start(&gave_up);
            if gave_up() {
                return Err(GaveUp);
            }
        }
        Ok(())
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
            line: None,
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
        let paced = !every.is_zero() || matches!(places, Places::Named(_));
        let line = paced.then(|| {
            Arc::new(Line {
                every,
                ..Line::default()
            })
        });
        self.pools.insert(id, Pool { places, line });
    }

    /// The pool `id`, the default one if the bridge never named it.
    pub fn get(&self, id: u64) -> Pool {
        let pool = self
            .pools
            .get(&id)
            .or_else(|| self.pools.get(&DEFAULT_POOL));
        pool.cloned().unwrap_or(Pool {
            places: Places::Free,
            line: None,
        })
    }
}
