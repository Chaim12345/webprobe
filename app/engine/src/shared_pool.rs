//! A resource pool of the project as an Intruder attack uses it: its places,
//! its clock and its automatic throttling are the same for every attack and
//! scan in the pool.

use std::sync::Arc;

use crate::net::Shared;
use crate::resource_pool::{
    DEFAULT_POOL_NAME, NamedPool, ScanPermit, find_pool, named_pool, pool_state,
};

/// Requests of one attack that may be made ready for a place, beside those
/// that have one: enough to take each as it comes free.
const IN_LINE: usize = 4;

/// The pool `name` as it is now; None when the project has none of this name.
fn look_up(shared: &Shared, name: &str) -> Option<NamedPool> {
    if name != DEFAULT_POOL_NAME {
        return named_pool(shared, name);
    }
    let state = pool_state(shared);
    let limited = state.options().concurrent_request_limit_enabled;
    Some(NamedPool {
        limit: if limited {
            shared.scan_cfg.concurrency()
        } else {
            crate::net::MAX_SCAN_CONCURRENCY
        },
        state,
        permits: shared.tool_state.get_or_insert(),
    })
}

/// Whether the project has a pool `name`.
pub fn exists(shared: &Shared, name: &str) -> bool {
    name == DEFAULT_POOL_NAME || find_pool(shared, name).is_some()
}

pub struct SharedPool {
    shared: Arc<Shared>,
    name: String,
    /// The pool as the attack found it: what counts if it is deleted while
    /// the attack runs.
    first: NamedPool,
    /// Held by the one request of the attack that waits for its place: a wait
    /// takes a thread, and those that have a place need threads to run on.
    pub line: tokio::sync::Mutex<()>,
}

impl SharedPool {
    pub fn new(shared: &Arc<Shared>, name: &str) -> Option<Self> {
        Some(Self {
            first: look_up(shared, name)?,
            shared: Arc::clone(shared),
            name: name.to_string(),
            line: Default::default(),
        })
    }

    /// Requests at once, by the settings of now.
    pub fn limit(&self) -> usize {
        let now = look_up(&self.shared, &self.name);
        now.map_or(self.first.limit, |pool| pool.limit).max(1)
    }

    /// How many requests of one attack may be out or in line.
    pub fn queue(&self) -> usize {
        self.limit().saturating_add(IN_LINE)
    }

    /// Wait for a place, then for the time the pool gives; None when
    /// `gave_up` said so first. The place is free again then, so a paused
    /// attack keeps nobody waiting. This blocks the thread.
    pub fn place(&self, gave_up: impl Fn() -> bool) -> Option<ScanPermit> {
        let permits = &self.first.permits;
        let permit = permits.acquire_within(|| self.limit(), &gave_up)?;
        self.first.state.wait_for_start(&gave_up);
        (!gave_up()).then_some(permit)
    }

    /// An answer came: its status may slow the whole pool down.
    pub fn answered(&self, response: &[u8]) {
        self.first.state.observe(response);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource_pool::{NewPool, PoolOptions, create_pool, remove_pool, save_pool};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn pool(limit: usize) -> NewPool {
        NewPool {
            name: "Slow".into(),
            limit,
            options: PoolOptions {
                concurrent_request_limit_enabled: true,
                ..Default::default()
            },
        }
    }

    #[test]
    fn two_users_of_a_pool_share_its_places_and_an_edit_counts_at_once() {
        let shared = Shared::in_memory();
        create_pool(&shared, pool(1));
        let one = SharedPool::new(&shared, "Slow").unwrap();
        let two = SharedPool::new(&shared, "Slow").unwrap();
        let first = one.place(|| false).unwrap();
        assert!(two.place(|| true).is_none(), "the one place is taken");
        save_pool(&shared, &pool(2));
        let second = two.place(|| false).unwrap();
        drop((first, second));
        // A pool that is deleted meanwhile still limits the attack.
        remove_pool(&shared, "Slow");
        assert_eq!(two.limit(), 1);
        assert!(!exists(&shared, "Slow") && SharedPool::new(&shared, "Slow").is_none());
    }

    #[test]
    fn a_wait_that_is_given_up_gives_its_place_back() {
        let shared = Shared::in_memory();
        let mut slow = pool(1);
        slow.options.throttle_interval_enabled = true;
        slow.options.throttle_interval_millis = 3_600_000;
        create_pool(&shared, slow);
        let pool = SharedPool::new(&shared, "Slow").unwrap();
        drop(pool.place(|| false).unwrap());
        // The next start is an hour away: the pause comes while it waits.
        let asked = AtomicBool::new(false);
        let paused = || asked.swap(true, Ordering::SeqCst);
        assert!(pool.place(paused).is_none());
        assert_eq!(pool.first.permits.in_flight(), 0);
    }

    #[test]
    fn a_refusal_slows_every_user_of_the_default_pool() {
        let shared = Shared::in_memory();
        let attack = SharedPool::new(&shared, DEFAULT_POOL_NAME).unwrap();
        assert_eq!(attack.limit(), shared.scan_cfg.concurrency());
        attack.answered(b"HTTP/1.1 429 Too Many Requests\r\n\r\n");
        let looks = std::sync::atomic::AtomicUsize::new(0);
        let state = pool_state(&shared);
        state.wait_for_start(|| looks.fetch_add(1, Ordering::SeqCst) > 0);
        assert_eq!(looks.load(Ordering::SeqCst), 2, "the scanner waits too");
    }
}
