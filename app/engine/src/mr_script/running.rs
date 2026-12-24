//! The JVMs of the scripts that have run: one for each script, started when it
//! is first used and again after it stopped (#1847).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// How often a script is started again before it is left.
const RESTARTS: u32 = 3;
/// How long after a start the next one may come: a script that stops or fails
/// at once must not start a JVM for every message.
const PAUSE: Duration = Duration::from_secs(10);

/// Why there is nothing to run the script with.
#[derive(Debug, PartialEq, Eq)]
pub enum Unusable<E> {
    /// It was just tried, and does not start.
    Failed(E),
    /// It was started a moment ago and has stopped, or does not start.
    Resting,
    /// It has stopped too often.
    GivenUp,
}

struct Slot<T, E> {
    running: Option<T>,
    /// Why the last start failed, until one succeeds or [`Running::retry`].
    failure: Option<E>,
    starts: u32,
    last_start: Option<Instant>,
}

/// `T` is what runs a script, `E` why it did not start.
pub struct Running<T, E>(Mutex<HashMap<String, SharedSlot<T, E>>>);

type SharedSlot<T, E> = Arc<Mutex<Slot<T, E>>>;

impl<T: Clone, E: Clone> Running<T, E> {
    pub fn new() -> Self {
        Running(Mutex::new(HashMap::new()))
    }

    /// What runs the script `key`: the one that does, if `healthy` says so,
    /// or a fresh one. Others that want the same script wait for its start.
    /// A failure for which `passing` holds is not the script's, and does not
    /// count.
    pub fn usable(
        &self,
        key: &str,
        now: Instant,
        healthy: impl Fn(&T) -> bool,
        passing: impl Fn(&E) -> bool,
        start: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, Unusable<E>> {
        let slot = {
            let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let slot = all.entry(key.to_string()).or_insert_with(|| {
                Arc::new(Mutex::new(Slot {
                    running: None,
                    failure: None,
                    starts: 0,
                    last_start: None,
                }))
            });
            Arc::clone(slot)
        };
        let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = slot.running.as_ref().filter(|r| healthy(r)) {
            return Ok(running.clone());
        }
        slot.running = None;
        if slot.starts > RESTARTS {
            return Err(Unusable::GivenUp);
        }
        if slot
            .last_start
            .is_some_and(|last| now.saturating_duration_since(last) < PAUSE)
        {
            return Err(Unusable::Resting);
        }
        slot.last_start = Some(now);
        match start() {
            Ok(running) => {
                slot.starts += 1;
                slot.running = Some(running.clone());
                slot.failure = None;
                Ok(running)
            }
            Err(e) => {
                if !passing(&e) {
                    slot.starts += 1;
                }
                slot.failure = Some(e.clone());
                Err(Unusable::Failed(e))
            }
        }
    }

    /// Why the last start of the script `key` failed (#1859). None while it is
    /// being started: a window that asks does not wait for that.
    pub fn failure(&self, key: &str) -> Option<E> {
        self.with_slot(key, |slot| slot.failure.clone()).flatten()
    }

    /// Start the script `key` again at its next use, however often it has
    /// failed or stopped. One that runs, or is being started, is left.
    pub fn retry(&self, key: &str) {
        self.with_slot(key, |slot| {
            if slot.running.is_none() {
                (slot.failure, slot.starts, slot.last_start) = (None, 0, None);
            }
        });
    }

    fn with_slot<R>(&self, key: &str, f: impl FnOnce(&mut Slot<T, E>) -> R) -> Option<R> {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = Arc::clone(all.get(key)?);
        drop(all);
        let mut slot = match slot.try_lock() {
            Ok(slot) => slot,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        Some(f(&mut slot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    type Jvm = Arc<AtomicBool>;

    fn healthy(jvm: &Jvm) -> bool {
        jvm.load(Ordering::SeqCst)
    }

    #[test]
    fn a_stopped_script_runs_again_three_times_and_is_then_left() {
        let scripts = Running::<Jvm, &str>::new();
        let begin = Instant::now();
        let mut starts = 0;
        let mut at = |seconds| {
            scripts.usable(
                "a",
                begin + Duration::from_secs(seconds),
                healthy,
                |_: &&str| false,
                || {
                    starts += 1;
                    Ok(Arc::new(AtomicBool::new(true)))
                },
            )
        };
        for round in 0..=3 {
            let jvm = at(round * 100).unwrap();
            assert!(Arc::ptr_eq(&jvm, &at(round * 100 + 1).unwrap()), "kept");
            jvm.store(false, Ordering::SeqCst);
            if round < 3 {
                let again = at(round * 100 + 2);
                assert!(matches!(again, Err(Unusable::Resting)), "too soon");
            }
        }
        assert!(matches!(at(1000), Err(Unusable::GivenUp)));
        assert_eq!(starts, 4);
    }

    #[test]
    fn a_failure_that_is_not_the_scripts_does_not_count() {
        let scripts = Running::<Jvm, &str>::new();
        let begin = Instant::now();
        let at = |n: u32, passing: bool| {
            let now = begin + PAUSE * n;
            let result = scripts.usable("a", now, healthy, |_| passing, || Err("no"));
            result.unwrap_err()
        };
        for n in 0..20 {
            assert_eq!(at(n, true), Unusable::Failed("no"));
        }
        for n in 20..24 {
            assert_eq!(at(n, false), Unusable::Failed("no"));
        }
        assert_eq!(at(24, false), Unusable::GivenUp);
    }

    /// #1859: the rule list shows why, and its Retry does not wait.
    #[test]
    fn a_failure_is_kept_until_the_script_runs_or_a_retry() {
        let scripts = Running::<Jvm, &str>::new();
        let begin = Instant::now();
        let at = |key: &str, result| scripts.usable(key, begin, healthy, |_| false, || result);
        let jvm = || Ok(Arc::new(AtomicBool::new(true)));
        assert_eq!(scripts.failure("a"), None);
        assert_eq!(at("a", Err("no")).unwrap_err(), Unusable::Failed("no"));
        assert_eq!(at("a", jvm()).unwrap_err(), Unusable::Resting);
        assert_eq!(scripts.failure("a"), Some("no"));
        // An edited script is another script.
        let edited = at("a;", jvm()).unwrap();
        assert_eq!(scripts.failure("a;"), None);
        scripts.retry("a");
        scripts.retry("a;");
        assert_eq!(scripts.failure("a"), None);
        assert!(at("a", jvm()).is_ok());
        assert!(Arc::ptr_eq(&edited, &at("a;", jvm()).unwrap()), "left");
    }

    #[test]
    fn two_first_uses_of_a_script_start_one_jvm() {
        let scripts = Running::<Jvm, &str>::new();
        let starts = AtomicUsize::new(0);
        let both = std::sync::Barrier::new(2);
        let start = || {
            starts.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
            Ok::<_, &str>(Arc::new(AtomicBool::new(true)))
        };
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    both.wait();
                    let used = scripts.usable("a", Instant::now(), healthy, |_| false, start);
                    assert!(used.is_ok());
                });
            }
        });
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }
}
