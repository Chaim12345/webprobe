//! One cancel token for long-running work (AR-06).
//!
//! A worker that used to poll a stop flag and sleep between polls waits on
//! the token instead: `CancelToken::sleep` returns as soon as the token is
//! cancelled, so a stop is seen at once rather than after the sleep. The
//! token still answers `load` and `store` like the `AtomicBool` it
//! replaces, so readers of the flag keep their shape.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Default, Debug)]
pub struct CancelToken {
    /// What readers see: somebody cancelled, or the time is up.
    flag: Arc<AtomicBool>,
    /// Somebody cancelled.
    asked: AtomicBool,
    /// See [`CancelToken::expire`].
    expired: AtomicBool,
    lock: Mutex<()>,
    changed: Condvar,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancel: every `sleep` on this token returns now.
    pub fn cancel(&self) {
        self.store(true, Ordering::SeqCst);
    }

    /// Clear the token for the next run.
    pub fn reset(&self) {
        self.store(false, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Read the token as the flag it replaces.
    pub fn load(&self, order: Ordering) -> bool {
        self.flag.load(order)
    }

    /// Set or clear the token. Setting it wakes every waiter; the store
    /// happens under the lock, so a waiter that has just found the token
    /// clear is already waiting when the wake-up is sent. Clearing it leaves
    /// a token whose time is up as it is.
    pub fn store(&self, cancelled: bool, order: Ordering) {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.asked.store(cancelled, Ordering::SeqCst);
        let set = cancelled || self.time_is_up();
        self.flag.store(set, order);
        if set {
            self.changed.notify_all();
        }
    }

    /// The time for the work is up: the token reads as cancelled, and stays so
    /// until [`allow_time`](Self::allow_time), whoever clears it meanwhile.
    pub fn expire(&self) {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.expired.store(true, Ordering::SeqCst);
        self.flag.store(true, Ordering::SeqCst);
        self.changed.notify_all();
    }

    /// Whether the work ran out of time, also when somebody cancelled it too.
    pub fn time_is_up(&self) -> bool {
        self.expired.load(Ordering::SeqCst)
    }

    /// Undo [`expire`](Self::expire). A token that somebody cancelled stays
    /// cancelled.
    pub fn allow_time(&self) {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        if self.expired.swap(false, Ordering::SeqCst) {
            let asked = self.asked.load(Ordering::SeqCst);
            self.flag.store(asked, Ordering::SeqCst);
        }
    }

    /// The bare flag, for an API that only polls one (a compile that checks
    /// it between steps). Setting it there does not wake `sleep`.
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }

    /// Wait up to `at_most`. Returns true when the token is cancelled,
    /// at once if it already was.
    pub fn sleep(&self, at_most: Duration) -> bool {
        let deadline = Instant::now() + at_most;
        let mut guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.is_cancelled() {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            guard = self
                .changed
                .wait_timeout(guard, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_runs_out_when_nobody_cancels() {
        let token = CancelToken::new();
        let t0 = Instant::now();
        assert!(!token.sleep(Duration::from_millis(30)));
        assert!(t0.elapsed() >= Duration::from_millis(30));
    }

    #[test]
    fn cancel_wakes_a_sleeper_at_once() {
        let token = Arc::new(CancelToken::new());
        let waiter = {
            let token = Arc::clone(&token);
            crate::util::spawn_named("cancel-test", move || {
                let t0 = Instant::now();
                (token.sleep(Duration::from_secs(30)), t0.elapsed())
            })
        };
        // The waiter may or may not be waiting yet; either way it returns.
        token.cancel();
        let (cancelled, waited) = waiter.join().unwrap();
        assert!(cancelled);
        assert!(waited < Duration::from_secs(5), "woken, not timed out");
        assert!(
            token.sleep(Duration::from_secs(30)),
            "already cancelled returns at once"
        );
        token.reset();
        assert!(!token.load(Ordering::SeqCst));
    }

    /// The end of the time is not a cancel by somebody, and neither undoes the
    /// other.
    #[test]
    fn a_token_whose_time_is_up_is_not_cleared_with_a_cancel() {
        let token = CancelToken::new();
        let flag = token.flag();
        token.expire();
        assert!(token.sleep(Duration::from_secs(30)) && flag.load(Ordering::SeqCst));
        token.reset();
        assert!(token.is_cancelled() && token.time_is_up());
        token.allow_time();
        assert!(!token.is_cancelled() && !flag.load(Ordering::SeqCst));
        token.expire();
        token.cancel();
        token.allow_time();
        assert!(token.is_cancelled() && !token.time_is_up());
    }

    #[test]
    fn the_flag_is_shared_with_pollers() {
        let token = CancelToken::new();
        let flag = token.flag();
        token.cancel();
        assert!(flag.load(Ordering::SeqCst));
        token.reset();
        assert!(!flag.load(Ordering::SeqCst));
    }
}
