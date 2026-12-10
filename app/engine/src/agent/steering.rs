//! The agent's steering channel (F-22 D1, design 5.4, CEO D4): pause,
//! resume, redirect and cancel cross from the Dashboard card to the
//! loop's worker. Steering text is queued and appended to the model
//! context at the next turn boundary - never mid-send, never mid-turn.
//! It steers; it does not widen scope or budgets (the rails re-check
//! every proposed call regardless).

use std::sync::atomic::{AtomicBool, Ordering};
use webprobe_support::sync::Mutex;

/// One channel per task. The card writes, the loop reads at turn
/// boundaries.
#[derive(Default)]
pub struct SteeringChannel {
    /// Queued redirect texts, in arrival order.
    queue: Mutex<Vec<String>>,
    /// Pause at the next turn boundary.
    pause: AtomicBool,
    /// Stop new turns and sends.
    cancel: AtomicBool,
    /// A generation counter and condvar so a parked worker wakes on any
    /// steering event instead of polling (the AR-06 TaskSignal pattern).
    signal: std::sync::Mutex<u64>,
    changed: std::sync::Condvar,
}

impl SteeringChannel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue redirect text for the next turn boundary.
    pub fn steer(&self, text: String) {
        self.queue.lock().push(text);
        self.bump();
    }

    fn bump(&self) {
        *self
            .signal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
        self.changed.notify_all();
    }

    /// The current generation: pair with [`Self::wait_from`].
    pub fn generation(&self) -> u64 {
        *self
            .signal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Block until the generation passes `seen` or `at_most` elapses;
    /// returns the generation seen on waking.
    pub fn wait_from(&self, seen: u64, at_most: std::time::Duration) -> u64 {
        let guard = self
            .signal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, at_most, |g| *g == seen)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard
    }

    /// The texts queued since the last boundary, in order.
    pub fn drain(&self) -> Vec<String> {
        std::mem::take(&mut *self.queue.lock())
    }

    /// Park the loop at the next turn boundary ("pauses between steps").
    pub fn pause(&self) {
        self.pause.store(true, Ordering::SeqCst);
        self.bump();
    }

    /// Clear the pause request; the next run continues the loop.
    pub fn resume(&self) {
        self.pause.store(false, Ordering::SeqCst);
        self.bump();
    }

    pub fn pause_requested(&self) -> bool {
        self.pause.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.bump();
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}
