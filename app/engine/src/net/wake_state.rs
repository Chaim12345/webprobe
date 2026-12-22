//! Front-end wake-up: the callback and its coalescing state.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct WakeState {
    /// Called when engine state a front end shows has changed (new traffic,
    /// a held message, a log line): lets a UI redraw on events instead of
    /// polling. Calls are coalesced: see [`Shared::wake`].
    pub waker: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// When the waker last ran, on the [`wake_clock_ms`] clock. `None` means
    /// it has never run: a separate state, because clock value 0 is a real
    /// reading (the first wake can land in the clock's first millisecond).
    pub last_ms: Mutex<Option<u64>>,
    /// Wake-ups skipped inside the coalescing window (tests, diagnostics).
    pub coalesced: AtomicU64,
    /// Set by a front end whose visible view shows no proxy traffic (or
    /// whose window is hidden): new history rows then wake nobody, and the
    /// front end's own slow tick keeps its counters fresh (#1692). Off by
    /// default, so a front end that never sets it is woken as before.
    pub traffic_unseen: AtomicBool,
}

impl Default for WakeState {
    fn default() -> Self {
        WakeState {
            waker: Mutex::new(None),
            last_ms: Mutex::new(None),
            coalesced: AtomicU64::new(0),
            traffic_unseen: AtomicBool::new(false),
        }
    }
}
