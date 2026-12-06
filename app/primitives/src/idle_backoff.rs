//! Short waits for non-blocking loops that would otherwise spin on
//! `WouldBlock` or an idle `!progressed` turn.
//!
//! The wait starts at a couple of milliseconds after the loop last made
//! progress and doubles while the loop stays idle, up to a small cap. The
//! next read or write that moves data resets it, so a busy connection is
//! not held back by a pause it earned while quiet, and a quiet one is not
//! woken hundreds of times a second.

use std::time::Duration;

/// First wait after progress, and the longest wait while idle.
const MIN_IDLE: Duration = Duration::from_millis(2);
const MAX_IDLE: Duration = Duration::from_millis(30);

/// Idle-wait schedule for the WebSocket relay, WebSocket Repeater and the
/// HTTP/2 server loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdleBackoff {
    delay: Duration,
    min: Duration,
    max: Duration,
}

impl IdleBackoff {
    /// 2 ms after progress, doubling until 30 ms while idle.
    pub fn standard() -> Self {
        Self::new(MIN_IDLE, MAX_IDLE)
    }

    pub fn new(min: Duration, max: Duration) -> Self {
        let max = max.max(min);
        Self {
            delay: min,
            min,
            max,
        }
    }

    /// The loop read or wrote something. The next idle wait is the minimum.
    pub fn reset(&mut self) {
        self.delay = self.min;
    }

    /// How long to sleep on this idle turn. The next idle turn waits twice
    /// as long, until the cap.
    pub fn idle_for(&mut self) -> Duration {
        let wait = self.delay;
        self.delay = self.delay.saturating_mul(2).min(self.max);
        wait
    }

    /// `Some(wait)` when this turn was idle. Progress resets the schedule
    /// and returns `None` (the caller should not sleep).
    pub fn observe(&mut self, progressed: bool) -> Option<Duration> {
        if progressed {
            self.reset();
            None
        } else {
            Some(self.idle_for())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_wait_doubles_to_the_cap_and_resets_when_progressed() {
        let mut backoff = IdleBackoff::standard();
        assert_eq!(backoff.observe(true), None, "progress does not sleep");
        assert_eq!(backoff.observe(false), Some(Duration::from_millis(2)));
        assert_eq!(backoff.observe(false), Some(Duration::from_millis(4)));
        assert_eq!(backoff.observe(false), Some(Duration::from_millis(8)));
        assert_eq!(backoff.observe(false), Some(Duration::from_millis(16)));
        assert_eq!(
            backoff.observe(false),
            Some(Duration::from_millis(30)),
            "32 ms is capped at 30"
        );
        assert_eq!(backoff.observe(false), Some(Duration::from_millis(30)));
        assert_eq!(backoff.observe(true), None);
        assert_eq!(
            backoff.observe(false),
            Some(Duration::from_millis(2)),
            "progress restores the short wait"
        );
    }

    #[test]
    fn reset_after_a_partial_climb_starts_again_at_the_minimum() {
        let mut backoff = IdleBackoff::new(Duration::from_millis(1), Duration::from_millis(25));
        assert_eq!(backoff.idle_for(), Duration::from_millis(1));
        assert_eq!(backoff.idle_for(), Duration::from_millis(2));
        assert_eq!(backoff.idle_for(), Duration::from_millis(4));
        backoff.reset();
        assert_eq!(backoff.idle_for(), Duration::from_millis(1));
        assert_eq!(backoff.idle_for(), Duration::from_millis(2));
    }
}
