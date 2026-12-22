//! The ceilings of a run, and the one place every request waits its turn.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;

use super::FastSendError;

/// Requests a second no run can pass.
pub const MAX_RATE: u32 = 500;
pub const DEFAULT_RATE: u32 = 20;
/// Requests no run can pass.
pub const MAX_REQUESTS: usize = 50_000;
pub const DEFAULT_REQUESTS: usize = 1_000;
pub const MAX_CONNECTIONS: usize = 20;
pub const MAX_PIPELINE: usize = 20;
/// Requests one gate can hold.
pub const MAX_GATE: usize = 30;

/// A little over a second, so that a server whose clock or network squeezes
/// the requests together still sees no more than the rate in one second.
const WINDOW: Duration = Duration::from_millis(1_020);
/// How far the pace may lag before it starts afresh instead of catching up.
const LAG: Duration = Duration::from_millis(50);

/// A run's rate and total. There is no unlimited value: the fields are
/// private and [`Limits::new`] refuses what is out of range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    rate: u32,
    total: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            rate: DEFAULT_RATE,
            total: DEFAULT_REQUESTS,
        }
    }
}

impl Limits {
    pub fn new(rate: usize, total: usize) -> Result<Self, FastSendError> {
        if rate == 0 || rate > MAX_RATE as usize {
            return Err(FastSendError::Range {
                what: "requests per second",
                min: 1,
                max: MAX_RATE as usize,
            });
        }
        if total == 0 || total > MAX_REQUESTS {
            return Err(FastSendError::Range {
                what: "the request cap",
                min: 1,
                max: MAX_REQUESTS,
            });
        }
        Ok(Limits {
            rate: rate as u32,
            total,
        })
    }

    /// Requests a second at most.
    pub fn rate(self) -> u32 {
        self.rate
    }

    /// Requests in the whole run at most.
    pub fn total(self) -> usize {
        self.total
    }
}

/// When requests went out, and when the next may.
#[derive(Default)]
struct Pace {
    next_at: Option<Instant>,
    recent: VecDeque<Instant>,
}

impl Pace {
    /// Take `n` requests at `now`: zero when they may go, else how long to
    /// wait before asking again. `n` is never above `rate`.
    fn take(&mut self, now: Instant, n: usize, rate: u32) -> Duration {
        while self
            .recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= WINDOW)
        {
            self.recent.pop_front();
        }
        // The hard ceiling: no window of a second holds more than `rate`.
        let over = (self.recent.len() + n).saturating_sub(rate as usize);
        if over > 0
            && let Some(oldest) = self.recent.get(over - 1)
        {
            let free = *oldest + WINDOW;
            return free
                .saturating_duration_since(now)
                .max(Duration::from_millis(1));
        }
        // The pace: spread over the second instead of all at its start.
        if let Some(at) = self.next_at.filter(|at| *at > now) {
            return at - now;
        }
        let from = self
            .next_at
            .filter(|at| now.saturating_duration_since(*at) < LAG)
            .unwrap_or(now);
        self.next_at = Some(from + Duration::from_secs(1) * n as u32 / rate);
        self.recent.extend(std::iter::repeat_n(now, n));
        Duration::ZERO
    }
}

/// What a waiting sender is told between two looks at the clock.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Go {
    On,
    /// Paused: keep waiting, whatever the clock says.
    Hold,
    /// Cancelled: give up.
    Stop,
}

/// The one gate every request of a run passes.
pub(super) struct Limiter {
    limits: Limits,
    /// Held while waiting: senders go in turn, and a gate that needs a whole
    /// second's budget is not starved by single requests behind it.
    pace: Mutex<Pace>,
}

impl Limiter {
    pub(super) fn new(limits: Limits) -> Self {
        Limiter {
            limits,
            pace: Mutex::new(Pace::default()),
        }
    }

    /// Wait until `n` requests may go together. False when the run was
    /// cancelled first, or `n` could never go.
    pub(super) fn take(&self, n: usize, go: impl Fn() -> Go, nap: impl Fn(Duration)) -> bool {
        const SLICE: Duration = Duration::from_millis(50);
        if n > self.limits.rate as usize {
            return false;
        }
        let mut pace = self.pace.lock();
        loop {
            match go() {
                Go::Stop => return false,
                Go::Hold => {
                    nap(SLICE);
                    continue;
                }
                Go::On => {}
            }
            let wait = pace.take(Instant::now(), n, self.limits.rate);
            if wait.is_zero() {
                return true;
            }
            nap(wait.min(SLICE));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ask for `n` again and again for `seconds` of a made-up clock.
    fn times(n: usize, rate: u32, seconds: u64) -> Vec<Instant> {
        let start = Instant::now();
        let mut now = start;
        let mut pace = Pace::default();
        let mut out = Vec::new();
        while now < start + Duration::from_secs(seconds) {
            let wait = pace.take(now, n, rate);
            if wait.is_zero() {
                out.extend(std::iter::repeat_n(now, n));
            }
            now += wait;
        }
        out
    }

    #[test]
    fn no_second_holds_more_requests_than_the_rate() {
        for (n, rate) in [(1, 20), (7, 20), (20, 20), (1, 500), (30, 100), (3, 10)] {
            let sent = times(n, rate, 5);
            for (i, from) in sent.iter().enumerate() {
                let second = sent[i..]
                    .iter()
                    .take_while(|t| t.duration_since(*from) < Duration::from_secs(1))
                    .count();
                assert!(second <= rate as usize, "{n} at {rate}/s: {second}");
            }
            // And the ceiling is not much below what was asked for.
            assert!(sent.len() >= rate as usize * 3, "{n} at {rate}/s");
        }
    }

    #[test]
    fn a_limit_cannot_be_zero_or_above_the_ceiling() {
        for (rate, total) in [(0, 10), (MAX_RATE as usize + 1, 10), (10, 0)] {
            assert!(Limits::new(rate, total).is_err(), "{rate} {total}");
        }
        assert!(Limits::new(10, MAX_REQUESTS + 1).is_err());
        assert!(Limits::new(MAX_RATE as usize, MAX_REQUESTS).is_ok());
    }
}
