//! Whether the target still answers, and keeps up. An audit of a server that
//! has stopped only collects connection errors and then looks complete. One
//! that answers at once and does its work afterwards is given more than it can
//! do: its other pages get slower and slower, until it runs out of memory.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::net::{HistEntry, Shared};
use webprobe_support::diagnostics::{Field, Level};
use webprobe_support::sync::Mutex;

/// Seconds between the tries for a server that does not answer.
const WAITS: [u64; 6] = [1, 2, 4, 8, 15, 30];

/// How many of them a server gets that has not answered this scan once. It
/// is more likely a wrong address than a restart, and a script that scans it
/// wants to hear so.
const WAITS_FOR_STRANGERS: usize = 2;

/// A page slower than this at its best is no gauge.
const GAUGE_AT_MOST: Duration = Duration::from_millis(500);
/// A page that takes less is not late, however fast it was before.
const LATE_AT_LEAST: Duration = Duration::from_secs(1);
/// The longest wait for a server to catch up.
const CATCH_UP_FOR: Duration = Duration::from_secs(60);

type Origin = (bool, String, u16);

/// The page of a server that takes it the most work, with the least time it
/// took: a page the server gives out as it is stays fast whatever waits.
#[derive(Clone)]
struct Gauge {
    page: HistEntry,
    best: Duration,
}

/// What a look at an item's server found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Answer {
    Up,
    /// It did not answer and then did: the item was audited against nothing.
    Back,
    Down,
}

#[derive(Default)]
pub(super) struct TargetHealth {
    /// Origins given up on. Held while one is waited for, so that the other
    /// workers wait with it instead of sending.
    down: Mutex<HashSet<Origin>>,
    gauges: Mutex<HashMap<Origin, Gauge>>,
    /// Origins that have answered during this scan.
    answered: Mutex<HashSet<Origin>>,
}

/// Whether an answer that took `took` says that the server has more to do
/// than the requests in flight, `at_once` of them, each as much work as the
/// gauge.
fn late(took: Duration, best: Duration, at_once: usize) -> bool {
    let in_flight = best * u32::try_from(at_once).unwrap_or(u32::MAX).max(4) * 2;
    took > in_flight.max(LATE_AT_LEAST)
}

impl TargetHealth {
    pub(super) fn is_down(&self, e: &HistEntry) -> bool {
        self.down.lock().contains(&origin(e))
    }

    /// Before an item is attacked: how long its page takes.
    pub(super) fn learn(&self, shared: &Shared, e: &HistEntry) {
        if e.method != "GET" {
            return;
        }
        let Some(took) =
            crate::crawl_login::answer_time(shared, e).filter(|took| *took <= GAUGE_AT_MOST)
        else {
            return;
        };
        let mut gauges = self.gauges.lock();
        if gauges.get(&origin(e)).is_none_or(|g| g.best < took) {
            let page = e.clone();
            gauges.insert(origin(e), Gauge { page, best: took });
        }
    }

    /// After an item: wait while its server is behind with what it was sent.
    pub(super) fn catch_up(&self, shared: &Shared, e: &HistEntry) {
        let at = origin(e);
        // The other workers wait with this one before their next item.
        let _hold = self.down.lock();
        let Some(Gauge { page, best }) = self.gauges.lock().get(&at).cloned() else {
            return;
        };
        let at_once = crate::resource_pool::run_concurrency(shared);
        let Some(took) = crate::crawl_login::answer_time(shared, &page) else {
            return;
        };
        if !late(took, best, at_once) {
            if let Some(g) = self.gauges.lock().get_mut(&at) {
                g.best = g.best.min(took);
            }
            return;
        }
        shared.event(
            Level::Info,
            "scan.target.behind",
            "Scanner: the target is behind with the requests it was sent; waiting for it",
            &[Field::Count("milliseconds", took.as_millis() as u64)],
        );
        let since = Instant::now();
        while since.elapsed() < CATCH_UP_FOR {
            let run = shared.scan.run();
            if run.stop.sleep(Duration::from_secs(1)) || run.stop.load(Ordering::SeqCst) {
                return;
            }
            let Some(took) = crate::crawl_login::answer_time(shared, &page) else {
                return;
            };
            if took <= (best * 3).max(LATE_AT_LEAST / 4) {
                return;
            }
        }
        // The page got slower for good.
        self.gauges.lock().remove(&at);
    }

    /// The audit of an item ended with no failed request.
    pub(super) fn answered(&self, e: &HistEntry) {
        self.answered.lock().insert(origin(e));
    }

    /// After an item with failed requests: ask its server for a page, and go
    /// on asking if nothing comes back, for about a minute when it has
    /// answered before. A server that only drops payloads answers the first
    /// time.
    pub(super) fn check(&self, shared: &Shared, e: &HistEntry) -> Answer {
        let mut down = self.down.lock();
        if down.contains(&origin(e)) {
            return Answer::Down;
        }
        if crate::crawl_login::answers(shared, e) {
            self.answered(e);
            return Answer::Up;
        }
        let known = e.resp_raw.as_ref().is_some_and(|r| !r.is_empty())
            || self.answered.lock().contains(&origin(e));
        let tries = if known {
            WAITS.len()
        } else {
            WAITS_FOR_STRANGERS
        };
        for seconds in WAITS.into_iter().take(tries) {
            let run = shared.scan.run();
            // A stopped run ends by itself.
            if run.stop.sleep(Duration::from_secs(seconds)) || run.stop.load(Ordering::SeqCst) {
                return Answer::Up;
            }
            if crate::crawl_login::answers(shared, e) {
                self.answered(e);
                shared.event(
                    Level::Info,
                    "scan.target.back",
                    "Scanner: the target answers again; the item is audited again later",
                    &[],
                );
                return Answer::Back;
            }
        }
        down.insert(origin(e));
        shared.event(
            Level::Error,
            "scan.target.down",
            if known {
                "Scanner: the target stopped answering; its remaining items get passive checks only, so the scan is incomplete"
            } else {
                "Scanner: the target does not answer; it was not audited"
            },
            &[],
        );
        let what = if known {
            "stopped answering; the rest of its audit is skipped"
        } else {
            "does not answer; it was not audited"
        };
        shared.log(&format!("Scanner: {}:{} {what}", e.host, e.port));
        Answer::Down
    }
}

fn origin(e: &HistEntry) -> Origin {
    (e.https, e.host.clone(), e.port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_late_when_the_requests_in_flight_do_not_explain_it() {
        let ms = Duration::from_millis;
        // A page of 20 ms behind a hundred others like it.
        assert!(!late(ms(2_000), ms(20), 100));
        assert!(late(ms(6_000), ms(20), 100));
        assert!(!late(ms(300), ms(1), 10));
        assert!(late(ms(1_200), ms(1), 10));
    }
}
