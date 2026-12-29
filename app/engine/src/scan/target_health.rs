//! Whether the target still answers, and keeps up. An audit of a server that
//! has stopped only collects connection errors and then looks complete. One
//! that answers at once and does its work afterwards is given more than it can
//! do: its other pages get slower and slower, until it runs out of memory.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use crate::net::{HistEntry, Shared};
use webprobe_support::diagnostics::{Field, Level};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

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
/// A page that takes more is, however many requests are in flight: a server
/// that is busy for this long loses nothing when it gets no more meanwhile.
const LATE_AT_MOST: Duration = Duration::from_secs(3);
/// How often a server is looked at while items are attacked, and while it
/// catches up.
pub(super) const LOOK_EVERY: Duration = Duration::from_secs(3);
const LOOK_AGAIN: Duration = Duration::from_millis(500);
/// Pages timed before the first attack: enough to have one among them that
/// asks the server's database.
const SETTLE_PAGES: usize = 40;
/// The most that `Gauge::allowed` is raised to.
const ALLOWED_AT_MOST: Duration = Duration::from_secs(20);
/// The longest wait for a server to catch up.
const CATCH_UP_FOR: Duration = Duration::from_secs(60);

type Origin = (bool, String, u16);

/// The page of a server that takes it the most work, with the least time it
/// took: a page the server gives out as it is stays fast whatever waits.
#[derive(Clone)]
struct Gauge {
    page: HistEntry,
    best: Duration,
    /// How long it may take on a server that works before it answers.
    allowed: Duration,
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
    looking: Mutex<()>,
    /// Origins that have answered during this scan.
    answered: Mutex<HashSet<Origin>>,
}

/// Whether `e` can be loaded while forms are attacked: a page with a form that
/// posts may hand out a new one-time token, which ends the one in use.
fn gives_out_no_token(e: &HistEntry) -> bool {
    if e.method != "GET" {
        return false;
    }
    let Some(page) = e.resp_raw.as_ref().map(|r| r.to_vec()) else {
        return true;
    };
    let p = util::parse_http(&page);
    let kind = util::get_header(&p.headers, "Content-Type").unwrap_or_default();
    if !kind.to_ascii_lowercase().contains("html") {
        return true;
    }
    let text = String::from_utf8_lossy(page.get(p.head_len..).unwrap_or_default());
    let forms = webprobe_support::html_forms::forms(&text, &text.to_ascii_lowercase());
    !forms.iter().any(|form| form.method_post)
}

/// How long the gauge may take, which took `best`, before the server has more
/// to do than the requests in flight, `at_once` of them, each as much work as
/// the gauge.
fn patience(best: Duration, at_once: usize) -> Duration {
    let in_flight = best.saturating_mul(u32::try_from(at_once).unwrap_or(u32::MAX));
    in_flight.clamp(LATE_AT_LEAST, LATE_AT_MOST)
}

/// What a look at the gauge says while the scan waits for its server.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pace {
    Behind,
    CaughtUp,
    /// It was never behind with more than the requests in flight. To hold
    /// them back gained nothing, and would gain nothing the next time.
    OnlySlow,
}

/// The gauge took `now`, and `best` when the server had nothing else to do.
/// `all_answered`: no request was in flight as it was asked for.
/// `works_afterwards`: it was slow at an earlier look with none in flight.
fn pace(now: Duration, best: Duration, all_answered: bool, works_afterwards: bool) -> Pace {
    if now > (best * 3).max(LATE_AT_LEAST / 4) {
        Pace::Behind
    } else if all_answered && !works_afterwards {
        Pace::OnlySlow
    } else {
        Pace::CaughtUp
    }
}

/// Whether the scan may send its timing requests, which go past the resource
/// pool. A tester who set a delay between requests, or fewer at once than the
/// default, said how much the target is to get, and such a scan is no flood.
fn may_time(shared: &Shared) -> bool {
    let options = crate::resource_pool::run_pool_state(shared).options();
    let at_once = crate::resource_pool::run_concurrency(shared);
    !options.throttle_interval_enabled && at_once >= crate::net::DEFAULT_SCAN_CONCURRENCY
}

/// How long `page` takes. From `patience` on, the pool is held until the
/// answer is here: a server that is far behind takes longer to answer than it
/// takes the scan to fill it up.
fn look(shared: &Shared, page: &HistEntry, patience: Duration) -> Option<Duration> {
    let pool = crate::resource_pool::run_pool_state(shared);
    let (answered, waiting) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|s| {
        s.spawn(move || {
            let mut wait = patience;
            while waiting.recv_timeout(wait) == Err(RecvTimeoutError::Timeout) {
                pool.hold(LOOK_AGAIN * 2);
                wait = LOOK_AGAIN;
            }
        });
        let took = crate::crawl_login::answer_time(shared, page);
        drop(answered);
        took
    })
}

impl TargetHealth {
    pub(super) fn is_down(&self, e: &HistEntry) -> bool {
        self.down.lock().contains(&origin(e))
    }

    /// Before the first of `items` is attacked: how long some of their pages
    /// take. The crawl may have left the server with work to do, so a page
    /// that is slow is asked again for as long as it gets faster.
    pub(super) fn settle<'a>(&self, shared: &Shared, items: impl Iterator<Item = &'a HistEntry>) {
        if !may_time(shared) {
            return;
        }
        let mut asked = HashSet::new();
        let since = Instant::now();
        for e in items.filter(|e| gives_out_no_token(e) && crate::crawl::auditable(e)) {
            if asked.len() >= SETTLE_PAGES || !asked.insert((origin(e), e.path.split('?').next())) {
                continue;
            }
            let mut slowest = Duration::MAX;
            let mut no_faster = 0;
            while no_faster < 3 && since.elapsed() < CATCH_UP_FOR {
                let Some(took) = crate::crawl_login::answer_time(shared, e) else {
                    break;
                };
                if took <= GAUGE_AT_MOST {
                    self.gauge(e, took);
                    break;
                }
                no_faster = if took < slowest.mul_f32(0.8) {
                    0
                } else {
                    no_faster + 1
                };
                slowest = took;
                let run = shared.scan.run();
                if run.stop.sleep(LOOK_AGAIN) || run.stop.load(Ordering::SeqCst) {
                    return;
                }
            }
        }
    }

    /// Before an item is attacked: how long its page takes. Other items are
    /// attacked meanwhile, so a page is slower than the gauge only when it is
    /// so again right after it.
    pub(super) fn learn(&self, shared: &Shared, e: &HistEntry) {
        let time = |page: &HistEntry| {
            crate::crawl_login::answer_time(shared, page).filter(|took| *took <= GAUGE_AT_MOST)
        };
        if !gives_out_no_token(e) || !may_time(shared) {
            return;
        }
        let Some(took) = time(e) else { return };
        let gauge = self.gauges.lock().get(&origin(e)).cloned();
        let took = match gauge {
            None => took,
            Some(g) if took <= g.best => return,
            Some(g) => match (time(&g.page), time(e)) {
                (Some(now), Some(again)) if took.min(again) > now * 2 => took.min(again),
                _ => return,
            },
        };
        self.gauge(e, took);
    }

    fn gauge(&self, e: &HistEntry, took: Duration) {
        let mut gauges = self.gauges.lock();
        if gauges.get(&origin(e)).is_none_or(|g| g.best < took) {
            let page = e.clone();
            gauges.insert(
                origin(e),
                Gauge {
                    page,
                    best: took,
                    allowed: Duration::ZERO,
                },
            );
        }
    }

    /// Before an item is attacked and while it is: hold every request of the
    /// pool while the server of `e` is behind with what it was sent.
    pub(super) fn keep_pace(&self, shared: &Shared, e: &HistEntry) {
        if !may_time(shared) {
            return;
        }
        let at = origin(e);
        let Some(Gauge {
            page,
            best,
            allowed,
        }) = self.gauges.lock().get(&at).cloned()
        else {
            return;
        };
        // One worker looks for all of them.
        let Some(_looking) = self.looking.try_lock() else {
            return;
        };
        let at_once = crate::resource_pool::run_concurrency(shared);
        let patience = patience(best, at_once).max(allowed);
        let Some(took) = look(shared, &page, patience) else {
            return;
        };
        if took <= patience {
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
        let pool = crate::resource_pool::run_pool_state(shared);
        let since = Instant::now();
        let mut works_afterwards = false;
        while since.elapsed() < CATCH_UP_FOR {
            pool.hold(LOOK_AGAIN * 2);
            let run = shared.scan.run();
            let stopped = run.stop.sleep(LOOK_AGAIN) || run.stop.load(Ordering::SeqCst);
            if stopped || shared.scan.held() {
                return;
            }
            pool.hold(LOOK_AGAIN * 2);
            let all_answered = pool.unanswered() == 0;
            let Some(now) = look(shared, &page, LOOK_AGAIN) else {
                return;
            };
            match pace(now, best, all_answered, works_afterwards) {
                Pace::Behind => works_afterwards |= all_answered,
                Pace::OnlySlow => {
                    if let Some(g) = self.gauges.lock().get_mut(&at) {
                        g.allowed = (took * 2).min(ALLOWED_AT_MOST);
                    }
                    return;
                }
                Pace::CaughtUp => return,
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
        assert_eq!(patience(ms(20), 100), ms(2_000));
        assert_eq!(patience(ms(200), 100), LATE_AT_MOST);
        assert_eq!(patience(ms(1), 10), LATE_AT_LEAST);
    }

    #[test]
    fn a_server_is_only_slow_when_it_is_fast_with_every_request_answered() {
        let ms = Duration::from_millis;
        assert_eq!(pace(ms(20), ms(10), true, false), Pace::OnlySlow);
        // Requests that are still out say nothing of what it does afterwards.
        assert_eq!(pace(ms(20), ms(10), false, false), Pace::CaughtUp);
        assert_eq!(pace(ms(20), ms(10), true, true), Pace::CaughtUp);
        assert_eq!(pace(ms(900), ms(10), true, false), Pace::Behind);
    }
}
