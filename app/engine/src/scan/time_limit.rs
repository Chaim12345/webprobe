//! "Maximum crawl and audit time": when it is up, the run's stop token reads as
//! set, so that the item being audited ends as well, not only the next one. The
//! time a scan is paused does not count.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::net::{SendContext, Shared};
use webprobe_scan_state::scan_run::TaskRun;
use webprobe_support::cancel::CancelToken;
use webprobe_support::diagnostics::Level;
use webprobe_support::util;

/// Ends the calling thread's run when its time is up. Dropped, it gives the
/// run's token back as it was.
pub struct TimeLimit {
    shared: Arc<Shared>,
    run: Arc<TaskRun>,
    length: Duration,
    timer: Option<Timer>,
}

struct Timer {
    /// Cancelled when the run ends first.
    over: Arc<CancelToken>,
    /// Ends with the time that is left.
    thread: std::thread::JoinHandle<Duration>,
}

/// How often the timer looks whether the scan is paused.
const TICK: Duration = Duration::from_millis(500);

impl TimeLimit {
    pub fn start(shared: &Arc<Shared>, length: Duration) -> Self {
        let mut limit = Self {
            shared: Arc::clone(shared),
            run: shared.scan.run(),
            length,
            timer: None,
        };
        limit.set_timer(
            length,
            "Scanner: maximum crawl and audit time reached; the task stops",
        );
        limit
    }

    /// The limit of the calling thread's scan settings, if they have one.
    pub(super) fn of_run(shared: &Arc<Shared>) -> Option<Self> {
        let minutes = crate::scan_config::run_config(shared)
            .lock()
            .max_task_minutes;
        (minutes > 0).then(|| Self::start(shared, Duration::from_secs(minutes.saturating_mul(60))))
    }

    /// The stage that looks for what the audit stored comes next. Without it
    /// nothing stored would be found in a scan that ran out of time, so it has
    /// a tenth of the time, or a minute, whatever is left.
    pub(super) fn begin_last_stage(&mut self) {
        let extra = (self.length / 10).max(Duration::from_secs(60));
        let left = self.end_timer();
        self.set_timer(
            left.max(extra),
            "Scanner: the time to look for stored input is up; the task ends",
        );
    }

    fn set_timer(&mut self, mut left: Duration, message: &'static str) {
        let over = Arc::new(CancelToken::new());
        let ended = Arc::clone(&over);
        let (shared, run) = (Arc::clone(&self.shared), Arc::clone(&self.run));
        let context = SendContext::capture();
        let thread = util::spawn_named("scan-time-limit", move || {
            // Whether it is paused, and what it reports, are the task's.
            let _context = context.install();
            loop {
                let since = Instant::now();
                let ended = ended.sleep(left.min(TICK));
                if !shared.scan.held() {
                    left = left.saturating_sub(since.elapsed());
                }
                if left.is_zero() {
                    shared.event(Level::Info, "scan.time_limit", message, &[]);
                    run.stop.expire();
                    return left;
                }
                if ended {
                    return left;
                }
            }
        });
        self.timer = Some(Timer { over, thread });
    }

    /// Give the token back as it was; returns the time that was left.
    fn end_timer(&mut self) -> Duration {
        let left = self.timer.take().map(|timer| {
            timer.over.cancel();
            // It could set the token after it was given back.
            timer.thread.join().unwrap_or_default()
        });
        self.run.stop.allow_time();
        left.unwrap_or_default()
    }
}

impl Drop for TimeLimit {
    fn drop(&mut self) {
        self.end_timer();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn told(shared: &Shared) -> usize {
        let events = shared.events.lock();
        events
            .iter()
            .filter(|l| l.contains("scan.time_limit"))
            .count()
    }

    #[test]
    fn a_run_out_of_time_reads_as_stopped_until_its_last_stage() {
        let shared = Shared::in_memory();
        let run = shared.scan.run();
        let mut limit = TimeLimit::start(&shared, Duration::from_millis(20));
        assert!(run.child().stop.sleep(Duration::from_secs(20)));
        // The next item clears a stop left by an earlier scan.
        run.stop.store(false, Ordering::SeqCst);
        assert!(run.stop.load(Ordering::SeqCst) && run.stop.time_is_up());
        limit.begin_last_stage();
        assert!(!run.stop.load(Ordering::SeqCst));
        assert_eq!(told(&shared), 1);
        drop(limit);
        assert!(!run.stop.load(Ordering::SeqCst));
        assert_eq!(told(&shared), 1, "the last stage ended in time");
    }

    /// A task paused over night still has its time in the morning.
    #[test]
    fn a_pause_does_not_count() {
        let shared = Shared::in_memory();
        let run = shared.scan.run();
        run.paused.store(true, Ordering::SeqCst);
        let _limit = TimeLimit::start(&shared, Duration::from_millis(50));
        assert!(!run.stop.sleep(Duration::from_millis(400)));
        run.paused.store(false, Ordering::SeqCst);
        assert!(run.stop.sleep(Duration::from_secs(20)));
    }

    #[test]
    fn a_stop_by_the_user_outlives_the_limit() {
        let shared = Shared::in_memory();
        let run = shared.scan.run();
        let mut limit = TimeLimit::start(&shared, Duration::from_secs(600));
        run.stop.store(true, Ordering::SeqCst);
        limit.begin_last_stage();
        assert!(run.stop.load(Ordering::SeqCst) && !run.stop.time_is_up());
        drop(limit);
        assert!(run.stop.load(Ordering::SeqCst));
        assert_eq!(told(&shared), 0);
    }

    #[test]
    fn a_scan_without_a_limit_has_none() {
        let shared = Shared::in_memory();
        assert!(TimeLimit::of_run(&shared).is_none());
        crate::scan_config::run_config(&shared)
            .lock()
            .max_task_minutes = 5;
        let limit = TimeLimit::of_run(&shared).expect("a limit");
        assert_eq!(limit.length, Duration::from_secs(300));
    }
}
