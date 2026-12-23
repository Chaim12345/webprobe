//! A bounded pool for one extension's `Http.sendRequest` calls (#710).
//!
//! The bridge reader used to start one thread per `send` message, so an
//! extension sending from many of its own threads got as many Rust threads,
//! each holding a connection until it answered. Here at most `limit` sends
//! of one extension run at a time; the rest wait in a queue, in order, and
//! the first one that has to wait puts a line in the event log.
//!
//! The queue is bounded too: past [`EXT_SEND_QUEUE`] waiting sends a new one
//! is refused. A send that waited longer than [`QUEUE_WAIT`] is not sent:
//! the bridge stops waiting for its answer after 120 s, and a request sent
//! after that would reach the target with nobody to read the response.
//!
//! One `sendRequest` holds one slot for its whole life, redirect hops
//! included. A send still queued when the extension unloads is dropped
//! unanswered: the JVM that asked is gone.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Sends of one extension that run at the same time.
pub const EXT_SEND_LIMIT: usize = 32;
/// Sends of one extension that may wait for a slot.
pub const EXT_SEND_QUEUE: usize = 1024;
/// Longest wait for a slot after which a send is still sent (the bridge
/// gives up on the answer at 120 s, `Wire.sendRequest`).
pub const QUEUE_WAIT: Duration = Duration::from_secs(100);
/// How long a worker with nothing to do stays around.
const IDLE: Duration = Duration::from_secs(30);

/// A queued send. It is called with `true` when it waited past the limit
/// and must not send.
type Job = Box<dyn FnOnce(bool) + Send + 'static>;
/// Queue entries carry the wire sid, so the bridge can take a queued send
/// back with `abort` when it stops waiting for the answer (#713 q). Sid 0
/// marks a job that cannot be aborted (tests, internal sends).
type Note = Box<dyn Fn(&str) + Send + Sync>;

/// The pool's bounds.
#[derive(Clone, Copy)]
pub struct Limits {
    pub running: usize,
    pub queued: usize,
    pub wait: Duration,
    pub(crate) idle: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            running: EXT_SEND_LIMIT,
            queued: EXT_SEND_QUEUE,
            wait: QUEUE_WAIT,
            idle: IDLE,
        }
    }
}

#[derive(Default)]
struct State {
    queue: VecDeque<(u64, Instant, Job)>,
    workers: usize,
    idle: usize,
    closed: bool,
    /// The waiting line was logged for the current backlog.
    noted: bool,
}

struct Inner {
    state: Mutex<State>,
    wake: Condvar,
    limits: Limits,
    note: Note,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A job never runs under the lock, so a poisoned lock still holds
        // consistent counters.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Clone)]
pub struct SendPool(Arc<Inner>);

impl SendPool {
    /// `note` receives the event-log line when sends start to wait.
    pub fn new(limits: Limits, note: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self(Arc::new(Inner {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            limits: Limits {
                running: limits.running.max(1),
                ..limits
            },
            note: Box::new(note),
        }))
    }

    /// Run `job` when a slot is free; it gets `true` when it waited too long
    /// to be sent. False when the pool is closed, the queue is full or no
    /// worker could be started: the job was not and will not be run.
    /// Test-only: production sends go through [`submit_sid`](Self::submit_sid)
    /// so the bridge can take them back (#713 q).
    #[cfg(test)]
    pub fn submit(&self, job: impl FnOnce(bool) + Send + 'static) -> bool {
        self.submit_sid(0, job)
    }

    /// Like `submit`, but with the wire sid, so [`abort`](Self::abort) can
    /// take the send back while it is still queued.
    pub fn submit_sid(&self, sid: u64, job: impl FnOnce(bool) + Send + 'static) -> bool {
        let inner = &self.0;
        let mut s = inner.lock();
        if s.closed || s.queue.len() >= inner.limits.queued.max(1) {
            return false;
        }
        s.queue.push_back((sid, Instant::now(), Box::new(job)));
        if s.queue.len() <= s.idle {
            inner.wake.notify_one();
            return true;
        }
        if s.workers < inner.limits.running {
            s.workers += 1;
            let worker = Arc::clone(inner);
            if webprobe_support::util::try_spawn_named("ext_send", move || work(&worker)).is_ok() {
                return true;
            }
            s.workers -= 1;
            if s.workers == 0 {
                // Nobody will ever take it.
                s.queue.pop_back();
                return false;
            }
            return true;
        }
        let note = !std::mem::replace(&mut s.noted, true);
        drop(s);
        if note {
            (inner.note)(&format!(
                "Extension sendRequest: {} sends are in flight, further sends wait for one to finish",
                inner.limits.running
            ));
        }
        true
    }

    /// Drop a queued send by its wire sid: the bridge stopped waiting for
    /// the answer and said so (#713 q). True when a queued send was taken
    /// out. A send already running is not interrupted: the pooled
    /// connection it sits on has no abort handle, so it runs to its own
    /// end and its late answer is discarded by the bridge.
    pub fn abort(&self, sid: u64) -> bool {
        if sid == 0 {
            return false;
        }
        let mut s = self.0.lock();
        let before = s.queue.len();
        s.queue.retain(|(id, _, _)| *id != sid);
        let removed = before != s.queue.len();
        // An emptied backlog is over, as when a worker drains it: the next
        // one is noted again (#871 review).
        if removed && s.queue.is_empty() {
            s.noted = false;
        }
        removed
    }

    /// Stop: queued jobs are dropped, running ones finish, workers end.
    pub fn close(&self) {
        let mut s = self.0.lock();
        s.closed = true;
        s.queue.clear();
        drop(s);
        self.0.wake.notify_all();
    }

    #[cfg(test)]
    fn workers(&self) -> usize {
        self.0.lock().workers
    }
}

fn work(inner: &Inner) {
    loop {
        let (_sid, queued_at, job) = {
            let mut s = inner.lock();
            loop {
                if let Some(job) = s.queue.pop_front() {
                    if s.queue.is_empty() {
                        s.noted = false;
                    }
                    break job;
                }
                if s.closed {
                    s.workers -= 1;
                    return;
                }
                s.idle += 1;
                let (guard, waited) = inner
                    .wake
                    .wait_timeout(s, inner.limits.idle)
                    .unwrap_or_else(|e| e.into_inner());
                s = guard;
                s.idle -= 1;
                if waited.timed_out() && s.queue.is_empty() {
                    s.workers -= 1;
                    return;
                }
            }
        };
        let expired = queued_at.elapsed() > inner.limits.wait;
        // Contain and continue (#32): a panicking send must not take its
        // slot with it.
        let run = std::panic::AssertUnwindSafe(move || job(expired));
        if std::panic::catch_unwind(run).is_err() {
            webprobe_support::notice::toast(
                webprobe_support::notice::Level::Warn,
                "worker thread 'ext_send' panicked in a send; the session continues".to_string(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    const WAIT: Duration = Duration::from_secs(10);

    fn notes() -> (
        Arc<Mutex<Vec<String>>>,
        impl Fn(&str) + Send + Sync + 'static,
    ) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        (lines, move |l: &str| {
            sink.lock().unwrap().push(l.to_string())
        })
    }

    fn limits(running: usize) -> Limits {
        Limits {
            running,
            ..Limits::default()
        }
    }

    fn until_no_workers(pool: &SendPool) {
        for _ in 0..500 {
            if pool.workers() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("workers still alive");
    }

    /// Six sends on a pool of two: never more than two run together, all
    /// six finish, and the wait is logged once.
    #[test]
    fn at_most_limit_jobs_run_at_once_and_the_rest_wait() {
        let (lines, note) = notes();
        let pool = SendPool::new(limits(2), note);
        let (running, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (started_tx, started_rx) = mpsc::channel::<usize>();
        let (done_tx, done_rx) = mpsc::channel::<usize>();
        let mut releases = Vec::new();
        for i in 0..6 {
            let (release_tx, release_rx) = mpsc::channel::<()>();
            releases.push(release_tx);
            let (running, peak) = (Arc::clone(&running), Arc::clone(&peak));
            let (started, done) = (started_tx.clone(), done_tx.clone());
            assert!(pool.submit(move |expired| {
                assert!(!expired);
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                started.send(i).unwrap();
                release_rx.recv().unwrap();
                running.fetch_sub(1, Ordering::SeqCst);
                done.send(i).unwrap();
            }));
        }
        // The first two start; the other four wait for a slot.
        let mut first = [
            started_rx.recv_timeout(WAIT).unwrap(),
            started_rx.recv_timeout(WAIT).unwrap(),
        ];
        first.sort_unstable();
        assert_eq!(first, [0, 1]);
        // No timed negative wait: both running jobs are held on their release
        // channel, so `running` is exactly two here, and a third that started
        // anyway would show in `peak` below.
        assert_eq!(running.load(Ordering::SeqCst), 2);
        assert_eq!(pool.workers(), 2);
        for release in &releases {
            release.send(()).unwrap();
        }
        let mut done: Vec<usize> = (0..6)
            .map(|_| done_rx.recv_timeout(WAIT).unwrap())
            .collect();
        done.sort_unstable();
        assert_eq!(done, [0, 1, 2, 3, 4, 5]);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1, "one line per backlog: {lines:?}");
        assert!(lines[0].contains("2 sends are in flight"));
    }

    /// With one slot the waiting sends start in the order they arrived.
    #[test]
    fn waiting_jobs_start_in_arrival_order() {
        let (_lines, note) = notes();
        let pool = SendPool::new(limits(1), note);
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let (order_tx, order_rx) = mpsc::channel::<usize>();
        let first = order_tx.clone();
        assert!(pool.submit(move |_| {
            gate_rx.recv().unwrap();
            first.send(0).unwrap();
        }));
        for i in 1..6 {
            let order = order_tx.clone();
            assert!(pool.submit(move |_| order.send(i).unwrap()));
        }
        gate_tx.send(()).unwrap();
        let order: Vec<usize> = (0..6)
            .map(|_| order_rx.recv_timeout(WAIT).unwrap())
            .collect();
        assert_eq!(order, [0, 1, 2, 3, 4, 5]);
    }

    /// A full queue refuses the next send; one that waited past the limit
    /// is told so instead of being sent.
    #[test]
    fn a_full_queue_refuses_and_a_long_wait_expires() {
        let (_lines, note) = notes();
        let pool = SendPool::new(
            Limits {
                running: 1,
                queued: 2,
                wait: Duration::from_millis(20),
                ..Limits::default()
            },
            note,
        );
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let (seen_tx, seen_rx) = mpsc::channel::<(usize, bool)>();
        let seen = seen_tx.clone();
        assert!(pool.submit(move |expired| {
            started_tx.send(()).unwrap();
            gate_rx.recv().unwrap();
            seen.send((0, expired)).unwrap();
        }));
        started_rx.recv_timeout(WAIT).unwrap();
        for i in 1..3 {
            let seen = seen_tx.clone();
            assert!(pool.submit(move |expired| seen.send((i, expired)).unwrap()));
        }
        assert!(!pool.submit(|_| {}), "two are waiting already");
        std::thread::sleep(Duration::from_millis(60));
        gate_tx.send(()).unwrap();
        let seen: Vec<(usize, bool)> = (0..3)
            .map(|_| seen_rx.recv_timeout(WAIT).unwrap())
            .collect();
        assert_eq!(seen, [(0, false), (1, true), (2, true)]);
        // The queue has room again.
        assert!(pool.submit(move |expired| seen_tx.send((9, expired)).unwrap()));
        assert_eq!(seen_rx.recv_timeout(WAIT).unwrap(), (9, false));
    }

    /// An abort that empties a noted queue lets the next backlog be noted
    /// again, like a worker draining it does (#871 review).
    #[test]
    fn aborting_the_last_queued_send_rearms_the_backlog_note() {
        let (lines, note) = notes();
        let pool = SendPool::new(limits(1), note);
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        assert!(pool.submit_sid(1, move |_| {
            started_tx.send(()).unwrap();
            gate_rx.recv().unwrap();
        }));
        started_rx.recv_timeout(WAIT).unwrap();
        assert!(pool.submit_sid(7, |_| {}));
        assert_eq!(lines.lock().unwrap().len(), 1, "the first backlog is noted");
        assert!(pool.abort(7));
        assert!(pool.submit_sid(8, |_| {}));
        assert_eq!(
            lines.lock().unwrap().len(),
            2,
            "a new backlog after the abort is noted again"
        );
        gate_tx.send(()).unwrap();
    }

    /// An aborted queued send never runs; a running send is not
    /// interrupted (#713 q).
    #[test]
    fn an_aborted_queued_send_never_runs() {
        let (_lines, note) = notes();
        let pool = SendPool::new(
            Limits {
                running: 1,
                queued: 4,
                ..Limits::default()
            },
            note,
        );
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let (seen_tx, seen_rx) = mpsc::channel::<usize>();
        assert!(pool.submit_sid(1, move |_| {
            started_tx.send(()).unwrap();
            gate_rx.recv().unwrap();
            done_tx.send(()).unwrap();
        }));
        started_rx.recv_timeout(WAIT).unwrap();
        let seen = seen_tx.clone();
        assert!(pool.submit_sid(7, move |_| {
            seen.send(7).unwrap();
        }));
        assert!(pool.abort(7), "the queued send is found");
        assert!(!pool.abort(7), "already gone");
        assert!(!pool.abort(1), "running sends are not aborted");
        assert!(!pool.abort(0), "sid 0 cannot be aborted");
        gate_tx.send(()).unwrap();
        assert!(
            done_rx.recv_timeout(WAIT).is_ok(),
            "the running send is not interrupted: it completes"
        );
        assert!(
            seen_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "the aborted send ran"
        );
        // The queue works on: the next send runs.
        assert!(pool.submit_sid(8, move |_| {
            seen_tx.send(8).unwrap();
        }));
        assert_eq!(seen_rx.recv_timeout(WAIT).unwrap(), 8);
    }

    /// A closed pool (the extension unloaded) drops what was queued, lets
    /// the running send finish and refuses new ones.
    #[test]
    fn close_drops_queued_jobs_and_refuses_new_ones() {
        let (_lines, note) = notes();
        let pool = SendPool::new(limits(1), note);
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<&'static str>();
        let done = done_tx.clone();
        assert!(pool.submit(move |_| {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            done.send("running").unwrap();
        }));
        started_rx.recv_timeout(WAIT).unwrap();
        assert!(pool.submit(move |_| done_tx.send("queued").unwrap()));
        pool.close();
        assert!(!pool.submit(|_| {}));
        release_tx.send(()).unwrap();
        assert_eq!(done_rx.recv_timeout(WAIT).unwrap(), "running");
        // The queued job was dropped, and with it the last sender: the
        // channel is disconnected, not merely silent.
        assert_eq!(
            done_rx.recv_timeout(WAIT),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        until_no_workers(&pool);
    }

    /// A send that panics gives its slot back, and idle workers go away.
    #[test]
    fn a_panicking_job_frees_its_slot_and_idle_workers_end() {
        let (_lines, note) = notes();
        let pool = SendPool::new(
            Limits {
                running: 1,
                idle: Duration::from_millis(50),
                ..Limits::default()
            },
            note,
        );
        assert!(pool.submit(|_| panic!("a send that panics")));
        let (tx, rx) = mpsc::channel::<()>();
        assert!(pool.submit(move |_| tx.send(()).unwrap()));
        rx.recv_timeout(WAIT).unwrap();
        until_no_workers(&pool);
        // And the pool still serves after they did.
        let (tx, rx) = mpsc::channel::<()>();
        assert!(pool.submit(move |_| tx.send(()).unwrap()));
        rx.recv_timeout(WAIT).unwrap();
    }
}
