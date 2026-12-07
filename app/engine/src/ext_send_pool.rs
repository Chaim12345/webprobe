//! A bounded pool for one extension's `Http.sendRequest` calls (#710).
//!
//! The bridge reader used to start one thread per `send` message, so an
//! extension sending from many of its own threads got as many Rust threads,
//! each holding a connection until it answered. Here at most `limit` sends
//! of one extension run at a time; the rest wait in a queue, in order, and
//! the first one that has to wait puts a line in the event log.
//!
//! One `sendRequest` holds one slot for its whole life, redirect hops
//! included. A send still queued when the extension unloads is dropped
//! unanswered: the JVM that asked is gone.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// Sends of one extension that run at the same time.
pub const EXT_SEND_LIMIT: usize = 32;
/// How long a worker with nothing to do stays around.
const IDLE: Duration = Duration::from_secs(30);

type Job = Box<dyn FnOnce() + Send + 'static>;
type Note = Box<dyn Fn(&str) + Send + Sync>;

#[derive(Default)]
struct State {
    queue: VecDeque<Job>,
    workers: usize,
    idle: usize,
    closed: bool,
    /// The waiting line was logged for the current backlog.
    noted: bool,
}

struct Inner {
    state: Mutex<State>,
    wake: Condvar,
    limit: usize,
    idle: Duration,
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
    pub fn new(limit: usize, note: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self::with_idle(limit, IDLE, note)
    }

    fn with_idle(
        limit: usize,
        idle: Duration,
        note: impl Fn(&str) + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Inner {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            limit: limit.max(1),
            idle,
            note: Box::new(note),
        }))
    }

    /// Run `job` when a slot is free. False when the pool is closed or no
    /// worker could be started for it: the job was not and will not be run.
    pub fn submit(&self, job: impl FnOnce() + Send + 'static) -> bool {
        let inner = &self.0;
        let mut s = inner.lock();
        if s.closed {
            return false;
        }
        s.queue.push_back(Box::new(job));
        if s.queue.len() <= s.idle {
            inner.wake.notify_one();
            return true;
        }
        if s.workers < inner.limit {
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
                inner.limit
            ));
        }
        true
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
        let job = {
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
                    .wait_timeout(s, inner.idle)
                    .unwrap_or_else(|e| e.into_inner());
                s = guard;
                s.idle -= 1;
                if waited.timed_out() && s.queue.is_empty() {
                    s.workers -= 1;
                    return;
                }
            }
        };
        // Contain and continue (#32): a panicking send must not take its
        // slot with it.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).is_err() {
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

    /// Six sends on a pool of two: never more than two run together, all
    /// six finish in order of arrival per slot, and the wait is logged once.
    #[test]
    fn at_most_limit_jobs_run_at_once_and_the_rest_wait() {
        let (lines, note) = notes();
        let pool = SendPool::new(2, note);
        let (running, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (started_tx, started_rx) = mpsc::channel::<usize>();
        let (done_tx, done_rx) = mpsc::channel::<usize>();
        let mut releases = Vec::new();
        for i in 0..6 {
            let (release_tx, release_rx) = mpsc::channel::<()>();
            releases.push(release_tx);
            let (running, peak) = (Arc::clone(&running), Arc::clone(&peak));
            let (started, done) = (started_tx.clone(), done_tx.clone());
            assert!(pool.submit(move || {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                started.send(i).unwrap();
                release_rx.recv().unwrap();
                running.fetch_sub(1, Ordering::SeqCst);
                done.send(i).unwrap();
            }));
        }
        let wait = Duration::from_secs(10);
        // The first two start; the other four wait for a slot.
        let mut first = [
            started_rx.recv_timeout(wait).unwrap(),
            started_rx.recv_timeout(wait).unwrap(),
        ];
        first.sort_unstable();
        assert_eq!(first, [0, 1]);
        assert!(started_rx.recv_timeout(Duration::from_millis(150)).is_err());
        assert_eq!(pool.workers(), 2);
        for release in &releases {
            release.send(()).unwrap();
        }
        let mut done: Vec<usize> = (0..6)
            .map(|_| done_rx.recv_timeout(wait).unwrap())
            .collect();
        done.sort_unstable();
        assert_eq!(done, [0, 1, 2, 3, 4, 5]);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1, "one line per backlog: {lines:?}");
        assert!(lines[0].contains("2 sends are in flight"));
    }

    /// A closed pool (the extension unloaded) drops what was queued, lets
    /// the running send finish and refuses new ones.
    #[test]
    fn close_drops_queued_jobs_and_refuses_new_ones() {
        let (_lines, note) = notes();
        let pool = SendPool::new(1, note);
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<&'static str>();
        let done = done_tx.clone();
        assert!(pool.submit(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            done.send("running").unwrap();
        }));
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(pool.submit(move || done_tx.send("queued").unwrap()));
        pool.close();
        assert!(!pool.submit(|| {}));
        release_tx.send(()).unwrap();
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "running"
        );
        // The queued job was dropped, and with it the last sender.
        assert!(done_rx.recv_timeout(Duration::from_secs(10)).is_err());
        for _ in 0..200 {
            if pool.workers() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(pool.workers(), 0, "the worker ended");
    }

    /// A send that panics gives its slot back, and idle workers go away.
    #[test]
    fn a_panicking_job_frees_its_slot_and_idle_workers_end() {
        let (_lines, note) = notes();
        let pool = SendPool::with_idle(1, Duration::from_millis(50), note);
        assert!(pool.submit(|| panic!("a send that panics")));
        let (tx, rx) = mpsc::channel::<()>();
        assert!(pool.submit(move || tx.send(()).unwrap()));
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        for _ in 0..200 {
            if pool.workers() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(pool.workers(), 0, "idle workers end");
        // And the pool still serves after they did.
        let (tx, rx) = mpsc::channel::<()>();
        assert!(pool.submit(move || tx.send(()).unwrap()));
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
    }
}
