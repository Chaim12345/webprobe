//! One `sendAll`: its queue, its workers and its numbers.
//!
//! Everything that changes is under one lock, so a snapshot of the numbers is
//! of one moment. The lock is never held while a worker waits for a place in
//! the pool, for its turn or for an answer; frames to the bridge are only
//! queued, so they are sent under it and arrive in the order things happened.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_support::ext::HttpService;
use webprobe_support::sync::Mutex;
use webprobe_support::util::spawn_contained;

use super::pool::{GaveUp, Pool, Ticket};
use super::{Answer, Host};
use crate::ext_pipe::BridgeLink;
use crate::ext_send_pool::{EXT_SEND_LIMIT, SendPool};

/// Workers of a run whose pool sets no limit.
const WORKERS: usize = 4;
/// The longest a request waits for its answer, a free slot included (#868).
const ANSWER_WAIT: Duration = Duration::from_secs(120);
/// Bytes of answers the bridge may still have to take in, for a run without a
/// response handler.
const UNTAKEN: usize = 16 * 1024 * 1024;

/// A request on its way to be sent, by the number the bridge gave it.
pub struct Job {
    pub i: u64,
    /// None when the request names no service: it fails.
    pub svc: Option<HttpService>,
    pub raw: Vec<u8>,
}

/// What the bridge asked for in `engine.run`.
pub struct Plan {
    pub id: u64,
    pub pool: Pool,
    pub retries: u64,
    pub deadline: Option<Duration>,
    /// More requests come from a `RequestSource`.
    pub source: bool,
    /// A `ResponseHandler` is told of each answer; the worker that got it
    /// waits until the handler has returned.
    pub handler: bool,
}

/// What a run works with, the same for every run of an extension.
#[derive(Clone)]
pub struct Tools {
    pub host: Option<Arc<dyn Host>>,
    pub sends: SendPool,
    pub back: BridgeLink,
}

#[derive(Default)]
struct State {
    pending: VecDeque<Job>,
    requested: usize,
    in_flight: usize,
    completed: usize,
    failed: usize,
    started: bool,
    paused: bool,
    cancelled: bool,
    /// Nothing more comes from the source.
    source_done: bool,
    /// The bridge was asked for the source's next request.
    pulling: bool,
    workers: usize,
    /// Answers the bridge has not taken in: bytes by request.
    untaken: HashMap<u64, usize>,
    /// The sidecar is gone: nobody takes answers in.
    abandoned: bool,
    ended: Option<Instant>,
}

pub struct Run {
    plan: Plan,
    tools: Tools,
    begun: Instant,
    state: Mutex<State>,
    changed: Condvar,
    /// `State::cancelled` for a wait that may not take the lock; set with it.
    called_off: AtomicBool,
    /// Told when the run has ended, so it can be forgotten.
    over: Box<dyn Fn() + Send + Sync>,
}

/// Why a run gives the rest of its requests up.
#[derive(Clone, Copy)]
enum End {
    Dropped,
    TimedOut,
}

impl Run {
    pub fn new(plan: Plan, tools: Tools, over: Box<dyn Fn() + Send + Sync>) -> Arc<Self> {
        let state = State {
            source_done: !plan.source,
            ..State::default()
        };
        Arc::new(Run {
            plan,
            tools,
            begun: Instant::now(),
            state: Mutex::new(state),
            changed: Condvar::new(),
            called_off: AtomicBool::new(false),
            over,
        })
    }

    /// Queue requests; false when the run has ended. Before `start` they
    /// only wait.
    pub fn add(self: &Arc<Self>, jobs: Vec<Job>) -> bool {
        let mut s = self.state.lock();
        if s.ended.is_some() {
            return false;
        }
        s.requested += jobs.len();
        s.pending.extend(jobs);
        self.settle(&mut s);
        self.staff(&mut s);
        true
    }

    /// The source's next request, or None when it has no more.
    pub fn sourced(self: &Arc<Self>, job: Option<Job>) {
        let mut s = self.state.lock();
        s.pulling = false;
        match job {
            Some(job) if s.ended.is_none() => {
                s.requested += 1;
                s.pending.push_back(job);
            }
            Some(_) => {}
            None => s.source_done = true,
        }
        self.settle(&mut s);
        self.changed.notify_all();
    }

    /// The run is held or ending on the bridge's side: ask again if a worker
    /// still wants a request.
    pub fn not_now(&self) {
        self.state.lock().pulling = false;
        self.changed.notify_all();
    }

    /// All of the engine's queue is here: send it.
    pub fn start(self: &Arc<Self>) {
        let mut s = self.state.lock();
        s.started = true;
        self.settle(&mut s);
        self.staff(&mut s);
        if s.ended.is_none()
            && let Some(deadline) = self.deadline()
        {
            let run = Arc::clone(self);
            spawn_contained("ext_engine", move || run.keep_deadline(deadline));
        }
    }

    pub fn pause(&self) {
        self.state.lock().paused = true;
        self.changed.notify_all();
    }

    pub fn resume(self: &Arc<Self>) {
        let mut s = self.state.lock();
        s.paused = false;
        self.staff(&mut s);
    }

    /// Start nothing more; what is on the wire finishes.
    pub fn cancel(&self) {
        let mut s = self.state.lock();
        if s.ended.is_some() {
            return;
        }
        s.cancelled = true;
        self.called_off.store(true, Ordering::SeqCst);
        s.paused = false;
        self.settle(&mut s);
        self.changed.notify_all();
    }

    /// The bridge has taken an answer in (and its handler has returned).
    pub fn taken(&self, i: u64) {
        self.state.lock().untaken.remove(&i);
        self.changed.notify_all();
    }

    /// The sidecar is gone: as cancel, and nobody will take answers in.
    pub fn abandon(&self) {
        self.cancel();
        let mut s = self.state.lock();
        s.abandoned = true;
        s.untaken.clear();
        drop(s);
        self.changed.notify_all();
    }

    /// {requested, completed, failed, inFlight, pending, elapsedNanos}
    pub fn stats(&self) -> Value {
        self.numbers(&self.state.lock())
    }

    fn numbers(&self, s: &State) -> Value {
        let elapsed = s.ended.unwrap_or_else(Instant::now) - self.begun;
        json!({
            "requested": s.requested, "completed": s.completed, "failed": s.failed,
            "inFlight": s.in_flight, "pending": s.pending.len(),
            "elapsedNanos": u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
        })
    }

    fn deadline(&self) -> Option<Instant> {
        // One too far off for the clock is none.
        self.plan.deadline.and_then(|d| self.begun.checked_add(d))
    }

    fn ending(&self, s: &State) -> Option<End> {
        if s.cancelled {
            Some(End::Dropped)
        } else if self.late() {
            Some(End::TimedOut)
        } else {
            None
        }
    }

    fn late(&self) -> bool {
        self.deadline().is_some_and(|d| Instant::now() > d)
    }

    /// Whether the run is ending, without its lock: asked during the wait for
    /// a turn, where a pool of the project holds its clock, and that clock is
    /// taken under the run's lock when the pool's settings have changed.
    fn over(&self) -> bool {
        self.called_off.load(Ordering::SeqCst) || self.late()
    }

    /// Give up what will not start any more, and end the run when nothing is
    /// left. After every change.
    fn settle(&self, s: &mut State) {
        if s.ended.is_some() || !s.started {
            return;
        }
        if let Some(end) = self.ending(s) {
            // Nothing more is taken from a source once the run is ending.
            s.source_done = true;
            let left: Vec<u64> = s.pending.drain(..).map(|job| job.i).collect();
            if !left.is_empty() {
                s.failed += left.len();
                self.give_up(&left, end);
            }
        }
        if s.source_done && s.pending.is_empty() && s.in_flight == 0 {
            s.ended = Some(Instant::now());
            // Forgotten before its end is told: a call that follows the end
            // finds no run.
            (self.over)();
            self.tell(json!({
                "type": "engine.done", "run": self.plan.id,
                "cancelled": s.cancelled, "stats": self.numbers(s),
            }));
            self.changed.notify_all();
        }
    }

    fn give_up(&self, items: &[u64], end: End) {
        let status = match end {
            End::Dropped => "DROPPED",
            End::TimedOut => "TIMED_OUT",
        };
        self.tell(json!({
            "type": "engine.unsent", "run": self.plan.id, "status": status, "items": items,
        }));
    }

    fn tell(&self, line: Value) {
        let _ = self.tools.back.send(line.to_string());
    }

    /// Requests this run may have on the wire: what its pool allows, up to
    /// the sends one extension may have at once.
    fn workers(&self) -> usize {
        let limit = self.plan.pool.limit(self.tools.host.as_deref());
        limit.unwrap_or(WORKERS).clamp(1, EXT_SEND_LIMIT)
    }

    /// Start workers until there is one for each request on the wire or
    /// waiting, up to the run's number. Asked again as each worker looks for
    /// its next request, so a run follows a pool of the project whose limit is
    /// raised, or that is deleted, while it goes on.
    fn staff(self: &Arc<Self>, s: &mut State) {
        if !s.started || s.paused || s.ended.is_some() {
            return;
        }
        let most = self.workers();
        let want = if s.source_done {
            most.min(s.in_flight + s.pending.len())
        } else {
            // A source can feed every worker.
            most
        };
        while s.workers < want {
            s.workers += 1;
            let run = Arc::clone(self);
            spawn_contained("ext_engine", move || run.work());
        }
    }

    /// End the run's unstarted requests at its deadline, also while every
    /// worker waits for an answer.
    fn keep_deadline(&self, deadline: Instant) {
        let mut s = self.state.lock();
        while s.ended.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // Strictly after it, as `ending` asks.
                while Instant::now() <= deadline {
                    std::hint::spin_loop();
                }
                self.settle(&mut s);
                self.changed.notify_all();
                return;
            }
            s = self.wait(s, left.min(Duration::from_secs(3600)));
        }
    }

    fn wait<'a>(&self, s: MutexGuard<'a, State>, at_most: Duration) -> MutexGuard<'a, State> {
        self.changed
            .wait_timeout(s, at_most)
            .unwrap_or_else(|e| e.into_inner())
            .0
    }

    fn work(self: Arc<Self>) {
        while self.something_to_send() {
            let host = self.tools.host.as_deref();
            let Ok(place) = self.plan.pool.place(host, || !self.wanted()) else {
                continue;
            };
            let Some((job, ticket)) = self.take() else {
                continue;
            };
            let answer = self.send(&job, ticket);
            // The place is free before a response handler runs: one that
            // uses this pool itself must not wait for it.
            drop(place);
            match answer {
                Some(answer) => self.deliver(&job, answer),
                None => self.unsent(&job),
            }
        }
    }

    /// A worker still has a use: something waits and may start.
    fn wanted(&self) -> bool {
        let s = self.state.lock();
        !s.paused && !s.pending.is_empty() && self.ending(&s).is_none()
    }

    /// Wait until a request may start, asking the source for one when none
    /// waits. False when this worker is not needed (any more): the run is
    /// paused, or has nothing left to start.
    fn something_to_send(self: &Arc<Self>) -> bool {
        let mut s = self.state.lock();
        loop {
            self.settle(&mut s);
            if s.paused || s.ended.is_some() || (s.pending.is_empty() && s.source_done) {
                s.workers -= 1;
                return false;
            }
            self.staff(&mut s);
            let full = !self.plan.handler
                && (s.untaken.len() >= 2 * self.workers()
                    || s.untaken.values().sum::<usize>() >= UNTAKEN);
            if !full {
                if !s.pending.is_empty() {
                    return true;
                }
                if !s.pulling {
                    s.pulling = true;
                    self.tell(json!({"type": "engine.next", "run": self.plan.id}));
                }
            }
            s = self.wait(s, Duration::from_secs(1));
        }
    }

    /// The next request, already in line for its turn: both under the lock,
    /// so requests start in the order of the queue whichever worker is
    /// quicker.
    fn take(&self) -> Option<(Job, Option<Ticket>)> {
        let mut s = self.state.lock();
        self.settle(&mut s);
        if s.paused {
            return None;
        }
        let job = s.pending.pop_front()?;
        s.in_flight += 1;
        Some((job, self.plan.pool.line_up()))
    }

    /// Send a request, at the pool's pace and again while it gets no answer
    /// and the pool allows. None when the run ended before it went out.
    fn send(&self, job: &Job, mut ticket: Option<Ticket>) -> Option<Answer> {
        let host = self.tools.host.as_deref();
        let mut last: Option<Answer> = None;
        for attempt in 0..=self.plan.retries {
            if attempt > 0 {
                // Another attempt goes to the end of the line.
                ticket = self.plan.pool.line_up();
            }
            // The turn is the last wait before the wire, so a cancel that
            // has returned is not followed by a new request.
            let turn = self.plan.pool.turn(host, ticket.take(), || self.over());
            if turn == Err(GaveUp) || self.over() {
                break;
            }
            let answer = self.ask(job);
            let answered = !answer.head.is_empty();
            if answered {
                self.plan.pool.answered(host, &answer.head);
            }
            last = Some(answer);
            if answered || self.over() {
                break;
            }
        }
        last
    }

    /// One attempt, on the extension's bounded send pool.
    fn ask(&self, job: &Job) -> Answer {
        // Above any id the bridge gives its own sends.
        static SID: AtomicU64 = AtomicU64::new(1 << 48);
        let Some(svc) = job.svc.clone() else {
            return Answer::failed("HTTP service cannot be null");
        };
        let Some(host) = self.tools.host.clone() else {
            return Answer::failed("this extension host has no HTTP sender");
        };
        let sid = SID.fetch_add(1, Ordering::Relaxed);
        let raw = job.raw.clone();
        let (tx, rx) = mpsc::channel();
        let accepted = self.tools.sends.submit_sid(sid, move |expired| {
            let _ = tx.send(if expired {
                Answer::failed("the send waited too long for a free slot and was not sent")
            } else {
                host.send(&svc, &raw, ANSWER_WAIT)
            });
        });
        if !accepted {
            return Answer::failed(
                "the send was not started: too many sends are waiting, or the extension is unloading",
            );
        }
        match rx.recv_timeout(ANSWER_WAIT) {
            Ok(answer) => answer,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Not sent at all if it still waits for a slot.
                self.tools.sends.abort(sid);
                Answer::failed("no answer within 120 s")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Answer::failed("the send failed unexpectedly inside WebProbe and was not completed")
            }
        }
    }

    /// Hand an answer to the bridge and count it: after the response handler
    /// has returned when there is one, else at once.
    fn deliver(&self, job: &Job, answer: Answer) {
        let responded = !answer.head.is_empty();
        let mut line = answer.reply;
        line["type"] = "engine.result".into();
        line["run"] = self.plan.id.into();
        line["i"] = job.i.into();
        let line = line.to_string();
        let mut s = self.state.lock();
        if !s.abandoned {
            s.untaken.insert(job.i, line.len());
            let _ = self.tools.back.send(line);
        }
        while self.plan.handler && s.untaken.contains_key(&job.i) {
            s = self.wait(s, Duration::from_secs(1));
        }
        s.in_flight -= 1;
        if responded {
            s.completed += 1;
        } else {
            s.failed += 1;
        }
        self.settle(&mut s);
    }

    /// A request that was taken and not sent, since the run ended first.
    fn unsent(&self, job: &Job) {
        let mut s = self.state.lock();
        let end = self.ending(&s).unwrap_or(End::Dropped);
        s.in_flight -= 1;
        s.failed += 1;
        self.give_up(&[job.i], end);
        self.settle(&mut s);
    }
}
