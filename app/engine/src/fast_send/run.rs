//! One run: the queue, the senders, and the one thread that reads the answers,
//! asks the script and fills the table.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use webprobe_intruder::intruder::Template;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use crate::net::{ScopeRules, SendContext, Shared, Upstream};

use super::baseline::Baseline;
use super::limits::{Go, Limiter, MAX_GATE};
use super::request::{self, Checked, Refused};
use super::script::{Actions, Order, Reply, Script};
use super::{FastSendError, Options, Plan, TOOL, connection};

/// How long a waiting thread goes on before it looks at Pause and Cancel.
const SLICE: Duration = Duration::from_millis(50);
/// Bytes of one response kept in its row.
const MAX_KEPT_RESPONSE: usize = 256 * 1024;
/// Bytes of messages kept over all rows; later rows keep their figures only.
const EVIDENCE_BUDGET: usize = 64 << 20;
/// Bytes of requests a script may have waiting.
const MAX_PENDING_BYTES: usize = 64 << 20;
/// Lines a script may log over a run.
const MAX_LOG_LINES: usize = 500;

/// One line of the results.
#[derive(Clone, Debug)]
pub struct Row {
    /// The order the request was queued in, from 1.
    pub number: usize,
    pub payload: String,
    /// 0 when no answer came.
    pub status: u16,
    pub length: usize,
    /// From the end of the request to the answer's first byte.
    pub ms: u64,
    /// It differs from the learned baseline.
    pub different: bool,
    /// The gate it was released from, 0 for none.
    pub gate: u32,
    /// Which connection it went on, 0 when it was not sent.
    pub connection: usize,
    /// Why there is no answer.
    pub note: String,
    pub request: Arc<[u8]>,
    pub response: Arc<[u8]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Running,
    Paused,
    /// Cancelled; the last requests are being given up.
    Stopping,
    Finished,
    Cancelled,
    Failed,
}

/// Where a run stands.
#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub state: State,
    pub target: String,
    /// Requests queued so far.
    pub queued: usize,
    /// Requests that left, or began to.
    pub sent: usize,
    pub answered: usize,
    /// Requests refused or without an answer.
    pub failed: usize,
    /// Answers that differ from the baseline.
    pub different: usize,
    /// Rows in the table.
    pub rows: usize,
    pub connections: usize,
    pub seconds: f64,
    /// Requests sent a second, over the whole run.
    pub per_second: f64,
    pub rate_limit: u32,
    pub request_cap: usize,
    /// Why it failed, or what was left out.
    pub note: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Finished,
    Cancelled,
    Failed,
}

/// What one request is made of.
pub(super) enum What {
    /// A value for each position of the template.
    Values(Vec<Option<String>>),
    /// A script's own request.
    Raw(Vec<u8>),
}

pub(super) struct Job {
    number: usize,
    what: What,
    gate: u32,
}

impl Job {
    fn payload(&self) -> String {
        match &self.what {
            What::Values(values) => {
                let set: Vec<&str> = values.iter().flatten().map(String::as_str).collect();
                // The same word in every position is shown once.
                match set.split_first() {
                    Some((first, rest)) if rest.iter().all(|v| v == first) => first.to_string(),
                    _ => set.join(", "),
                }
            }
            What::Raw(_) => String::new(),
        }
    }

    fn size(&self) -> usize {
        match &self.what {
            What::Values(values) => values.iter().flatten().map(String::len).sum(),
            What::Raw(raw) => raw.len(),
        }
    }
}

/// How a request ended.
pub(super) enum Outcome {
    Answered {
        response: Vec<u8>,
        ms: u64,
    },
    /// It left, or part of it did, and no answer came.
    NoAnswer(String),
    NotSent(String),
}

/// A finished request on its way to the table.
struct Done {
    job: Job,
    request: Vec<u8>,
    outcome: Outcome,
    connection: usize,
}

enum Unit {
    One(Job),
    Gate(Vec<Job>),
}

#[derive(Default)]
struct Work {
    queue: VecDeque<Unit>,
    /// Units being sent now.
    busy: usize,
    closed: bool,
}

/// A run, for whoever watches it.
pub struct Run {
    pub(super) target: (String, u16, bool),
    pub(super) http2: bool,
    pub(super) options: Options,
    template: Template,
    work: Mutex<Work>,
    /// Goes with `work`.
    changed: Condvar,
    limiter: Limiter,
    paused: AtomicBool,
    cancelled: AtomicBool,
    ended: Mutex<Option<(End, Instant)>>,
    /// Goes with `ended`.
    over: Condvar,
    started: Instant,
    queued: AtomicUsize,
    sent: AtomicUsize,
    answered: AtomicUsize,
    failed: AtomicUsize,
    different: AtomicUsize,
    pub(super) opened: AtomicUsize,
    rows: Mutex<Vec<Arc<Row>>>,
    note: Mutex<String>,
    log: Mutex<Vec<String>>,
}

impl Run {
    pub fn is_running(&self) -> bool {
        self.ended.lock().is_none()
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Hold every request that has not left, or let them go on.
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::SeqCst);
        self.changed.notify_all();
    }

    /// Send nothing more, and give up the requests being sent.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.changed.notify_all();
    }

    /// Wait for the end of the run, `up_to` at most. Whether it has ended.
    pub fn wait(&self, up_to: Duration) -> bool {
        let until = Instant::now() + up_to;
        let mut ended = self.ended.lock();
        while ended.is_none() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            ended = self
                .over
                .wait_timeout(ended, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    /// The rows from the `from`th on, so that a reader takes only what is new.
    pub fn rows_from(&self, from: usize) -> Vec<Arc<Row>> {
        let rows = self.rows.lock();
        rows.get(from..).unwrap_or_default().to_vec()
    }

    pub fn row_count(&self) -> usize {
        self.rows.lock().len()
    }

    /// What the script logged.
    pub fn log(&self) -> Vec<String> {
        self.log.lock().clone()
    }

    /// The target as (host, port, https).
    pub fn target(&self) -> &(String, u16, bool) {
        &self.target
    }

    pub fn status(&self) -> Status {
        let ended = *self.ended.lock();
        let state = match ended {
            Some((End::Finished, _)) => State::Finished,
            Some((End::Cancelled, _)) => State::Cancelled,
            Some((End::Failed, _)) => State::Failed,
            None if self.is_cancelled() => State::Stopping,
            None if self.is_paused() => State::Paused,
            None => State::Running,
        };
        let until = ended.map_or_else(Instant::now, |(_, at)| at);
        let seconds = until.duration_since(self.started).as_secs_f64();
        let count = |n: &AtomicUsize| n.load(Ordering::SeqCst);
        let sent = count(&self.sent);
        Status {
            state,
            target: request::origin(&self.target),
            queued: count(&self.queued),
            sent,
            answered: count(&self.answered),
            failed: count(&self.failed),
            different: count(&self.different),
            rows: self.row_count(),
            connections: count(&self.opened),
            seconds,
            per_second: if seconds > 0.0 {
                sent as f64 / seconds
            } else {
                0.0
            },
            rate_limit: self.options.limits.rate(),
            request_cap: self.options.limits.total(),
            note: self.note.lock().clone(),
        }
    }

    pub(super) fn count_sent(&self, n: usize) {
        self.sent.fetch_add(n, Ordering::SeqCst);
    }

    /// Sleep for `time`; Cancel ends it early.
    pub(super) fn nap(&self, time: Duration) {
        let until = Instant::now() + time;
        let mut work = self.work.lock();
        while !self.is_cancelled() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            work = self
                .changed
                .wait_timeout(work, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn add_note(&self, text: &str) {
        let mut note = self.note.lock();
        if !note.is_empty() {
            note.push_str("; ");
        }
        note.push_str(text);
    }

    fn push(&self, units: impl IntoIterator<Item = Unit>) {
        self.work.lock().queue.extend(units);
        self.changed.notify_all();
    }

    /// The next requests for a sender, and whether they are a gate. `None`
    /// ends the sender.
    fn next(&self) -> Option<(Vec<Job>, bool)> {
        let mut work = self.work.lock();
        loop {
            if self.is_cancelled() || work.closed {
                return None;
            }
            if !self.is_paused()
                && let Some(unit) = work.queue.pop_front()
            {
                work.busy += 1;
                let mut jobs = match unit {
                    Unit::Gate(jobs) => return Some((jobs, true)),
                    Unit::One(job) => vec![job],
                };
                while jobs.len() < self.options.pipeline
                    && matches!(work.queue.front(), Some(Unit::One(_)))
                {
                    if let Some(Unit::One(job)) = work.queue.pop_front() {
                        jobs.push(job);
                    }
                }
                return Some((jobs, false));
            }
            work = self
                .changed
                .wait_timeout(work, SLICE)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Nothing waits and nothing is being sent.
    fn is_idle(&self) -> bool {
        let work = self.work.lock();
        work.queue.is_empty() && work.busy == 0
    }

    /// Drop what waits; how many requests that was.
    fn drop_queue(&self) -> usize {
        let mut work = self.work.lock();
        work.queue
            .drain(..)
            .map(|unit| match unit {
                Unit::One(_) => 1,
                Unit::Gate(jobs) => jobs.len(),
            })
            .sum()
    }

    fn close(&self) {
        self.work.lock().closed = true;
        self.changed.notify_all();
    }

    fn end(&self, how: End) {
        self.ended
            .lock()
            .get_or_insert_with(|| (how, Instant::now()));
        self.over.notify_all();
    }
}

/// A unit being sent; counted down however the sending ends.
struct Busy<'a>(&'a Run);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.work.lock().busy -= 1;
        self.0.changed.notify_all();
    }
}

/// What every sender works with.
#[derive(Clone)]
pub(super) struct Crew {
    pub(super) run: Arc<Run>,
    pub(super) shared: Arc<Shared>,
    allowed: Option<Arc<ScopeRules>>,
    out: SyncSender<Done>,
}

impl Crew {
    /// The bytes of `job`, checked for shape and scope as they are now.
    pub(super) fn prepare(&self, job: &Job) -> Result<Checked, Refused> {
        let run = &self.run;
        let checked = match &job.what {
            What::Raw(raw) => request::checked(raw)?,
            What::Values(values) => {
                let encoded: Vec<Option<Vec<u8>>> = values
                    .iter()
                    .map(|v| v.as_deref().map(|v| run.options.encoding.bytes(v)))
                    .collect();
                let values: Vec<Option<&[u8]>> = encoded.iter().map(|v| v.as_deref()).collect();
                let raw = run.template.render_bytes(&values);
                request::checked(&util::restore_binary_body(&raw))?
            }
        };
        request::in_scope(&self.shared, self.allowed.as_deref(), &run.target, &checked)?;
        Ok(checked)
    }

    /// Wait until `n` requests may go: the project's resource pool first
    /// (its delay, and its back-off after a 429 or 503), then the run's own
    /// ceilings. False when the run was cancelled.
    pub(super) fn take_turn(&self, n: usize, gated: bool) -> bool {
        let run = &self.run;
        let pool = crate::resource_pool::pool_state(&self.shared);
        let starts = if gated { 1 } else { n };
        for _ in 0..starts {
            pool.wait_for_start(|| run.is_cancelled());
        }
        let go = || match (run.is_cancelled(), run.is_paused()) {
            (true, _) => Go::Stop,
            (_, true) => Go::Hold,
            _ => Go::On,
        };
        run.limiter.take(n, go, |time| run.nap(time))
    }

    /// Hand a finished request on, and list it in the Logger if it left.
    pub(super) fn answer(&self, job: Job, request: Vec<u8>, outcome: Outcome, connection: usize) {
        let outcome = match outcome {
            Outcome::Answered { response, ms } => {
                let mut up = Upstream {
                    protocol: self.protocol(),
                    ..Upstream::from_wire(response)
                };
                if let Some(response) = &up.resp {
                    crate::resource_pool::pool_state(&self.shared).observe(response);
                }
                self.list(&request, &up);
                Outcome::Answered {
                    response: up.resp.take().unwrap_or_default(),
                    ms,
                }
            }
            Outcome::NoAnswer(why) => {
                let up = Upstream {
                    error: Some(why.clone()),
                    protocol: self.protocol(),
                    ..Upstream::default()
                };
                self.list(&request, &up);
                Outcome::NoAnswer(why)
            }
            refused => refused,
        };
        // A closed channel means the run is over.
        let _ = self.out.send(Done {
            job,
            request,
            outcome,
            connection,
        });
    }

    pub(super) fn not_sent(&self, batch: Vec<(Job, Checked)>, why: &str) {
        for (job, request) in batch {
            let outcome = Outcome::NotSent(format!("not sent: {why}"));
            self.answer(job, request.raw, outcome, 0);
        }
    }

    fn protocol(&self) -> &'static str {
        if self.run.http2 { "HTTP/2" } else { "HTTP/1.1" }
    }

    fn list(&self, request: &[u8], up: &Upstream) {
        let mut ctx = SendContext::capture().as_written();
        ctx.tool = Some(TOOL);
        let (host, port, https) = &self.run.target;
        crate::net::log_tool_exchange(&self.shared, &ctx, host, *port, *https, request, up);
    }

    /// A sender: one connection, kept from unit to unit.
    fn work(&self) {
        let mut open = None;
        while let Some((jobs, gated)) = self.run.next() {
            let _busy = Busy(&self.run);
            connection::send(self, &mut open, jobs, gated);
        }
    }
}

/// The `i`th word the baseline is learned from, each longer than the last. Words
/// of one length would teach it that the answers' length never changes, and on
/// a page that repeats the word every real word would then differ.
fn nonsense_word(i: usize) -> String {
    let mut word = format!("{:032x}", rand::random::<u128>());
    word.truncate(4 + 2 * i);
    word
}

/// The thread that owns the script, the baseline and the table.
struct Desk {
    run: Arc<Run>,
    shared: Arc<Shared>,
    script: Option<Box<dyn Script>>,
    baseline: Baseline,
    /// Nonsense requests still to be answered, and what goes after them: the
    /// baseline is learned before the first real word is sent.
    probes: usize,
    after_probes: Vec<Unit>,
    /// Released requests without an answer yet.
    waiting: usize,
    pending_bytes: usize,
    /// Requests a script holds at a gate it has not released.
    gates: BTreeMap<u32, Vec<Job>>,
    gate_size: usize,
    refused: usize,
    kept_bytes: usize,
    /// The run is over for the script: what still comes in is only listed.
    stopping: bool,
    failed: bool,
}

impl Desk {
    fn room(&self) -> usize {
        let queued = self.run.queued.load(Ordering::SeqCst);
        self.run.options.limits.total().saturating_sub(queued)
    }

    /// The one place a request is accepted: `None` once the cap is reached.
    fn job(&mut self, what: What, gate: u32) -> Option<Job> {
        if self.room() == 0 {
            return None;
        }
        let number = self.run.queued.fetch_add(1, Ordering::SeqCst) + 1;
        Some(Job { number, what, gate })
    }

    fn release(&mut self, units: Vec<Unit>) {
        self.waiting += units
            .iter()
            .map(|unit| match unit {
                Unit::One(_) => 1,
                Unit::Gate(jobs) => jobs.len(),
            })
            .sum::<usize>();
        self.run.push(units);
    }

    /// Queue a word list: the baseline's nonsense words, then every request.
    fn queue_values(&mut self, values: Vec<Vec<Option<String>>>) {
        let run = self.run.clone();
        let positions = run.template.positions();
        let mut units = Vec::with_capacity(values.len());
        // Nonsense words are extra requests: only where one more changes
        // nothing, and where the cap has room for them.
        let base = run.template.render(&[]);
        let method = base.split_whitespace().next().unwrap_or_default();
        let probes = if positions > 0
            && run.options.gate == 0
            && matches!(method, "GET" | "HEAD" | "OPTIONS")
        {
            run.options
                .learn
                .min(self.room().saturating_sub(values.len()))
        } else {
            0
        };
        let mut nonsense = Vec::with_capacity(probes);
        for i in 0..probes {
            let what = What::Values(vec![Some(nonsense_word(i)); positions]);
            nonsense.extend(self.job(what, 0).map(Unit::One));
        }
        let gate = run.options.gate;
        if gate > 1 {
            let mut number = 0;
            let mut held = Vec::with_capacity(gate);
            let last = values.len();
            for (i, v) in values.into_iter().enumerate() {
                held.extend(self.job(What::Values(v), number + 1));
                if held.len() == gate || i + 1 == last {
                    number += 1;
                    units.push(Unit::Gate(std::mem::take(&mut held)));
                }
            }
        } else {
            for v in values {
                units.extend(self.job(What::Values(v), 0).map(Unit::One));
            }
        }
        if nonsense.is_empty() {
            self.release(units);
        } else {
            self.probes = nonsense.len();
            self.after_probes = units;
            self.release(nonsense);
        }
    }

    /// Do what a script asked for, as far as the ceilings allow.
    fn apply(&mut self, actions: Actions) {
        {
            let mut log = self.run.log.lock();
            let room = MAX_LOG_LINES.saturating_sub(log.len());
            log.extend(actions.log.into_iter().take(room));
        }
        if actions.stop {
            self.stopping = true;
            self.waiting -= self.run.drop_queue();
            self.gates.clear();
            return;
        }
        let positions = self.run.template.positions();
        let mut units = Vec::new();
        for order in actions.orders {
            let (what, gate) = match order {
                Order::Payload { payload, gate } => {
                    (What::Values(vec![Some(payload); positions]), gate)
                }
                Order::Request { raw, gate } => (What::Raw(raw), gate),
                Order::Release { gate } => {
                    if let Some(jobs) = self.gates.remove(&gate).filter(|jobs| !jobs.is_empty()) {
                        units.push(Unit::Gate(jobs));
                    }
                    continue;
                }
            };
            let full = gate != 0
                && self
                    .gates
                    .get(&gate)
                    .is_some_and(|jobs| jobs.len() >= self.gate_size);
            if full || self.pending_bytes >= MAX_PENDING_BYTES {
                self.refused += 1;
                continue;
            }
            let Some(job) = self.job(what, gate) else {
                self.refused += 1;
                continue;
            };
            self.pending_bytes += job.size();
            if gate == 0 {
                units.push(Unit::One(job));
            } else {
                self.gates.entry(gate).or_default().push(job);
            }
        }
        self.release(units);
    }

    fn fail(&mut self, why: &str) {
        self.failed = true;
        self.stopping = true;
        self.run.add_note(why);
        self.run.cancel();
    }

    fn take(&mut self, done: Done) {
        let run = self.run.clone();
        self.waiting = self.waiting.saturating_sub(1);
        self.pending_bytes = self.pending_bytes.saturating_sub(done.job.size());
        let (mut response, ms, note) = match done.outcome {
            Outcome::Answered { response, ms } => (response, ms, String::new()),
            Outcome::NoAnswer(why) | Outcome::NotSent(why) => (Vec::new(), 0, why),
        };
        let answered = note.is_empty();
        let status = crate::resource_pool::status_of(&response).unwrap_or(0);
        let length = response.len();
        // Without nonsense words the first real answers are what is learned
        // from, and those must stay in sight.
        let learned_from = answered && self.probes == 0 && self.baseline.is_learning();
        let different = answered && self.baseline.differs(&response);
        if self.probes > 0 {
            self.probes -= 1;
            if self.probes == 0 {
                self.baseline.settle();
                let units = std::mem::take(&mut self.after_probes);
                self.release(units);
            }
        }
        for (counter, yes) in [
            (&run.answered, answered),
            (&run.failed, !answered),
            (&run.different, different),
        ] {
            counter.fetch_add(usize::from(yes), Ordering::SeqCst);
        }
        let payload = done.job.payload();
        let mut keep = !run.options.only_different || different || learned_from || !answered;
        let room = self.room();
        if let Some(script) = self.script.as_mut().filter(|_| !self.stopping) {
            // The script is shown the whole answer; the row keeps a part.
            let reply = Reply {
                number: done.job.number,
                payload: payload.clone(),
                status,
                length,
                ms,
                different,
                gate: done.job.gate,
                response: response.as_slice().into(),
            };
            match script.response(&reply, room) {
                Ok(actions) => {
                    keep = actions.keep;
                    self.apply(actions);
                }
                Err(e) => {
                    keep = true;
                    self.fail(&e.to_string());
                }
            }
        }
        if !keep {
            return;
        }
        response.truncate(MAX_KEPT_RESPONSE);
        let size = done.request.len() + response.len();
        let within = self.kept_bytes + size <= EVIDENCE_BUDGET;
        if within {
            self.kept_bytes += size;
        }
        let message =
            |bytes: Vec<u8>| -> Arc<[u8]> { if within { bytes.into() } else { Arc::default() } };
        run.rows.lock().push(Arc::new(Row {
            number: done.job.number,
            payload,
            status,
            length,
            ms,
            different,
            gate: done.job.gate,
            connection: done.connection,
            note,
            request: message(done.request),
            response: message(response),
        }));
        self.shared.wake();
    }

    /// Read answers until nothing is waited for.
    fn read(&mut self, answers: &Receiver<Done>) {
        while self.waiting > 0 && !self.run.is_cancelled() {
            match answers.recv_timeout(SLICE) {
                Ok(done) => self.take(done),
                Err(RecvTimeoutError::Disconnected) => break,
                // Every request is answered before its sender counts as
                // done, so an idle run with no answer left lost some.
                Err(RecvTimeoutError::Timeout) if self.run.is_idle() => match answers.try_recv() {
                    Ok(done) => self.take(done),
                    Err(_) => {
                        self.fail("a sending thread failed");
                        return;
                    }
                },
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    fn leftovers(&self) {
        let held: usize = self.gates.values().map(Vec::len).sum();
        if held > 0 {
            self.run.add_note(&util::plurals(format!(
                "{held} request(s) held at a gate the script never released"
            )));
        }
        if self.refused > 0 {
            self.run.add_note(&util::plurals(format!(
                "{} request(s) of the script refused: the run's limits were reached",
                self.refused
            )));
        }
    }
}

/// Ends the run however its thread ends.
struct Ending(Arc<Run>, Arc<Shared>);

impl Drop for Ending {
    fn drop(&mut self) {
        let run = &self.0;
        run.cancel_if_unfinished();
        let status = run.status();
        self.1.log(&util::plurals(format!(
            "High-rate attack on {}: {} request(s) sent, {} answered",
            status.target, status.sent, status.answered
        )));
        self.1.wake();
    }
}

impl Run {
    /// A thread that got here without an end panicked.
    fn cancel_if_unfinished(&self) {
        if self.is_running() {
            self.cancel();
            self.close();
            self.add_note("the run's thread failed");
            self.end(End::Failed);
        }
    }
}

fn drive(mut desk: Desk, crew: Crew, answers: Receiver<Done>, values: Vec<Vec<Option<String>>>) {
    let _ending = Ending(desk.run.clone(), desk.shared.clone());
    let run = desk.run.clone();
    let mut senders = Vec::new();
    for _ in 0..run.options.connections {
        let crew = crew.clone();
        // Fewer senders are slower, not wrong.
        senders.extend(util::try_spawn_named("fast-send-line", move || crew.work()).ok());
    }
    drop(crew);
    if senders.is_empty() {
        desk.fail("no sending thread could be started");
        run.end(End::Failed);
        return;
    }
    let room = desk.room();
    match desk.script.as_mut().map(|s| s.start(room)) {
        None => desk.queue_values(values),
        Some(Ok(actions)) => desk.apply(actions),
        Some(Err(e)) => desk.fail(&e.to_string()),
    }
    desk.read(&answers);
    // Whatever was being sent when the run ended is still listed. The channel
    // closes when the last sender is done.
    desk.stopping = true;
    run.close();
    while let Ok(done) = answers.recv() {
        desk.take(done);
    }
    for sender in senders {
        let _ = sender.join();
    }
    desk.leftovers();
    run.end(match (desk.failed, run.is_cancelled()) {
        (true, _) => End::Failed,
        (_, true) => End::Cancelled,
        _ => End::Finished,
    });
}

/// Check the target and start the run's thread.
pub(super) fn launch(shared: &Arc<Shared>, plan: Plan) -> Result<Arc<Run>, FastSendError> {
    let Plan {
        template,
        target,
        values,
        options,
        script,
        allowed,
    } = plan;
    let base = template.render(&[]);
    let line = base.lines().next().unwrap_or_default().trim_end();
    let http2 = options
        .http2
        .unwrap_or_else(|| line.ends_with("HTTP/2") || line.ends_with("HTTP/2.0"));
    if http2 && !target.2 {
        return Err(FastSendError::CleartextHttp2);
    }
    // The request as it is, so that a wrong target is said at once and not
    // once for each payload.
    let checked = request::checked(base.as_bytes())?;
    request::in_scope(shared, allowed.as_ref(), &target, &checked)?;
    let run = Arc::new(Run {
        target,
        http2,
        template,
        work: Mutex::new(Work::default()),
        changed: Condvar::new(),
        limiter: Limiter::new(options.limits),
        paused: AtomicBool::new(false),
        cancelled: AtomicBool::new(false),
        ended: Mutex::new(None),
        over: Condvar::new(),
        started: Instant::now(),
        queued: AtomicUsize::new(0),
        sent: AtomicUsize::new(0),
        answered: AtomicUsize::new(0),
        failed: AtomicUsize::new(0),
        different: AtomicUsize::new(0),
        opened: AtomicUsize::new(0),
        rows: Mutex::new(Vec::new()),
        note: Mutex::new(String::new()),
        log: Mutex::new(Vec::new()),
        options,
    });
    let (out, answers) = sync_channel(64);
    let crew = Crew {
        run: run.clone(),
        shared: shared.clone(),
        allowed: allowed.map(Arc::new),
        out,
    };
    let desk = Desk {
        run: run.clone(),
        shared: shared.clone(),
        script,
        baseline: Baseline::new(run.options.learn),
        probes: 0,
        after_probes: Vec::new(),
        waiting: 0,
        pending_bytes: 0,
        gates: BTreeMap::new(),
        gate_size: MAX_GATE.min(run.options.limits.rate() as usize),
        refused: 0,
        kept_bytes: 0,
        stopping: false,
        failed: false,
    };
    shared.log(&format!(
        "High-rate attack started on {}: at most {} requests a second, {} in all",
        request::origin(&run.target),
        run.options.limits.rate(),
        run.options.limits.total()
    ));
    util::try_spawn_named("fast-send", move || drive(desk, crew, answers, values))?;
    Ok(run)
}
