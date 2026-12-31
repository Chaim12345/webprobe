//! Bounded load probe: at which request rate one endpoint of an in-scope
//! target starts to slow down, found without taking the target down.
//!
//! The rate goes up in steps. A request is due at a fixed time whatever the
//! earlier ones do, and its time counts from when it was due, so a server that
//! stalls is not measured as a fast one. The run ends at the first sign of
//! strain: slower answers, errors, a refusal, or requests that pile up. Then it
//! looks whether the target is back to normal.
//!
//! What keeps it a measurement:
//! - one request to one target, which a scope rule must include. Without a
//!   scope nothing is sent. The scope is asked again before each request.
//! - limits on the rate, the requests, the time and what may wait, low unless
//!   the caller sets them, and a rate that goes up gradually.
//! - the stop rules. The caller sets how early they act; none can be turned off.
//! - one run at a time, so that two cannot add up.
//! - a method that may change something is refused unless the caller allows it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, mpsc};
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;

use crate::steady::{Sender, status_of};

/// The highest rate the scheduler keeps to.
const MAX_RATE: u32 = 10_000;
/// The rate of the first step, and what a step adds, at most: the load goes up
/// gradually, so that a strain shows before it is a large one.
const MAX_RAMP: u32 = 100;
/// Requests waiting for their answer at the same time, at most: each has a
/// thread.
const MAX_IN_FLIGHT: usize = 256;

/// Requests sent one after another before the first step.
const BASELINE: usize = 5;
/// Answers of a step before shares and percentiles are judged.
const ENOUGH: usize = 10;
/// Requests held back in one step that end the run.
const HELD_BACK: usize = 3;
/// Answers must be slower by at least this, or a fast page would end the run
/// over a few milliseconds.
const SLOWER_BY: Duration = Duration::from_millis(250);
/// Requests that look whether the target is back to normal.
const RECOVERY: usize = 5;

/// Whether a URL may be sent to: the strict scope test.
pub type Gate<'a> = &'a (dyn Fn(&str) -> bool + Sync);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadConfig {
    /// Requests a second in the first step, and what each step adds.
    pub start_rate: u32,
    pub step_rate: u32,
    pub max_rate: u32,
    pub step: Duration,
    pub max_in_flight: usize,
    pub max_requests: usize,
    /// The longest run, without the look at the target afterwards.
    pub max_time: Duration,
    /// Answers that take this many times the baseline end the run.
    pub slower: u32,
    /// So does this share of failed requests, in percent,
    pub failed_percent: u32,
    /// this many failures in a row,
    pub failed_in_a_row: u32,
    /// and a request without an answer for this long.
    pub answer_limit: Duration,
    /// Send a request whose method may change something.
    pub state_changing: bool,
}

impl Default for LoadConfig {
    fn default() -> Self {
        Self {
            start_rate: 2,
            step_rate: 2,
            max_rate: 20,
            step: Duration::from_secs(5),
            max_in_flight: 10,
            max_requests: 1_000,
            max_time: Duration::from_secs(300),
            slower: 3,
            failed_percent: 5,
            failed_in_a_row: 3,
            answer_limit: Duration::from_secs(10),
            state_changing: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LoadError {
    #[error("{0} must be from {1} to {2}")]
    Limit(&'static str, u64, u64),
    #[error("{0} is not in the target scope; a load probe needs a scope rule that includes it")]
    OutOfScope(String),
    #[error("{0} may change something on the target; allow state-changing requests to send it")]
    StateChanging(String),
    #[error("the target is not well before any load: {0}")]
    NotWell(String),
    #[error("not a target: {0}")]
    NotTarget(String),
    #[error("another load probe is running; two would add up")]
    Busy,
}

impl LoadConfig {
    pub fn check(&self) -> Result<(), LoadError> {
        let within = |what, value: u64, least: u64, most: u64| {
            let ok = (least..=most).contains(&value);
            ok.then_some(()).ok_or(LoadError::Limit(what, least, most))
        };
        let ramp = u64::from(MAX_RAMP);
        let first = u64::from(self.max_rate).min(ramp);
        within("the highest rate", self.max_rate.into(), 1, MAX_RATE.into())?;
        within("the first rate", self.start_rate.into(), 1, first)?;
        within("the rate added by a step", self.step_rate.into(), 1, ramp)?;
        within("the seconds of a step", self.step.as_secs(), 1, 600)?;
        let (flight, requests) = (self.max_in_flight as u64, self.max_requests as u64);
        within("the requests in flight", flight, 1, MAX_IN_FLIGHT as u64)?;
        within("the number of requests", requests, 1, u64::from(u32::MAX))?;
        within("the seconds of the run", self.max_time.as_secs(), 1, 86_400)?;
        within("how many times slower", self.slower.into(), 2, 10)?;
        within(
            "the percent of failed requests",
            self.failed_percent.into(),
            1,
            50,
        )?;
        within("the failures in a row", self.failed_in_a_row.into(), 1, 20)?;
        within(
            "the seconds for an answer",
            self.answer_limit.as_secs(),
            1,
            60,
        )
    }
}

/// What one step came to. Times are in milliseconds.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct Step {
    /// Requests a second that were due.
    pub rate: u32,
    pub sent: usize,
    /// Due, and not sent because too many were waiting for an answer.
    pub held_back: usize,
    /// No answer, or a server error.
    pub failed: usize,
    pub statuses: BTreeMap<u16, usize>,
    pub median_ms: u64,
    pub p95_ms: u64,
    pub slowest_ms: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct LoadReport {
    pub baseline_status: u16,
    pub baseline_ms: u64,
    pub steps: Vec<Step>,
    /// The highest rate of a step that ended without strain.
    pub steady_rate: Option<u32>,
    /// The sign of strain that ended the run, if there was one.
    pub strain: Option<String>,
    /// Why the run ended otherwise.
    pub ended: Option<String>,
    /// Seconds after the run until an answer was as fast as at the start.
    /// None: not within the look afterwards.
    pub normal_after_secs: Option<u64>,
    pub sent: usize,
}

/// Why a run is over before its last step.
enum Over {
    Stopped,
    /// The strain tells the rest.
    Strained,
}

impl Over {
    fn text(&self) -> String {
        match self {
            Self::Stopped => "stopped".to_string(),
            Self::Strained => String::new(),
        }
    }
}

/// Stop and progress of one run, held by the run and by who started it.
#[derive(Default)]
pub struct Control {
    stop: Mutex<bool>,
    /// Told of a stop, to end a pause.
    stops: Condvar,
    sent: AtomicUsize,
}

impl Control {
    pub fn stop(&self) {
        *self.stop.lock() = true;
        self.stops.notify_all();
    }

    pub fn stopped(&self) -> bool {
        *self.stop.lock()
    }

    /// Wait for `time`, or until the run is stopped.
    fn pause(&self, time: Duration) {
        let stop = self.stop.lock();
        drop(self.stops.wait_timeout_while(stop, time, |stop| !*stop));
    }

    pub fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }
}

/// The answers of a step while it runs.
#[derive(Default)]
struct Tally {
    step: Step,
    times: Vec<Duration>,
}

struct Job {
    step: usize,
    due: Instant,
}

/// One request on its way.
struct Run<'a> {
    request: &'a [u8],
    send: &'a Sender,
    control: &'a Control,
    cfg: &'a LoadConfig,
    baseline: Duration,
    baseline_status: u16,
    tallies: Mutex<Vec<Tally>>,
    /// When each request without an answer yet was due.
    waiting: Mutex<Vec<Instant>>,
    failed_in_a_row: AtomicU32,
    strain: Mutex<Option<String>>,
    /// The rate of the last step that ended without strain.
    steady: Mutex<Option<u32>>,
}

/// The value below which `percent` of the sorted `times` are.
fn percentile(times: &[Duration], percent: usize) -> Duration {
    let at = (times.len() * percent).div_ceil(100).saturating_sub(1);
    times.get(at).copied().unwrap_or_default()
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// The longest that answers may take beside this baseline.
fn slow_from(baseline: Duration, slower: u32) -> Duration {
    (baseline * slower).max(baseline + SLOWER_BY)
}

impl Run<'_> {
    fn strained(&self) -> bool {
        self.strain.lock().is_some()
    }

    /// Keep the first sign of strain.
    fn strain(&self, why: String) {
        self.strain.lock().get_or_insert(why);
    }

    fn work(&self, jobs: &Mutex<mpsc::Receiver<Job>>) {
        loop {
            let job = jobs.lock().recv();
            let Ok(job) = job else { return };
            let answer = (self.send)(self.request);
            let took = job.due.elapsed();
            self.count(job.step, took, answer.ok().as_deref());
            // After the count: a step is over when nothing waits.
            let mut waiting = self.waiting.lock();
            if let Some(at) = waiting.iter().position(|due| *due == job.due) {
                waiting.swap_remove(at);
            }
        }
    }

    fn count(&self, step: usize, took: Duration, answer: Option<&[u8]>) {
        let status = answer.map(status_of);
        let failed = status.is_none_or(|s| s >= 500);
        let in_a_row = if failed {
            self.failed_in_a_row.fetch_add(1, Ordering::SeqCst) + 1
        } else {
            self.failed_in_a_row.store(0, Ordering::SeqCst);
            0
        };
        let mut tallies = self.tallies.lock();
        let tally = &mut tallies[step];
        tally.times.push(took);
        tally.step.failed += usize::from(failed);
        if let Some(status) = status {
            *tally.step.statuses.entry(status).or_default() += 1;
        }
        let rate = tally.step.rate;
        let answers = tally.times.len();
        drop(tallies);

        // A limit or a firewall that steps in is an answer to the question.
        if let Some(status @ (403 | 429)) = status
            && status != self.baseline_status
        {
            self.strain(format!(
                "refused with status {status} at {rate} requests a second"
            ));
        }
        if in_a_row >= self.cfg.failed_in_a_row {
            self.strain(format!(
                "{in_a_row} requests in a row failed at {rate} a second"
            ));
        }
        if answers >= ENOUGH {
            self.judge(step);
        }
    }

    /// Whether the answers of a step so far show strain.
    fn judge(&self, step: usize) {
        let (step, mut times) = {
            let tallies = self.tallies.lock();
            (tallies[step].step.clone(), tallies[step].times.clone())
        };
        times.sort_unstable();
        let (rate, failed, answers) = (step.rate, step.failed, times.len());
        if failed > 0 && failed * 100 >= answers * self.cfg.failed_percent as usize {
            self.strain(format!(
                "{failed} of {answers} requests failed at {rate} a second"
            ));
        }
        let p95 = percentile(&times, 95);
        if p95 > slow_from(self.baseline, self.cfg.slower) {
            self.strain(format!(
                "answers slowed down at {rate} requests a second: 95 % within {} ms, {} ms without load",
                millis(p95),
                millis(self.baseline)
            ));
        }
    }

    /// Wait in short naps until `left` says that there is nothing to wait for,
    /// so that a stop or a sign of strain counts at once.
    fn wait(&self, rate: u32, left: impl Fn() -> Option<Duration>) -> Result<(), Over> {
        loop {
            if self.control.stopped() {
                return Err(Over::Stopped);
            }
            if self.stalled() {
                let secs = self.cfg.answer_limit.as_secs();
                self.strain(format!(
                    "no answer for {secs} s at {rate} requests a second"
                ));
            }
            if self.strained() {
                return Err(Over::Strained);
            }
            match left() {
                Some(left) => self.control.pause(left.min(Duration::from_millis(20))),
                None => return Ok(()),
            }
        }
    }

    /// A place among the requests that wait for an answer, if one is free.
    fn take_place(&self, due: Instant, most: usize) -> bool {
        let mut waiting = self.waiting.lock();
        let free = waiting.len() < most;
        if free {
            waiting.push(due);
        }
        free
    }

    /// Whether the oldest request without an answer waits too long.
    fn stalled(&self) -> bool {
        let oldest = self.waiting.lock().iter().min().copied();
        oldest.is_some_and(|due| due.elapsed() >= self.cfg.answer_limit)
    }
}

/// Sends `request` to `url` at a rising rate, see the module's text.
pub fn run(
    url: &str,
    request: &[u8],
    cfg: &LoadConfig,
    send: &Sender,
    gate: Gate<'_>,
    control: &Control,
) -> Result<LoadReport, LoadError> {
    cfg.check()?;
    probe(url, request, cfg, send, gate, control)
}

/// [`run`] without the check of the limits, for tests with short steps.
fn probe(
    url: &str,
    request: &[u8],
    cfg: &LoadConfig,
    send: &Sender,
    gate: Gate<'_>,
    control: &Control,
) -> Result<LoadReport, LoadError> {
    let method = request.split(|b| *b == b' ').next().unwrap_or_default();
    if !cfg.state_changing && !matches!(method, b"GET" | b"HEAD" | b"OPTIONS") {
        return Err(LoadError::StateChanging(
            String::from_utf8_lossy(method).into_owned(),
        ));
    }
    if !gate(url) {
        return Err(LoadError::OutOfScope(url.to_string()));
    }
    let one = || {
        control.sent.fetch_add(1, Ordering::SeqCst);
        let start = Instant::now();
        let answer = send(request);
        (start.elapsed(), answer)
    };

    let mut times = Vec::new();
    let mut baseline_status = 0;
    for _ in 0..BASELINE.min(cfg.max_requests) {
        if control.stopped() {
            break;
        }
        let (took, answer) = one();
        match answer.map(|a| status_of(&a)) {
            Ok(status) if status < 500 && status != 429 => baseline_status = status,
            Ok(status) => return Err(LoadError::NotWell(format!("status {status}"))),
            Err(e) => return Err(LoadError::NotWell(e.to_string())),
        }
        times.push(took);
    }
    times.sort_unstable();
    // The slowest of them: one slow answer must not make the limit too tight.
    let baseline = times.last().copied().unwrap_or_default();
    let run = Run {
        request,
        send,
        control,
        cfg,
        baseline,
        baseline_status,
        tallies: Mutex::new(Vec::new()),
        waiting: Mutex::new(Vec::new()),
        failed_in_a_row: AtomicU32::new(0),
        strain: Mutex::new(None),
        steady: Mutex::new(None),
    };
    let ended = ramp(&run, url, cfg, gate);
    let strain = run.strain.lock().take();
    let steady = *run.steady.lock();
    let mut report = LoadReport {
        baseline_status,
        baseline_ms: millis(baseline),
        ended: strain.is_none().then_some(ended),
        ..LoadReport::default()
    };
    for mut tally in run.tallies.into_inner() {
        tally.times.sort_unstable();
        tally.step.median_ms = millis(percentile(&tally.times, 50));
        tally.step.p95_ms = millis(percentile(&tally.times, 95));
        tally.step.slowest_ms = millis(percentile(&tally.times, 100));
        report.steps.push(tally.step);
    }
    report.steady_rate = steady;
    report.strain = strain;

    // Slowly, and never past the scope or a stop.
    let after = Instant::now();
    for n in 0..RECOVERY {
        if control.stopped() || !gate(url) {
            break;
        }
        let (took, answer) = one();
        if answer.is_ok_and(|a| status_of(&a) == baseline_status)
            && took <= slow_from(baseline, cfg.slower)
        {
            report.normal_after_secs = Some(after.elapsed().as_secs());
            break;
        }
        if n + 1 < RECOVERY {
            control.pause(cfg.step.min(Duration::from_secs(2)));
        }
    }
    report.sent = control.sent();
    Ok(report)
}

/// The steps. Returns why they ended; the text counts only without a strain.
fn ramp(run: &Run<'_>, url: &str, cfg: &LoadConfig, gate: Gate<'_>) -> String {
    let (queue, jobs) = mpsc::channel();
    let jobs = Mutex::new(jobs);
    let started = Instant::now();
    std::thread::scope(|threads| {
        // Dropped when the steps are over, which ends the workers.
        let queue = queue;
        for _ in 0..cfg.max_in_flight {
            threads.spawn(|| run.work(&jobs));
        }
        let rates = (cfg.start_rate..=cfg.max_rate).step_by(cfg.step_rate as usize);
        for (step, rate) in rates.enumerate() {
            run.tallies.lock().push(Tally {
                step: Step {
                    rate,
                    ..Step::default()
                },
                ..Tally::default()
            });
            let begin = Instant::now();
            let due_at = |n| begin + Duration::from_secs(n) / rate;
            for due in (0..).map(due_at).take_while(|due| *due < begin + cfg.step) {
                let left = || {
                    let left = due.saturating_duration_since(Instant::now());
                    (!left.is_zero()).then_some(left)
                };
                if let Err(why) = run.wait(rate, left) {
                    return why.text();
                }
                if started.elapsed() >= cfg.max_time {
                    return format!(
                        "the longest time of {} s was reached",
                        cfg.max_time.as_secs()
                    );
                }
                if run.control.sent() >= cfg.max_requests {
                    return format!("the limit of {} requests was reached", cfg.max_requests);
                }
                if !gate(url) {
                    return "the target left the scope".to_string();
                }
                if run.take_place(due, cfg.max_in_flight) {
                    run.control.sent.fetch_add(1, Ordering::SeqCst);
                    run.tallies.lock()[step].step.sent += 1;
                    let _ = queue.send(Job { step, due });
                    continue;
                }
                // Never queued: a backlog would hit the target when it is
                // least able to take it.
                let mut tallies = run.tallies.lock();
                let held_back = &mut tallies[step].step.held_back;
                *held_back += 1;
                if *held_back >= HELD_BACK {
                    run.strain(format!(
                        "{} requests waited for an answer at the same time at {rate} a second",
                        cfg.max_in_flight
                    ));
                }
            }
            // The rate goes up only when every answer of this step is judged.
            let answers = || (!run.waiting.lock().is_empty()).then_some(Duration::MAX);
            if let Err(why) = run.wait(rate, answers) {
                return why.text();
            }
            run.judge(step);
            if run.strained() {
                return String::new();
            }
            *run.steady.lock() = Some(rate);
        }
        format!("the highest rate of {} a second was reached", cfg.max_rate)
    })
}

crate::net::tool_slot!(
    /// Whether a load probe is running in this session.
    LoadSlot(AtomicBool)
);

/// Frees the place of the one run when it ends, however it ends.
struct Place(LoadSlot);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// [`run`] for a request to `origin` (`scheme://host[:port]`) over the engine's
/// upstream stack. Only what an include rule of the target scope holds is sent
/// to. The request goes out as it is: no tool's session rules add requests that
/// the limits do not count.
pub fn run_on(
    shared: &Arc<crate::net::Shared>,
    origin: &str,
    request: &[u8],
    cfg: &LoadConfig,
    control: &Control,
) -> Result<LoadReport, LoadError> {
    let (https, host, port, _) = crate::discovery::parse_origin(origin)
        .ok_or_else(|| LoadError::NotTarget(origin.to_string()))?;
    let slot: LoadSlot = shared.tool_state.get_or_insert();
    if slot.swap(true, Ordering::SeqCst) {
        return Err(LoadError::Busy);
    }
    let _place = Place(slot);
    let url = crate::net::request_url(&host, port, https, request);
    let gate = |url: &str| crate::net::in_scope(shared, url);
    let send = crate::discovery::sender_for(shared.clone(), https, host, port);
    let wait = Some(millis(cfg.answer_limit));
    let send: Sender = Arc::new(move |request: &[u8]| {
        let _limit = crate::net::TaskTimeouts::enter(wait, wait);
        send(request)
    });
    run(&url, request, cfg, &send, &gate, control)
}

/// One line on what a run came to.
pub fn summary(report: &LoadReport) -> String {
    let mut text = match (&report.strain, report.steady_rate) {
        (Some(why), Some(rate)) => format!("Steady up to {rate} requests a second; {why}"),
        (Some(why), None) => format!("Strain in the first step: {why}"),
        (None, rate) => {
            let ended = report.ended.as_deref().unwrap_or("the run ended");
            match rate {
                Some(rate) => format!("No strain up to {rate} requests a second; {ended}"),
                None => format!("No step was finished; {ended}"),
            }
        }
    };
    text.push_str(&match report.normal_after_secs {
        Some(secs) => format!(". Back to normal {secs} s after the run"),
        None => ". NOT back to normal after the run: check the target".to_string(),
    });
    text.push_str(&format!(" ({} requests sent)", report.sent));
    text
}

#[cfg(test)]
#[path = "load_probe_tests.rs"]
mod tests;
