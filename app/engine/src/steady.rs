//! Sending a long list of requests to one server without taking its refusals
//! for results (#1850).
//!
//! The word-list tools (parameter guessing, content and virtual host
//! discovery, `fuzz`) compare each answer with one taken at the start. When
//! a rate limit or a firewall steps in half way, every later answer differs.
//! So a 429 or a 503 is waited out and asked again, an answer that would
//! count is checked against a request whose answer is known, and a run whose
//! server went away or keeps refusing stops and says why.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;

/// Sends a raw request, returns the raw response.
pub type Sender = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, SendFailed> + Send + Sync>;

/// Why a probe got no answer (connection refused, TLS failure, timeout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendFailed(pub String);

impl std::fmt::Display for SendFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// How often a refused request is asked again.
const PATIENCE: u32 = 4;
/// The longest wait a server may ask for before the run stops instead.
const LONGEST_WAIT: Duration = Duration::from_secs(60);
/// Failed requests, with no answer to any, after which nobody is there.
const SILENT: usize = 10;

/// Whether an answer to the control request is still the one from the start.
pub type SameAnswer = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// A request whose answer is known, to tell a result from a server that
/// changed its mind about answering at all.
pub struct Control {
    pub request: Box<dyn Fn() -> Vec<u8> + Send + Sync>,
    /// The status it was answered with at the start.
    pub status: u16,
    /// Whether an answer to it is still the one from the start.
    pub same: SameAnswer,
}

/// What a run may still send.
#[derive(Clone, Copy)]
pub struct Budget<'a> {
    pub stop: &'a AtomicBool,
    pub sent: &'a AtomicUsize,
    /// Cap on requests; 0 means none.
    pub max: usize,
}

impl Budget<'_> {
    /// Count one request, unless the cap is reached.
    pub fn take(self) -> bool {
        if self.max == 0 {
            self.sent.fetch_add(1, Ordering::SeqCst);
            return true;
        }
        let mut n = self.sent.load(Ordering::SeqCst);
        while n < self.max {
            let counted =
                self.sent
                    .compare_exchange_weak(n, n + 1, Ordering::SeqCst, Ordering::SeqCst);
            match counted {
                Ok(_) => return true,
                Err(now) => n = now,
            }
        }
        false
    }
}

/// An answer, and how long the request that got it took.
pub struct Answer {
    pub resp: Vec<u8>,
    pub took: Duration,
}

/// What the known request says about an answer that came before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checked {
    /// The server answers as at the start: the answer counts.
    Same,
    /// It did not for a moment: the answer has to be asked for again.
    Recovered,
    /// It does not any more; the run is halted.
    Changed,
}

/// One run against one server.
pub struct Steady {
    send: Sender,
    control: OnceLock<Control>,
    /// Statuses the user asked to see, which are answers and no refusals.
    wanted: Vec<u16>,
    not_before: Mutex<Instant>,
    /// When the last good check was sent.
    checked: Mutex<Option<Instant>>,
    answered: AtomicUsize,
    failed: AtomicUsize,
    last_error: Mutex<String>,
    halted: AtomicBool,
    why: Mutex<Option<String>>,
}

impl Steady {
    pub fn new(send: Sender, wanted: &[u16]) -> Self {
        Self {
            send,
            control: OnceLock::new(),
            wanted: wanted.to_vec(),
            not_before: Mutex::new(Instant::now()),
            checked: Mutex::new(None),
            answered: AtomicUsize::new(0),
            failed: AtomicUsize::new(0),
            last_error: Mutex::new(String::new()),
            halted: AtomicBool::new(false),
            why: Mutex::new(None),
        }
    }

    /// The first control given is kept.
    pub fn set_control(&self, control: Control) {
        let _ = self.control.set(control);
    }

    pub fn has_control(&self) -> bool {
        self.control.get().is_some()
    }

    /// Requests that got no answer, also when asked again.
    pub fn failed(&self) -> usize {
        self.failed.load(Ordering::SeqCst)
    }

    /// Why the run cannot go on, if it cannot.
    pub fn why(&self) -> Option<String> {
        self.why.lock().clone()
    }

    pub fn halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    /// Set when requests were sent and none was answered.
    pub fn unanswered(&self) -> Option<String> {
        let failed = self.failed();
        (failed > 0 && self.answered.load(Ordering::SeqCst) == 0).then(|| {
            webprobe_support::util::plurals(format!(
                "no answer from the server, {failed} request(s) failed: {}",
                *self.last_error.lock()
            ))
        })
    }

    fn halt(&self, why: String) {
        self.why.lock().get_or_insert(why);
        self.halted.store(true, Ordering::SeqCst);
    }

    /// Nothing is sent for the next `wait`.
    fn hold(&self, wait: Duration) {
        let until = Instant::now() + wait;
        let mut at = self.not_before.lock();
        *at = (*at).max(until);
    }

    /// Wait until requests may go out. False when the run is over.
    fn wait(&self, on: Budget<'_>) -> bool {
        loop {
            if on.stop.load(Ordering::SeqCst) || self.halted() {
                return false;
            }
            let at = *self.not_before.lock();
            let now = Instant::now();
            if now >= at {
                return true;
            }
            std::thread::park_timeout((at - now).min(Duration::from_millis(100)));
        }
    }

    fn is_refusal(&self, status: u16) -> bool {
        match status {
            429 => !self.wanted.contains(&429),
            503 => {
                !self.wanted.contains(&503) && self.control.get().is_none_or(|c| c.status != 503)
            }
            _ => false,
        }
    }

    /// The answer to `req`, whose first sending the caller has counted.
    /// `None` when there is none, or when the run is over.
    pub fn ask(&self, req: &[u8], on: Budget<'_>) -> Option<Answer> {
        let mut failed_before = false;
        let mut refused = 0;
        loop {
            if !self.wait(on) {
                return None;
            }
            let start = Instant::now();
            match (self.send)(req) {
                Err(e) => {
                    *self.last_error.lock() = e.to_string();
                    let answered = self.answered.load(Ordering::SeqCst);
                    if failed_before || answered == 0 {
                        let failed = self.failed.fetch_add(1, Ordering::SeqCst) + 1;
                        if answered == 0
                            && failed >= SILENT
                            && let Some(why) = self.unanswered()
                        {
                            self.halt(why);
                        }
                        return None;
                    }
                    failed_before = true;
                }
                Ok(resp) => {
                    let took = start.elapsed();
                    self.answered.fetch_add(1, Ordering::SeqCst);
                    let status = status_of(&resp);
                    if !self.is_refusal(status) {
                        return Some(Answer { resp, took });
                    }
                    // A 503 that stays while the known request is answered
                    // is about this address, not about the asking.
                    if status == 503 && refused > 0 && self.control_answers(on) {
                        return Some(Answer { resp, took });
                    }
                    if refused == PATIENCE {
                        if !self.has_control() || !self.control_answers(on) {
                            self.halt(format!(
                                "the server refuses requests with status {status}, also after waiting"
                            ));
                        }
                        return None;
                    }
                    let wait = retry_after(&resp).unwrap_or(Duration::from_secs(1 << refused));
                    if wait > LONGEST_WAIT {
                        self.halt(format!(
                            "the server refuses requests with status {status} and asks to wait {} s",
                            wait.as_secs()
                        ));
                        return None;
                    }
                    self.hold(wait);
                    refused += 1;
                }
            }
            if !on.take() {
                return None;
            }
        }
    }

    /// Whether the known request gets its answer right now. True without one.
    fn control_answers(&self, on: Budget<'_>) -> bool {
        let Some(control) = self.control.get() else {
            return true;
        };
        on.take() && (self.send)(&(control.request)()).is_ok_and(|resp| (control.same)(&resp))
    }

    /// Whether an answer that came in at `since` can be taken for a result.
    /// Answers that came in before one check share it.
    pub fn check(&self, since: Instant, on: Budget<'_>) -> Checked {
        let Some(control) = self.control.get() else {
            return Checked::Same;
        };
        let mut checked = self.checked.lock();
        if checked.is_some_and(|at| at >= since) {
            return Checked::Same;
        }
        let mut now_status = 0;
        for attempt in 0..3 {
            if attempt > 0 {
                self.hold(Duration::from_secs(attempt));
            }
            if !self.wait(on) {
                return Checked::Changed;
            }
            if !on.take() {
                // The last request the cap allowed got this answer.
                return if attempt == 0 {
                    Checked::Same
                } else {
                    Checked::Changed
                };
            }
            let asked = Instant::now();
            let Ok(resp) = (self.send)(&(control.request)()) else {
                now_status = 0;
                continue;
            };
            now_status = status_of(&resp);
            if self.is_refusal(now_status) {
                self.hold(retry_after(&resp).unwrap_or_default().min(LONGEST_WAIT));
            } else if (control.same)(&resp) {
                *checked = Some(asked);
                return if attempt == 0 {
                    Checked::Same
                } else {
                    Checked::Recovered
                };
            }
        }
        let now = match now_status {
            0 => "no answer".to_string(),
            status => format!("status {status}"),
        };
        self.halt(format!(
            "the server no longer answers as it did at the start (status {} then, {now} now), \
             so it may be blocking these requests",
            control.status
        ));
        Checked::Changed
    }

    /// [`Self::ask`], where an answer that `counts` as a result is checked.
    pub fn sure(
        &self,
        req: &[u8],
        on: Budget<'_>,
        counts: &dyn Fn(&[u8]) -> bool,
    ) -> Option<Answer> {
        for attempt in 0..3 {
            if attempt > 0 && !on.take() {
                return None;
            }
            let answer = self.ask(req, on)?;
            let since = Instant::now();
            if !counts(&answer.resp) {
                return Some(answer);
            }
            match self.check(since, on) {
                Checked::Same => return Some(answer),
                Checked::Recovered => {}
                Checked::Changed => return None,
            }
        }
        None
    }
}

/// What to add to the line that sums a run up.
pub fn aside(stopped: Option<&str>, failed: usize) -> String {
    match (stopped, failed) {
        (None, 0) => String::new(),
        (Some(why), 0) => format!(" ({why})"),
        (None, n) => format!(" ({n} without an answer)"),
        (Some(why), n) => format!(" ({n} without an answer; {why})"),
    }
}

/// The status of a raw response; 0 when it has none.
pub fn status_of(resp: &[u8]) -> u16 {
    let line = resp.split(|b| *b == b'\n').next().unwrap_or(&[]);
    String::from_utf8_lossy(line)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// A raw response's body, with chunked transfer coding removed.
pub fn body_of(resp: &[u8]) -> Vec<u8> {
    let head_end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..head_end]).to_ascii_lowercase();
    let body = &resp[head_end..];
    if !head.contains("transfer-encoding: chunked") {
        return body.to_vec();
    }
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(nl) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_txt = String::from_utf8_lossy(&rest[..nl]);
        let size =
            usize::from_str_radix(size_txt.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        rest = &rest[nl + 2..];
        if size == 0 || size > rest.len() {
            if size > rest.len() {
                out.extend_from_slice(rest);
            }
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).unwrap_or(&[]);
    }
    out
}

/// `Retry-After` in seconds; its date form is left to the default wait.
pub(crate) fn retry_after(resp: &[u8]) -> Option<Duration> {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    String::from_utf8_lossy(&resp[..head])
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers with what `reply` gives for the request's number and path.
    fn server(reply: impl Fn(usize, &str) -> &'static str + Send + Sync + 'static) -> Sender {
        let count = AtomicUsize::new(0);
        Arc::new(move |req: &[u8]| {
            let n = count.fetch_add(1, Ordering::SeqCst);
            let path = String::from_utf8_lossy(req).into_owned();
            match reply(n, &path) {
                "" => Err(SendFailed("connection refused".into())),
                head => Ok(format!("HTTP/1.1 {head}\r\n\r\n").into_bytes()),
            }
        })
    }

    fn known(status: u16) -> Control {
        Control {
            request: Box::new(|| b"known".to_vec()),
            status,
            same: Box::new(move |resp| status_of(resp) == status),
        }
    }

    struct Run(AtomicBool, AtomicUsize);

    impl Run {
        fn new() -> Self {
            Self(AtomicBool::new(false), AtomicUsize::new(0))
        }

        fn budget(&self, max: usize) -> Budget<'_> {
            Budget {
                stop: &self.0,
                sent: &self.1,
                max,
            }
        }
    }

    const REFUSED: &str = "429 Too Many Requests\r\nRetry-After: 0";

    #[test]
    fn a_refusal_is_waited_out_and_the_request_asked_again() {
        let send = server(|n, _| if n < 2 { REFUSED } else { "200 OK" });
        let (steady, run) = (Steady::new(send, &[]), Run::new());
        let got = steady.ask(b"x", run.budget(0)).unwrap();
        assert_eq!(status_of(&got.resp), 200);
        // Two of the three were repeats; the caller counts the first.
        assert_eq!(run.1.load(Ordering::SeqCst), 2);
        assert_eq!(steady.why(), None);
    }

    #[test]
    fn a_server_that_keeps_refusing_ends_the_run() {
        let steady = Steady::new(server(|_, _| REFUSED), &[]);
        steady.set_control(known(404));
        let run = Run::new();
        assert!(steady.ask(b"x", run.budget(0)).is_none());
        assert!(steady.why().unwrap().contains("429"));
        let sent = run.1.load(Ordering::SeqCst);
        assert!(steady.ask(b"y", run.budget(0)).is_none());
        assert_eq!(run.1.load(Ordering::SeqCst), sent, "nothing more is sent");
    }

    #[test]
    fn a_long_wait_ends_the_run_at_once() {
        let send = server(|_, _| "503 Unavailable\r\nRetry-After: 3600");
        let (steady, run) = (Steady::new(send, &[]), Run::new());
        assert!(steady.ask(b"x", run.budget(0)).is_none());
        assert!(steady.why().unwrap().contains("3600 s"));
    }

    #[test]
    fn a_503_of_one_address_and_a_status_asked_for_are_answers() {
        let one = |_: usize, path: &str| match path {
            "known" => "404 Not Found",
            _ => "503 Unavailable\r\nRetry-After: 0",
        };
        let (steady, run) = (Steady::new(server(one), &[]), Run::new());
        steady.set_control(known(404));
        let got = steady.ask(b"x", run.budget(0)).unwrap();
        assert_eq!(status_of(&got.resp), 503);
        assert_eq!(steady.why(), None);

        let (steady, run) = (Steady::new(server(|_, _| REFUSED), &[429]), Run::new());
        let got = steady.ask(b"x", run.budget(0)).unwrap();
        assert_eq!(status_of(&got.resp), 429);
        assert_eq!(run.1.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_result_from_a_server_that_started_to_block_does_not_count() {
        let blocks = |n: usize, _: &str| if n < 1 { "200 OK" } else { "403 Forbidden" };
        let (steady, run) = (Steady::new(server(blocks), &[]), Run::new());
        steady.set_control(known(404));
        let counts = |resp: &[u8]| status_of(resp) != 404;
        assert!(steady.sure(b"x", run.budget(0), &counts).is_none());
        let why = steady.why().unwrap();
        assert!(
            why.contains("404 then") && why.contains("status 403 now"),
            "{why}"
        );
    }

    #[test]
    fn a_result_from_a_steady_server_counts_and_the_cap_holds() {
        let page = |_: usize, path: &str| match path {
            "known" => "404 Not Found",
            _ => "200 OK",
        };
        let (steady, run) = (Steady::new(server(page), &[]), Run::new());
        steady.set_control(known(404));
        let counts = |resp: &[u8]| status_of(resp) != 404;
        assert!(steady.sure(b"x", run.budget(0), &counts).is_some());
        assert_eq!(run.1.load(Ordering::SeqCst), 1, "the check");
        assert!(steady.sure(b"x", run.budget(1), &counts).is_some());
        assert_eq!(run.1.load(Ordering::SeqCst), 1, "no check past the cap");
    }

    #[test]
    fn nobody_there_ends_the_run_and_one_lost_answer_is_asked_again() {
        let (steady, run) = (Steady::new(server(|_, _| ""), &[]), Run::new());
        for _ in 0..SILENT {
            assert!(!steady.halted());
            assert!(steady.ask(b"x", run.budget(0)).is_none());
        }
        assert!(steady.why().unwrap().contains("connection refused"));

        let drops = |n: usize, _: &str| if n == 1 { "" } else { "200 OK" };
        let (steady, run) = (Steady::new(server(drops), &[]), Run::new());
        assert!(steady.ask(b"x", run.budget(0)).is_some());
        assert!(steady.ask(b"y", run.budget(0)).is_some());
        assert_eq!((steady.failed(), steady.unanswered()), (0, None));
    }

    #[test]
    fn the_summary_names_failures_and_the_reason() {
        assert_eq!(aside(None, 0), "");
        assert_eq!(aside(Some("Stopped"), 0), " (Stopped)");
        assert_eq!(aside(Some("Stopped"), 2), " (2 without an answer; Stopped)");
    }
}
