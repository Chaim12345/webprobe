use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::*;

// ---------------------------------------------------------------- context

/// The scan settings a check may read (Settings > Scanner).
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub speed: ScanSpeed,
    pub accuracy: webprobe_variations::Accuracy,
}

/// The base request's own response, fetched once before any check runs.
#[derive(Clone)]
pub struct Baseline {
    /// The response, None when the target did not answer.
    pub resp: Option<Vec<u8>>,
    /// `resp` or empty.
    pub raw: Vec<u8>,
    /// The response body (after the header block), lossy UTF-8.
    pub body: String,
    /// How long the baseline exchange took, in milliseconds: the reference
    /// time-based checks compare a delayed response with.
    pub elapsed_ms: u64,
}

/// How long a target may take to finish `given_up` timed probes of `timeout`
/// each. The host is held meanwhile, so there is a limit.
fn catch_up_wait(timeout: std::time::Duration, given_up: u32) -> std::time::Duration {
    let limit = std::time::Duration::from_secs(60).max(timeout.saturating_mul(2));
    timeout
        .saturating_mul(given_up.saturating_add(1))
        .min(limit)
}

/// How a request shares its host with the others.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    Ordinary,
    /// A time-based probe that goes out like an ordinary request.
    TimedBeside,
    /// A time-based probe with the host to itself.
    TimedAlone,
}

/// Count one finished scan request. The planned total is an estimate (it
/// predates several check families), so it is raised whenever the count
/// passes it: the UI never shows more done than total.
pub fn bump_progress(shared: &Shared) {
    shared.scan.bump_progress();
}

/// Everything a check needs about the scan, shared by all checks.
#[derive(Clone)]
pub struct ScanCtx {
    pub shared: Arc<Shared>,
    pub entry: HistEntry,
    /// The base request, lossy UTF-8.
    pub req: String,
    pub parts: util::HttpParts,
    /// Connection target.
    pub host: String,
    pub port: u16,
    /// The base request's Host header ("" when absent).
    pub host_hdr: String,
    pub settings: Settings,
    /// Shared, so the per-point copies of the context (RV-21) do not copy
    /// the base response.
    pub baseline: Arc<Baseline>,
    /// Collaborator payloads (slot, id, payload), see `oob_slots`.
    pub oob: Vec<(String, String, String)>,
    /// Collaborator ids for the SMTP header injection check.
    pub smtp: Vec<SmtpOob>,
    /// This request's index in the stored-input store (`Shared::stored`).
    pub item: usize,
    /// "Input returned in response (stored)" is reported (scan config).
    pub stored_report: bool,
    /// Project option `http.http2.enable_http2`, read once for this request.
    pub http2_enabled: bool,
    pub host_scope: Arc<crate::host_probe_state::AttemptScope>,
    /// Generation from [`webprobe_scan_state::scan_run::ScanRun::begin_collect`] when this
    /// scan belongs to a REST API task; 0 for every other scan. `report`
    /// forwards it so another scan's issues cannot join the API collection.
    pub collect_gen: u64,
    /// The short name of the insertion point being audited ("" outside a
    /// point audit). [`ScanCtx::report`] gives it to issues that name no
    /// point, so the Dashboard's Insertion point column is filled and the
    /// frequent-point bookkeeping sees which point raised an issue (RV-21:
    /// point checks that build their issue with `mk` rather than
    /// `mk_point`, the time-based injection checks among them, left it
    /// empty, so a point that raised one of their issues counted as clean).
    pub point: String,
    /// The page has left a request without any answer for [`SILENCE`], shared
    /// by the item's points.
    pub silent: Arc<std::sync::atomic::AtomicBool>,
}

/// How long a page that answered the unchanged request may keep silent before
/// the requests after it wait no longer than this either. Some servers never
/// answer a request whose handler failed (an error in a Node.js promise), and
/// each such payload waited out the project's two minutes: one number in a
/// path of Juice Shop took a quarter of an hour.
const SILENCE: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(500)
} else {
    std::time::Duration::from_secs(30)
};

/// How long a silent page is waited for: longer where it is slow to begin with.
fn silent_wait(usual_ms: u64) -> std::time::Duration {
    SILENCE.max(std::time::Duration::from_millis(
        usual_ms.saturating_mul(10),
    ))
}

/// How often a request that was answered with 429 is sent again.
const REPEATS_AFTER_429: usize = 3;

fn is_429(up: &crate::net::Upstream) -> bool {
    (up.resp.as_deref()).and_then(crate::resource_pool::status_of) == Some(429)
}

impl ScanCtx {
    /// Fetch the baseline and assemble the context. Runs on the scan thread.
    #[expect(
        clippy::too_many_arguments,
        reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
    )]
    pub fn start(
        shared: Arc<Shared>,
        entry: HistEntry,
        req: String,
        parts: util::HttpParts,
        host: String,
        port: u16,
        settings: Settings,
        oob: Vec<(String, String, String)>,
        smtp: Vec<SmtpOob>,
        item: usize,
        host_scope: Arc<crate::host_probe_state::AttemptScope>,
        collect_gen: u64,
    ) -> ScanCtx {
        let stored_report = crate::scan_config::run_config(&shared)
            .lock()
            .check_enabled(STORED_INPUT_ID);
        let host_hdr = util::get_header(&parts.headers, "Host").unwrap_or_default();
        let http2_enabled = crate::scan_config::run_http2(&shared);
        let mut cx = ScanCtx {
            shared,
            entry,
            req,
            parts,
            host,
            port,
            host_hdr,
            settings,
            baseline: Arc::new(Baseline {
                resp: None,
                raw: Vec::new(),
                body: String::new(),
                elapsed_ms: 0,
            }),
            oob,
            smtp,
            item,
            stored_report,
            http2_enabled,
            host_scope,
            collect_gen,
            point: String::new(),
            silent: Default::default(),
        };
        // The baseline request runs here, not on the caller's (UI) thread: a
        // slow or dead target used to freeze the window for the full read
        // timeout before the scan even started. It goes through `send`, so
        // its response is searched for stored input like every other one
        // (burp.Zuvm.Zq: the item's base request re-fetched).
        // Its time is the target's own, without the wait for its turn: the
        // time-based checks compare every probe with it.
        // On a connection of its own, as they are.
        let ctx = crate::net::SendContext {
            scan_conn: crate::net::scan_reuse::ScanConn::Own,
            ..crate::net::SendContext::capture()
        };
        let steps = cx.steps();
        let turn = steps.as_ref().map(|s| s.before(&cx.shared, &ctx));
        let fetch = || {
            cx.wait_for_page(cx.req.as_bytes(), &ctx);
            let _shared = cx.take_gate(Turn::Ordinary);
            cx.exchange_ungated(cx.req.as_bytes(), &ctx)
        };
        let (up, took) = cx.repeat_if_refused(cx.req.as_bytes(), fetch, |(up, _)| up);
        drop(turn);
        let (resp, elapsed_ms) = (up.resp, took.as_millis() as u64);
        let raw = resp.clone().unwrap_or_default();
        let body = resp
            .as_ref()
            .map(|r| {
                let p = util::parse_http(r);
                String::from_utf8_lossy(&r[p.head_len.min(r.len())..]).into_owned()
            })
            .unwrap_or_default();
        bump_progress(&cx.shared);
        cx.baseline = Arc::new(Baseline {
            resp,
            raw,
            body,
            elapsed_ms,
        });
        cx
    }

    /// The forms that go before each request of this item (#2259).
    fn steps(&self) -> Option<Arc<super::page_path::Steps>> {
        super::page_path::kept(&self.shared, &self.entry)
    }

    /// Whether each request of this item needs others before it: requests
    /// sent all at once cannot have them.
    pub fn needs_steps(&self) -> bool {
        self.steps().is_some()
    }

    /// The current run's dedup sets (#38).
    pub fn state(&self) -> Arc<crate::scan::ScanDedup> {
        self.host_scope.dedup.clone()
    }

    pub fn stopped(&self) -> bool {
        #[cfg(test)]
        if crate::scan_lifecycle::captured().is_some_and(|c| c.validate(&self.shared).is_err()) {
            return true;
        }
        self.shared.scan.run().stop.load(Ordering::SeqCst)
    }

    /// One request to the scan target, plain or TLS. The scan's single
    /// choke point: every response is searched for other points' stored
    /// input tokens here (burp.Zhqw.detectAndReport), not in the checks.
    pub fn send(&self, raw: &[u8]) -> Option<Vec<u8>> {
        self.exchange(raw).resp
    }

    /// [`ScanCtx::send`] returning the whole exchange, so a check can branch
    /// on the protocol actually used without a thread-local.
    ///
    /// A 429 says nothing about what was sent, so the request goes again when
    /// the page's turn comes, a few times at most (#2190). A check that looks
    /// for the 429 itself uses [`ScanCtx::exchange_once`].
    pub fn exchange(&self, raw: &[u8]) -> crate::net::Upstream {
        let mut ctx = crate::net::SendContext::capture();
        if self.silent.load(Ordering::Relaxed) {
            ctx = ctx.waiting_at_most(silent_wait(self.baseline.elapsed_ms));
        }
        // A 429 did not use the steps up: they are not sent for the repeats.
        let steps = self.steps();
        let _turn = steps.as_ref().map(|s| s.before(&self.shared, &ctx));
        let asked = std::time::Instant::now();
        let up = self.repeat_if_refused(raw, || self.exchange_next(raw, &ctx), |up| up);
        let empty = up.resp.as_ref().is_none_or(Vec::is_empty);
        let silent = empty && asked.elapsed() >= silent_wait(self.baseline.elapsed_ms);
        if silent && self.baseline.resp.is_some() {
            self.silent.store(true, Ordering::Relaxed);
        }
        up
    }

    /// Do `send`, and again while its answer to `raw` is a 429 that may not be
    /// the last word (#2193).
    fn repeat_if_refused<T>(
        &self,
        raw: &[u8],
        send: impl Fn() -> T,
        up: impl Fn(&T) -> &crate::net::Upstream,
    ) -> T {
        let mut answer = send();
        let mut repeats = 0;
        while repeats < REPEATS_AFTER_429 && self.refused_for_now(raw, up(&answer)) {
            answer = send();
            repeats += 1;
        }
        if repeats > 0 && !self.stopped() {
            let answered = !is_429(up(&answer));
            crate::resource_pool::repeated(&self.shared, &self.host, self.port, raw, answered);
        }
        answer
    }

    /// The page answered 429 and may take the request a little later.
    fn refused_for_now(&self, raw: &[u8], up: &crate::net::Upstream) -> bool {
        let too_long = crate::resource_pool::THROTTLE_DELAY * REPEATS_AFTER_429 as u32;
        is_429(up)
            && !self.stopped()
            && ((up.resp.as_deref())
                .and_then(crate::steady::retry_after)
                .is_none_or(|wait| wait <= too_long)
                || crate::resource_pool::answers_anyway(&self.shared, &self.host, self.port, raw))
            && crate::resource_pool::repeats_help(&self.shared, &self.host, self.port, raw)
    }

    /// [`ScanCtx::exchange`], taking a 429 for an answer.
    pub fn exchange_once(&self, raw: &[u8]) -> crate::net::Upstream {
        self.exchange_with(raw, &crate::net::SendContext::capture())
    }

    /// Send `raw`, which puts back what a check changed on the target, and
    /// return its answer. Unlike every other send it goes out after the scan
    /// was stopped (#1837), so its waits are bounded; the target scope and
    /// the resource pool hold for it as for the rest. The stop may cut the
    /// connections of the scan just as this one opens, so it is tried again.
    pub fn restore(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let wait = crate::resource_pool::RESTORE_WAIT;
        let ctx = crate::net::SendContext::capture().restoring(wait);
        let started = std::time::Instant::now();
        for _ in 0..3 {
            let answer = self.exchange_with(raw, &ctx).resp;
            if answer.as_ref().is_some_and(|r| !r.is_empty()) {
                return answer;
            }
            if started.elapsed() >= wait {
                break;
            }
        }
        None
    }

    /// One time-based probe: `raw` with its own response timeout (HTTP/1;
    /// HTTP/2 keeps the pool's wait), timed on the wall clock. A send that
    /// got no response and waited out (nearly) the whole timeout is a
    /// timeout, which Burp's timing engine counts separately. `None` when
    /// the target cannot be measured now: see [`Self::let_it_catch_up`].
    pub fn exchange_timed(
        &self,
        raw: &[u8],
        timeout: std::time::Duration,
    ) -> Option<(crate::net::Upstream, crate::scan::timing::Probe)> {
        // Nothing else goes to this host while the probe is timed, as in Burp.
        let turn = if self.timed_beside() {
            Turn::TimedBeside
        } else {
            Turn::TimedAlone
        };
        self.timed(raw, timeout, turn)
    }

    /// The first look at a time-based probe, beside the host's other requests
    /// (#2162): whether it has to be measured with [`Self::exchange_timed`].
    /// Load makes an answer later and not earlier, so one that came sooner
    /// than the delay had none. `late` must judge the time by itself: the
    /// original request may have been held up by other probes, and is no
    /// reference before [`Self::reference`]. Without an answer, or with one
    /// that says the target had no room for the request, it is not known.
    pub fn may_delay(
        &self,
        raw: &[u8],
        timeout: std::time::Duration,
        late: &dyn Fn(&crate::scan::timing::Probe) -> bool,
    ) -> (bool, Option<crate::scan::timing::Probe>) {
        if self.timed_beside() {
            // The measurement itself goes beside the others.
            return (true, None);
        }
        let Some((up, probe)) = self.timed(raw, timeout, Turn::TimedBeside) else {
            return (false, None);
        };
        let answered = (up.resp.as_deref())
            .and_then(crate::resource_pool::status_of)
            .is_some_and(|status| !matches!(status, 429 | 502..=504));
        let again = !answered || late(&probe);
        if again {
            crate::net::check_stats::waits(&self.shared).add_again();
        }
        (again, Some(probe))
    }

    /// How long the original request takes with the host to itself, at most
    /// `baseline_ms`, which was taken beside other requests. `None` when it is
    /// not answered in `timeout`: no delay can be measured then.
    pub fn reference(&self, baseline_ms: u64, timeout: std::time::Duration) -> Option<u64> {
        if self.timed_beside() {
            return Some(baseline_ms);
        }
        let (up, probe) = self.exchange_timed(self.req.as_bytes(), timeout)?;
        match up.resp {
            Some(_) => Some(probe.elapsed_ms.min(baseline_ms)),
            None => (!probe.timed_out).then_some(baseline_ms),
        }
    }

    /// Wait until the target is done with the timed probes that were given
    /// up. One that works on one request at a time still serves them, and
    /// would answer what comes next as late as if it were a delay. False when
    /// it did not answer in that time ([`catch_up_wait`]): a host that drops
    /// requests looks the same, and must not be held for each of them.
    fn let_it_catch_up(&self, timeout: std::time::Duration) -> bool {
        let gate = &self.shared.scan.timing_gate;
        let key = self.gate_key();
        let given_up = gate.given_up(&key);
        if given_up == 0 || self.stopped() {
            return true;
        }
        let wait = catch_up_wait(timeout, given_up);
        let ctx = crate::net::SendContext {
            response_timeout_ms: Some((wait.as_millis() as u64).max(1)),
            ..crate::net::SendContext::capture()
        };
        let (up, took) = self.exchange_ungated(self.req.as_bytes(), &ctx);
        // A connection that was refused at once is not a busy target.
        let caught_up = up.resp.is_some() || took < wait.mul_f64(0.9);
        if caught_up {
            gate.caught_up(&key);
        }
        caught_up && !self.stopped()
    }

    /// The WebProbe setting "Time-based probes beside other requests".
    fn timed_beside(&self) -> bool {
        crate::scan_config::run_config(&self.shared)
            .lock()
            .parallel_timing
    }

    fn timed(
        &self,
        raw: &[u8],
        timeout: std::time::Duration,
        turn: Turn,
    ) -> Option<(crate::net::Upstream, crate::scan::timing::Probe)> {
        let ctx = crate::net::SendContext {
            response_timeout_ms: Some((timeout.as_millis() as u64).max(1)),
            ..crate::net::SendContext::capture()
        };
        self.wait_for_page(raw, &ctx);
        // Before the host's gate: the steps are not what is timed.
        let steps = self.steps();
        let _turn = steps.as_ref().map(|s| s.before(&self.shared, &ctx));
        let gate = self.take_gate(turn);
        let held = std::time::Instant::now();
        if turn == Turn::TimedAlone {
            let behind = self.shared.scan.timing_gate.given_up(&self.gate_key()) > 0;
            if !self.let_it_catch_up(timeout) {
                drop(gate);
                crate::net::check_stats::waits(&self.shared).add_timed(true, held.elapsed());
                return None;
            }
            // Asking whether it has caught up took the steps of this probe.
            if let Some(steps) = steps.as_ref().filter(|_| behind) {
                steps.again(&self.shared, &ctx);
            }
        }
        let (up, elapsed) = self.exchange_ungated(raw, &ctx);
        let timed_out = up.resp.is_none() && elapsed >= timeout.mul_f64(0.9);
        if timed_out {
            self.shared.scan.timing_gate.gave_up(&self.gate_key());
        }
        // Not before that: who has the host next must know of it.
        drop(gate);
        crate::net::check_stats::waits(&self.shared)
            .add_timed(turn == Turn::TimedAlone, held.elapsed());
        let probe = crate::scan::timing::Probe {
            elapsed_ms: if timed_out {
                0
            } else {
                elapsed.as_millis() as u64
            },
            timed_out,
        };
        Some((up, probe))
    }

    /// [`ScanCtx::exchange`] under an explicit context (a probe that needs
    /// its own SNI).
    pub fn exchange_with(&self, raw: &[u8], ctx: &crate::net::SendContext) -> crate::net::Upstream {
        let steps = self.steps();
        let _turn = steps.as_ref().map(|s| s.before(&self.shared, ctx));
        self.exchange_next(raw, ctx)
    }

    /// [`ScanCtx::exchange_with`] in the turn the request already has.
    fn exchange_next(&self, raw: &[u8], ctx: &crate::net::SendContext) -> crate::net::Upstream {
        self.wait_for_page(raw, ctx);
        // Shares the host with other ordinary requests; waits for a timed
        // probe in flight there.
        let _shared = self.take_gate(Turn::Ordinary);
        self.exchange_ungated(raw, ctx).0
    }

    /// A page with a request limit of its own waits before the host's gate is
    /// taken: behind it, the wait would hold up the timed probes, and these
    /// everything else.
    fn wait_for_page(&self, raw: &[u8], ctx: &crate::net::SendContext) {
        crate::resource_pool::wait_for_page(&self.shared, ctx, &self.host, self.port, raw);
    }

    /// The timing gate for this host, taken only while the task is not
    /// paused. A paused task holding the gate would hold every other task's
    /// timed probe to this host until it resumes, so a pause is waited out
    /// first, and a gate obtained after a pause began is given back.
    fn take_gate(&self, turn: Turn) -> webprobe_scan_state::timing_gate::GateGuard<'_> {
        let gate = &self.shared.scan.timing_gate;
        let key = self.gate_key();
        loop {
            crate::tasks::wait_while_paused(&self.shared);
            let asked = std::time::Instant::now();
            let guard = match turn {
                Turn::Ordinary => gate.shared(&key),
                Turn::TimedBeside => gate.beside(&key),
                Turn::TimedAlone => gate.exclusive(&key),
            };
            crate::net::check_stats::waits(&self.shared)
                .add_gate(turn == Turn::TimedAlone, asked.elapsed());
            if !self.shared.scan.held() || self.stopped() {
                return guard;
            }
        }
    }

    /// The timing gate's key for this scan's target.
    fn gate_key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// `raw` with the bytes of the audited request's body, when `raw` has
    /// the text of that body and the body is not text. Without them the
    /// baseline and every payload in the URL or a header went out with a
    /// damaged body.
    fn with_own_body(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let own = body_of(&self.entry.req_raw);
        if std::str::from_utf8(own).is_ok() {
            return None;
        }
        let body = body_of(raw);
        if String::from_utf8_lossy(own).as_bytes() != body {
            return None;
        }
        let head = &raw[..raw.len() - body.len()];
        let sent = [head, own].concat();
        // A BCheck writes the length of the text it has.
        let of_text = crate::net::content_length(head) == Some(body.len());
        Some(if of_text {
            util::update_content_length(&sent)
        } else {
            sent
        })
    }

    /// [`ScanCtx::exchange_with`] without taking the timing gate: the caller
    /// holds it. The time is the target's, without the wait in the pool.
    fn exchange_ungated(
        &self,
        raw: &[u8],
        ctx: &crate::net::SendContext,
    ) -> (crate::net::Upstream, std::time::Duration) {
        let exact = self.with_own_body(raw);
        let raw = exact.as_deref().unwrap_or(raw);
        // #1467: a gRPC request audited through its JSON view leaves as gRPC.
        let grpc = webprobe_support::grpc_view::unview_request(raw);
        let raw = grpc.as_deref().unwrap_or(raw);
        let (mut up, took) = crate::scan_send::exchange_one_gated_with(
            &self.shared,
            ctx,
            self.entry.https,
            &self.host,
            self.port,
            raw,
        );
        up.resp = up.resp.map(webprobe_codec::codec::readable_response);
        if grpc.is_some()
            && let Some(r) = up.resp.as_mut()
        {
            *r = webprobe_support::grpc_view::view_response(r);
        }
        if let Some(r) = &up.resp {
            for pair in self.shared.scan.run().stored.observe(self.item, raw, r) {
                if self.stored_report {
                    self.report(vec![stored_input_issue(&pair, raw, r)]);
                }
            }
            if crate::scan_config::run_extra_checks(&self.shared) {
                let told = error_pages::in_answer(self, raw, r);
                if !told.is_empty() {
                    self.report(told);
                }
            }
        }
        (up, took)
    }

    /// [`ScanCtx::send`], then same-origin redirects as Burp's
    /// Zs31.ZW(true) follows them (at most five): every exchange in order.
    pub fn send_following(&self, raw: &str) -> Vec<(String, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        let mut req = raw.to_string();
        // The steps go before the first request; the others follow from it.
        let steps = self.steps();
        let ctx = crate::net::SendContext::capture();
        let _turn = steps.as_ref().map(|s| s.before(&self.shared, &ctx));
        for _ in 0..=max_redirects(&self.shared) {
            if self.stopped() {
                break;
            }
            let send = || self.exchange_next(req.as_bytes(), &ctx);
            let resp = self.repeat_if_refused(req.as_bytes(), send, |up| up).resp;
            let next = resp
                .as_deref()
                .and_then(active_checks::redirect_location)
                .and_then(|l| {
                    same_origin_path(
                        &l,
                        self.entry.https,
                        &self.host_hdr,
                        &util::parse_http(req.as_bytes()).path,
                    )
                })
                .map(|p| get_request_like(&self.req, &p));
            out.push((req, resp));
            match next {
                Some(n) => req = n,
                None => break,
            }
        }
        out
    }

    /// Whether a check reporting `issue` runs: Burp's issue types always,
    /// WebProbe's own probes only with "WebProbe extra checks" on, so a
    /// default scan sends only the traffic Burp's scan would.
    pub fn runs(&self, issue: &str) -> bool {
        (is_burp_issue(issue) || crate::scan_config::run_extra_checks(&self.shared))
            && crate::scan_config::run_config(&self.shared)
                .lock()
                .issue_allowed(issue, true)
    }

    /// [`ScanCtx::runs`] for check `id`: its main issue type, or any other
    /// it may report, is wanted.
    /// A check that is one detection method of its issue types runs only
    /// for the types that method is on for.
    pub fn runs_check(&self, id: &str, issue: &str) -> bool {
        let wanted = |i: &str| self.runs(i) && self.method_on(id, i);
        wanted(issue) || crate::scan::secondary_issues(id).any(wanted)
    }

    /// Whether check `id` may report issue `issue` by its detection method.
    pub fn method_on(&self, id: &str, issue: &str) -> bool {
        crate::scan::check_method(id).is_none_or(|m| {
            crate::scan_config::run_config(&self.shared)
                .lock()
                .method_allowed(issue, m)
        })
    }

    /// Report what a check proved (ids are assigned by the Issues list). Issue types Burp does not have (the
    /// WebProbe-only probes) stay hidden unless Settings > Scanner >
    /// "WebProbe extra checks" is on, the same rule as passive issues, so the
    /// default issue list is the one Burp would produce.
    pub fn report(&self, mut issues: Vec<ScanIssue>) {
        if !self.point.is_empty() {
            for i in issues.iter_mut().filter(|i| i.insertion_point.is_empty()) {
                i.insertion_point = self.point.clone();
            }
        }
        show_sent_bytes(&mut issues, |text| {
            let builds = &self.shared.scan.binary_builds;
            (builds.raw_of(text).map(|b| b.to_vec())).or_else(|| self.with_own_body(text))
        });
        if !crate::scan_config::run_extra_checks(&self.shared) {
            issues.retain(|i| is_burp_issue(&i.name));
        }
        {
            let cfg_slot = crate::scan_config::run_config(&self.shared);
            let config = cfg_slot.lock();
            issues.retain(|i| config.issue_allowed(&i.name, true));
        }
        self.shared.scan.collect(self.collect_gen, &issues);
        add_issues(&self.shared, issues);
    }

    /// One unit of the progress bar.
    pub fn progress(&self) {
        bump_progress(&self.shared);
    }

    /// The fixed pause some probes leave after themselves. A stop ends it
    /// at once (AR-06).
    pub fn pace(&self, ms: u64) {
        self.shared
            .scan
            .run()
            .stop
            .sleep(std::time::Duration::from_millis(ms));
    }
}

/// An issue shows the bytes that were sent where the check had a text of
/// them. Highlights after the first byte that is not text are places in the
/// text, so they go.
pub(crate) fn show_sent_bytes(issues: &mut [ScanIssue], sent: impl Fn(&[u8]) -> Option<Vec<u8>>) {
    for e in issues.iter_mut().flat_map(|i| i.evidence.iter_mut()) {
        if let Some(exact) = sent(&e.request) {
            let same = (exact.iter().zip(e.request.iter())).take_while(|(a, b)| a == b);
            let same = same.count();
            e.request_marks.retain(|m| m.1 <= same);
            e.request = exact.into();
        }
    }
}

fn body_of(raw: &[u8]) -> &[u8] {
    &raw[util::parse_http(raw).head_len.min(raw.len())..]
}

/// A value sent at an insertion point, looked for in later responses.
#[derive(Clone)]
pub struct StoredMarker {
    /// The parameter's name; empty when the point has none.
    pub parameter: String,
    /// The insertion point as findings name it.
    pub point: String,
    pub marker: String,
}

/// Scan-wide state that checks share across insertion points.
#[derive(Default, Clone)]
pub struct ScanState {
    /// Markers injected so far, for the stored-echo pass: a marker that
    /// survives into a later response was persisted server-side
    /// (STORED_INPUT / STORED_XSS / STORED_DOM).
    pub stored_markers: Vec<StoredMarker>,
    /// The markers a finding was made for, shared by the points of the item.
    pub reported_markers:
        std::sync::Arc<webprobe_support::sync::Mutex<std::collections::HashSet<String>>>,
    /// Collaborator payloads already embedded (each slot is used once).
    pub oob_used: Vec<usize>,
}

/// One insertion point being audited, with the state its checks share.
pub struct PointRun<'a> {
    pub idx: usize,
    pub ip: &'a InsertionPoint,
    /// One SQL injection issue per insertion point: once the error-based
    /// test reports, the boolean test is not run.
    pub sqli_reported: bool,
    /// OS command injection was shown on this point: the boolean XPath test
    /// is not run (a shell rewrites its payloads, which reads as a
    /// difference).
    pub cmd_reported: bool,
    /// The boolean test found a condition that XPath evaluates and SQL does
    /// not, and reported the point as XPath injection.
    pub xpath_reported: bool,
    /// A plain word sent at this point came back in a script or an attribute.
    pub in_script_or_attribute: bool,
    /// A regular expression takes exponential time on this value: an ordinary
    /// payload with a long word in it would keep the server busy for good, so
    /// no further check runs here.
    pub slow_pattern: bool,
}

#[cfg(test)]
mod tests {
    use super::catch_up_wait;
    use std::time::Duration;

    /// `/hang` is never answered, `/drop` is left alone for a while and then
    /// closed, `/slow` is answered after that while.
    fn silent_server() -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1024];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let line = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = line.split(' ').nth(1).unwrap_or_default();
                    match path {
                        "/hang" => std::thread::sleep(Duration::from_secs(60)),
                        "/drop" | "/slow" => std::thread::sleep(Duration::from_millis(800)),
                        _ => {}
                    }
                    if path != "/drop" {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    }
                });
            }
        });
        port
    }

    fn get(port: u16, path: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
    }

    #[test]
    fn a_page_that_kept_silent_once_is_waited_for_less() {
        use std::sync::atomic::Ordering;
        let port = silent_server();
        let shared = crate::net::Shared::in_memory();
        let raw = get(port, "/");
        let entry = crate::net::HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/".into(),
            req_raw: raw.clone().into_bytes().into(),
            ..Default::default()
        };
        let parts = webprobe_support::util::parse_http(raw.as_bytes());
        let settings = crate::scan::Settings {
            speed: crate::scan::ScanSpeed::from_u8(0),
            accuracy: webprobe_variations::Accuracy::from_u8(0),
        };
        let scope = crate::host_probe_state::experimental_scope(&shared);
        let cx = super::ScanCtx::start(
            shared,
            entry,
            raw,
            parts,
            "127.0.0.1".into(),
            port,
            settings,
            Vec::new(),
            Vec::new(),
            0,
            scope,
            0,
        );
        let send = |path: &str| {
            cx.send(get(port, path).as_bytes())
                .is_some_and(|r| !r.is_empty())
        };
        assert!(send("/slow"));
        assert!(!cx.silent.load(Ordering::Relaxed), "a slow answer is one");
        assert!(!send("/drop"));
        assert!(cx.clone().silent.load(Ordering::Relaxed));
        let asked = std::time::Instant::now();
        assert!(!send("/hang"));
        assert!(asked.elapsed() < Duration::from_secs(20));
        assert!(send("/"));
    }

    #[test]
    fn a_target_is_not_held_longer_than_the_limit() {
        let wait =
            |timeout, given_up| catch_up_wait(Duration::from_secs(timeout), given_up).as_secs();
        assert_eq!(wait(22, 1), 44);
        assert_eq!(wait(24, 80), 60);
        assert_eq!(wait(100, 80), 200, "two timeouts");
        assert_eq!(wait(100, u32::MAX), 200);
    }
}
