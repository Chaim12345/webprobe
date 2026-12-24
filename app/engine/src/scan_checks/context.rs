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

/// Count one finished scan request. The planned total is an estimate (it
/// predates several check families), so it is raised whenever the count
/// passes it: the UI never shows more done than total.
/// BCheck active checks (R-14) run through the same scan context.
pub use crate::scan::bcheck_checks::run_bcheck_checks;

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
        };
        // The baseline request runs here, not on the caller's (UI) thread: a
        // slow or dead target used to freeze the window for the full read
        // timeout before the scan even started. It goes through `send`, so
        // its response is searched for stored input like every other one
        // (burp.Zuvm.Zq: the item's base request re-fetched).
        let started = std::time::Instant::now();
        let resp = cx.send(cx.req.clone().as_bytes());
        let elapsed_ms = started.elapsed().as_millis() as u64;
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
    pub fn exchange(&self, raw: &[u8]) -> crate::net::Upstream {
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
    /// timeout, which Burp's timing engine counts separately.
    pub fn exchange_timed(
        &self,
        raw: &[u8],
        timeout: std::time::Duration,
    ) -> (crate::net::Upstream, crate::scan::timing::Probe) {
        let ctx = crate::net::SendContext {
            response_timeout_ms: Some((timeout.as_millis() as u64).max(1)),
            ..crate::net::SendContext::capture()
        };
        // Nothing else goes to this host while the probe is timed, as in Burp.
        let _alone = self.take_gate(true);
        let started = std::time::Instant::now();
        let up = self.exchange_ungated(raw, &ctx);
        let elapsed = started.elapsed();
        let timed_out = up.resp.is_none() && elapsed >= timeout.mul_f64(0.9);
        let probe = crate::scan::timing::Probe {
            elapsed_ms: if timed_out {
                0
            } else {
                elapsed.as_millis() as u64
            },
            timed_out,
        };
        (up, probe)
    }

    /// [`ScanCtx::exchange`] under an explicit context (a probe that needs
    /// its own SNI).
    pub fn exchange_with(&self, raw: &[u8], ctx: &crate::net::SendContext) -> crate::net::Upstream {
        // Shares the host with other ordinary requests; waits for a timed
        // probe in flight there.
        let _shared = self.take_gate(false);
        self.exchange_ungated(raw, ctx)
    }

    /// The timing gate for this host, taken only while the task is not
    /// paused. A paused task holding the gate would hold every other task's
    /// timed probe to this host until it resumes, so a pause is waited out
    /// first, and a gate obtained after a pause began is given back.
    fn take_gate(&self, exclusive: bool) -> webprobe_scan_state::timing_gate::GateGuard<'_> {
        let gate = &self.shared.scan.timing_gate;
        let key = self.gate_key();
        loop {
            crate::tasks::wait_while_paused(&self.shared);
            // With the WebProbe "parallel timing" setting, a timed probe
            // shares the gate like an ordinary request.
            let guard = if exclusive
                && !crate::scan_config::run_config(&self.shared)
                    .lock()
                    .parallel_timing
            {
                gate.exclusive(&key)
            } else {
                gate.shared(&key)
            };
            if !self.shared.scan.held() || self.stopped() {
                return guard;
            }
        }
    }

    /// The timing gate's key for this scan's target.
    fn gate_key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// [`ScanCtx::exchange_with`] without taking the timing gate: the caller
    /// holds it.
    fn exchange_ungated(&self, raw: &[u8], ctx: &crate::net::SendContext) -> crate::net::Upstream {
        // #1467: a gRPC request audited through its JSON view leaves as gRPC.
        let grpc = webprobe_support::grpc_view::unview_request(raw);
        let raw = grpc.as_deref().unwrap_or(raw);
        let up = crate::scan_send::exchange_one_gated_with(
            &self.shared,
            ctx,
            self.entry.https,
            &self.host,
            self.port,
            raw,
        );
        let mut up = up;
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
        }
        up
    }

    /// [`ScanCtx::send`], then same-origin redirects as Burp's
    /// Zs31.ZW(true) follows them (at most five): every exchange in order.
    pub fn send_following(&self, raw: &str) -> Vec<(String, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        let mut req = raw.to_string();
        for _ in 0..=max_redirects(&self.shared) {
            if self.stopped() {
                break;
            }
            let resp = self.send(req.as_bytes());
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

/// Scan-wide state that checks share across insertion points.
#[derive(Default, Clone)]
pub struct ScanState {
    /// Markers injected so far, for the stored-echo pass: a marker that
    /// survives into a later response was persisted server-side
    /// (STORED_INPUT / STORED_XSS / STORED_DOM).
    pub stored_markers: Vec<(String, String)>,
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
}
