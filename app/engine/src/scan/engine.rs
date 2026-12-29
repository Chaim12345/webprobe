// Split from scan.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::session_watch::SessionWatch;
use super::target_health::{Answer, TargetHealth};
use super::*;
use webprobe_scan_state::scan_run::Counting;
use webprobe_support::diagnostics::{Field, Level};

/// AuditDefaults.json misc_insertion_point_options.max_insertion_points_per_base_request
pub const MAX_INSERTION_POINTS: usize = crate::scan_config::DEFAULT_MAX_POINTS;

/// Active scan of a stored request. Builds the insertion points under the
/// scan configuration (Burp's builder, vetoes and cap, see [`audit_points`]),
/// then on a
/// worker thread fetches the baseline and runs the check registries of
/// [`checks`]: every insertion-point check on every point, in registry
/// order, then the per-request and per-host checks once.
///
/// `oob` carries one Collaborator payload per slot of [`oob_slots`]
/// (slot, token, payload): the payload replaces the value and the
/// interaction itself is detected asynchronously by
/// [`match_oob_interactions`] against `Shared::oob_pending`. Burp family:
/// SCANNER_ACTIVE_CHECKS_EXTERNAL_INTERACTION.
///
/// `smtp` carries, per parameter, the two Collaborator ids for Burp's SMTP
/// header injection check (simple and `>`-enclosed payloads, burp.Zrok).
/// It is empty unless a public Collaborator (interactsh) is active, as Burp
/// runs the check only with Collaborator enabled (burp.Zgcg.Zw: Za.Ze()).
/// #1467 (WebProbe extra): a gRPC request is audited through its JSON view
/// (`webprobe_support::grpc_view`), so every point check runs against its
/// protobuf fields; `ScanCtx` turns each request back into gRPC as it is
/// sent. Without extra checks the request is audited as it is, as Burp does.
fn grpc_view(shared: &Shared, mut entry: HistEntry) -> HistEntry {
    if crate::scan_config::run_extra_checks(shared)
        && let Some(view) = webprobe_support::grpc_view::view_request(&entry.req_raw)
    {
        entry.req_raw = view.into();
    }
    entry
}

/// #2156: a chunked request is audited with its body in one piece, which is
/// what every check that reads or replaces a body takes it for.
fn one_piece(
    shared: &Shared,
    mut entry: HistEntry,
) -> (HistEntry, Option<webprobe_codec::plain_body::Plain>) {
    use webprobe_codec::plain_body::Body;
    match Body::of(&entry.req_raw) {
        Body::AsItIs => (entry, None),
        Body::Chunked(plain) => {
            entry.req_raw = plain.request.clone().into();
            (entry, Some(plain))
        }
        Body::Unreadable => {
            shared.event(
                Level::Warn,
                "scan.chunked_unreadable",
                "Scanner: the request's chunked body cannot be read, so checks of the body find nothing in it",
                &[],
            );
            (entry, None)
        }
    }
}

pub fn start_active_scan(
    shared: Arc<Shared>,
    entry: HistEntry,
    oob: &[(String, String, String)],
    smtp: &[SmtpOob],
) {
    start_active_scan_collecting(shared, entry, oob, smtp, 0);
}

/// `collect_gen` is the REST API collection this audit may write, or 0 when
/// the scan is not an API task. Reports pass that generation through, so a
/// desktop scan cannot fill an API task's collection.
pub fn start_active_scan_collecting(
    shared: Arc<Shared>,
    entry: HistEntry,
    oob: &[(String, String, String)],
    smtp: &[SmtpOob],
    collect_gen: u64,
) {
    // #1428: busy means a scan already holds this caller's run; another
    // task's scan does not stop this one.
    if shared.scan.run().is_busy() {
        shared.event(
            Level::Warn,
            "scan.busy",
            "Scanner: a scan is already running",
            &[],
        );
        return;
    }
    if !audit_can_run(&shared) {
        return;
    }
    // Here, because every audit comes by: a crawl's, a queued task's, an API
    // collection's and a single request's.
    let mut entry = entry;
    crate::net::show_rule_token(&shared, &mut entry);
    let (entry, plain) = one_piece(&shared, entry);
    let entry = grpc_view(&shared, entry);
    let req = String::from_utf8_lossy(&entry.req_raw).into_owned();
    let parts = util::parse_http(&entry.req_raw);
    let host_header = util::get_header(&parts.headers, "Host").unwrap_or_default();
    if host_header.is_empty() {
        shared.event(
            Level::Warn,
            "scan.missing_host",
            "Scanner: selected request has no Host header",
            &[],
        );
        return;
    }
    let (host, port) = net::split_h_p(&host_header, entry.port);
    let config = crate::scan_config::run_config(&shared).lock().clone();
    let mut all = audit_points(&req, &config);
    all.extend(super::extension_points(&shared, &entry, &config));
    let points: Vec<InsertionPoint> = crate::scan::audit_ranges::restrict_running(
        &shared,
        &entry.req_raw,
        plain.as_ref(),
        &req,
        all,
    );
    if points.is_empty() {
        // Burp still runs its per-request and per-host checks (CORS,
        // path-relative style sheets, OpenAPI discovery) on such requests.
        shared.event(
            Level::Info,
            "scan.no_points",
            "Scanner: running per-request and per-host checks only",
            &[],
        );
    }
    // Claim the scanner before touching its progress: a refused second
    // scan must not reset the running one's counters.
    let Some((guard, host_scope)) = crate::host_probe_state::admit(&shared) else {
        shared.event(
            Level::Warn,
            "scan.busy",
            "Scanner: a scan is already running",
            &[],
        );
        return;
    };
    super::bcheck_checks::reset_scan_state(&shared);
    // #1031: the Dashboard's Active phase and Insertion points for the item.
    let audit_id = entry.id;
    let records = super::audit_record::AuditRecords::of(&shared);
    // A scan on its own is a new audit of the item, so it is timed anew; a
    // batch has reset the record when it queued the item.
    let batched = shared.scan.run().stored.in_batch();
    records.update(audit_id, |r| {
        if !batched {
            r.started = None;
        }
        r.active = Some(super::audit_record::Phase::Running);
        r.points = points.iter().map(|p| p.describe()).collect();
        r.scanned = 0;
    });
    // The stored-input store lives for one scan run: this scan, or the
    // batch (task, crawl) it belongs to.
    if !shared.scan.run().stored.in_batch() {
        shared.scan.run().stored.clear();
        crate::scan::scan_dedup_of(&shared).reset_dom();
    }
    let item = shared
        .scan
        .run()
        .stored
        .add_item(webprobe_stored::stored::Item {
            entry: entry.clone(),
            req: req.clone(),
            host: host.clone(),
            port,
            https: entry.https,
        });
    let mut oob = oob.to_vec();
    oob.extend(oob_for_extension_points(&shared, &points, &config));
    let planned = planned_progress(&entry, points.len(), oob.len());
    (shared.scan.run()).set_progress(Counting::Requests, 0, planned);
    // A parallel item worker's run shares its batch's stop token: clearing
    // it here could undo a Stop pressed while another item was starting.
    if shared.scan.run().parent.is_none() {
        shared.scan.run().stop.store(false, Ordering::SeqCst);
    }
    shared.scan.direct.store(
        shared.scan.running_task.load(Ordering::SeqCst) == 0,
        Ordering::SeqCst,
    );
    shared.event(
        Level::Info,
        "scan.started",
        "Scanner: active scan started",
        &[Field::Count("insertion_points", points.len() as u64)],
    );

    let settings = Settings {
        speed: ScanSpeed::from_u8(crate::scan_config::run_speed(&shared)),
        accuracy: webprobe_variations::Accuracy::from_u8(crate::scan_config::run_accuracy(&shared)),
    };
    let smtp = smtp.to_vec();
    // Async Phase 1 (issue #42): the scan body is one engine task on the
    // runtime; the blocking checks (extension hooks included) run in
    // `spawn_blocking`. Abort cannot interrupt a started blocking body;
    // its cooperative stop checks end it after in-flight calls return.
    // The engine runs the body on a pool thread: carry the caller's send
    // context (its task run included, #1428) there, and watch that run's stop.
    let caller = crate::net::SendContext::capture();
    let flag = shared.scan.run();
    webprobe_rt::rt::engine().spawn_engine(
        "scan",
        move || flag.stop.load(Ordering::SeqCst),
        move || {
            let _caller = caller.install();
            let _tool = crate::net::tool_scope("Scanner");
            let _audited = crate::net::audit_of(&entry.req_raw);
            // scanner.audit_project_option_overrides: the audit's own timeouts,
            // carried to worker threads with the send context.
            let _timeouts = crate::scan_config::enter_run(&shared);
            // The guard releases the scanner however this thread ends: a
            // panicking check used to leave it claimed, so every later scan was
            // refused and the task runner waited forever.
            let _guard = guard;
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let cx = ScanCtx::start(
                    shared.clone(),
                    entry,
                    req,
                    parts,
                    host,
                    port,
                    settings,
                    oob,
                    smtp,
                    item,
                    host_scope,
                    collect_gen,
                );
                let on_scanned = || records.update(audit_id, |r| r.scanned += 1);
                (active_checks_registered().with_beside_checks)(&cx, &mut || {
                    (active_checks_registered().run_stored_seeding)(&cx, &points);
                    let failed = if crate::resource_pool::run_concurrency(&shared) > 1 {
                        // AR-05: the request-level checks do not wait for the
                        // insertion points; they run beside them.
                        let context = crate::net::SendContext::capture();
                        std::thread::scope(|scope| {
                            scope.spawn(|| {
                                let _worker = webprobe_support::util::enter_worker("scan-request");
                                let _context = context.install();
                                (active_checks_registered().run_request_checks)(&cx);
                            });
                            (active_checks_registered().run_point_checks_counted)(
                                &cx,
                                &points,
                                &on_scanned,
                            )
                        })
                    } else {
                        let failed = (active_checks_registered().run_point_checks_counted)(
                            &cx,
                            &points,
                            &on_scanned,
                        );
                        (active_checks_registered().run_request_checks)(&cx);
                        failed
                    };
                    // scanner.modifying_parameter_locations.
                    let config = crate::scan_config::run_config(&shared).lock().clone();
                    let failed = super::moved_params::run_moved_points(&cx, &config) || failed;
                    shared
                        .scan
                        .run()
                        .item_failed
                        .store(failed, Ordering::SeqCst);
                    (active_checks_registered().run_extension_checks)(&cx, &points);
                    super::bcheck_checks::run_bcheck_checks(&cx, &points);
                });
                // A scan on its own runs stage A4 now; a batch runs it once its
                // last item is done (`run_stored_stage_claimed`).
                if !shared.scan.run().stored.in_batch() {
                    (active_checks_registered().run_stored_stage)(&shared, collect_gen);
                    (active_checks_registered().run_access_stage)(&shared, collect_gen);
                    (active_checks_registered().run_dom_stored_stage)(&shared, collect_gen);
                }
            }));
            let stopped = run.is_err() || shared.scan.run().stop.load(Ordering::SeqCst);
            records.update(audit_id, |r| {
                r.active = Some(if stopped {
                    super::audit_record::Phase::Stopped
                } else {
                    super::audit_record::Phase::Done
                });
            });
            if run.is_err() {
                shared.event(
                    Level::Error,
                    "scan.failed",
                    "Scanner: the scan stopped on an internal error",
                    &[],
                );
                webprobe_support::notice::toast(
                    webprobe_support::notice::Level::Error,
                    "Active scan stopped on an internal error. See the diagnostic event code.",
                );
                return;
            }
            drop(_guard);
            let shared = &shared;
            shared.event(
                Level::Info,
                "scan.finished",
                "Scanner: active scan finished",
                &[],
            );
            // The batch's task says when all of it is done (#2200).
            if !batched {
                let found = shared.issues.lock().len();
                webprobe_support::notice::toast(
                    webprobe_support::notice::Level::Success,
                    format!("Active scan finished. The report now holds {found} issue(s) in total"),
                );
            }
        },
    );
}

/// Required-Limits synchronous engine adapter for isolated lifecycle fixtures.
/// No production caller or default policy selects it. Returns the exact
/// finalization obligation to the caller rather than hiding A4 in Drop.
#[cfg(test)]
pub struct ExperimentalEngine {
    shared: Arc<Shared>,
    coordinator: Arc<crate::scan_lifecycle::Coordinator>,
}
#[cfg(test)]
pub struct AcceptedAudit {
    /// Audit phase only, never finalization or overall scan success.
    pub audit_phase_completion: crate::scan_lifecycle::Finish,
    pub error: Option<crate::scan_lifecycle::AdmissionError>,
    pub handoff: Result<crate::scan_lifecycle::Handoff, crate::scan_lifecycle::AdmissionError>,
}
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub enum BatchOutcome {
    PendingFinalization,
    Incomplete,
}
#[cfg(test)]
pub struct AcceptedBatch {
    pub completed_items: usize,
    /// Explicit conservative policy: failure cancels every adopted lease of
    /// the same logical owner, not only this batch's work.
    pub shared_owner_cancelled: bool,
    pub audit_phase_completion: crate::scan_lifecycle::Finish,
    pub outcome: BatchOutcome,
    pub error: Option<crate::scan_lifecycle::AdmissionError>,
    pub handoff: Result<crate::scan_lifecycle::Handoff, crate::scan_lifecycle::AdmissionError>,
}
#[cfg(test)]
impl ExperimentalEngine {
    pub fn new(
        shared: Arc<Shared>,
        limits: crate::scan_budget::Limits,
    ) -> Result<Self, crate::scan_lifecycle::AdmissionError> {
        let coordinator = crate::scan_lifecycle::Coordinator::new(shared.clone(), limits)?;
        Ok(Self {
            shared,
            coordinator,
        })
    }
    pub fn open(
        &self,
    ) -> Result<crate::scan_lifecycle::Batch, crate::scan_lifecycle::AdmissionError> {
        self.coordinator.open()
    }
    /// Explicit parameterized batch caller. Every accepted path discharges
    /// its lease through finish; no Item rejection is counted as successful.
    pub fn audit_batch(
        &self,
        entries: Vec<HistEntry>,
    ) -> Result<AcceptedBatch, crate::scan_lifecycle::AdmissionError> {
        self.audit_batch_before_finish(entries, || {})
    }
    /// Fixture-only close barrier, not a runtime callback boundary.
    pub fn audit_batch_before_finish(
        &self,
        entries: Vec<HistEntry>,
        before_finish: impl FnOnce(),
    ) -> Result<AcceptedBatch, crate::scan_lifecycle::AdmissionError> {
        use crate::scan_lifecycle::{Finish, Handoff};
        let batch = self.open()?;
        let mut result = AcceptedBatch {
            completed_items: 0,
            shared_owner_cancelled: false,
            audit_phase_completion: Finish::Complete,
            outcome: BatchOutcome::PendingFinalization,
            error: None,
            handoff: Ok(Handoff::Joined),
        };
        for entry in entries {
            match self.audit(entry) {
                Ok(accepted) => {
                    if accepted.audit_phase_completion == Finish::Complete {
                        result.completed_items += 1
                    } else {
                        result.audit_phase_completion = Finish::Incomplete;
                    }
                    if let Some(error) = accepted.error {
                        result.error = Some(error);
                    }
                    match accepted.handoff {
                        Ok(Handoff::Joined) => {}
                        Ok(Handoff::Finalize(_)) => {
                            result.audit_phase_completion = Finish::Incomplete;
                            result.error = Some(crate::scan_lifecycle::AdmissionError::Internal);
                            break;
                        }
                        Err(error) => {
                            result.error = Some(error);
                            result.audit_phase_completion = Finish::Incomplete;
                            break;
                        }
                    }
                    if result.audit_phase_completion == Finish::Incomplete {
                        break;
                    }
                }
                Err(error) => {
                    result.error = Some(error);
                    result.audit_phase_completion = Finish::Incomplete;
                    break;
                }
            }
        }
        if result.audit_phase_completion == Finish::Incomplete {
            result.shared_owner_cancelled = true;
            batch.context().cancel_handle().cancel();
            self.shared.log("Experimental batch incomplete: cancelling the shared logical owner, including all adopted leases");
        }
        if result.audit_phase_completion == Finish::Incomplete {
            result.outcome = BatchOutcome::Incomplete;
        }
        before_finish();
        result.handoff = batch.finish();
        if let Err(error) = result.handoff {
            result.audit_phase_completion = Finish::Incomplete;
            result.error = Some(error);
            result.outcome = BatchOutcome::Incomplete;
        }
        Ok(result)
    }
    pub fn audit(
        &self,
        entry: HistEntry,
    ) -> Result<AcceptedAudit, crate::scan_lifecycle::AdmissionError> {
        self.audit_after_admission(entry, || {})
    }
    /// Deterministic fixture barrier, not a production callback hook.
    pub fn audit_after_admission(
        &self,
        entry: HistEntry,
        admitted: impl FnOnce(),
    ) -> Result<AcceptedAudit, crate::scan_lifecycle::AdmissionError> {
        use crate::scan_lifecycle::{AdmissionError, ExecutionContext};
        let shared = &self.shared;
        let entry = grpc_view(shared, entry);
        let parts = util::parse_http(&entry.req_raw);
        let host_header = util::get_header(&parts.headers, "Host")
            .filter(|h| !h.is_empty())
            .ok_or(AdmissionError::InvalidRequest)?;
        let (host, port) = net::split_h_p(&host_header, entry.port);
        let req = String::from_utf8_lossy(&entry.req_raw).into_owned();
        let (a, legacy, item) = self.coordinator.admit(webprobe_stored::stored::Item {
            entry: entry.clone(),
            req: req.clone(),
            host: host.clone(),
            port,
            https: entry.https,
        })?;
        admitted();
        // Admission succeeds before changing the accepted run's UI flags.
        shared.scan.run().done.store(0, Ordering::SeqCst);
        let context = ExecutionContext::Legacy(legacy.clone());
        let _expected = match net::scanner_io::ExpectedScanner.install() {
            Ok(v) => v,
            Err(_) => {
                a.mark_incomplete();
                return Ok(AcceptedAudit {
                    audit_phase_completion: crate::scan_lifecycle::Finish::Incomplete,
                    error: Some(AdmissionError::Internal),
                    handoff: a.complete(),
                });
            }
        };
        let installed = match context.enter(shared) {
            Ok(i) => i,
            Err(_) => {
                a.mark_incomplete();
                return Ok(AcceptedAudit {
                    audit_phase_completion: crate::scan_lifecycle::Finish::Incomplete,
                    error: Some(AdmissionError::Internal),
                    handoff: a.complete(),
                });
            }
        };
        let _tool = net::tool_scope("Scanner");
        // scanner.audit_project_option_overrides: the audit's own timeouts,
        // carried to worker threads with the send context.
        let _timeouts = crate::scan_config::enter_run(shared);
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let config = crate::scan_config::run_config(shared).lock().clone();
            let mut points = audit_points(&req, &config);
            points.extend(super::extension_points(shared, &entry, &config));
            let settings = Settings {
                speed: ScanSpeed::from_u8(crate::scan_config::run_speed(shared)),
                accuracy: webprobe_variations::Accuracy::from_u8(crate::scan_config::run_accuracy(
                    shared,
                )),
            };
            let cx = ScanCtx::start(
                shared.clone(),
                entry,
                req,
                parts,
                host,
                port,
                settings,
                Vec::new(),
                Vec::new(),
                item,
                legacy.owner,
                0,
            );
            let baseline_complete = cx.baseline.resp.is_some();
            (active_checks_registered().with_beside_checks)(&cx, &mut || {
                (active_checks_registered().run_stored_seeding)(&cx, &points);
                (active_checks_registered().run_point_checks)(&cx, &points);
                (active_checks_registered().run_request_checks)(&cx);
                super::moved_params::run_moved_points(&cx, &config);
                (active_checks_registered().run_extension_checks)(&cx, &points);
            });
            baseline_complete
        }));
        drop(installed);
        let completion = if matches!(run, Ok(true))
            && context.validate(shared).is_ok()
            && !shared.scan.run().stop.load(Ordering::SeqCst)
        {
            crate::scan_lifecycle::Finish::Complete
        } else {
            a.mark_incomplete();
            crate::scan_lifecycle::Finish::Incomplete
        };
        Ok(AcceptedAudit {
            audit_phase_completion: completion,
            error: if run.is_err() {
                Some(AdmissionError::Internal)
            } else {
                None
            },
            handoff: a.complete(),
        })
    }
}

/// The progress bar's total for a scan: fifteen probes per insertion point,
/// one baseline, one oob probe per payload, the scan-level probes, the
/// stored-echo pass, up to eight CORS origins and the per-host OpenAPI
/// paths, plus up to three CSRF variants (remove / empty / static token)
/// when the request qualifies. An estimate; checks advance it as they go.
pub fn planned_progress(entry: &HistEntry, points: usize, oob: usize) -> usize {
    let total =
        points * 16 + 1 + oob + 5 + 8 + webprobe_analysis::burp_checks::openapi_paths(false).len();
    let csrf_parts = util::parse_http(&entry.req_raw);
    let csrf_ct = util::get_header(&csrf_parts.headers, "Content-Type").unwrap_or_default();
    let csrf_body =
        String::from_utf8_lossy(&entry.req_raw[csrf_parts.head_len.min(entry.req_raw.len())..])
            .into_owned();
    let csrf_total = if csrf_applicable(&csrf_parts.method, &csrf_ct, &csrf_parts.headers)
        && csrf_ct
            .to_ascii_lowercase()
            .contains("x-www-form-urlencoded")
        && !csrf_body.trim().is_empty()
        && !strip_csrf_params(&csrf_body).1.is_empty()
    {
        3
    } else {
        0
    };
    total + csrf_total
}

/// The raw header lines of a response (status line excluded), split on CR,
/// LF or CRLF, so a bare CR or LF injected by the probe is visible too.
/// Burp's "Crawl and audit": crawl from each start URL, then audit every
/// auditable item found (passive checks, then the active scan), one at a
/// time. Blocks until done; call from a worker thread.
/// Actively audit these items one after another on a background thread
/// (Burp's "Actively scan this host / branch"). Stops when the scan is
/// stopped; draws Collaborator payloads from the pool like Crawl & Audit.
pub fn audit_entries(shared: Arc<Shared>, entries: Vec<HistEntry>) {
    // Queued as a Dashboard task: it runs after any scan already queued and
    // can be paused, resumed and cancelled there.
    let name = match entries.as_slice() {
        [one] => format!("Active scan of {}{}", net::history_host(one), one.path),
        many => format!("Active scan of {} items", many.len()),
    };
    crate::tasks::enqueue(&shared, name, crate::tasks::TaskKind::Audit(entries));
}

/// Pooled payloads for the points that extensions provide. `oob` came with
/// the scan, from the request alone, and has none for them.
fn oob_for_extension_points(
    shared: &Shared,
    points: &[InsertionPoint],
    config: &crate::scan_config::ScanConfig,
) -> Vec<(String, String, String)> {
    let Some(first) = (points.iter()).position(|p| matches!(p.kind, IpKind::Extension(_))) else {
        return Vec::new();
    };
    let speed = ScanSpeed::from_u8(crate::scan_config::run_speed(shared));
    let mut slots = (active_checks_registered().slots_for)(points, config, speed);
    // They are the last points (see `extension_points`).
    slots.retain(|slot| {
        let point = slot.strip_prefix('#').and_then(|s| s.split_once(':'));
        point.is_some_and(|(at, _)| at.parse().is_ok_and(|at: usize| at >= first))
    });
    let _wanted = shared.oob.want();
    pooled_for(shared, slots)
}

/// One pre-minted Collaborator payload per out-of-band slot of this request,
/// taken from the pool (a front end with a Collaborator stocks it; a headless
/// run has none). When the pool runs short the remaining slots get none and
/// the scan log says so: those out-of-band checks are skipped, not silently.
pub fn pooled_oob(shared: &Shared, req_raw: &[u8]) -> Vec<(String, String, String)> {
    pooled_for(shared, oob_slots(shared, req_raw))
}

/// One pooled payload for each of `slots`, as far as the pool goes.
fn pooled_for(shared: &Shared, slots: Vec<String>) -> Vec<(String, String, String)> {
    if slots.is_empty() {
        return Vec::new();
    }
    // Wake the front end now so it stocks the pool on its next frame.
    shared.wake();
    let ids = shared
        .oob
        .take(slots.len(), std::time::Duration::from_millis(1500));
    if ids.len() < slots.len() && !ids.is_empty() {
        shared.event(
            Level::Warn,
            "scan.oob.shortage",
            "Scanner: Collaborator pool is short; probes skipped",
            &[
                Field::Count("available", ids.len() as u64),
                Field::Count("wanted", slots.len() as u64),
                Field::Count("skipped", (slots.len() - ids.len()) as u64),
            ],
        );
    }
    slots
        .into_iter()
        .zip(ids)
        .map(|(slot, (token, dns))| (slot, token, dns))
        .collect()
}

/// Burp's SMTP header injection pairs for a plain audit (F-05, #1299): two
/// pooled payloads per URL parameter, as "Do active scan" mints them, when
/// the pooled payloads can receive mail. Empty otherwise, or when the pool
/// cannot cover every parameter.
pub fn pooled_smtp(shared: &Shared, req_raw: &[u8]) -> Vec<SmtpOob> {
    if !shared.oob.mail() {
        return Vec::new();
    }
    let parts = util::parse_http(req_raw);
    let names: Vec<String> = query_params(&parts.path)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    shared.wake();
    let ids = shared
        .oob
        .take(names.len() * 2, std::time::Duration::from_millis(1500));
    if ids.len() < names.len() * 2 {
        return Vec::new();
    }
    names
        .into_iter()
        .zip(ids.chunks(2))
        .map(|(param, pair)| SmtpOob {
            param,
            simple: pair[0].clone(),
            enclosed: pair[1].clone(),
        })
        .collect()
}

/// Stage A4 for a batch whose items are all audited: wait for the last
/// item's scan, claim the scanner for the stage (stop, pause and progress
/// work as in any scan) and run the stored checks over the batch's pairs.
pub fn run_stored_stage_claimed(shared: &Arc<Shared>) {
    run_stored_stage_claimed_for(shared, 0);
}

fn run_stored_stage_claimed_for(shared: &Arc<Shared>, collect_gen: u64) {
    shared.scan.wait_idle(None);
    // Nothing was submitted for storing: nothing can come back.
    if !shared.scan.run().stored.has_tokens() {
        return;
    }
    let Some(guard) = webprobe_scan_state::scan_run::try_claim(&shared.scan) else {
        return;
    };
    let run = shared.scan.run();
    let planned = run.stored.pairs().len() * 30 + run.stored.items().len();
    run.set_progress(Counting::Requests, 0, planned);
    let _tool = crate::net::tool_scope("Scanner");
    // scanner.audit_project_option_overrides: the audit's own timeouts,
    // carried to worker threads with the send context.
    let _timeouts = crate::scan_config::enter_run(shared);
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Pages audited before the item that stored into them.
        (active_checks_registered().sweep_retrievals)(shared, collect_gen);
        (active_checks_registered().run_stored_stage)(shared, collect_gen);
        // Sessions of every item are known only now.
        (active_checks_registered().run_access_stage)(shared, collect_gen);
        // Stored tokens are back in place: pages that render them.
        (active_checks_registered().run_dom_stored_stage)(shared, collect_gen)
    }));
    if run.is_err() {
        shared.event(
            Level::Error,
            "scan.stored.failed",
            "Scanner: stored input stage stopped on an internal error",
            &[],
        );
    }
    drop(guard);
}

/// Holds the stored-input store open across a batch's items and runs stage
/// A4 when the batch ends, however it ends. A batch inside another (a crawl
/// run as a task) leaves both to the outer one.
pub struct StoredBatch {
    shared: Arc<Shared>,
    opened: bool,
    host_owner: crate::host_probe_state::BatchOwner,
    /// REST API collection this batch may write, or 0 for any other scan.
    collect_gen: u64,
}

impl StoredBatch {
    /// A task's batch; `fresh_crawl` when the task crawls.
    pub fn open(shared: &Arc<Shared>, fresh_crawl: bool) -> StoredBatch {
        Self::open_with(shared, fresh_crawl, 0)
    }
    fn open_with(shared: &Arc<Shared>, fresh_crawl: bool, collect_gen: u64) -> StoredBatch {
        let host_owner = crate::host_probe_state::open_batch(shared, fresh_crawl);
        let opened = shared.scan.run().stored.open_batch();
        if opened {
            crate::scan::scan_dedup_of(shared).reset_dom();
        }
        StoredBatch {
            host_owner,
            shared: shared.clone(),
            opened,
            collect_gen,
        }
    }
}

// ================= G.11 reflected manipulation contexts (burp.Zb_5 / Zcpt) =================

/// Where in a response a probe reflection landed: the subset of burp.Zcpt's
/// context identification the G.11 families select on (Zbf4.java:25-35
/// preserves the same contexts in the report).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum G11Context {
    /// Inside the value of `attr` on `tag`; `attrs` carries every
    /// attribute of that tag (names lowercased).
    Attr {
        tag: String,
        attr: String,
        attrs: Vec<(String, String)>,
    },
    /// Text inside a <style> element.
    StyleText,
    /// Text inside a <script> element.
    JsText,
    /// In the response head (a header value).
    Head,
    /// Anything else (HTML text, comments, tag names).
    Other,
}

impl G11Context {
    /// The report's context wording (burp.Zbf4).
    pub fn describe(&self) -> String {
        match self {
            G11Context::Attr { tag, attr, .. } => {
                format!("the {attr} attribute of a <{tag}> element")
            }
            G11Context::StyleText => "a <style> element".to_string(),
            G11Context::JsText => "a JavaScript string".to_string(),
            G11Context::Head => "a response header".to_string(),
            G11Context::Other => "the response body".to_string(),
        }
    }
}

/// HTML elements with no end tag; they are never pushed onto the
/// open-tag stack.
const VOID_TAGS: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// The context of one body position: the open-tag stack at `pos`, and an
/// attribute match when `pos` is inside a quoted or unquoted value.
fn g11_body_context(body: &str, pos: usize) -> G11Context {
    let b = body.as_bytes();
    let mut open: Vec<String> = Vec::new();
    let mut i = 0;
    while i < pos && i < b.len() {
        // Raw-text elements: everything up to their close tag is text,
        // never markup, so a '<' in script or style text is not a tag.
        if let Some(top) = open.last()
            && (top == "script" || top == "style")
        {
            let close = format!("</{top}");
            match body[i..].to_ascii_lowercase().find(&close) {
                // Already at the close tag: parse it normally below.
                Some(0) => {}
                // Re-check the loop condition: the jump may pass pos.
                Some(rel) => {
                    i += rel;
                    continue;
                }
                None => break,
            }
        }
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        if body[i..].starts_with("<!--") {
            i = body[i + 4..]
                .find("-->")
                .map(|x| x + i + 7)
                .unwrap_or(b.len());
            continue;
        }
        let gt_scan = &body[i..];
        let mut gt = b.len();
        // A tag's '>' can hide inside a quoted attribute value. As in the
        // HTML tokenizer, a quote opens a value only right after '=' (and
        // whitespace); anywhere else it is an ordinary character, so a
        // stray quote in a stored value does not swallow later tags
        // (RV-19: a link manipulation reported in place of form action
        // hijacking on a page listing stored values).
        let mut q: Option<u8> = None;
        let mut after_eq = false;
        for (off, ch) in gt_scan.bytes().enumerate().skip(1) {
            match (q, ch) {
                (Some(qc), c) if c == qc => q = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') if after_eq => {
                    q = Some(ch);
                    after_eq = false;
                }
                (None, b'>') => {
                    gt = i + off;
                    break;
                }
                (None, b'=') => after_eq = true,
                (None, c) if c.is_ascii_whitespace() => {}
                (None, _) => after_eq = false,
            }
        }
        if gt == b.len() {
            break;
        }
        let closing = body.get(i + 1..i + 2) == Some("/");
        let name_start = i + 1 + usize::from(closing);
        let name_len = body[name_start..gt]
            .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
            .unwrap_or(gt - name_start);
        let tag = body[name_start..name_start + name_len].to_ascii_lowercase();
        // Walk the attributes in one pass, then match the position: the
        // Attr result must carry the tag's full attribute list whichever
        // order they appear in.
        let mut j = name_start + name_len;
        let mut spans: Vec<(String, usize, usize)> = Vec::new();
        while j < gt {
            while j < gt && (b[j].is_ascii_whitespace() || b[j] == b'/') {
                j += 1;
            }
            let ns = j;
            while j < gt && !b[j].is_ascii_whitespace() && b[j] != b'=' && b[j] != b'/' {
                j += 1;
            }
            let name = body[ns..j].to_ascii_lowercase();
            while j < gt && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < gt && b[j] == b'=' {
                j += 1;
                while j < gt && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                let (vs, ve) = if j < gt && (b[j] == b'"' || b[j] == b'\'') {
                    let qc = b[j];
                    let vs = j + 1;
                    let mut ve = vs;
                    // HTML attribute values have no escape mechanism: the
                    // next matching quote closes the value, backslash or
                    // not.
                    while ve < gt && b[ve] != qc {
                        ve += 1;
                    }
                    j = (ve + 1).min(gt);
                    (vs, ve)
                } else {
                    let vs = j;
                    while j < gt && !b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    (vs, j)
                };
                if !name.is_empty() {
                    spans.push((name, vs, ve));
                }
            } else if !name.is_empty() {
                spans.push((name, 0, 0));
            }
        }
        if let Some((name, _, _)) = spans.iter().find(|(_, vs, ve)| pos >= *vs && pos < *ve) {
            let attrs = spans
                .iter()
                .map(|(k, vs, ve)| (k.clone(), body[*vs..*ve].to_string()))
                .collect();
            return G11Context::Attr {
                tag,
                attr: name.clone(),
                attrs,
            };
        }
        if closing {
            if let Some(k) = open.iter().rposition(|t| *t == tag) {
                open.truncate(k);
            }
        } else if !tag.is_empty()
            && !VOID_TAGS.contains(&tag.as_str())
            && !body[i..gt].trim_end().ends_with('/')
        {
            open.push(tag);
        }
        i = gt + 1;
    }
    if open.iter().any(|t| t == "style") {
        G11Context::StyleText
    } else if open.iter().any(|t| t == "script") {
        G11Context::JsText
    } else {
        G11Context::Other
    }
}

/// Classify at most 32 occurrences of `probe` (burp.Zcpt).
/// Each body classification scans its prefix, so bound target-controlled work.
/// Later reflections may be missed rather than allowing quadratic amplification.
pub fn g11_contexts(resp: &[u8], probe: &str) -> Vec<G11Context> {
    if probe.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(resp);
    // Locate the head/body split in the lossy string, not the raw bytes:
    // invalid UTF-8 before it would otherwise shift every body offset.
    // Both the CRLF and the LF-only form split the head, as
    // util::find_head_end does.
    let head_end = text
        .find("\r\n\r\n")
        .map(|x| x + 4)
        .or_else(|| text.find("\n\n").map(|x| x + 2))
        .unwrap_or(0);
    let mut out = Vec::new();
    let mut start = 0;
    while out.len() < 32 && start + probe.len() <= text.len() {
        let Some(at) = text[start..].find(probe).map(|p| p + start) else {
            break;
        };
        out.push(if at < head_end {
            G11Context::Head
        } else {
            g11_body_context(&text[head_end..], at - head_end)
        });
        start = at + probe.len();
    }
    out
}

fn g11_token(n: usize) -> String {
    use rand::Rng;
    let mut g = rand::thread_rng();
    (0..n)
        .map(|_| (b'a' + g.gen_range(0..26)) as char)
        .collect()
}

/// The CSS injection probe: one plain token (burp.Zw0x; the CSS-specific
/// payload literal is stripped, not established).
pub fn g11_css_probes() -> Vec<String> {
    vec![g11_token(8)]
}

/// The HPP probe (burp.Zpy1.Zh): `<random3>&<random3>=1`. The suffix is
/// Zpy1's static string, read from the loaded class of build 51467. Burp
/// puts a '?' in front when Zpy1 is built with its flag set; which caller
/// sets it was not traced, so that form is not sent.
pub fn g11_hpp_probes() -> Vec<String> {
    vec![format!("{}&{}=1", g11_token(3), g11_token(3))]
}

/// The form action probe: a random URL (burp.Zc51).
pub fn g11_form_action_probes() -> Vec<String> {
    vec![format!("https://{}.example/{}", g11_token(8), g11_token(6))]
}

/// The link manipulation probes (burp.Zpyp.java:13-33, established
/// literals): one random host/path under each of the four scheme prefixes.
pub fn g11_link_probes() -> Vec<String> {
    let url = format!("{}.example/{}", g11_token(8), g11_token(6));
    ["http://", "https://", "//", "\\/"]
        .iter()
        .map(|p| format!("{p}{url}"))
        .collect()
}

/// The CSS family's reflection-context selector (burp.Zw0x; the decoded
/// applicable map's link/rel/stylesheet entries).
pub fn g11_css_match(c: &G11Context) -> bool {
    match c {
        G11Context::StyleText => true,
        G11Context::Attr { attr, .. } if attr == "style" => true,
        G11Context::Attr { tag, attr, attrs } if tag == "link" && attr == "href" => {
            // rel is a space-separated token list: an exact token match,
            // not a substring ("preload-stylesheet" is not a stylesheet).
            attrs.iter().any(|(k, v)| {
                k == "rel"
                    && v.to_ascii_lowercase()
                        .split_whitespace()
                        .any(|t| t == "stylesheet")
            })
        }
        _ => false,
    }
}

/// The form action family's selector (burp.Zc51): a <form>'s action or
/// any element's formaction attribute.
pub fn g11_form_action_match(c: &G11Context) -> bool {
    matches!(c, G11Context::Attr { tag, attr, .. } if (tag == "form" && attr == "action") || attr == "formaction")
}

/// Stored G.11 rounds (burp.Zpqv): each probe goes to the pair's
/// injection item, the retrieval item's own request is replayed after it,
/// and `hit` classifies the retrieval response. Returns the first
/// matching (probe, description).
pub fn run_g11_stored<S, R, H>(
    probes: &[String],
    mut send: S,
    mut retrieve: R,
    hit: H,
) -> Option<(String, String)>
where
    S: FnMut(&str) -> Option<Vec<u8>>,
    R: FnMut() -> Option<Vec<u8>>,
    H: Fn(&[u8], &str) -> Option<String>,
{
    for p in probes {
        // A failed send or retrieval skips that probe, not the rest: one
        // transient failure must not suppress the other probes' hits.
        if send(p).is_none() {
            continue;
        }
        let Some(resp) = retrieve() else { continue };
        if let Some(what) = hit(&resp, p) {
            return Some((p.clone(), what));
        }
    }
    None
}

/// Stored link manipulation's hit: the injected URL must come back as the
/// site or path of a link or redirect of the retrieval response.
pub fn g11_link_stored_hit(resp: &[u8], probe: &str) -> Option<String> {
    let target = led_elsewhere(resp, probe)?;
    // A form's target and a script or frame source are other families'
    // positions (burp.Zi9s: map ZK is form action, map Zn the script-like
    // resources; link manipulation is map ZV, which has neither). When the
    // probe came back only there, it is not link manipulation, and saying
    // so here would keep the right family from being reported.
    let contexts = g11_contexts(resp, probe);
    if !contexts.is_empty()
        && contexts
            .iter()
            .all(|c| g11_form_action_match(c) || g11_script_resource_match(c))
    {
        return None;
    }
    Some(format!("the link/redirect target {target:?}"))
}

/// burp.Zi9s map Zn (read from the loaded class of build 51467): positions
/// that load script or a framed document. Not link manipulation.
pub fn g11_script_resource_match(c: &G11Context) -> bool {
    let G11Context::Attr { tag, attr, attrs } = c else {
        return false;
    };
    match (tag.as_str(), attr.as_str()) {
        ("iframe" | "embed" | "frame", "src") => true,
        ("script", "src" | "href" | "xlink:href") => true,
        ("applet", "code" | "codebase" | "archive" | "object") => true,
        ("object", "code" | "data" | "codebase") => true,
        ("link", "href") => attrs.iter().any(|(k, v)| {
            k == "rel"
                && v.to_ascii_lowercase()
                    .split_whitespace()
                    .any(|t| t == "import")
        }),
        _ => false,
    }
}

/// The stored CSS hit: the probe's reflection context in
/// the retrieval response, per the family's selector.
pub fn g11_stored_context_hit(
    resp: &[u8],
    probe: &str,
    matches: impl Fn(&G11Context) -> bool,
) -> Option<String> {
    g11_contexts(resp, probe)
        .into_iter()
        .find(|c| matches(c))
        .map(|c| c.describe())
}

/// CSS injection (reflected), burp.Zb_5's selector -> Zw0x (KB 00501300):
/// a token injected at the point must reflect in a CSS position: <style>
/// text, a style attribute, or the href of a <link rel=stylesheet>. The
/// CSS-specific payload literal (Zi9s initializer) and the full
/// applicable-tag map are stripped from the jar (not established), so the
/// probe is a plain token and detection is purely contextual; REPLACE
/// mode only (Burp also tries APPEND).
/// Returns (payload, context description, response).
pub fn run_css_reflected<F: FnMut(&str) -> Option<Vec<u8>>>(
    _value: &str,
    _baseline: &[u8],
    mut send: F,
) -> Option<(String, String, Vec<u8>)> {
    let token = g11_css_probes().remove(0);
    let resp = send(&token)?;
    let cx = g11_contexts(&resp, &token)
        .into_iter()
        .find(g11_css_match)?;
    Some((token, cx.describe(), resp))
}

/// Client-side HTTP parameter pollution (reflected): `a&b=1` in place of the
/// value adds a parameter to a link, a form target or a redirect of the page
/// (see [`added_parameter`]). When `baseline` passes the value on in a query,
/// the pair is also tried behind the value, for a page that checks how it
/// starts.
pub fn run_hpp_reflected<F: FnMut(&str) -> Option<Vec<u8>>>(
    value: &str,
    baseline: &[u8],
    mut send: F,
) -> Option<(String, String, Vec<u8>)> {
    let pair = g11_hpp_probes().remove(0);
    let mut probe = |payload: String| {
        let resp = send(&payload)?;
        let what = added_parameter(&resp, &pair)?;
        Some((payload, what, resp))
    };
    probe(pair.clone())
        .or_else(|| query_holds(baseline, value).then(|| probe(format!("{value}{pair}")))?)
}

/// Form action hijacking (reflected): an injected URL becomes the place a form
/// is sent to, by its `action` or a button's `formaction` (see
/// [`form_led_elsewhere`]).
pub fn run_form_action_reflected<F: FnMut(&str) -> Option<Vec<u8>>>(
    value: &str,
    _baseline: &[u8],
    mut send: F,
) -> Option<(String, String, Vec<u8>)> {
    let token = g11_token(8);
    let path = g11_token(6);
    // With a scheme, and without one for a filter that looks for `http`.
    let mut probes: Vec<String> = ["https:", ""]
        .iter()
        .map(|scheme| format!("{scheme}//{token}.example/{path}"))
        .collect();
    probes.extend(super::checks_link_file::keeping_probes(value, &token));
    let host = format!("//{token}.example");
    probes.into_iter().find_map(|probe| {
        let resp = send(&probe)?;
        // The host as an address, not only the token: the value percent-encoded
        // into the page's own path leads nowhere else.
        let injected = if probe.contains(&host) { &host } else { &probe };
        let what = form_led_elsewhere(&resp, injected)?;
        Some((probe, what, resp))
    })
}

impl Drop for StoredBatch {
    fn drop(&mut self) {
        // Host scope stays open through the stored stage; only its owner closes it.
        if self.opened {
            let _phase = crate::net::check_stats::phase(&self.shared, "stored input");
            run_stored_stage_claimed_for(&self.shared, self.collect_gen);
            self.shared.scan.run().stored.close_batch();
        }
        crate::host_probe_state::close_batch(&self.shared, &self.host_owner);
    }
}

/// Whether static JavaScript analysis has something to read for `e`: a
/// script of its own (a script response, inline code or handlers), or a
/// same-origin external script of the page.
fn has_scripts(e: &HistEntry) -> bool {
    let Some(response) = e.resp_raw.as_ref() else {
        return false;
    };
    if !webprobe_js_static::js_static::script_units(response).is_empty() {
        return true;
    }
    let parts = util::parse_http(&e.req_raw);
    let host_header = util::get_header(&parts.headers, "Host").unwrap_or_else(|| e.host.clone());
    webprobe_js_static::js_static::script_sources(response)
        .iter()
        .any(|src| same_origin_path(src, e.https, &host_header, &e.path).is_some())
}

/// Most scripts fetched for one page.
const MAX_MISSING_SCRIPTS: usize = 20;

/// S-04: the same-origin external scripts of page `e` that are not among
/// the scanned items yet, fetched now. Empty unless static JavaScript
/// analysis is on. `seen` holds what is known or was already fetched.
fn missing_scripts(
    shared: &Arc<Shared>,
    e: &HistEntry,
    seen: &mut std::collections::HashSet<(String, u16, String)>,
) -> Vec<HistEntry> {
    if !crate::scan_config::run_config(shared).lock().static_js {
        return Vec::new();
    }
    let Some(response) = e.resp_raw.as_ref() else {
        return Vec::new();
    };
    let request = String::from_utf8_lossy(&e.req_raw).into_owned();
    let parts = util::parse_http(&e.req_raw);
    let host_header = util::get_header(&parts.headers, "Host").unwrap_or_else(|| e.host.clone());
    let mut out = Vec::new();
    for src in webprobe_js_static::js_static::script_sources(response) {
        if out.len() >= MAX_MISSING_SCRIPTS || shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        let Some(path) = same_origin_path(&src, e.https, &host_header, &e.path) else {
            continue;
        };
        if !seen.insert((e.host.clone(), e.port, path.clone())) {
            continue;
        }
        let raw = get_request_like(&request, &path).into_bytes();
        let up = crate::resource_pool::pooled_exchange(shared, e.https, &e.host, e.port, &raw);
        let Some(resp) = up.resp else { continue };
        let status = util::parse_http(&resp).status;
        out.push(HistEntry {
            id: 0,
            method: "GET".into(),
            host: e.host.clone(),
            port: e.port,
            https: e.https,
            path,
            status,
            req_raw: raw.into(),
            resp_raw: Some(resp.into()),
            ..Default::default()
        });
    }
    out
}

pub fn crawl_and_audit(shared: &Arc<Shared>, start_urls: &[String], audit_only: bool) {
    crawl_and_audit_collecting(shared, start_urls, audit_only, 0);
}

/// New scan > Crawl (#1153): crawl from each URL as Crawl and audit does and
/// add what it finds to the site map; nothing is audited, passively or
/// actively.
pub fn crawl_only(shared: &Arc<Shared>, start_urls: &[String]) {
    crawl_run(shared, start_urls, false, true, 0);
}

/// `collect_gen` is the REST API collection this crawl may write, or 0 when
/// the crawl is not an API task.
pub fn crawl_and_audit_collecting(
    shared: &Arc<Shared>,
    start_urls: &[String],
    audit_only: bool,
    collect_gen: u64,
) {
    if !audit_can_run(shared) {
        return;
    }
    crawl_run(shared, start_urls, audit_only, false, collect_gen);
}

/// Engines `crawl::browser_crawl` drives over DevTools: Chromium (the
/// default) and Obscura. Other engines render through `headless::js_crawl`.
fn devtools_engine(engine: &str) -> bool {
    engine.is_empty()
        || engine.eq_ignore_ascii_case("chromium")
        || engine.eq_ignore_ascii_case("obscura")
}

/// Browsers run at once by [`prefetch_browser_crawls`].
const PARALLEL_BROWSER_CRAWLS: usize = 4;

/// The browser crawl of each start URL, run [`PARALLEL_BROWSER_CRAWLS`] at a
/// time; empty when the run would not drive the browser (audit only, the
/// Fastest strategy, another engine) or must log in first.
fn prefetch_browser_crawls(
    shared: &Arc<Shared>,
    starts: &[String],
    audit_only: bool,
    login: bool,
) -> std::collections::HashMap<String, crate::crawl::BrowserCrawl> {
    let (engine, fastest) = {
        let config = crate::scan_config::run_config(shared);
        let config = config.lock();
        (config.crawl.engine.clone(), config.crawl.fastest())
    };
    if audit_only || fastest || !devtools_engine(&engine) || login || starts.len() < 2 {
        return Default::default();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out = webprobe_support::sync::Mutex::new(std::collections::HashMap::new());
    // The crawls work for this thread's task: its settings, session and stop.
    let run = crate::net::current_task_run();
    std::thread::scope(|scope| {
        for _ in 0..PARALLEL_BROWSER_CRAWLS.min(starts.len()) {
            scope.spawn(|| {
                let _in_run = run.clone().map(crate::net::enter_task_run);
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(url) = starts.get(i) else { break };
                    if shared.scan.run().stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let crawled = crate::crawl::browser_crawl(shared, url);
                    out.lock().insert(url.clone(), crawled);
                }
            });
        }
    });
    out.into_inner()
}

fn crawl_run(
    shared: &Arc<Shared>,
    start_urls: &[String],
    audit_only: bool,
    crawl_only: bool,
    collect_gen: u64,
) {
    // Started outside the task queue (the REST API, headless): a stop left
    // by an earlier cancelled scan must not end this one before it starts.
    shared.scan.clear_stale_stop();
    let _stored = StoredBatch::open_with(shared, true, collect_gen);
    let _tool = crate::net::tool_scope("Scanner");
    // scanner.audit_project_option_overrides: the audit's own timeouts,
    // carried to worker threads with the send context.
    let _timeouts = crate::scan_config::enter_run(shared);
    // Ask the UI thread for Collaborator payloads for the whole run, so the
    // out-of-band checks work here as they do for a scan started on one item.
    let _wanted = shared.oob.want();
    if !audit_only {
        crate::site_graph::forget(shared, start_urls);
        crate::form_paths::forget(shared, start_urls);
    }
    // scanner.audit_optimization.maximum_crawl_and_audit_time: the run's
    // deadline, which the crawl's limits and the audit loop read; cleared
    // when the run ends, so it never outlives it.
    struct Deadline<'a>(&'a Shared);
    impl Drop for Deadline<'_> {
        fn drop(&mut self) {
            crate::scan_config::run_config(self.0).lock().crawl.deadline = None;
        }
    }
    let _deadline = {
        let config = crate::scan_config::run_config(shared);
        let mut config = config.lock();
        config.crawl.deadline = (config.max_task_minutes > 0).then(|| {
            std::time::Instant::now() + std::time::Duration::from_secs(config.max_task_minutes * 60)
        });
        Deadline(shared)
    };
    // #1154: log in to each origin once, before its crawl; the session is
    // this run's only.
    struct LoginGuard<'a>(&'a Shared);
    impl Drop for LoginGuard<'_> {
        fn drop(&mut self) {
            crate::crawl_login::clear(self.0);
        }
    }
    let login = crate::scan_config::run_config(shared)
        .lock()
        .crawl
        .login
        .clone();
    let _login = LoginGuard(shared);
    let session_cookies = crate::scan_config::run_config(shared)
        .lock()
        .crawl
        .session_cookies
        .clone();
    if let Some(cookies) = &session_cookies {
        crate::crawl_login::seed_starts(shared, start_urls, cookies);
    }
    let mut logged_in = std::collections::BTreeSet::new();
    // Scope and dedup publication is atomic at batch admission above.
    // Items already audited in this run, by location: a page that several
    // start URLs lead to is audited once (#763).
    let mut audited = std::collections::BTreeSet::new();
    // The pages whose links an earlier crawl of this run followed (#786).
    let mut expanded = std::collections::BTreeSet::new();
    // Origins whose robots.txt and sitemap.xml an earlier crawl of this run
    // already fetched (#763), keyed as the crawler keys them (#827 review).
    let mut extras_done = std::collections::BTreeSet::new();
    // The kinds of answer seen at each location, and the URLs fetched: see
    // `Answers`.
    let mut answers = Answers::default();
    // The API definitions the run has read.
    let mut definitions = super::api_definitions::Definitions::default();
    // Pages the run's crawls fetched and expanded, so a later crawl does not
    // fetch what an earlier one covered (#828).
    let mut memory = crate::crawl::CrawlMemory::default();
    // #1154: a login's landing page joins the start URLs.
    let mut starts: Vec<String> = start_urls.to_vec();
    let mut next = 0;
    // Every start URL is crawled first, then everything found is audited in
    // one batch, as Burp's crawl-and-audit task does: the batch can audit
    // several items at once and lets the client-side desync pause run on
    // beside the rest, which a batch per start URL (one or two items each)
    // could not.
    let mut pending: Vec<HistEntry> = Vec::new();
    // The browser crawls of the start URLs are independent of each other
    // and of the static crawl, and nothing is audited until every start URL
    // is crawled: run them up front, several browsers at a time, and let the
    // loop below take each result. Not with a recorded login, whose session
    // must exist before its origin is crawled.
    let phase = crate::net::check_stats::phase(shared, "crawl");
    // The browser stays between these crawls, and ends with the last.
    let browser = crate::crawl_browser::hold(shared);
    // #2219: with no session to scan in, sign up for one before anything of
    // an origin is crawled.
    let sign_up = !audit_only
        && login.is_none()
        && session_cookies.is_none()
        && !crate::crawl_login::has_session(shared)
        && crate::scan_config::run_config(shared)
            .lock()
            .crawl
            .self_register;
    let mut signed_out = std::collections::HashMap::new();
    if sign_up {
        let mut tried = std::collections::BTreeSet::new();
        for url in start_urls {
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                break;
            }
            if tried.insert(crate::crawl::origin_key(url))
                && let Some(account) = crate::crawl_register::sign_up(shared, url)
            {
                signed_out.insert(url.clone(), account.pages);
                if let Some(landing) = account.landing
                    && !starts.contains(&landing)
                {
                    starts.push(landing);
                }
            }
        }
    }
    // Signing up takes Chromium. It would stay in memory for the whole crawl,
    // also where Obscura does that.
    if sign_up
        && starts
            .iter()
            .all(|url| crate::crawl::starts_in_obscura(shared, url))
    {
        browser.end(&crate::crawl_browser::Engine::Chromium);
    }
    let mut prefetched = prefetch_browser_crawls(shared, &starts, audit_only, login.is_some());
    while next < starts.len() {
        let url = &starts[next].clone();
        next += 1;
        // A start URL is not crawled again when an earlier one already did
        // what it would do: see `seed_is_covered`. With parameter values no
        // crawl has sent, it is still fetched once, for `Answers`.
        let covered = seed_location(url)
            .is_some_and(|key| seed_is_covered(audit_only, &key, &audited, &expanded));
        if covered && answers.fetched(url) {
            shared.event(
                Level::Info,
                "crawl.seed.skipped",
                "Start URL already covered by an earlier start URL in this run",
                &[],
            );
            continue;
        }
        // Signed out as well: some pages are only served to a visitor.
        let signs_in = login.is_some() || crate::crawl_login::has_session(shared);
        let as_visitor = signs_in && !audit_only && !covered && next <= start_urls.len();
        if let Some(creds) = &login
            && logged_in.insert(crate::crawl::origin_key(url))
            && let Some(landing) = crate::crawl_login::log_in(shared, url, creds)
            && !starts.contains(&landing)
        {
            starts.push(landing);
        }
        // Beside the crawl in the session, with none: see `visitor_crawl`.
        let visitor = as_visitor.then(|| start_visitor_crawl(shared, url));
        let single = audit_only || covered;
        let mut items = if single {
            crate::crawl::crawl_single(shared, url)
        } else {
            let first_of_origin = extras_done.insert(crate::crawl::origin_key(url));
            let (items, pages) =
                crate::crawl::crawl_expanding_in(shared, url, first_of_origin, &mut memory);
            expanded.extend(pages);
            items
        };
        // The pages the browser opened.
        let mut opened = std::collections::BTreeSet::new();
        // Browser-driven crawl (Burp's crawler drives Chromium): picks up
        // client-side routes and the API calls pages make; each observed
        // same-origin request is re-issued as a crawl item.
        let engine = crate::scan_config::run_config(shared)
            .lock()
            .crawl
            .engine
            .clone();
        // crawl_strategy "fastest": a static crawl, without the browser.
        let fastest = crate::scan_config::run_config(shared)
            .lock()
            .crawl
            .fastest();
        if !single && fastest {
            shared.event(
                Level::Info,
                "crawl.browser.skipped",
                "Crawl strategy Fastest: static crawl only, no browser-driven crawl",
                &[],
            );
        } else if !single && !devtools_engine(&engine) {
            // Another headless engine (headless.rs): render through the
            // proxy, then fetch each page it found as a crawl item.
            let js_crawl = crate::scan::browser_crawl()
                .and_then(|bc| (bc.js_crawl)(&engine, shared, url).map(|r| (bc, r)));
            match js_crawl {
                Some((_, Ok(urls))) => {
                    shared.event(
                        Level::Info,
                        "crawl.engine.finished",
                        "Headless crawl finished",
                        &[Field::Count("pages", urls.len() as u64)],
                    );
                    let mut keys: std::collections::BTreeSet<String> = items
                        .iter()
                        .map(|e| format!("{} {}", e.method, crate::crawl::location_key(&e.path)))
                        .collect();
                    for u in urls {
                        for it in crate::crawl::crawl_single(shared, &u) {
                            if keys.insert(format!(
                                "{} {}",
                                it.method,
                                crate::crawl::location_key(&it.path)
                            )) {
                                items.push(it);
                            }
                        }
                    }
                }
                Some((_, Err(_))) => shared.event(
                    Level::Error,
                    "crawl.engine.failed",
                    "Headless crawl unavailable; static crawl only",
                    &[],
                ),
                None => shared.event(
                    Level::Warn,
                    "crawl.engine.missing",
                    "Headless engine not installed; static crawl only",
                    &[],
                ),
            }
        } else if !single {
            // Live progress (D-05): say what the static pass found and that
            // the browser pass has begun, so a long crawl is not silent.
            shared.event(
                Level::Info,
                "crawl.static.finished",
                "Static crawl of a start URL finished; browser crawl started",
                &[Field::Count("items", items.len() as u64)],
            );
            let crawled = prefetched
                .remove(url.as_str())
                .unwrap_or_else(|| crate::crawl::browser_crawl(shared, url));
            match crawled {
                Ok(seen) => {
                    shared.event(
                        Level::Info,
                        "crawl.browser.finished",
                        "Browser crawl finished",
                        &[Field::Count("requests", seen.len() as u64)],
                    );
                    add_seen(shared, url, seen, &mut items, &mut opened);
                }
                Err(why) => {
                    shared.event(
                        Level::Error,
                        "crawl.browser.failed",
                        "Browser crawl unavailable; static crawl only",
                        &[],
                    );
                    shared.log(&format!("Browser crawl of {url}: {why}"));
                }
            }
        }
        let crawled = items.len();
        if !audit_only {
            items.extend(definitions.items(shared, url, &items, &audited));
        }
        if !single {
            expanded.extend(crate::crawl_forms::go_on(
                shared,
                url,
                &mut items,
                crawled,
                &opened,
                &audited,
                &mut memory,
            ));
        }
        if let Some(visitor) = visitor {
            let seen = visitor.join().unwrap_or_else(|_| {
                shared.log("The crawl without a session stopped on an internal error");
                Vec::new()
            });
            items = with_visitor(seen, items);
        }
        // What the site showed before the sign-up comes first: signed in,
        // the same addresses may only redirect.
        if let Some(mut pages) = signed_out.remove(url.as_str()) {
            pages.append(&mut items);
            items = pages;
        }
        let items = answers.new_items(&mut audited, url, items);
        if crawl_only {
            shared.event(
                Level::Info,
                "crawl.finished",
                "Crawl finished",
                &[Field::Count("items", items.len() as u64)],
            );
            shared.add_crawl_items(items);
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                return;
            }
            continue;
        }
        // Live site map (D-05): a crawl-and-audit run lists each start
        // URL's items when its crawl ends, not when the whole crawl has.
        shared.add_crawl_items(items.iter().cloned());
        shared.event(
            Level::Info,
            "crawl.start_url.finished",
            "Crawl of a start URL finished",
            &[Field::Count("items", items.len() as u64)],
        );
        pending.extend(items);
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            if !crawl_only {
                report_crawled(shared, pending, collect_gen);
            }
            return;
        }
    }
    drop(phase);
    drop(browser);
    if !audit_only
        && crate::scan_config::run_config(shared)
            .lock()
            .crawl
            .discover_content
    {
        let _phase = crate::net::check_stats::phase(shared, "content discovery");
        let found =
            discovered_content_items(shared, &starts, &mut audited, &mut expanded, &mut memory);
        if crawl_only {
            shared.add_crawl_items(found);
        } else {
            shared.add_crawl_items(found.iter().cloned());
            pending.extend(found);
        }
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            if !crawl_only {
                report_crawled(shared, pending, collect_gen);
            }
            return;
        }
    }
    if !audit_only
        && !crawl_only
        && crate::scan_config::run_config(shared)
            .lock()
            .crawl
            .discover_params
    {
        let _phase = crate::net::check_stats::phase(shared, "parameter guessing");
        let found = guessed_param_items(shared, &pending, &mut audited);
        shared.add_crawl_items(found.iter().cloned());
        pending.extend(found);
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            report_crawled(shared, pending, collect_gen);
            return;
        }
    }
    if !crawl_only {
        let crawled = pending.len();
        // #2259: links that only the answers to the audit have.
        let late = (!audit_only).then(|| crate::net::late_links::watch(shared, &pending));
        let mut state = AuditState::default();
        if !audit_items(shared, pending, collect_gen, true, &mut state) {
            return;
        }
        let links = late.map(|l| l.take()).unwrap_or_default();
        // Without its session the scan would only see sign-in pages there.
        let signed_out = state.watch.as_ref().is_some_and(SessionWatch::has_ended);
        if !links.is_empty() && signed_out {
            shared.event(
                Level::Warn,
                "crawl.late.skipped",
                "Links that only answers to the audit had are not crawled: the supplied session has ended",
                &[Field::Count("links", links.len() as u64)],
            );
        } else if !links.is_empty() {
            let phase = crate::net::check_stats::phase(shared, "crawl");
            let found = super::late_items::crawl(
                shared,
                (&starts, &links),
                crawled,
                &mut audited,
                &mut expanded,
                &mut memory,
            );
            drop(phase);
            shared.event(
                Level::Info,
                "crawl.late.finished",
                "Crawled the links that only answers to the audit had",
                &[
                    Field::Count("links", links.len() as u64),
                    Field::Count("items", found.len() as u64),
                ],
            );
            shared.add_crawl_items(found.iter().cloned());
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                report_crawled(shared, found, collect_gen);
                return;
            }
            if !found.is_empty() && !audit_items(shared, found, collect_gen, true, &mut state) {
                return;
            }
        }
    }
    shared.event(
        Level::Info,
        "scan.crawl.finished",
        if crawl_only {
            "Crawl finished"
        } else {
            "Crawl and audit finished"
        },
        &[],
    );
}

/// Requests the content pass may send per origin.
const DISCOVER_CONTENT_MAX_REQUESTS: usize = 4000;

/// Crawl setting "Discover content before crawling" (WebProbe): a quick
/// feroxbuster-style pass on each start URL's origin, and a static crawl
/// of each hit the run has not covered yet. Returns the new items.
fn discovered_content_items(
    shared: &Arc<Shared>,
    starts: &[String],
    audited: &mut std::collections::BTreeSet<String>,
    expanded: &mut std::collections::BTreeSet<String>,
    memory: &mut crate::crawl::CrawlMemory,
) -> Vec<HistEntry> {
    let mut origins: Vec<String> = starts
        .iter()
        .filter_map(|u| crate::crawl::origin_of(u))
        .collect();
    origins.sort();
    origins.dedup();
    let mut out = Vec::new();
    for origin in origins {
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        let found = crate::recon::quick_discover(
            shared.clone(),
            &origin,
            DISCOVER_CONTENT_MAX_REQUESTS,
            &shared.scan.run().stop.flag(),
        );
        shared.event(
            Level::Info,
            "crawl.discover.finished",
            "Content discovery before crawling finished",
            &[Field::Count("found", found.len() as u64)],
        );
        for f in found {
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                break;
            }
            let url = format!("{origin}{}", f.path);
            if crate::crawl::excluded(shared, &url)
                || seed_location(&url)
                    .is_some_and(|key| seed_is_covered(false, &key, audited, expanded))
            {
                continue;
            }
            let (mut items, pages) = crate::crawl::crawl_expanding_in(shared, &url, false, memory);
            expanded.extend(pages);
            let crawled = items.len();
            expanded.extend(crate::crawl_forms::go_on(
                shared,
                &url,
                &mut items,
                crawled,
                &Default::default(),
                audited,
                memory,
            ));
            out.extend(first_seen_items(audited, items));
        }
    }
    out
}

/// Pages the parameter guess runs on per scan.
const DISCOVER_PARAMS_MAX_PAGES: usize = 50;
/// Requests the parameter guess may send per page.
const DISCOVER_PARAMS_MAX_REQUESTS: usize = 400;

/// Crawl setting "Guess hidden parameters before auditing" (WebProbe):
/// Param Miner-style guessing of query parameter names on each distinct
/// successful GET page, and for a page where names are found, the page
/// again with them added, to be audited as an item of its own.
fn guessed_param_items(
    shared: &Arc<Shared>,
    items: &[HistEntry],
    audited: &mut std::collections::BTreeSet<String>,
) -> Vec<HistEntry> {
    use crate::param_discovery as pd;
    let mut pages = std::collections::BTreeSet::new();
    let words: Vec<String> = pd::default_param_words()
        .iter()
        .map(|w| w.to_string())
        .collect();
    let mut out = Vec::new();
    let mut tried = 0;
    for e in items {
        if tried >= DISCOVER_PARAMS_MAX_PAGES || shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        let ok = e.method == "GET" && e.status.starts_with('2');
        let page = (
            e.https,
            e.host.clone(),
            e.port,
            e.path.split('?').next().unwrap_or("/").to_string(),
        );
        if !ok || !pages.insert(page) {
            continue;
        }
        tried += 1;
        let origin = format!(
            "{}://{}:{}",
            if e.https { "https" } else { "http" },
            e.host,
            e.port
        );
        let cfg = pd::ParamConfig {
            words: words.clone(),
            max_requests: DISCOVER_PARAMS_MAX_REQUESTS,
            ..Default::default()
        };
        // The run's own stop, so that Stop ends the guess of this page too.
        let stop = shared.scan.run().stop.flag();
        let Ok(run) = pd::run_on(shared.clone(), &origin, &e.req_raw, &cfg, &stop) else {
            continue;
        };
        if run.hits.is_empty() {
            continue;
        }
        let names: Vec<&str> = run.hits.iter().map(|h| h.name.as_str()).collect();
        let values: Vec<String> = names.iter().map(|_| "1".to_string()).collect();
        let req = pd::inject(&e.req_raw, pd::ParamLocation::Query, &names, &values);
        shared.event(
            Level::Info,
            "crawl.params.found",
            "Hidden parameters found before auditing",
            &[Field::Count("names", names.len() as u64)],
        );
        if let Ok(item) = crate::crawl::fetch_request(shared, e.https, &req) {
            out.extend(first_seen_items(audited, vec![item]));
        }
    }
    out
}

/// The items whose location was not seen before in this run, in order;
/// `seen` learns them. A location is the method, the origin and the crawl's
/// location key of the path (the key the crawl itself de-duplicates by
/// within one start URL), and the operation of a GraphQL request. Each start URL of a run is crawled on its own, so
/// without this a page reachable from many of them was audited once per
/// start URL: 3,198 audits for 586 start URLs where Burp audited 637 items
/// (#763).
fn first_seen_items(
    seen: &mut std::collections::BTreeSet<String>,
    items: Vec<HistEntry>,
) -> Vec<HistEntry> {
    items
        .into_iter()
        .filter(|e| seen.insert(super::item_location(e)))
        .collect()
}

/// Put what a browser crawl of `url` requested among its `items`, and the
/// pages it opened in `opened`.
fn add_seen(
    shared: &Arc<Shared>,
    url: &str,
    mut seen: Vec<crate::crawl::SeenRequest>,
    items: &mut Vec<HistEntry>,
    opened: &mut std::collections::BTreeSet<String>,
) {
    // Per location, prefer an exchange whose response the browser itself
    // received (what gets audited passively): a replay of a stateful request,
    // such as a socket.io poll with a stale sid, gets a different answer. A
    // redirect comes after an answer of the page's own: a page that sends a
    // visitor away until a form was sent is asked for before and after it.
    seen.sort_by_key(|r| match (&r.resp_head, &r.resp_body) {
        (Some(head), Some(_)) => u8::from(
            webprobe_support::util::parse_http(head.as_bytes())
                .status
                .starts_with('3'),
        ),
        _ => 2,
    });
    let mut keys: std::collections::BTreeSet<String> = items
        .iter()
        .map(|e| format!("{} {}", e.method, crate::crawl::location_key(&e.path)))
        .collect();
    // Only the start origin is crawled and audited, whatever the browser was
    // led to request.
    let start = crate::crawl::origin_of(url).unwrap_or_default();
    let scope = crate::crawl::CrawlScope::of(shared, url);
    seen.retain(|r| crate::crawl::same_origin(&r.url, &start) && scope.follows(&r.url));
    let location = |r: &crate::crawl::SeenRequest| {
        let path = r
            .url
            .split_once("://")
            .and_then(|(_, x)| x.find('/').map(|i| &x[i..]))
            .unwrap_or("/");
        let path = path.split('#').next().unwrap_or("/");
        let body = r.body.as_deref().unwrap_or_default().as_bytes();
        let operation = super::graphql_operation_sent(path, body).unwrap_or_default();
        format!(
            "{} {}{operation}",
            r.method,
            crate::crawl::location_key(path)
        )
    };
    // A form is sent filled in and as it was. The one filled in reaches more
    // of the server, also when its answer came too late to be captured.
    let mut most: std::collections::HashMap<String, usize> = Default::default();
    for r in &seen {
        let most = most.entry(location(r)).or_default();
        *most = (*most).max(values_sent(r));
    }
    for r in seen {
        if r.method == "GET"
            && let Some(id) = seed_location(&r.url)
        {
            opened.insert(id);
        }
        let key = location(&r);
        if most.get(&key) == Some(&values_sent(&r)) && keys.insert(key) {
            items.push(crate::crawl::replay_seen(shared, &r));
        }
    }
}

/// How many parameters of the query and the body carry a value.
fn values_sent(r: &crate::crawl::SeenRequest) -> usize {
    let pairs = |text: &str| {
        text.split('&')
            .filter(|p| {
                p.split_once('=')
                    .is_some_and(|(_, value)| !value.is_empty())
            })
            .count()
    };
    let url = r.url.split('#').next().unwrap_or_default();
    let body = r.body.as_deref().unwrap_or_default();
    let in_body = match serde_json::from_str(body) {
        Ok(serde_json::Value::Object(object)) => (object.values())
            .filter(|v| !v.is_null() && v.as_str() != Some(""))
            .count(),
        // The parts of a multipart body, filled or not.
        _ if body.starts_with("--") => body.matches("; name=\"").count(),
        _ => pairs(body),
    };
    url.split_once('?').map_or(0, |(_, query)| pairs(query)) + in_body
}

#[cfg(test)]
mod add_seen_tests {
    use super::*;
    use crate::crawl::SeenRequest;

    fn added(seen: Vec<SeenRequest>) -> Vec<HistEntry> {
        let shared = Arc::new(Shared::in_memory());
        let mut items = Vec::new();
        add_seen(
            &shared,
            "http://a.test/",
            seen,
            &mut items,
            &mut Default::default(),
        );
        items
    }

    fn answered(mut r: SeenRequest) -> SeenRequest {
        r.resp_head = Some("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".into());
        r.resp_body = Some(b"page".to_vec());
        r
    }

    #[test]
    fn a_filled_in_form_wins_over_the_empty_one_that_was_answered() {
        let get = |url: &str| SeenRequest::for_test("GET", url, None);
        let items = added(vec![
            get("http://a.test/research?url=x&symbol=abc"),
            answered(get("http://a.test/research?url=x&symbol=")),
        ]);
        let paths: Vec<&str> = items.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["/research?url=x&symbol=abc"]);
        let post =
            |body: &str| SeenRequest::for_test("POST", "http://a.test/in", Some(body.into()));
        let items = added(vec![answered(post("a=&_csrf=")), post("a=1&_csrf=")]);
        assert_eq!(items.len(), 1);
        assert!(items[0].req_raw.ends_with(b"a=1&_csrf="));
    }

    #[test]
    fn of_equal_requests_the_answered_one_is_kept() {
        let get = |url: &str| SeenRequest::for_test("GET", url, None);
        let items = added(vec![
            get("http://a.test/poll?sid=old"),
            answered(get("http://a.test/poll?sid=new")),
        ]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].path, "/poll?sid=new");
    }

    #[test]
    fn a_page_wins_over_the_redirect_it_answered_with_before() {
        let get = || SeenRequest::for_test("GET", "http://a.test/step2", None);
        let mut away = get();
        away.resp_head = Some("HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n".into());
        away.resp_body = Some(Vec::new());
        let items = added(vec![get(), away, answered(get())]);
        let statuses: Vec<&str> = items.iter().map(|e| e.status.as_str()).collect();
        assert_eq!(statuses, ["200"]);
    }
}

/// Start [`visitor_crawl`] on a thread of its own, in a run that has no session.
fn start_visitor_crawl(shared: &Arc<Shared>, url: &str) -> std::thread::JoinHandle<Vec<HistEntry>> {
    let (shared, url) = (shared.clone(), url.to_string());
    let context = crate::net::SendContext::capture();
    let run = shared.scan.run().visitor();
    webprobe_support::util::spawn_named("crawl-visitor", move || {
        let _context = context.install();
        let _run = crate::net::enter_task_run(run);
        visitor_crawl(&shared, &url)
    })
}

/// What a visitor with no session is shown from `url`. A signed-in crawl is
/// sent away from pages such as the one to join, so this is crawled too, by a
/// run without the scan's session.
fn visitor_crawl(shared: &Arc<Shared>, url: &str) -> Vec<HistEntry> {
    let (engine, fastest) = {
        let config = crate::scan_config::run_config(shared);
        let config = config.lock();
        (config.crawl.engine.clone(), config.crawl.fastest())
    };
    let mut memory = crate::crawl::CrawlMemory::default();
    let (mut items, _) = crate::crawl::crawl_expanding_in(shared, url, false, &mut memory);
    let mut opened = std::collections::BTreeSet::new();
    if !fastest && devtools_engine(&engine) {
        match crate::crawl::browser_crawl(shared, url) {
            Ok(seen) => add_seen(shared, url, seen, &mut items, &mut opened),
            Err(why) => shared.log(&format!("Browser crawl of {url} as a visitor: {why}")),
        }
    }
    let crawled = items.len();
    crate::crawl_forms::go_on(
        shared,
        url,
        &mut items,
        crawled,
        &opened,
        &Default::default(),
        &mut memory,
    );
    shared.event(
        Level::Info,
        "crawl.visitor.finished",
        "Crawled without a session as well",
        &[Field::Count("items", items.len() as u64)],
    );
    items
}

/// The two crawls of a start URL as one list. Of two answers at a location the
/// first is audited: the signed-in one, unless signed in the address only
/// redirected or refused.
fn with_visitor(visitor: Vec<HistEntry>, signed_in: Vec<HistEntry>) -> Vec<HistEntry> {
    let at = super::item_location;
    let shown: std::collections::BTreeSet<String> = signed_in
        .iter()
        .filter(|e| e.status.starts_with('2'))
        .map(at)
        .collect();
    let (rest, mut out): (Vec<_>, Vec<_>) =
        visitor.into_iter().partition(|e| shown.contains(&at(e)));
    out.extend(signed_in);
    out.extend(rest);
    out
}

/// What a run's crawls were answered. A location leaves out the parameter
/// values, so that a page is audited once and not once per value. A start URL
/// is a request somebody chose, though: `/authorize` that redirects with one
/// set of values and shows an error with another has two things to audit
/// (#2183). So a start URL with an answer its location has not given yet is
/// audited too.
#[derive(Default)]
struct Answers {
    /// Location, status and content type.
    kinds: std::collections::BTreeSet<String>,
    /// The GET requests sent: [`crate::crawl::location_id`]'s origin, and the
    /// whole path.
    urls: std::collections::BTreeSet<(bool, String, u16, String)>,
}

impl Answers {
    /// Whether a crawl of this run has fetched exactly `url`.
    fn fetched(&self, url: &str) -> bool {
        seed_parts(url).is_none_or(|parts| self.urls.contains(&parts))
    }

    /// The items of the crawl of `start` to audit: those at a new location
    /// ([`first_seen_items`]), and `start` itself when its answer is new.
    fn new_items(
        &mut self,
        seen: &mut std::collections::BTreeSet<String>,
        start: &str,
        items: Vec<HistEntry>,
    ) -> Vec<HistEntry> {
        let start = seed_parts(start);
        let mut out = Vec::new();
        for e in items {
            let mut new_start = false;
            if e.method == "GET" && !crate::crawl::no_response(&e) {
                let location = crate::crawl::location_id("GET", e.https, &e.host, e.port, &e.path);
                let kind =
                    crate::crawl_extended::content_type(e.resp_raw.as_deref().unwrap_or(&[]));
                let new = self.kinds.insert(format!("{location} {} {kind}", e.status));
                let parts = (e.https, e.host.to_ascii_lowercase(), e.port, e.path.clone());
                new_start = new && start.as_ref() == Some(&parts);
                self.urls.insert(parts);
            }
            let first = first_seen_items(seen, vec![e.clone()]).pop();
            out.extend(first.or_else(|| new_start.then_some(e)));
        }
        out
    }
}

/// The location of a start URL as [`first_seen_items`] writes the location
/// of a GET item, or None for something that is not an http(s) URL.
fn seed_location(url: &str) -> Option<String> {
    let (https, host, port, path) = seed_parts(url)?;
    Some(crate::crawl::location_id("GET", https, &host, port, &path))
}

/// Whether a start URL is HTTPS, its host in lower case, its port and its path
/// with the query; None for something that is not an http(s) URL.
fn seed_parts(url: &str) -> Option<(bool, String, u16, String)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let rest = rest.split('#').next().unwrap_or_default();
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(cut);
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.contains(']') => (h, p.parse().ok()?),
        _ => (authority, default_port),
    };
    if host.is_empty() {
        return None;
    }
    let path = match path {
        "" => "/".to_string(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_string(),
    };
    Some((scheme == "https", host.to_ascii_lowercase(), port, path))
}

/// Whether a start URL (by its [`seed_location`]) need not be fetched: for
/// an audit-only run, when an earlier start URL's item is already audited
/// (nothing else would be done with it); for a crawl-and-audit run, only
/// when an earlier crawl took the links of that page. A page an earlier
/// crawl merely reached, at its depth limit for example, was audited but
/// its links were never followed, so crawling from it still finds pages
/// (#786).
fn seed_is_covered(
    audit_only: bool,
    key: &str,
    audited: &std::collections::BTreeSet<String>,
    expanded: &std::collections::BTreeSet<String>,
) -> bool {
    if audit_only {
        audited.contains(key)
    } else {
        expanded.contains(key)
    }
}

/// Passive checks, then the active audit, of each crawled item in turn.
/// False when the scan was stopped before the last item.
/// The login to keep up during `e`'s audit
/// (scanner.audit_optimization.maintain_session): the run's credentials,
/// when the setting is on, the run logged in, and the item is not itself a
/// login page (whose answer always looks logged out).
fn session_upkeep(shared: &Shared, e: &HistEntry) -> Option<crate::crawl_login::LoginCredentials> {
    let config = crate::scan_config::run_config(shared);
    let config = config.lock();
    if !config.maintain_session || config.crawl.fastest() {
        return None;
    }
    let login = config.crawl.login.clone();
    drop(config);
    // #2219: an account the scan signed up for is kept signed in too. Items
    // are then still audited side by side: signing in again only replaces the
    // session's cookies.
    let creds = login.or_else(|| crate::crawl_login::registered(shared))?;
    let login_page = e
        .resp_raw
        .as_ref()
        .is_some_and(|r| crate::crawl_login::is_login_page(r, &creds));
    (!login_page).then_some(creds)
}

/// How many items a batch audits at once: a third of the scan's request
/// limit (Burp's default pool of 10 gives 3), at most 8, never more than
/// the items. One when the run keeps a login session up, whose re-login
/// after a lost session assumes one item at a time.
fn parallel_items(shared: &Shared, items: usize) -> usize {
    let config = crate::scan_config::run_config(shared);
    let config = config.lock();
    if config.crawl.login.is_some() && config.maintain_session {
        return 1;
    }
    drop(config);
    (crate::resource_pool::run_concurrency(shared) / 3)
        .clamp(1, 8)
        .min(items.max(1))
}

/// Passive checks of crawled items a stopped or timed-out run will not audit.
/// They send nothing, so what those pages show is still reported.
fn report_unaudited(shared: &Shared, items: impl IntoIterator<Item = HistEntry>, collect_gen: u64) {
    if !checks_registered() {
        return;
    }
    let owner = shared.scan.owner();
    // A stop is a wish to be done soon, also after a very large crawl.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
    for e in items {
        if std::time::Instant::now() > until {
            break;
        }
        let mut passive = passive_check_for(shared, &e);
        if !crate::scan_config::run_extra_checks(shared) {
            passive.retain(burp_visible);
        }
        shared.scan.collect(collect_gen, &passive);
        super::passive_merge::add_passive_issues_owned(shared, passive, owner);
    }
}

/// [`report_unaudited`] for what a crawl has found and no audit has seen, the
/// pages an audit would take.
fn report_crawled(shared: &Shared, items: Vec<HistEntry>, collect_gen: u64) {
    let static_refs = crate::crawl::static_reference_corpus(&items);
    report_unaudited(
        shared,
        items.into_iter().filter(|e| {
            crate::crawl::auditable(e) || crate::crawl::referenced_static(e, &static_refs)
        }),
        collect_gen,
    );
}

/// The most items a batch audits at once when those in progress leave the
/// request pool half empty, as pages that are slow or limit requests do:
/// three login pages held up a whole scan for four minutes.
const MOST_ITEMS: usize = 16;

/// The crawl and audit time limit is up: logged once per check that stops.
fn out_of_time(shared: &Shared) -> bool {
    let up = crate::scan_config::run_config(shared)
        .lock()
        .crawl
        .out_of_time();
    if up {
        shared.event(
            Level::Info,
            "scan.time_limit",
            "Scanner: maximum crawl and audit time reached; the task stops",
            &[],
        );
    }
    up
}

/// Where `e` was sent, without the query string.
fn address(e: &HistEntry) -> String {
    let path = e.path.split('?').next().unwrap_or_default();
    crate::crawl::location_id(&e.method, e.https, &e.host, e.port, path)
}

/// Whether the GraphQL operation of `e` is given values, in its document or
/// beside it. `None` for another request.
fn graphql_takes_values(e: &HistEntry) -> Option<bool> {
    let (document, _) = super::graphql_query(&e.req_raw)?;
    super::graphql_operation(&document)?;
    let body = &e.req_raw[util::parse_http(&e.req_raw).head_len.min(e.req_raw.len())..];
    let beside = serde_json::from_slice(body).is_ok_and(|sent: serde_json::Value| {
        (sent.get("variables").and_then(|v| v.as_object())).is_some_and(|v| !v.is_empty())
    });
    let sent_in_url = |part: &str| {
        part.split(['?', '&'])
            .filter_map(|p| p.strip_prefix("variables="))
            .any(|v| v.contains("%3A") || v.contains(':'))
    };
    Some(
        beside
            || sent_in_url(&e.path)
            || sent_in_url(&String::from_utf8_lossy(body))
            || !crate::scan::insertion::graphql_value_args(&document, 1).is_empty(),
    )
}

/// Copies of one page that are attacked. A single-page app answers every route
/// its scripts name with the same page, and attacking each of them used up a
/// scan's time (Juice Shop: 158 routes, one page).
pub(super) const COPIES_ATTACKED: usize = 3;

/// The order the audit takes a crawl's items in, and whether each is attacked.
/// Items with parameters come first, so a time limit cuts the least. A GET
/// without parameters or a body, answered byte for byte like
/// [`COPIES_ATTACKED`] before it, gets the passive checks only. So does a
/// GraphQL operation that takes no values: what is left of it to attack is the
/// server, the same for all its operations. `seen` has what the batches before
/// this one brought.
fn audit_order(items: Vec<HistEntry>, seen: &mut Planned) -> Vec<(HistEntry, bool)> {
    let Planned {
        copies, servers, ..
    } = seen;
    servers.extend(
        (items.iter())
            .filter(|e| graphql_takes_values(e) == Some(true))
            .map(address),
    );
    let mut planned: Vec<(bool, HistEntry, bool)> = items
        .into_iter()
        .map(|e| {
            let body_of =
                |raw: &[u8]| raw[util::parse_http(raw).head_len.min(raw.len())..].to_vec();
            let plain =
                e.method == "GET" && !e.path.contains('?') && body_of(&e.req_raw).is_empty();
            // A short answer (an empty list, "OK") says nothing of the page.
            let page = e
                .resp_raw
                .as_deref()
                .filter(|_| plain && e.status.starts_with('2'))
                .map(body_of)
                .filter(|body| body.len() >= 256);
            let attacked = page.is_none_or(|body| {
                let seen = copies.entry(body).or_insert(0);
                *seen += 1;
                *seen <= COPIES_ATTACKED
            });
            let again = graphql_takes_values(&e) == Some(false) && !servers.insert(address(&e));
            (plain, e, attacked && !again)
        })
        .collect();
    planned.sort_by_key(|(plain, ..)| *plain);
    planned.into_iter().map(|(_, e, a)| (e, a)).collect()
}

/// What the planning of one run's batches has seen, so that a page that comes
/// in a later one counts with its copies in the earlier.
#[derive(Default)]
struct Planned {
    /// Pages by their body, and how many there were of each.
    copies: std::collections::HashMap<Vec<u8>, usize>,
    /// GraphQL addresses that have an operation to attack.
    servers: std::collections::HashSet<String>,
    folders: super::folder_copies::Seen,
}

/// What the audits of one run share.
#[derive(Default)]
struct AuditState {
    planned: Planned,
    /// None until the first of them.
    watch: Option<SessionWatch>,
    health: TargetHealth,
    /// The scripts and pages at hand, by host, port and path.
    fetched: webprobe_support::sync::Mutex<std::collections::HashSet<(String, u16, String)>>,
}

/// `listed`: the caller already put `items` on the site map as its crawl
/// found them (the live site map of a crawl-and-audit run).
fn audit_items(
    shared: &Arc<Shared>,
    items: Vec<HistEntry>,
    collect_gen: u64,
    listed: bool,
    state: &mut AuditState,
) -> bool {
    let _phase = crate::net::check_stats::phase(shared, "audit");
    if state.watch.is_none() {
        shared.event(
            Level::Info,
            "crawl.finished",
            "Crawl finished",
            &[Field::Count("items", items.len() as u64)],
        );
    }
    if !listed {
        shared.add_crawl_items(items.iter().cloned());
    }
    if let Some(step) = post_scan() {
        step(shared, &items);
    }
    let static_refs = crate::crawl::static_reference_corpus(&items);
    // S-04: with static JavaScript analysis on, the same-origin scripts
    // of the scanned pages that the crawl did not bring are fetched and
    // analysed too (Burp's "request missing dependencies").
    let known: std::collections::HashSet<(String, u16, String)> = items
        .iter()
        .map(|e| (e.host.clone(), e.port, e.path.clone()))
        .collect();
    let fetched = known.clone();
    let audited: Vec<HistEntry> = items
        .into_iter()
        .filter(|e| crate::crawl::auditable(e) || crate::crawl::referenced_static(e, &static_refs))
        .collect();
    // Requests given whole are all attacked, in the order given.
    let audited: Vec<(HistEntry, bool)> = if listed {
        let mut planned = audit_order(audited, &mut state.planned);
        // #2257: one page under many folders, when the server says so.
        let folders = &mut state.planned.folders;
        let made_up = crate::discovery::random_name();
        super::folder_copies::skip(&mut planned, folders, &made_up, |e, raw| {
            let stopped = shared.scan.run().stop.load(Ordering::SeqCst) || out_of_time(shared);
            (!stopped).then(|| crate::crawl_login::fetch(shared, e, raw))?
        });
        planned
    } else {
        audited.into_iter().map(|e| (e, true)).collect()
    };
    let copies = audited.iter().filter(|(_, attacked)| !attacked).count();
    if copies > 0 {
        shared.event(
            Level::Info,
            "scan.repeated_pages",
            "Scanner: pages that repeat others byte for byte get the passive checks only",
            &[Field::Count("items", copies as u64)],
        );
    }
    // #2175: the task's card counts these items, with one worker or several.
    let task = shared.scan.current_task();
    crate::tasks::audit_items_found(shared, task, audited.len());
    // #1031: every item is queued for both phases before the first runs.
    let records = super::audit_record::AuditRecords::of(shared);
    let analyses_scripts = {
        let config = crate::scan_config::run_config(shared);
        let config = config.lock();
        config.static_js && config.static_js_seconds > 0
    };
    for (e, attacked) in &audited {
        let queued = Some(super::audit_record::Phase::Queued);
        let javascript = queued.filter(|_| analyses_scripts && has_scripts(e));
        records.update(e.id, |r| {
            *r = super::audit_record::AuditRecord {
                passive: queued,
                active: queued.filter(|_| *attacked),
                javascript,
                ..Default::default()
            };
        });
    }
    // #2257: a session the scan cannot renew is watched.
    let watch = &*(state.watch).get_or_insert_with(|| SessionWatch::new(shared, &audited, !listed));
    let outcomes = webprobe_support::sync::Mutex::new(crate::tasks::ItemErrors::default());
    state.fetched.lock().extend(fetched);
    let (fetched, health) = (&state.fetched, &state.health);
    if listed {
        let attacked = audited.iter().filter(|(_, attacked)| *attacked);
        health.settle(shared, attacked.map(|(e, _)| e));
    }
    // #2259: a request that only works after a form gets that form before it
    // each time. Any other item could undo that, or do it unasked, so these are
    // told apart before the audit and come after the others, one at a time.
    let over = || shared.scan.run().stop.load(Ordering::SeqCst) || out_of_time(shared);
    let steps = super::page_path::find(shared, &audited, over);
    let (audited, stepwise): (Vec<_>, Vec<_>) =
        (audited.into_iter()).partition(|(e, _)| !steps.contains_key(&e.id));
    // #2259: the next item is picked from what is known so far.
    let queue = webprobe_support::sync::Mutex::new(super::audit_queue::AuditQueue::new(
        audited,
        listed,
        |e| {
            let url = format!(
                "{}{}",
                crate::crawl_login::origin_url(e),
                e.path.trim_start_matches('/')
            );
            crate::site_graph::place(shared, &e.method, &url).map_or(u32::MAX, |p| p.depth)
        },
    ));
    // The client-side desync pause runs on while the next items are audited;
    // this waits for it before the batch returns.
    let _beside =
        checks_registered().then(|| (active_checks_registered().defer_beside_checks)(shared));
    let stopped_item = |id| {
        records.update(id, |r| r.active = Some(super::audit_record::Phase::Stopped));
    };
    // One item's passive and active audit; false when the run was stopped
    // or is out of time.
    let audit_one = |(e, attacked): (HistEntry, bool)| -> bool {
        if shared.scan.run().stop.load(Ordering::SeqCst) || out_of_time(shared) {
            report_unaudited(shared, [e], collect_gen);
            return false;
        }
        records.update(e.id, |r| {
            r.passive = Some(super::audit_record::Phase::Running);
            r.javascript = r.javascript.and(r.passive);
        });
        // S-04: the page's external scripts first, so the page is
        // analysed with them.
        let mut passive = Vec::new();
        for script in missing_scripts(shared, &e, &mut fetched.lock()) {
            passive.extend(passive_check_for(shared, &script));
            shared.add_crawl_items(std::iter::once(script));
        }
        passive.extend(passive_check_for(shared, &e));
        // The same visibility rule add_passive_issues applies.
        if !crate::scan_config::run_extra_checks(shared) {
            passive.retain(burp_visible);
        }
        shared.scan.collect(collect_gen, &passive);
        // The task's own findings (#1483): its card counts them.
        let owner = shared.scan.owner();
        super::passive_merge::add_passive_issues_owned(shared, passive, owner);
        records.update(e.id, |r| {
            r.passive = Some(super::audit_record::Phase::Done);
            r.javascript = r.javascript.and(r.passive);
        });
        if !attacked {
            // #2259: what the audit stores may show on this one only.
            if e.method == "GET" {
                let req = String::from_utf8_lossy(&e.req_raw).into_owned();
                let copy = webprobe_stored::stored::Item {
                    req,
                    host: e.host.clone(),
                    port: e.port,
                    https: e.https,
                    entry: e,
                };
                shared.scan.run().stored.add_copy(copy);
            }
            crate::tasks::audit_item_done(shared, task);
            return true;
        }
        if health.is_down(&e) || watch.refuses(shared, &e) {
            stopped_item(e.id);
            crate::tasks::audit_item_done(shared, task);
            return true;
        }
        // scanner.audit_optimization.maintain_session: the run's current
        // session, and a check after the item that it is still there.
        let session = session_upkeep(shared, &e);
        let mut e = e;
        if session.is_some() {
            crate::crawl_login::refresh(shared, &mut e);
        }
        // #2224: a form's one-time token is renewed as the audit goes.
        let _tokens = crate::form_tokens::learn(shared, &mut e);
        let again = e.clone();
        // Items that end before the first look at the server add up as well.
        health.keep_pace(shared, &again);
        health.learn(shared, &again);
        crate::tasks::ItemErrors::begin(shared);
        let oob = pooled_oob(shared, &e.req_raw);
        let smtp = pooled_smtp(shared, &e.req_raw);
        let known = shared.issues.lock().len();
        let errors = shared.scan.run().errors.load(Ordering::SeqCst);
        start_active_scan_collecting(shared.clone(), e, &oob, &smtp, collect_gen);
        // start_active_scan claims the scanner before it returns.
        while !shared
            .scan
            .wait_idle(Some(super::target_health::LOOK_EVERY))
        {
            if !shared.scan.held() {
                health.keep_pace(shared, &again);
            }
        }
        let run = shared.scan.run();
        if run.item_failed.load(Ordering::SeqCst) || run.errors.load(Ordering::SeqCst) > errors {
            match health.check(shared, &again) {
                Answer::Up => {}
                // It goes to the follow-up pass.
                Answer::Back => run.item_failed.store(true, Ordering::SeqCst),
                Answer::Down => {
                    run.item_failed.store(false, Ordering::SeqCst);
                    stopped_item(again.id);
                    crate::tasks::audit_item_done(shared, task);
                    return true;
                }
            }
        } else {
            health.answered(&again);
        }
        let found = (shared.issues.lock().iter().skip(known))
            .any(|i| super::audit_queue::worth_following(i, &again));
        if found {
            queue.lock().found(&again);
        }
        outcomes
            .lock()
            .record(shared, shared.scan.current_task(), &again);
        watch.check(shared, &again);
        if let Some(creds) = session
            && !shared.scan.run().stop.load(Ordering::SeqCst)
            && crate::crawl_login::session_lost(shared, &again, &creds)
        {
            shared.event(
                Level::Info,
                "scan.session.restored",
                "Scanner: the login session was lost during an item's audit; logging in again and auditing the item once more",
                &[],
            );
            crate::crawl_login::sign_in_again(shared, &again, &creds);
            let mut retry = again;
            crate::crawl_login::refresh(shared, &mut retry);
            crate::tasks::ItemErrors::begin(shared);
            let oob = pooled_oob(shared, &retry.req_raw);
            let smtp = pooled_smtp(shared, &retry.req_raw);
            start_active_scan_collecting(shared.clone(), retry, &oob, &smtp, collect_gen);
            shared.scan.wait_idle(None);
        }
        crate::tasks::audit_item_done(shared, task);
        true
    };
    let workers = parallel_items(shared, queue.lock().len());
    if workers <= 1 {
        loop {
            let Some(e) = queue.lock().take() else {
                break;
            };
            if !audit_one(e) {
                let left = queue.lock().drain();
                let left = left.into_iter().chain(stepwise.into_iter().map(|(e, _)| e));
                report_unaudited(shared, left, collect_gen);
                return false;
            }
        }
    } else {
        // Several items at once, each worker in a run of its own (its own
        // busy flag, progress and failure flag) that shares the batch's
        // stop token and stored-input store. The scan request pool still
        // caps the requests in flight across all of them.
        let parent = shared.scan.run();
        let context = crate::net::SendContext::capture();
        let cut_short = std::sync::atomic::AtomicBool::new(false);
        // The workers' runs count their own item's requests; the batch's run
        // shows items done out of items, so its task card still moves.
        let items = queue.lock().len();
        parent.set_progress(Counting::Items, 0, items);
        let permits = crate::resource_pool::scan_permits(shared);
        // One at a time asks for room, so each sees what the last one added.
        let asking = webprobe_support::sync::Mutex::new(());
        let over = || {
            parent.stop.load(Ordering::SeqCst)
                || cut_short.load(Ordering::SeqCst)
                || queue.lock().is_empty()
        };
        let next = |spare: bool| {
            let _asking = spare.then(|| asking.lock());
            if spare && !permits.wait_for_room(shared, over) {
                return None;
            }
            queue.lock().take()
        };
        std::thread::scope(|scope| {
            for worker in 0..MOST_ITEMS.min(items) {
                let next = &next;
                let (parent, context, audit_one, cut_short) =
                    (&parent, &context, &audit_one, &cut_short);
                scope.spawn(move || {
                    let _worker = webprobe_support::util::enter_worker("scan-items");
                    let _context = context.install();
                    let child = parent.child();
                    let _run = crate::net::enter_task_run(Arc::clone(&child));
                    loop {
                        let Some(e) = next(worker >= workers) else {
                            break;
                        };
                        let ok = audit_one(e);
                        parent.done.fetch_add(1, Ordering::SeqCst);
                        parent
                            .errors
                            .fetch_add(child.errors.swap(0, Ordering::SeqCst), Ordering::SeqCst);
                        if !ok {
                            cut_short.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                });
            }
        });
        if cut_short.load(Ordering::SeqCst) {
            let left = queue.lock().drain();
            let left = left.into_iter().chain(stepwise.into_iter().map(|(e, _)| e));
            report_unaudited(shared, left, collect_gen);
            return false;
        }
    }
    let path_of = |e: &HistEntry| {
        let steps = steps.get(&e.id).cloned()?;
        Some(super::page_path::keep(shared, e, steps))
    };
    let mut stepwise = stepwise.into_iter();
    while let Some((e, attacked)) = stepwise.next() {
        let _path = path_of(&e);
        if !audit_one((e, attacked)) {
            report_unaudited(shared, stepwise.map(|(e, _)| e), collect_gen);
            return false;
        }
    }
    let mut outcomes = outcomes.into_inner();
    // scanner.error_handling.number_of_follow_up_passes: the failed items'
    // active audit again, once the others are done.
    for _ in 0..outcomes.follow_up_passes(shared) {
        let retry = outcomes.take_for_retry(shared);
        if retry.is_empty() {
            break;
        }
        shared.event(
            Level::Info,
            "scan.follow_up_pass",
            "Scanner: follow-up pass over failed audit items",
            &[Field::Count("items", retry.len() as u64)],
        );
        for e in retry {
            if shared.scan.run().stop.load(Ordering::SeqCst) || out_of_time(shared) {
                return false;
            }
            if health.is_down(&e) || watch.refuses(shared, &e) {
                stopped_item(e.id);
                continue;
            }
            let mut e = e;
            let _path = path_of(&e);
            let _tokens = crate::form_tokens::learn(shared, &mut e);
            let again = e.clone();
            crate::tasks::ItemErrors::begin(shared);
            let oob = pooled_oob(shared, &e.req_raw);
            let smtp = pooled_smtp(shared, &e.req_raw);
            let errors = shared.scan.run().errors.load(Ordering::SeqCst);
            start_active_scan_collecting(shared.clone(), e, &oob, &smtp, collect_gen);
            shared.scan.wait_idle(None);
            if shared.scan.run().errors.load(Ordering::SeqCst) > errors {
                health.check(shared, &again);
            }
            watch.check(shared, &again);
            outcomes.record_retry(shared, &again);
        }
    }
    true
}

/// Audit requests given whole ("scan --request FILE"): each is sent once
/// as written and that exchange is audited like a crawled item.
pub fn audit_requests(shared: &Arc<Shared>, items: Vec<HistEntry>) {
    if !audit_can_run(shared) {
        return;
    }
    shared.scan.clear_stale_stop();
    let _stored = StoredBatch::open_with(shared, true, 0);
    let _tool = crate::net::tool_scope("Scanner");
    // scanner.audit_project_option_overrides: the audit's own timeouts,
    // carried to worker threads with the send context.
    let _timeouts = crate::scan_config::enter_run(shared);
    let _wanted = shared.oob.want();
    audit_items(shared, items, 0, false, &mut AuditState::default());
}

#[cfg(test)]
mod form_action_keeping_tests {
    use super::run_form_action_reflected;

    fn form(action: &str) -> Option<Vec<u8>> {
        let html = format!("<form action=\"{action}\"><button>go</button></form>");
        Some(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{html}").into_bytes())
    }

    #[test]
    fn an_address_kept_in_the_forms_own_path_or_query_is_no_hit() {
        let encoded = |v: &str| {
            let v = v.replace(':', "%3A").replace('/', "%2F");
            form(&format!("/search/{v}"))
        };
        assert!(run_form_action_reflected("https://app.test/in", b"", encoded).is_none());
        let query = |v: &str| form(&format!("/in?next={v}"));
        assert!(run_form_action_reflected("https://app.test/in", b"", query).is_none());
    }

    #[test]
    fn a_form_target_checked_by_its_first_letters_takes_a_longer_host() {
        let page = |v: &str| {
            form(if v.starts_with("https://app.test") {
                v
            } else {
                "/in"
            })
        };
        let hit = run_form_action_reflected("https://app.test", b"", page);
        assert!(hit.is_some_and(|(probe, ..)| probe.starts_with("https://app.test")));
    }

    #[test]
    fn a_form_target_that_must_hold_the_old_address_is_still_led_elsewhere() {
        let page = |v: &str| {
            let v = if v.contains("https://app.test/in") {
                v
            } else {
                "/in"
            };
            let html = format!("<form action=\"{v}\"><button>go</button></form>");
            Some(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{html}").into_bytes())
        };
        let hit = run_form_action_reflected("https://app.test/in", b"", page);
        assert!(hit.is_some_and(|(probe, ..)| probe.contains("?a\n")));
    }
}

#[cfg(test)]
mod g11_tests {
    use super::*;

    /// #1837: Stop ends the parameter guess of the page it is on.
    #[test]
    fn a_stop_ends_the_parameter_guess() {
        let shared = crate::net::Shared::in_memory();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (scan, count) = (shared.clone(), seen.clone());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 65536];
                let n = s.read(&mut buf).unwrap_or(0);
                if count.fetch_add(1, Ordering::SeqCst) + 1 == 5 {
                    scan.scan.run().stop.store(true, Ordering::SeqCst);
                }
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                // The page prints its URL, so every batch is searched.
                let url = request.split(' ').nth(1).unwrap_or("");
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{url}",
                        url.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let page = HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/".into(),
            status: "200".into(),
            req_raw: format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        guessed_param_items(&shared, &[page], &mut Default::default());
        // What was on the wire at the stop, one request a thread, may end.
        let threads = crate::param_discovery::ParamConfig::default().threads;
        let seen = seen.load(Ordering::SeqCst);
        assert!((5..5 + threads).contains(&seen), "{seen} requests");
    }

    /// crawl_strategy "more complete" / "most complete": an overloaded URL
    /// (one path, a page per parameter value) is crawled per value, so a
    /// link only one of its pages carries is found; "normal" files them
    /// as one location and fetches the first only.
    #[test]
    fn the_more_complete_strategies_crawl_each_page_of_an_overloaded_url() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = match target.as_str() {
                    "/" => {
                        "<a href=\"/index.php?action=view\">v</a> <a href=\"/index.php?action=edit\">e</a>"
                    }
                    "/index.php?action=edit" => "<a href=\"/secret\">s</a>",
                    "/index.php?action=view" => "viewing",
                    "/secret" => "found",
                    _ => "",
                };
                let status = if body.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        let crawled = |strategy: &str| {
            let shared = Shared::in_memory();
            {
                let config = crate::scan_config::run_config(&shared);
                let mut config = config.lock();
                config.crawl.strategy = strategy.into();
                config.crawl.engine = "none".into();
            }
            crawl_only(&shared, &[format!("http://127.0.0.1:{port}/")]);
            shared
                .crawl
                .items
                .snapshot()
                .iter()
                .map(|e| e.path.clone())
                .collect::<Vec<_>>()
        };
        let normal = crawled("normal");
        assert!(!normal.iter().any(|p| p == "/secret"), "{normal:?}");
        for strategy in ["more complete", "most complete"] {
            let got = crawled(strategy);
            assert!(got.iter().any(|p| p == "/secret"), "{strategy}: {got:?}");
        }
    }

    /// crawl_strategy "fastest": the crawl stays static (no browser-driven
    /// crawl); "normal" tries the browser.
    #[test]
    fn the_fastest_crawl_strategy_skips_the_browser_crawl() {
        let run = |strategy: &str| {
            let shared = Shared::in_memory();
            crate::scan_config::run_config(&shared)
                .lock()
                .crawl
                .strategy = strategy.into();
            crawl_only(&shared, &["http://127.0.0.1:9/".to_string()]);
            shared
                .events
                .lock()
                .iter()
                .any(|l| l.contains("crawl.browser.skipped"))
        };
        assert!(run("fastest"));
        assert!(!run("normal"));
    }

    /// scanner.audit_optimization.maximum_crawl_and_audit_time: once the
    /// run's deadline has passed, no further item is audited and the crawl
    /// limits read as exhausted; a run clears its deadline when it ends.
    #[test]
    fn the_crawl_and_audit_time_limit_stops_the_run() {
        let shared = Shared::in_memory();
        let started = std::time::Instant::now();
        {
            let config = crate::scan_config::run_config(&shared);
            let mut config = config.lock();
            assert!(!config.crawl.exhausted(started, 0));
            config.crawl.deadline = Some(started);
            assert!(config.crawl.exhausted(started, 0));
        }
        let item = HistEntry {
            id: 7,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port: 9,
            path: "/a?x=1".into(),
            req_raw: b"GET /a?x=1 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(resp("<p>a</p>").into()),
            params: true,
            ..Default::default()
        };
        assert!(
            !audit_items(&shared, vec![item], 0, false, &mut AuditState::default()),
            "the run stops"
        );
        assert!(
            shared
                .events
                .lock()
                .iter()
                .any(|l| l.contains("scan.time_limit"))
        );
        assert!(shared.issues.lock().is_empty(), "nothing actively audited");
        // A run sets its own deadline from the setting and clears it after.
        crate::scan_config::run_config(&shared)
            .lock()
            .max_task_minutes = 5;
        crawl_only(&shared, &["http://127.0.0.1:9/".to_string()]);
        assert_eq!(
            crate::scan_config::run_config(&shared)
                .lock()
                .crawl
                .deadline,
            None
        );
    }

    fn resp(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// A stored URL that comes back only as a form target or a script
    /// source belongs to those families, not to link manipulation
    /// (burp.Zi9s maps ZK and Zn against ZV).
    #[test]
    fn stored_link_hit_leaves_form_targets_and_script_sources_to_their_families() {
        let p = "https://abcdefgh.example/ijklmn";
        let form = resp(&format!("<form action=\"{p}\" method=\"POST\"></form>"));
        assert!(g11_link_stored_hit(&form, p).is_none());
        assert!(form_led_elsewhere(&form, p).is_some());
        let script = resp(&format!(
            "<script src=\"{p}\"></script><iframe src=\"{p}\"></iframe>"
        ));
        assert!(g11_link_stored_hit(&script, p).is_none());
        // A link is link manipulation, also beside a form with the same value.
        let link = resp(&format!(
            "<a href=\"{p}\">x</a><form action=\"{p}\"></form>"
        ));
        assert!(g11_link_stored_hit(&link, p).is_some());
    }

    /// #763: an item that an earlier start URL already brought is not
    /// audited again; a different method, origin or parameter set is new.
    /// A start URL is known when an earlier crawl brought it as a GET item:
    /// the two keys must be the same text.
    #[test]
    fn a_start_url_has_the_location_key_of_its_get_item() {
        let mut seen = std::collections::BTreeSet::new();
        first_seen_items(
            &mut seen,
            vec![HistEntry {
                method: "GET".into(),
                https: false,
                host: "a.test".into(),
                port: 8080,
                path: "/search?q=one&page=1".into(),
                ..Default::default()
            }],
        );
        let known = |url: &str| seed_location(url).is_some_and(|k| seen.contains(&k));
        assert!(known("http://a.test:8080/search?page=9&q=two#top"));
        assert!(
            !known("http://a.test:8080/search?q=two"),
            "other parameters"
        );
        assert!(
            !known("https://a.test:8080/search?q=1&page=1"),
            "other scheme"
        );
        assert!(!known("http://a.test/search?q=1&page=1"), "other port");
        assert_eq!(
            seed_location("http://b.test").as_deref(),
            Some("GET http://b.test:80/")
        );
        assert_eq!(
            seed_location("https://b.test?x=1").as_deref(),
            Some("GET https://b.test:443/?x")
        );
        assert!(seed_location("ftp://b.test/").is_none() && seed_location("b.test/").is_none());
    }

    /// #786: a start URL that an earlier crawl only reached, at its depth
    /// limit, is not covered: its links were never followed. One whose links
    /// were followed is covered (crawl mode); an audit-only run needs only
    /// that the item is audited. A host in another case is the same host.
    #[test]
    fn a_start_url_is_covered_only_when_its_links_were_followed() {
        let mut audited = std::collections::BTreeSet::new();
        let mut expanded = std::collections::BTreeSet::new();
        let item = |host: &str, path: &str| HistEntry {
            method: "GET".into(),
            host: host.into(),
            port: 80,
            path: path.into(),
            ..Default::default()
        };
        // An earlier crawl: "/" fetched and expanded, "/deep" fetched at the
        // depth limit (an item, links not followed).
        first_seen_items(
            &mut audited,
            vec![item("A.test", "/"), item("A.test", "/deep")],
        );
        expanded.insert(crate::crawl::location_id("GET", false, "A.test", 80, "/"));
        let covered = |audit_only: bool, url: &str| {
            seed_location(url)
                .is_some_and(|key| seed_is_covered(audit_only, &key, &audited, &expanded))
        };
        assert!(
            covered(false, "http://a.test/"),
            "expanded, host case ignored"
        );
        assert!(
            !covered(false, "http://a.test/deep"),
            "reached at the depth limit: crawl from it"
        );
        assert!(
            covered(true, "http://a.test/deep"),
            "audit-only: already audited"
        );
        assert!(!covered(true, "http://a.test/other"));
        assert!(!covered(false, "http://a.test/unseen"));
    }

    /// #2183: of the start URLs of one location, each with an answer of its
    /// own is audited; a page a crawl merely reached is not audited twice.
    #[test]
    fn a_start_url_with_a_different_answer_is_audited_too() {
        let item = |path: &str, status: &str, kind: &str| HistEntry {
            method: "GET".into(),
            host: "a.test".into(),
            port: 80,
            path: path.into(),
            status: status.into(),
            resp_raw: Some(
                format!("HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\n\r\nx")
                    .into_bytes()
                    .into(),
            ),
            ..Default::default()
        };
        let mut answers = Answers::default();
        let mut seen = std::collections::BTreeSet::new();
        let mut audited = |start: &str, items: Vec<HistEntry>| {
            let new = answers.new_items(&mut seen, start, items);
            assert!(answers.fetched(start), "{start}");
            new.into_iter().map(|e| e.path).collect::<Vec<_>>()
        };
        let html = "text/html; charset=utf-8";
        assert_eq!(
            audited("http://a.test/go?to=x", vec![item("/go?to=x", "400", html)]),
            ["/go?to=x"]
        );
        assert_eq!(
            audited(
                "http://A.test/go?to=/y#top",
                vec![item("/go?to=/y", "302", html)]
            ),
            ["/go?to=/y"]
        );
        assert!(
            audited(
                "http://a.test/go?to=/z",
                vec![item("/go?to=/z", "302", html)]
            )
            .is_empty(),
            "the answer of /y again"
        );
        assert_eq!(
            audited(
                "http://a.test/",
                vec![
                    item("/", "200", html),
                    item("/go?to=q", "200", "text/plain")
                ]
            ),
            ["/"],
            "only the start URL itself"
        );
        assert!(!answers.fetched("http://a.test/go?to=other"));
    }

    #[test]
    fn items_are_audited_once_per_run_by_location() {
        let item = |method: &str, https: bool, host: &str, path: &str| HistEntry {
            method: method.into(),
            https,
            host: host.into(),
            port: 80,
            path: path.into(),
            ..Default::default()
        };
        let mut seen = std::collections::BTreeSet::new();
        let first = first_seen_items(
            &mut seen,
            vec![
                item("GET", false, "a.test", "/"),
                item("GET", false, "a.test", "/search?q=one"),
                item("GET", false, "a.test", "/"),
            ],
        );
        assert_eq!(first.len(), 2, "a repeat inside one crawl");
        let second = first_seen_items(
            &mut seen,
            vec![
                item("GET", false, "a.test", "/"),
                item("GET", false, "a.test", "/search?q=two"),
                item("POST", false, "a.test", "/search?q=two"),
                item("GET", true, "a.test", "/"),
                item("GET", false, "b.test", "/"),
                item("GET", false, "a.test", "/search?q=1&page=2"),
            ],
        );
        let kept: Vec<String> = second
            .iter()
            .map(|e| format!("{} {} {} {}", e.method, e.https, e.host, e.path))
            .collect();
        assert_eq!(
            kept,
            [
                "POST false a.test /search?q=two",
                "GET true a.test /",
                "GET false b.test /",
                "GET false a.test /search?q=1&page=2",
            ]
        );
    }

    #[test]
    fn stored_rounds_continue_after_send_and_retrieval_failures() {
        let probes: Vec<String> = ["send-fails", "retrieve-fails", "hit"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut retrieved = 0;
        let hit = run_g11_stored(
            &probes,
            |p| {
                if p == "send-fails" {
                    None
                } else {
                    Some(vec![])
                }
            },
            || {
                retrieved += 1;
                if retrieved == 1 {
                    None
                } else {
                    Some(resp("<style>hit</style>"))
                }
            },
            |r, p| g11_stored_context_hit(r, p, g11_css_match),
        );
        assert_eq!(retrieved, 2);
        assert_eq!(hit.unwrap().0, "hit");
    }

    #[test]
    fn stylesheet_selector_requires_an_exact_rel_token() {
        for (rel, expected) in [
            ("preload-stylesheet", false),
            ("stylesheet-extra", false),
            ("alternate STYLESHEET", true),
        ] {
            let response = resp(&format!("<link rel='{rel}' href='PROBEBODY'>"));
            let hit = g11_stored_context_hit(&response, "PROBEBODY", g11_css_match);
            assert_eq!(hit.is_some(), expected, "{rel}");
        }
    }

    #[test]
    fn link_probes_cover_the_four_zpyp_prefixes() {
        let probes = g11_link_probes();
        assert_eq!(probes.len(), 4);
        assert!(probes[0].starts_with("http://"), "{}", probes[0]);
        assert!(probes[1].starts_with("https://"), "{}", probes[1]);
        assert!(
            probes[2].starts_with("//") && !probes[2].starts_with("///"),
            "{}",
            probes[2]
        );
        assert!(probes[3].starts_with('\\'), "{}", probes[3]);
        // The same random host/path under each prefix.
        let tail = probes[0].trim_start_matches("http://").to_string();
        for p in &probes[1..] {
            assert!(p.ends_with(&tail), "{p}");
        }
    }

    #[test]
    fn stored_rounds_inject_then_retrieve_and_classify() {
        // A probe returned in <style> text is a stored CSS hit; the
        // injection went out first.
        let mut sent = Vec::new();
        let hit = run_g11_stored(
            &["tokaaaaa".to_string()],
            |p: &str| {
                sent.push(p.to_string());
                Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec())
            },
            || Some(resp("<style>body{color:tokaaaaa}</style>")),
            |r: &[u8], p: &str| g11_stored_context_hit(r, p, g11_css_match),
        );
        assert_eq!(sent, ["tokaaaaa"]);
        let (p, what) = hit.expect("stored css hit");
        assert_eq!(
            (p.as_str(), what.as_str()),
            ("tokaaaaa", "a <style> element")
        );
        // Plain body text is not a CSS position.
        let none = run_g11_stored(
            &["tokbbbbb".to_string()],
            |_: &str| Some(vec![]),
            || Some(resp("<p>tokbbbbb</p>")),
            |r: &[u8], p: &str| g11_stored_context_hit(r, p, g11_css_match),
        );
        assert!(none.is_none());
        // The stored HPP probe in a URL-bearing attribute value.
        let hit = run_g11_stored(
            &["abc&def".to_string()],
            |_: &str| Some(vec![]),
            || Some(resp("<a href=\"/go?next=abc&def\">y</a>")),
            |r: &[u8], p: &str| added_parameter(r, p),
        );
        assert!(hit.is_some());
        // A non-URL attribute is not a client-side navigation context.
        let hit = run_g11_stored(
            &["abc&def".to_string()],
            |_: &str| Some(vec![]),
            || Some(resp("<div data-x=\"abc&def\">y</div>")),
            |r: &[u8], p: &str| added_parameter(r, p),
        );
        assert!(hit.is_none(), "non-URL attribute must not flag: {hit:?}");
        // Stored link manipulation: the injected URL as a link target.
        let hit = run_g11_stored(
            &["http://tokcccc.example/dddddd".to_string()],
            |_: &str| Some(vec![]),
            || Some(resp("<a href=\"http://tokcccc.example/dddddd\">x</a>")),
            g11_link_stored_hit,
        );
        assert!(hit.unwrap().1.contains("link/redirect target"));
        // Form action: formaction on a button.
        let hit = run_g11_stored(
            &["https://tokeeee.example/ffffff".to_string()],
            |_: &str| Some(vec![]),
            || {
                Some(resp(
                    "<button formaction=\"https://tokeeee.example/ffffff\">go</button>",
                ))
            },
            |r: &[u8], p: &str| form_led_elsewhere(r, p),
        );
        assert!(hit.is_some());
        // A retrieval failure abandons the family.
        let none = run_g11_stored(
            &["t".to_string()],
            |_: &str| Some(vec![]),
            || None,
            g11_link_stored_hit,
        );
        assert!(none.is_none());
    }

    #[test]
    fn many_reflections_have_bounded_classification_work() {
        let response = resp(&"<p>PROBEBODY</p>".repeat(20_000));
        let start = std::time::Instant::now();
        let contexts = g11_contexts(&response, "PROBEBODY");
        assert_eq!(contexts.len(), 32);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert!(g11_contexts(&response, "").is_empty());
    }

    #[test]
    fn contexts_cover_style_attr_script_and_head() {
        let r = resp("<html><style>body{color:PROBEBODY}</style></html>");
        assert_eq!(g11_contexts(&r, "PROBEBODY"), vec![G11Context::StyleText]);
        let r = resp("<div style=\"background:PROBEBODY\">x</div>");
        assert!(
            matches!(g11_contexts(&r, "PROBEBODY").as_slice(), [G11Context::Attr { tag, attr, .. }] if tag == "div" && attr == "style")
        );
        let r = resp("<script>var x = 'PROBEBODY';</script>");
        assert_eq!(g11_contexts(&r, "PROBEBODY"), vec![G11Context::JsText]);
        // A reflection in the response head.
        let r =
            b"HTTP/1.1 302 Found\r\nLocation: https://x/PROBEBODY\r\nContent-Length: 2\r\n\r\nok"
                .to_vec();
        assert_eq!(g11_contexts(&r, "PROBEBODY"), vec![G11Context::Head]);
        // Plain body text is Other; rel before href and href before rel both match.
        let r = resp("<p>PROBEBODY</p>");
        assert_eq!(g11_contexts(&r, "PROBEBODY"), vec![G11Context::Other]);
        let r = resp("<link href=\"/x?c=PROBEBODY\" rel=\"stylesheet\">");
        assert!(
            matches!(g11_contexts(&r, "PROBEBODY").as_slice(), [G11Context::Attr { tag, attr, attrs }] if tag == "link" && attr == "href" && attrs.iter().any(|(k, _)| k == "rel"))
        );
    }

    #[test]
    fn contexts_survive_script_text_void_tags_and_invalid_utf8() {
        // A '<' inside script text is not a tag; the probe stays JsText.
        let r = resp("<script>if (a<b) { x = 'PROBEBODY'; }</script><p>y</p>");
        assert_eq!(g11_contexts(&r, "PROBEBODY"), vec![G11Context::JsText]);
        // A probe after a script close tag parses normally (regression:
        // landing exactly on the close tag must not spin).
        let r = resp("<script>var a=1;</script><p>PROBEBODY</p>");
        assert_eq!(g11_contexts(&r, "PROBEBODY"), vec![G11Context::Other]);
        // Void elements never open, so text after <br>/<img> is Other.
        let r = resp("<div><br><img src=x>PROBEBODY</div>");
        assert_eq!(g11_contexts(&r, "PROBEBODY"), vec![G11Context::Other]);
        // Invalid UTF-8 in a header must not shift the head/body split:
        // a header reflection still classifies as Head.
        let raw = b"HTTP/1.1 302 Found\r\nX-Loc: \xff\xfe/PROBEBODY\r\nContent-Length: 2\r\n\r\nok"
            .to_vec();
        assert_eq!(g11_contexts(&raw, "PROBEBODY"), vec![G11Context::Head]);
        // HTML attribute values have no escape mechanism: a backslash
        // does not keep the value open, so the probe after the closing
        // quote is plain text.
        let r = resp("<a title=\"x \\\" PROBEBODY\">y</a>");
        assert_eq!(g11_contexts(&r, "PROBEBODY"), vec![G11Context::Other]);
        // An LF-only head/body split still classifies header reflections.
        let raw = b"HTTP/1.1 302 Found\nLocation: https://x/PROBEBODY\n\nok".to_vec();
        assert_eq!(g11_contexts(&raw, "PROBEBODY"), vec![G11Context::Head]);
    }

    #[test]
    fn css_reflected_only_in_css_positions() {
        let hit = run_css_reflected("v", b"", |p| {
            Some(resp(&format!("<style>body{{color:{p}}}</style>")))
        });
        assert!(hit.is_some());
        let hit = run_css_reflected("v", b"", |p| Some(resp(&format!("<p>{p}</p>"))));
        assert!(hit.is_none());
        let hit = run_css_reflected("v", b"", |p| {
            Some(resp(&format!("<div style=\"x:{p}\">y</div>")))
        });
        assert!(hit.is_some());
        let hit = run_css_reflected("v", b"", |p| {
            Some(resp(&format!(
                "<link rel=\"stylesheet\" href=\"/x?c={p}\">"
            )))
        });
        assert!(hit.is_some());
    }

    #[test]
    fn hpp_reflected_in_url_attr_js_and_header_only() {
        let hit = run_hpp_reflected("v", b"", |p| {
            Some(resp(&format!("<a href=\"/go?next={p}\">x</a>")))
        });
        assert!(hit.is_some());
        // A non-URL attribute is not a client-side navigation context.
        let hit = run_hpp_reflected("v", b"", |p| {
            Some(resp(&format!("<div data-x=\"{p}\">x</div>")))
        });
        assert!(hit.is_none(), "non-URL attribute must not flag: {hit:?}");
        let hit = run_hpp_reflected("v", b"", |p| Some(resp(&format!("<p>{p}</p>"))));
        assert!(hit.is_none());
        let hit = run_hpp_reflected("v", b"", |p| {
            Some(
                format!("HTTP/1.1 302 Found\r\nLocation: /next?{p}\r\nContent-Length: 2\r\n\r\nok")
                    .into_bytes(),
            )
        });
        assert!(hit.is_some());
    }

    /// #2183: a page that takes only paths of its own passes the value on, and
    /// the probe has to keep that path.
    #[test]
    fn hpp_is_found_behind_a_value_the_page_checks() {
        let page = |v: &str| {
            let next = if v.starts_with('/') { v } else { "/" };
            let next = util::html_encode(next);
            resp(&format!(
                "<form method=post action=\"/pay?next={next}\"></form>"
            ))
        };
        let (payload, what, _) =
            run_hpp_reflected("/cart", &page("/cart"), |v| Some(page(v))).unwrap();
        assert!(payload.starts_with("/cart"), "{payload}");
        assert!(what.contains("/pay?next=/cart"), "{what}");
        let mut sent = 0;
        let hit = run_hpp_reflected("/cart", &resp("/cart"), |_| {
            sent += 1;
            Some(resp("/cart"))
        });
        assert!(hit.is_none() && sent == 1, "nothing to keep the value for");
    }

    #[test]
    fn form_action_reflected_on_submission_targets() {
        let hit = run_form_action_reflected("v", b"", |p| {
            Some(resp(&format!(
                "<form action=\"{p}\"><input type=\"text\"></form>"
            )))
        });
        assert!(hit.is_some());
        let hit = run_form_action_reflected("v", b"", |p| {
            Some(resp(&format!("<button formaction=\"{p}\">go</button>")))
        });
        assert!(hit.is_some());
        let hit =
            run_form_action_reflected("v", b"", |p| Some(resp(&format!("<a href=\"{p}\">x</a>"))));
        assert!(hit.is_none());
    }
}

#[cfg(test)]
mod audit_order_tests {
    use super::*;

    fn item(method: &str, path: &str, body: &str) -> HistEntry {
        let mut e = HistEntry {
            method: method.into(),
            path: path.into(),
            status: "200".into(),
            ..Default::default()
        };
        e.req_raw = format!("{method} {path} HTTP/1.1\r\nHost: a\r\n\r\n")
            .into_bytes()
            .into();
        e.resp_raw = Some(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}")
                .into_bytes()
                .into(),
        );
        e
    }

    #[test]
    fn graphql_operations_without_values_are_attacked_once_a_server() {
        let post = |path: &str, body: &str| {
            let mut e = item("POST", path, r#"{"data":{}}"#);
            e.req_raw = format!("POST {path} HTTP/1.1\r\nHost: a\r\n\r\n{body}")
                .into_bytes()
                .into();
            e
        };
        let attacked = |items: Vec<HistEntry>| -> Vec<bool> {
            (audit_order(items, &mut Planned::default()).into_iter())
                .map(|(_, a)| a)
                .collect()
        };
        let health = r#"{"query":"{health}"}"#;
        let version = r#"{"query":"{version}","variables":{}}"#;
        let user = r#"{"query":"query($id:ID){user(id:$id){id}}","variables":{"id":"1"}}"#;
        let written = r#"{"query":"{user(name:\"a\"){id}}"}"#;
        assert_eq!(
            attacked(vec![post("/g", health), post("/g", version)]),
            [true, false]
        );
        assert_eq!(
            attacked(vec![
                post("/g", health),
                post("/g", user),
                post("/g", written),
                post("/other", health),
                post("/form", "query=shoes"),
                post("/form", "query=boots"),
            ]),
            [false, true, true, true, true, true]
        );
    }

    #[test]
    fn repeated_pages_are_attacked_three_times_and_come_after_parameters() {
        let shell = "<app-root></app-root>".repeat(20);
        let mut items: Vec<HistEntry> = ["/a", "/b", "/c", "/d", "/e"]
            .iter()
            .map(|p| item("GET", p, &shell))
            .collect();
        // The same answer to a request with parameters is still attacked, and
        // so are short answers that happen to agree.
        items.push(item("GET", "/search?q=1", &shell));
        items.extend(
            ["/x", "/y", "/z", "/w"]
                .iter()
                .map(|p| item("GET", p, "[]")),
        );
        items.push(item("POST", "/login", &shell));
        let planned: Vec<(String, bool)> = audit_order(items, &mut Planned::default())
            .into_iter()
            .map(|(e, attacked)| (e.path, attacked))
            .collect();
        let want = [
            ("/search?q=1", true),
            ("/login", true),
            ("/a", true),
            ("/b", true),
            ("/c", true),
            ("/d", false),
            ("/e", false),
            ("/x", true),
            ("/y", true),
            ("/z", true),
            ("/w", true),
        ];
        assert_eq!(planned, want.map(|(p, a)| (p.to_string(), a)));
    }

    #[test]
    fn copies_are_counted_across_batches() {
        let shell = "<app-root></app-root>".repeat(20);
        let mut seen = Planned::default();
        let mut attacked = |paths: &[&str]| -> Vec<bool> {
            let items = paths.iter().map(|p| item("GET", p, &shell)).collect();
            (audit_order(items, &mut seen).into_iter())
                .map(|(_, a)| a)
                .collect()
        };
        assert_eq!(attacked(&["/a", "/b"]), [true, true]);
        assert_eq!(attacked(&["/c", "/d"]), [true, false]);
        assert_eq!(attacked(&["/e"]), [false]);
    }
}
