use super::*;

// ---------------------------------------------------------------- interface

/// An active check that runs once per insertion point.
pub trait PointCheck: Sync {
    /// Stable identifier (exports, tests, future per-check settings).
    /// Check metadata: no runtime reader yet, only the registry tests.
    fn id(&self) -> &'static str;
    /// The issue it reports: Burp's KnowledgeBase name where the check is a
    /// Burp port, otherwise WebProbe's own wording (some WebProbe issues add
    /// the parameter name to it).
    fn issue(&self) -> &'static str;
    /// The registration record every check kind exposes (AR-10 / F14).
    /// Active checks pick severity and confidence per finding, so the record
    /// carries the identity only.
    fn meta(&self) -> CheckMeta {
        CheckMeta::identified(self.id(), self.issue())
    }
    /// The insertion-point kinds it applies to: the point-type rules of the
    /// Burp check's applicability test (`Zuit.Zh`). Every implementation
    /// matches every kind explicitly, so a new kind needs a decision.
    fn applies_to(&self, ip: &InsertionPoint) -> bool;
    /// Whether the check is a server-side injection check, which Burp skips
    /// on the skip_server_side_injection_for_parameters list (its `Zh`
    /// calls `Zgx0.Zr`; [`InsertionPoint::skips_server_side`]).
    fn server_side(&self) -> bool;
    /// Audit one insertion point. Reports through `cx.report`.
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun);
}

/// How often a request-level check runs. Check metadata: the once-per-host
/// bookkeeping itself stays inside those checks (`ScanDedup::openapi_hosts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Once per audited request.
    Request,
    /// Once per host (and scan run, see `ScanDedup`).
    Host,
}

/// An active check that runs once per request (or per host), after the
/// insertion-point checks.
pub trait RequestCheck: Sync {
    /// As [`PointCheck::id`].
    fn id(&self) -> &'static str;
    /// As [`PointCheck::issue`].
    fn issue(&self) -> &'static str;
    /// As [`PointCheck::meta`].
    fn meta(&self) -> CheckMeta {
        CheckMeta::identified(self.id(), self.issue())
    }
    fn scope(&self) -> Scope;
    /// Checks in the same group share one stop gate: the group runs when the
    /// scan was not stopped as its first member was reached, and every member
    /// then runs (a member may still look at the stop flag itself). Checks
    /// without a group test the stop flag in `run`.
    fn group(&self) -> Option<&'static str> {
        None
    }
    /// May read already-proven cached DOM outcomes after stop; must not
    /// initialize probes or send requests in that mode.
    fn consumes_cached_dom_after_stop(&self) -> bool {
        false
    }
    /// Runs on its own thread from the start of the audit, beside every
    /// other phase, instead of in the request phase ([`run_beside_checks`]).
    /// For a check that waits a long time on its own connection, as Burp's
    /// client-side desync pause pass does while the rest of its audit goes on.
    fn beside(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx);
}

/// Whether `check` audits `ip` under `config`: the point type suits it,
/// it is switched on, and a server-side check leaves the points on Burp's
/// skip_server_side_injection_for_parameters list alone.
pub fn check_applies(
    check: &dyn PointCheck,
    ip: &InsertionPoint,
    config: &crate::scan_config::ScanConfig,
) -> bool {
    check.applies_to(ip)
        && config.check_enabled(check.id())
        && !(check.server_side() && config.skips_server_side(ip))
}

/// A check of stage A4 (burp.Zwp6): it runs once per recorded pair.
pub trait StoredCheck: Sync {
    fn id(&self) -> &'static str;
    fn issue(&self) -> &'static str;
    /// The registration record every check kind exposes (AR-10 / F14).
    fn meta(&self) -> CheckMeta {
        CheckMeta::identified(self.id(), self.issue())
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool;
    fn server_side(&self) -> bool;
    fn run(&self, cx: &PairCtx);
}

/// One pair being audited in stage A4.
pub struct PairCtx {
    pub shared: Arc<Shared>,
    pub pair: webprobe_stored::stored::Pair,
    g11_hit: std::cell::Cell<bool>,
    /// REST API collection generation this stage may write, or 0.
    collect_gen: u64,
    #[cfg(test)]
    incomplete: std::cell::Cell<bool>,
    #[cfg(test)]
    partial: std::cell::Cell<bool>,
}

impl PairCtx {
    pub fn new(shared: Arc<Shared>, pair: webprobe_stored::stored::Pair) -> Self {
        Self {
            shared,
            pair,
            g11_hit: std::cell::Cell::new(false),
            collect_gen: 0,
            #[cfg(test)]
            incomplete: std::cell::Cell::new(false),
            #[cfg(test)]
            partial: std::cell::Cell::new(false),
        }
    }

    pub fn with_collect_gen(mut self, generation: u64) -> Self {
        self.collect_gen = generation;
        self
    }

    pub fn g11_allowed(&self) -> bool {
        !self.g11_hit.get() && self.retrieval_is_safe()
    }

    /// Whether the retrieval request may be replayed after each payload:
    /// only a GET or a HEAD is.
    pub fn retrieval_is_safe(&self) -> bool {
        let method = self
            .pair
            .retrieval
            .req
            .split_whitespace()
            .next()
            .unwrap_or("");
        method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
    }

    pub fn note_g11_hit(&self) {
        self.g11_hit.set(true);
    }

    pub fn stopped(&self) -> bool {
        #[cfg(test)]
        if crate::scan_lifecycle::captured().is_some_and(|c| c.validate(&self.shared).is_err()) {
            return true;
        }
        self.shared.scan.run().stop.load(Ordering::SeqCst)
    }

    /// One request to `item`'s service and its same-origin redirects; each
    /// request counts toward progress. Stage A4 does not look for new
    /// stored input (burp.Zpqv senders are not detectors). An empty `raw` is
    /// a request that an extension did not build: nothing is sent, and there
    /// is no exchange to judge or to keep as evidence.
    pub fn send_following(
        &self,
        item: &webprobe_stored::stored::Item,
        raw: &str,
    ) -> Vec<(String, Option<Vec<u8>>)> {
        if raw.is_empty() {
            return Vec::new();
        }
        let _audited = crate::net::audit_of(item.req.as_bytes());
        let mut out = Vec::new();
        let mut req = raw.to_string();
        let host_hdr = util::get_header(&util::parse_http(item.req.as_bytes()).headers, "Host")
            .unwrap_or_default();
        for _ in 0..=max_redirects(&self.shared) {
            if self.stopped() {
                break;
            }
            #[cfg(test)]
            let resp = match crate::scan_lifecycle::captured() {
                Some(crate::scan_lifecycle::ExecutionContext::Budgeted(p)) => {
                    use crate::net::scanner_io::{ExchangeStatus, send_budgeted};
                    let outcome = send_budgeted(
                        &self.shared,
                        &p,
                        item.https,
                        &item.host,
                        item.port,
                        req.as_bytes(),
                    );
                    if outcome.status == ExchangeStatus::Complete {
                        Some(outcome.response)
                    } else {
                        self.incomplete.set(true);
                        // Only a strict valid final identity response's payload
                        // prefix may reach positive-only stored detectors. No
                        // redirect or completed-negative claim follows partial.
                        let raw = outcome.response;
                        let method = req.split_whitespace().next().unwrap_or("");
                        let headers =
                            util::find_head_end(&raw).map(|end| util::parse_http(&raw[..end]));
                        let qualified = headers.is_some_and(|h| {
                            !h.headers
                                .iter()
                                .any(|(name, _)| name.eq_ignore_ascii_case("Transfer-Encoding"))
                        }) && host_response::assess(&raw, method)
                            .is_some_and(|a| a.status >= 200 && !a.body.is_empty())
                            && !raw.starts_with(b"HTTP/1.1 1")
                            && !raw.starts_with(b"HTTP/1.0 1");
                        if qualified {
                            self.partial.set(true);
                            Some(raw)
                        } else {
                            None
                        }
                    }
                }
                _ => send_one(
                    &self.shared,
                    item.https,
                    &item.host,
                    item.port,
                    req.as_bytes(),
                ),
            };
            #[cfg(not(test))]
            let resp = send_one(
                &self.shared,
                item.https,
                &item.host,
                item.port,
                req.as_bytes(),
            );
            bump_progress(&self.shared);
            let next = resp
                .as_deref()
                .and_then(active_checks::redirect_location)
                .and_then(|l| {
                    same_origin_path(
                        &l,
                        item.https,
                        &host_hdr,
                        &util::parse_http(req.as_bytes()).path,
                    )
                })
                .map(|p| get_request_like(&item.req, &p));
            out.push((req, resp));
            #[cfg(test)]
            if self.incomplete.get() {
                break;
            }
            match next {
                Some(n) => req = n,
                None => break,
            }
        }
        out
    }

    /// Temporary evidence copy admission precedes the bounded Arc copies.
    /// Retained proven issue accounting is separate, at report time.
    pub fn record_exchange(&self, request: &[u8], response: Option<&[u8]>) -> Option<ScanEvidence> {
        #[cfg(test)]
        if let Some(crate::scan_lifecycle::ExecutionContext::Budgeted(p)) =
            crate::scan_lifecycle::captured()
        {
            let cap = webprobe_support::issues::EVIDENCE_MAX_BYTES;
            let bytes = std::mem::size_of::<ScanEvidence>()
                .checked_add(request.len().min(cap))?
                .checked_add(response.map_or(0, |r| r.len().min(cap)))?;
            if p.ledger().retain_input(bytes as u64).is_err() {
                self.incomplete.set(true);
                return None;
            }
        }
        Some(ScanEvidence::new(request, response))
    }

    pub fn report(&self, mut issues: Vec<ScanIssue>) {
        if !crate::scan_config::run_extra_checks(&self.shared) {
            issues.retain(|i| is_burp_issue(&i.name));
        }
        {
            let cfg_slot = crate::scan_config::run_config(&self.shared);
            let config = cfg_slot.lock();
            issues.retain(|i| config.issue_allowed(&i.name, true));
        }
        self.shared.scan.collect(self.collect_gen, &issues);
        #[cfg(test)]
        if self.partial.get() {
            for issue in &mut issues {
                issue.detail.push_str("<p>Incomplete exchange: this finding uses only the received prefix of a strictly validated final identity response. The full response was not received or assessed; no complete-negative result is implied.</p>");
                issue.confidence = "Tentative".into();
            }
        }
        #[cfg(test)]
        if let Some(crate::scan_lifecycle::ExecutionContext::Budgeted(p)) =
            crate::scan_lifecycle::captured()
        {
            issues.retain(|issue| {
                let bytes = [
                    issue.sev.len(),
                    issue.name.len(),
                    issue.host.len(),
                    issue.path.len(),
                    issue.detail.len(),
                    issue.confidence.len(),
                    issue.ident.len(),
                ]
                .into_iter()
                .try_fold(std::mem::size_of::<ScanIssue>(), usize::checked_add)
                .and_then(|n| {
                    issue.evidence.iter().try_fold(n, |n, e| {
                        n.checked_add(std::mem::size_of::<ScanEvidence>())?
                            .checked_add(e.request.len())?
                            .checked_add(e.response.as_ref().map_or(0, |r| r.len()))
                    })
                });
                match bytes {
                    Some(n) => p.ledger().retain_proven(n as u64).is_ok(),
                    None => {
                        p.mark_incomplete();
                        false
                    }
                }
            });
        }
        add_issues(&self.shared, issues);
    }

    pub fn progress(&self) {
        bump_progress(&self.shared);
    }
}

/// Experimental real A4 registry path. Explicit limits/permit only, no legacy
/// fallback. Network accounting/deadline integration remains a separate gate.
#[cfg(test)]
pub fn run_stored_stage_budgeted(
    shared: &Arc<Shared>,
    permit: &crate::scan_lifecycle::BudgetedExecution,
    max_pairs: usize,
    max_pair_bytes: usize,
) -> crate::scan_lifecycle::Finish {
    use crate::scan_budget::Resource;
    use crate::scan_lifecycle::{ExecutionContext, Finish, captured};
    if max_pairs == 0
        || max_pairs > 65536
        || max_pair_bytes == 0
        || max_pair_bytes > 64 * 1024 * 1024
        || permit.validate_shared(shared).is_err()
    {
        return Finish::Incomplete;
    }
    let Some(ExecutionContext::Budgeted(inherited)) = captured() else {
        return Finish::Incomplete;
    };
    if !std::ptr::eq(inherited.ledger(), permit.ledger())
        || !Arc::ptr_eq(inherited.owner(), permit.owner())
    {
        return Finish::Incomplete;
    }
    // Only the fixed registry selection crosses the configuration lock.
    // Do not clone arbitrary project sets/strings into the bounded stage.
    let stored = active_checks_registered().stored;
    let enabled: [bool; 5] = {
        let config_slot = crate::scan_config::run_config(shared);
        let config = config_slot.lock();
        std::array::from_fn(|i| {
            config.issue_allowed(stored[i].issue(), true) && config.check_enabled(stored[i].id())
        })
    };
    let mut incomplete = false;
    for index in 0..max_pairs {
        if permit.validate_shared(shared).is_err() || permit.ledger().reserve(&[]).is_err() {
            return Finish::Incomplete;
        }
        if !shared.scan.run().stored.has_pair(index) {
            return if incomplete {
                Finish::Incomplete
            } else {
                Finish::Complete
            };
        }
        if permit.ledger().reserve(&[(Resource::Record, 1)]).is_err() {
            return Finish::Incomplete;
        }
        let pair = shared
            .scan
            .run()
            .stored
            .pair_bounded(index, max_pair_bytes, |bytes| {
                permit
                    .ledger()
                    .reserve(&[(Resource::Input, bytes as u64)])
                    .is_ok()
            });
        let pair = match pair {
            Ok(Some(p)) => p,
            Ok(None) => {
                return if incomplete {
                    Finish::Incomplete
                } else {
                    Finish::Complete
                };
            }
            Err(()) => {
                incomplete = true;
                continue;
            }
        };
        let skips_server_side = crate::scan_config::run_config(shared)
            .lock()
            .skips_server_side(&pair.point);
        let cx = PairCtx::new(shared.clone(), pair);
        for (check, enabled) in stored.iter().zip(enabled) {
            if permit.validate_shared(shared).is_err() || permit.ledger().reserve(&[]).is_err() {
                return Finish::Incomplete;
            }
            if cx.pair.influence && check.id() != "active.sql-injection-second-order" {
                continue;
            }
            if (is_burp_issue(check.issue()) || crate::scan_config::run_extra_checks(shared))
                && enabled
                && check.applies_to(&cx.pair.point)
                && !(check.server_side() && skips_server_side)
            {
                check.run(&cx);
                if cx.incomplete.get() {
                    incomplete = true;
                }
            }
        }
    }
    if incomplete || shared.scan.run().stored.has_pair(max_pairs) {
        Finish::Incomplete
    } else {
        Finish::Complete
    }
}
