// Split from scan.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Passive audit of one stored message (run for every proxied exchange when enabled).
/// Passive audit of one exchange. Every issue carries that exchange as its
/// evidence (one shared, bounded copy).
pub fn passive_check(e: &HistEntry) -> Vec<ScanIssue> {
    passive_check_with(e, &|_| true, None)
}

crate::net::tool_slot!(
    /// The hosts that were told of a body longer than the passive checks
    /// read, and which of the two limits it passed.
    LongBodies(webprobe_support::sync::Mutex<std::collections::HashSet<(String, bool)>>)
);

/// #2053: a text body longer than the passive checks read is said in the
/// event log, once for a host and limit, with what is not looked at.
fn say_what_is_not_read(shared: &Shared, e: &HistEntry) {
    let Some(resp) = e.resp_raw.as_deref() else {
        return;
    };
    let head = util::find_head_end(resp).unwrap_or(resp.len());
    let len = resp.len() - head;
    if len <= MAX_BODY_SCAN {
        return;
    }
    let parts = util::parse_http(&resp[..head]);
    let ct = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    // The checks skip a binary body whatever its length.
    if is_binary(&ct, body_slice(resp, head)) {
        return;
    }
    let past_all = len > MAX_BYTE_SCAN;
    let told: LongBodies = shared.tool_state.get_or_insert();
    if !told.lock().insert((e.host.clone(), past_all)) {
        return;
    }
    let (some, all) = (MAX_BODY_SCAN / 1024, MAX_BYTE_SCAN / (1024 * 1024));
    let which = format!(
        "{} sent a response body of {len} bytes ({})",
        e.host, e.path
    );
    shared.log(&if past_all {
        format!(
            "Passive checks: {which}. No passive check reads past the first {all} MB of a body, and the checks of forms, links, comments and error messages read the first {some} KB."
        )
    } else {
        format!(
            "Passive checks: {which}. The checks of forms, links, comments and error messages read the first {some} KB of a body; the checks for keys, connection strings, source code, card and social security numbers and addresses read {all} MB."
        )
    });
}

/// [`passive_check`] with the checks switched off in `shared`'s scan
/// configuration left out (Settings > Scanner > scan configuration).
pub fn passive_check_for(shared: &Shared, e: &HistEntry) -> Vec<ScanIssue> {
    let filter = crate::scan_config::run_config(shared).lock().issues.clone();
    passive_check_filtered(shared, e, filter.as_ref())
}

/// The passive checks of a page whose scripts are not there yet: without the
/// analysis of scripts and what extensions check, which come with
/// [`passive_check_for`]. Nothing is remembered of the page either.
pub(super) fn passive_check_without_scripts(shared: &Shared, e: &HistEntry) -> Vec<ScanIssue> {
    let config = crate::scan_config::run_config(shared).lock().clone();
    let extra = passive_checks_registered().is_extra_work;
    let mut v = passive_check_budgeted(
        e,
        &|id| config.check_enabled(id) && !extra(id),
        None,
        std::time::Duration::ZERO,
    );
    if let Some(f) = &config.issues {
        v.retain(|i| webprobe_support::scan_filter::filter_allows(f, &i.name, false));
    }
    v
}

/// Live passive auditing of a proxied exchange: the switched-off checks
/// apply, and the issue selection is the scan configuration's (live passive
/// has no selection of its own).
pub fn passive_check_live(shared: &Shared, e: &HistEntry) -> Vec<ScanIssue> {
    passive_check_filtered(shared, e, None)
}

pub fn passive_check_filtered(
    shared: &Shared,
    e: &HistEntry,
    issues: Option<&webprobe_support::scan_filter::IssueFilter>,
) -> Vec<ScanIssue> {
    say_what_is_not_read(shared, e);
    let config = crate::scan_config::run_config(shared).lock().clone();
    // Script mining reports only WebProbe's own issues and adds site map
    // paths, and the lookup of versions is WebProbe's own too, so without
    // the extra checks their work is not done at all.
    let extra = crate::scan_config::run_extra_checks(shared);
    let mut v = passive_check_budgeted(
        e,
        &|id| {
            config.check_enabled(id) && (extra || !(passive_checks_registered().is_extra_work)(id))
        },
        Some(&*shared.passive()),
        config.static_js_budget(),
    );
    // NX-11: paths the scripts name become unrequested site map items.
    let links = shared.passive().take_script_links();
    if !links.is_empty() {
        shared.crawl.links.lock().extend(links);
    }
    // R-11: "Issues reported" (passive scan type, individual selection).
    if let Some(f) = issues {
        v.retain(|i| webprobe_support::scan_filter::filter_allows(f, &i.name, false));
    }
    // Montoya extensions' passive checks (bounded by the hook timeout).
    let exts = crate::ext_host::active_hooks(shared);
    for x in exts
        .into_iter()
        .filter(|x| x.ui().is_some_and(|u| u.passive_checks > 0))
    {
        let msg = crate::ext_host::ScanMessage {
            request: e.req_raw.to_vec(),
            response: e.resp_raw.as_ref().map(|r| r.to_vec()),
            service: crate::ext_host::HttpService::new(&e.host, e.port, e.https),
            points: Vec::new(),
        };
        // The scan configuration's issue selection applies to extension
        // checks like any other passive finding; a Wasm guest's check is
        // skipped before it can observe the exchange (F-25, design §7.10).
        let enabled = |name: &str| {
            issues.is_none_or(|f| webprobe_support::scan_filter::filter_allows(f, name, false))
        };
        v.extend(x.scan_passive_filtered(&msg, &enabled));
    }
    // BCheck `given response` definitions (R-14). The configured issue
    // selection applies to them like any other passive finding, keyed by
    // their stored type_id: filter_allows keys on the display name,
    // which is not a KB name and would resolve to type 0.
    let mut bchecks = super::bcheck_checks::bcheck_passive_issues(shared, e);
    if let Some(f) = issues {
        bchecks.retain(|i| {
            f.selected_override(i.type_id as u32)
                .unwrap_or(f.types_on & webprobe_support::scan_filter::CAT_PASSIVE != 0)
        });
    }
    v.extend(bchecks);
    v
}

pub fn passive_check_with(
    e: &HistEntry,
    enabled: &dyn Fn(&str) -> bool,
    state: Option<&webprobe_scan_state::passive_state::PassiveState>,
) -> Vec<ScanIssue> {
    let default =
        std::time::Duration::from_secs(webprobe_js_static::js_static::report::DEFAULT_SECONDS);
    passive_check_budgeted(e, enabled, state, default)
}

/// [`passive_check_with`] with the scan configuration's static JavaScript
/// analysis time per item.
pub fn passive_check_budgeted(
    e: &HistEntry,
    enabled: &dyn Fn(&str) -> bool,
    state: Option<&webprobe_scan_state::passive_state::PassiveState>,
    static_js_budget: std::time::Duration,
) -> Vec<ScanIssue> {
    let mut v = (passive_checks_registered().run_budgeted)(e, enabled, state, static_js_budget);
    if !v.is_empty() {
        let ev = ScanEvidence::new(&e.req_raw, e.resp_raw.as_deref());
        for i in v.iter_mut().filter(|i| i.evidence.is_empty()) {
            i.evidence = vec![ev.clone()];
        }
    }
    v
}

pub fn query_params(path: &str) -> Vec<(String, String)> {
    let mut all = query_params_all(path);
    all.truncate(MAX_INSERTION_POINTS);
    all
}

/// Every query parameter of `path`, in order. The insertion point builder
/// applies the scan's own cap (#1303), which a configuration can raise.
pub fn query_params_all(path: &str) -> Vec<(String, String)> {
    let q = path.split('?').nth(1).unwrap_or("");
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let mut it = kv.splitn(2, '=');
            (
                it.next().unwrap_or("").to_string(),
                it.next().unwrap_or("").to_string(),
            )
        })
        .collect()
}
