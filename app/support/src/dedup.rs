// Per-scan-run dedup sets (issue #38), moved from core scan::state so
// net::Shared can hold them without naming scan. Owned by the scan and
// fresh by construction: crawl_and_audit swaps a new one in at run start.

use crate::sync::Mutex;
use std::collections::HashSet;
use std::sync::Condvar;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Dedup sets the active checks share for one scan run (and, until the
/// next run starts, the session: standalone audits of an already-probed
/// host stay quiet, matching the old statics).
#[derive(Default)]
pub struct ScanDedup {
    /// Hosts already probed by the per-host OpenAPI check (Burp runs APH_
    /// checks once per host).
    pub openapi_hosts: Mutex<HashSet<String>>,
    /// Hosts already probed by the collaborator-everywhere check
    /// (burp.Zc7h, once per host).
    pub everywhere_hosts: Mutex<HashSet<String>>,
    /// Dynamic DOM results belong to this scan run, not a process global.
    pub dom_hits: Mutex<DomCache>,
    /// Chromium budget for dynamic DOM analysis in this run. Fresh with
    /// the run, so a new run gets the full budget again.
    pub dom_budget: DomRunBudget,
    /// Hosts whose cross-domain policy files were already fetched by the
    /// Flash/Silverlight policy checks (burp.Zm24 / Zbtu, once per host
    /// and policy path).
    pub crossdomain_hosts: Mutex<HashSet<String>>,
    /// Insertion points seen in this run, by task, origin, type, name and
    /// base value: how many full audits of the point raised no issue
    /// (`scanner.frequently_occurring_insertion_points`).
    pub frequent_points: Mutex<std::collections::HashMap<String, u32>>,
    /// What each host says to an address that cannot exist, by origin and
    /// method: the status and the body.
    pub missing_pages: Mutex<std::collections::HashMap<String, (String, Vec<u8>)>>,
    /// The scripts of other hosts that pages under DOM analysis asked for, by
    /// URL: the answer, or none when the host gave none.
    pub other_host_scripts: Mutex<std::collections::HashMap<String, Option<Vec<u8>>>>,
    /// The pages reported because an answer to the scan's own request was an
    /// error page, by origin and kind of error.
    pub error_pages: Mutex<std::collections::HashMap<String, HashSet<String>>>,
}

impl ScanDedup {
    /// A fresh DOM run: drop the per-URL probe cache and reset the
    /// browser budget. Used where a new run keeps the same ScanDedup
    /// (standalone scans); crawl runs get a new ScanDedup instead.
    pub fn reset_dom(&self) {
        self.dom_hits.lock().clear();
        self.dom_budget.reset();
    }
}

/// Pages that DOM analysis watches at once in one scan run, on a machine with
/// that many processor cores. They share a browser per host (#2197), and a
/// page mostly waits while it is watched.
pub const DOM_MAX_PAGES_AT_ONCE: usize = 8;
/// Browser navigations allowed in one scan run. Each navigation takes
/// seconds; the cap keeps dynamic analysis a bounded part of a scan.
pub const DOM_MAX_PROBES_PER_RUN: usize = 1000;

fn dom_pages_at_once() -> usize {
    std::thread::available_parallelism()
        .map_or(2, usize::from)
        .clamp(2, DOM_MAX_PAGES_AT_ONCE)
}

/// Per-run Chromium budget for dynamic DOM analysis. Fail-closed: when
/// the navigation budget is spent, probes report no hits and spawn no
/// browser. The concurrency cap makes a caller wait (checking the scan
/// stop flag) until another page is done.
#[derive(Debug)]
pub struct DomRunBudget {
    max_concurrent: usize,
    max_probes: AtomicUsize,
    /// The cap a fresh run starts with (`max_probes` grows by
    /// [`DomRunBudget::allow_more`]).
    base_probes: usize,
    slots: Mutex<usize>,
    slot_free: Condvar,
    probes_spent: AtomicUsize,
}

impl Default for DomRunBudget {
    fn default() -> Self {
        Self::with_limits(dom_pages_at_once(), DOM_MAX_PROBES_PER_RUN)
    }
}

/// A held browser slot; releases back to the budget on drop.
pub struct DomBrowserPermit<'a> {
    budget: &'a DomRunBudget,
}

impl Drop for DomBrowserPermit<'_> {
    fn drop(&mut self) {
        let mut slots = self.budget.slots.lock();
        *slots = slots.saturating_sub(1);
        drop(slots);
        self.budget.slot_free.notify_one();
    }
}

impl DomRunBudget {
    pub fn with_limits(max_concurrent: usize, max_probes: usize) -> Self {
        Self {
            max_concurrent,
            max_probes: AtomicUsize::new(max_probes),
            base_probes: max_probes,
            slots: Mutex::new(0),
            slot_free: Condvar::new(),
            probes_spent: AtomicUsize::new(0),
        }
    }

    /// One browser navigation, counted against the run. False when the
    /// run's navigation budget is already spent: the caller skips the
    /// probe entirely (fail-closed, no browser launched).
    pub fn spend_probe(&self) -> bool {
        self.probes_spent.fetch_add(1, Ordering::SeqCst) < self.max_probes.load(Ordering::SeqCst)
    }

    /// Allow `n` more navigations than this run has already spent: a later
    /// stage with its own bounded page list (the stored DOM stage) is not
    /// left without browsers by the audit that ran before it.
    pub fn allow_more(&self, n: usize) {
        let spent = self.probes_spent.load(Ordering::SeqCst);
        let max = self.max_probes.load(Ordering::SeqCst);
        self.max_probes
            .store(max.max(spent).saturating_add(n), Ordering::SeqCst);
    }

    /// A page's slot, waiting (in bounded slices so a scan stop is seen)
    /// while `max_concurrent` pages are being watched. `stopped` is
    /// the scan's stop flag; None means give up without spawning.
    pub fn acquire_browser(&self, stopped: &dyn Fn() -> bool) -> Option<DomBrowserPermit<'_>> {
        let mut slots = self.slots.lock();
        loop {
            if stopped() {
                return None;
            }
            if *slots < self.max_concurrent {
                *slots += 1;
                return Some(DomBrowserPermit { budget: self });
            }
            let (guard, _) = self
                .slot_free
                .wait_timeout(slots, std::time::Duration::from_millis(200))
                .unwrap_or_else(|e| e.into_inner());
            slots = guard;
        }
    }

    fn reset(&self) {
        self.probes_spent.store(0, Ordering::SeqCst);
        self.max_probes.store(self.base_probes, Ordering::SeqCst);
    }
}

/// One dynamic DOM-analysis hit: a source value reached a sink (the
/// scanner's dynamic result record, burp.Zcwh's fields, first slice).
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomHit {
    pub source: String,
    pub sink: String,
    pub source_value: String,
    pub sink_value: String,
    /// location.href where the sink ran: the instrumentation also fires on
    /// the browser's own error pages (an empty/invalid response navigates
    /// to chrome-error://chromewebdata/, whose scripts run wrapped sinks);
    /// callers keep only hits on the target origin.
    pub page_url: String,
}

/// One URL's dynamic DOM-analysis outcome for this run: the source-to-sink
/// hits, the reflected-variant query token (`Some` only when the server
/// contains the query token in script text of the fulfilled navigation
/// response; this does not prove a string-literal data flow), and
/// the stored token submitted before the probe (a hit holding it came from
/// application-stored content: the stored variant).
#[derive(Clone, Debug, Default)]
pub struct DomProbeOutcome {
    pub hits: Vec<DomHit>,
    pub reflected: Option<String>,
    /// The sink values whose query token the server's response held as well,
    /// anywhere in it: the script may have read them from the page.
    pub also_served: Vec<String>,
    pub stored: String,
    pub complete: bool,
    pub cancelled: bool,
    pub diagnostic: String,
    /// The page's rendered text after the watch (WebProbe extra checks
    /// only).
    pub rendered_text: Option<String>,
    /// The template markers the probe URL carried (WebProbe extra checks
    /// only).
    pub template: Option<TemplateProbe>,
}

/// What a client-side template engine would make of the probe's markers,
/// `{{A*B}}X{{!wp}}Y`: one in the fragment, another appended to each query
/// value. An expression engine renders the product A*B; a logic-less one
/// (Mustache, Handlebars) drops the comment and renders XY.
#[derive(Clone, Debug, Default)]
pub struct TemplateProbe {
    /// (product, joined tokens) of the fragment's marker.
    pub fragment: (String, String),
    /// (product, joined tokens) of the query's marker.
    pub query: (String, String),
    /// The navigation response already held one of them: nothing then
    /// shows the browser evaluated anything.
    pub served: bool,
    /// The navigation response has an AngularJS `ng-app` scope: input the
    /// server echoed there is Burp's own check's case.
    pub angular_scope: bool,
}

pub type DomCache =
    std::collections::HashMap<String, std::sync::Arc<std::sync::OnceLock<DomProbeOutcome>>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dom_budget_spends_up_to_the_run_limit() {
        let b = DomRunBudget::with_limits(2, 3);
        assert!(b.spend_probe());
        assert!(b.spend_probe());
        assert!(b.spend_probe());
        assert!(!b.spend_probe(), "fourth probe is over budget");
    }

    #[test]
    fn a_later_stage_gets_its_own_allowance_and_a_reset_restores_the_cap() {
        let b = DomRunBudget::with_limits(2, 2);
        assert!(b.spend_probe());
        assert!(b.spend_probe());
        assert!(!b.spend_probe());
        // Three refused attempts or not, two more navigations are allowed.
        b.allow_more(2);
        assert!(b.spend_probe());
        assert!(b.spend_probe());
        assert!(!b.spend_probe());
        b.reset();
        assert!(b.spend_probe());
        assert!(b.spend_probe());
        assert!(!b.spend_probe(), "the original cap is back");
    }

    #[test]
    fn dom_budget_slots_release_on_drop_and_stop_wins() {
        let b = DomRunBudget::with_limits(1, 10);
        let p = b.acquire_browser(&|| false).expect("first slot");
        assert!(b.acquire_browser(&|| true).is_none(), "stop flag wins");
        drop(p);
        assert!(b.acquire_browser(&|| false).is_some(), "slot came back");
    }

    #[test]
    fn dom_budget_reset_restores_the_probe_allowance() {
        let b = DomRunBudget::with_limits(1, 1);
        assert!(b.spend_probe());
        assert!(!b.spend_probe());
        b.reset();
        assert!(b.spend_probe());
    }
}
