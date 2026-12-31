//! Passive checks of the pages a crawl finds, while it goes on (#2468).
//!
//! A crawl and audit used to report nothing before its whole crawl had ended.
//! The passive checks send nothing, so they need not wait: the crawl hands
//! each page it fetches to a thread of its own here. The audit takes what was
//! found for a page instead of checking it again.

use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, sync_channel};

use super::*;

/// Most pages that wait to be checked. The audit checks those there is no
/// room for: the crawl never waits.
const MOST_WAITING: usize = 256;

/// What the passive checks found, by the exchange they looked at.
pub(super) type Found = HashMap<u64, Vec<ScanIssue>>;

/// The passive checks beside one run's crawl; dropping it ends them.
pub(super) struct EarlyPassive {
    run: Arc<webprobe_scan_state::scan_run::TaskRun>,
    checker: Option<std::thread::JoinHandle<Found>>,
}

impl EarlyPassive {
    /// Start them for the calling thread's run, unless the scan configuration
    /// wants the crawl to end first.
    pub(super) fn start(shared: &Arc<Shared>) -> Option<EarlyPassive> {
        let config = crate::scan_config::run_config(shared);
        let wanted = config.lock().audit_optimization.parallel_crawl_and_audit;
        if !wanted || !checks_registered() {
            return None;
        }
        let run = shared.scan.run();
        let (pages, waiting) = sync_channel(MOST_WAITING);
        *run.crawled.lock() = Some(pages);
        let (shared, of_run) = (shared.clone(), Arc::clone(&run));
        let context = crate::net::SendContext::capture();
        let checker = webprobe_support::util::spawn_named("early-passive", move || {
            let _context = context.install();
            let _run = crate::net::enter_task_run(of_run);
            check(&shared, &waiting)
        });
        Some(EarlyPassive {
            run,
            checker: Some(checker),
        })
    }

    /// Wait for the pages handed over so far. What was found for each.
    pub(super) fn finish(mut self) -> Found {
        self.end()
    }

    fn end(&mut self) -> Found {
        *self.run.crawled.lock() = None;
        let checker = self.checker.take();
        checker.and_then(|c| c.join().ok()).unwrap_or_default()
    }
}

impl Drop for EarlyPassive {
    fn drop(&mut self) {
        self.end();
    }
}

/// Check each page of `waiting` that is the first at its location.
fn check(shared: &Shared, waiting: &Receiver<HistEntry>) -> Found {
    let analyses_scripts = crate::scan_config::run_config(shared)
        .lock()
        .analyses_scripts();
    let owner = shared.scan.owner();
    let (mut seen, mut found) = (BTreeSet::new(), Found::new());
    for e in waiting {
        // A stopped run reports what is left by itself.
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        let location = crate::crawl::location_id(&e.method, e.https, &e.host, e.port, &e.path);
        if !crate::crawl::auditable(&e) || !seen.insert(location) {
            continue;
        }
        // A page is analysed together with its scripts, which the audit
        // fetches; until then it gets the checks that do not need them.
        if analyses_scripts && has_scripts(&e) {
            let first = passive_check_without_scripts(shared, &e);
            passive_merge::add_passive_issues_owned(shared, first, owner);
            continue;
        }
        let issues = passive_check_for(shared, &e);
        passive_merge::add_passive_issues_owned(shared, issues.clone(), owner);
        found.insert(exchange(&e), issues);
    }
    found
}

/// Stands for the request and the answer of `e`, whatever its id.
pub(super) fn exchange(e: &HistEntry) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    (e.https, &e.host, e.port).hash(&mut hasher);
    e.req_raw[..].hash(&mut hasher);
    e.resp_raw.as_deref().hash(&mut hasher);
    hasher.finish()
}
