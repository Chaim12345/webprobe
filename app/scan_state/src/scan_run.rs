//! The active scanner's run state (N-07): one scan at a time, claimed and
//! released only through [`ScanGuard`], with idle waits that block on a
//! condition variable instead of polling. Stop, pause and progress belong
//! to a [`TaskRun`] (#1428), so tasks can later run side by side.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar};
use std::time::{Duration, Instant};
use webprobe_support::sync::Mutex;

/// Bounded per-URL DOM operation result exposed in the scan record.
#[derive(Clone, Debug)]
pub struct DomScanRecord {
    pub url: String,
    pub complete: bool,
    pub cancelled: bool,
    pub proven_hits: Vec<webprobe_support::dedup::DomHit>,
    pub diagnostic: String,
}

#[derive(Default)]
pub struct ScanRun {
    pub dom_outcomes: Mutex<Vec<DomScanRecord>>,
    /// The run used by code that is not inside a task's run (#1428): the
    /// live proxy audit, a direct scan, and today every task, since the
    /// runner still runs one task at a time.
    default_run: Arc<TaskRun>,
    /// The runs of the scan tasks, by task id, kept until a task leaves
    /// the list.
    runs: Mutex<std::collections::HashMap<u64, Arc<TaskRun>>>,
    /// The tasks running now, oldest first (#1428: side by side).
    active: Mutex<Vec<u64>>,
    /// Task execution is paused (#1433): no scanner request of any task
    /// starts and no queued task is claimed until it is resumed. Requests
    /// already in flight finish, as in Burp.
    pub engine_paused: AtomicBool,
    /// The last active scan was started outside the task queue (the selftest
    /// hook, the headless runner); the Dashboard shows it as its own card.
    pub direct: AtomicBool,
    /// Id of the task being run, 0 when none.
    pub running_task: AtomicU64,
    /// Scanner requests that got no response because the send failed
    /// (connect, TLS, timeout, reset), since start. A task reports the
    /// part counted while it ran (#661). A request a stop or cancel cut
    /// short has no error and is not counted.
    pub probe_errors: AtomicUsize,
    /// Scanner requests sent, by the task that was running (Burp's
    /// `Audit.requestCount()`).
    task_sends: Mutex<std::collections::HashMap<u64, usize>>,
    /// The issues each collected scan task raised, in the order it raised
    /// them (the REST API reports a scan's own). The process-wide issue list
    /// is shared with the live proxy audit and manual findings, and folds an
    /// issue that is found again into the first one, so it does not say this.
    collected: Mutex<std::collections::HashMap<u64, Vec<webprobe_support::issues::ScanIssue>>>,
    /// The bytes of the requests at extensions' insertion points that are
    /// not text (#633).
    pub binary_builds: Arc<webprobe_support::insertion::BinaryBuilds>,
    /// Time-based probes run alone on their host (see [`crate::timing_gate`]).
    pub timing_gate: crate::timing_gate::TimingGate,
    /// The tasks of a replaced project (#1482): what they still report
    /// after the switch is dropped, so it cannot land in the opened
    /// project. Task ids are never reused in a process, so the set is
    /// never cleared.
    fenced_tasks: Mutex<std::collections::HashSet<u64>>,
}

/// What a run's `done` and `total` count at the moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Counting {
    #[default]
    Requests,
    /// The browser crawl: pages loaded of pages known so far.
    Pages,
    /// Several items audited at once: items finished of items in all.
    Items,
}

/// What belongs to one scan task's run (#1428): its stop token, pause flag
/// and progress. Scan code reaches it through [`ScanRun::run`].
#[derive(Default)]
pub struct TaskRun {
    /// The scan task this run belongs to, 0 for the default run.
    pub id: u64,
    /// Stop the run at the next check. A cancel token (AR-06): setting it
    /// wakes every wait the scan is in. Arc so cancellable sub-operations can
    /// share it; `flag()` hands out the bare flag to a compile that only
    /// polls one.
    pub stop: Arc<webprobe_support::cancel::CancelToken>,
    /// Scanner requests wait while this is set (a paused task).
    pub paused: AtomicBool,
    /// Progress: requests planned and done.
    pub total: AtomicUsize,
    pub done: AtomicUsize,
    /// What those two count, as a [`Counting`].
    counting: std::sync::atomic::AtomicU8,
    /// The stored-input store (pass A4): what this run submitted, to be
    /// looked for in later responses of the same run.
    pub stored: Arc<webprobe_stored::stored::StoredInputs>,
    /// Scanner requests of this run that got no response (#661).
    pub errors: AtomicUsize,
    /// The last audit item this run finished failed
    /// (`scanner.error_handling`): its insertion points were cut short by
    /// requests that got no response.
    pub item_failed: AtomicBool,
    /// The run belongs to a replaced project (#1482): its threads' writes
    /// (issues, crawl items, Logger rows) are dropped. Shared with the runs
    /// that work for this one, as `stop` is, whenever they were made (#1819).
    pub fenced: Arc<AtomicBool>,
    /// Requests the run did not send because their URL is excluded (#2406).
    /// Shared like `fenced`.
    pub left_out: Arc<AtomicUsize>,
    /// The URL prefixes the scan must not request. Set as a scan begins, from
    /// its configuration.
    pub excluded: Mutex<Arc<[String]>>,
    /// The run this one audits items for, beside its other children (a
    /// batch auditing several items at once): it shares that run's stop
    /// token and stored-input store, and that run's pause holds it too.
    pub parent: Option<Arc<TaskRun>>,
    /// How many of the runs that audit items for this one a scan holds now
    /// (#2175). While a batch audits several items at once, this run is not
    /// held itself, and it still works.
    working_for: AtomicUsize,
    /// The run's requests go over kept connections (#2162). Set as a scan
    /// begins, from its configuration.
    pub reuse_connections: AtomicBool,
    /// The run works as a visitor: the task's session is not its own.
    pub visitor: bool,
    /// Where the crawl hands each page it fetches, while something looks at
    /// them beside it (#2468).
    pub crawled: Mutex<Option<std::sync::mpsc::SyncSender<webprobe_support::hist::HistEntry>>>,
    /// A scan holds this run (one scan per run at a time).
    busy: Mutex<bool>,
    idle: Condvar,
}

impl TaskRun {
    /// Set the progress: `done` of `total`, and what they count.
    pub fn set_progress(&self, what: Counting, done: usize, total: usize) {
        self.counting.store(what as u8, Ordering::SeqCst);
        self.total.store(total, Ordering::SeqCst);
        self.done.store(done, Ordering::SeqCst);
    }

    /// The progress in words, for a task's card.
    pub fn progress_text(&self) -> String {
        let done = self.done.load(Ordering::SeqCst);
        let total = self.total.load(Ordering::SeqCst);
        match self.counting.load(Ordering::SeqCst) {
            n if n == Counting::Pages as u8 => format!("Crawling: page {done} of {total} found"),
            n if n == Counting::Items as u8 => format!("Auditing: item {done} of {total}"),
            _ if total == 0 => "Crawling and auditing".into(),
            _ => format!("Auditing: request {done} of {total}"),
        }
    }

    /// A run for one of a batch's parallel item workers: the same task, stop
    /// token, project fence and stored-input store, its own busy flag and
    /// progress.
    pub fn child(self: &Arc<Self>) -> Arc<TaskRun> {
        self.child_as(self.visitor)
    }

    /// A [`child`](Self::child) that works without the task's session.
    pub fn visitor(self: &Arc<Self>) -> Arc<TaskRun> {
        self.child_as(true)
    }

    fn child_as(self: &Arc<Self>, visitor: bool) -> Arc<TaskRun> {
        Arc::new(TaskRun {
            visitor,
            id: self.id,
            stop: Arc::clone(&self.stop),
            stored: Arc::clone(&self.stored),
            fenced: Arc::clone(&self.fenced),
            left_out: Arc::clone(&self.left_out),
            excluded: Mutex::new(Arc::clone(&self.excluded.lock())),
            parent: Some(Arc::clone(self)),
            reuse_connections: AtomicBool::new(self.reuse_connections.load(Ordering::SeqCst)),
            ..TaskRun::default()
        })
    }

    /// Hand a page of the crawl to whatever looks at them beside it. One there
    /// is no room for is left out.
    pub fn page_crawled(&self, page: impl FnOnce() -> webprobe_support::hist::HistEntry) {
        if let Some(pages) = &*self.crawled.lock() {
            let _ = pages.try_send(page());
        }
    }

    /// This run, or the run it works for, is paused.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
            || self
                .parent
                .as_ref()
                .is_some_and(|p| p.paused.load(Ordering::SeqCst))
    }

    pub fn is_busy(&self) -> bool {
        *self.busy.lock()
    }

    /// A scan holds this run or one of the runs that audit items for it.
    /// What a wait on this run waits for is [`is_busy`](Self::is_busy)
    /// alone; this says what the interface shows as working.
    pub fn is_working(&self) -> bool {
        self.is_busy() || self.working_for.load(Ordering::SeqCst) > 0
    }

    /// Block until no scan holds this run, or until `timeout` passes.
    pub fn wait_idle(&self, timeout: Option<Duration>) -> bool {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut busy = self.busy.lock();
        while *busy {
            match deadline {
                None => busy = self.idle.wait(busy).unwrap_or_else(|p| p.into_inner()),
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return false;
                    }
                    busy = self
                        .idle
                        .wait_timeout(busy, left)
                        .unwrap_or_else(|p| p.into_inner())
                        .0;
                }
            }
        }
        true
    }

    fn claim(&self) -> bool {
        let mut busy = self.busy.lock();
        if *busy {
            return false;
        }
        *busy = true;
        if let Some(parent) = &self.parent {
            parent.working_for.fetch_add(1, Ordering::SeqCst);
        }
        true
    }

    fn release(&self) {
        // The planned total assumes every check runs; settle it at the end.
        self.total
            .store(self.done.load(Ordering::SeqCst), Ordering::SeqCst);
        *self.busy.lock() = false;
        if let Some(parent) = &self.parent {
            parent.working_for.fetch_sub(1, Ordering::SeqCst);
        }
        self.idle.notify_all();
    }
}

/// Bound on one task's collected issues.
const MAX_COLLECTED: usize = 10_000;

/// Finds the run the calling thread works for (#1428). The engine registers
/// one that reads its send context, which every scan thread installs.
pub type RunResolver = fn() -> Option<Arc<TaskRun>>;

static RESOLVER: std::sync::OnceLock<RunResolver> = std::sync::OnceLock::new();

/// Register the resolver; the first registration wins.
pub fn set_run_resolver(resolver: RunResolver) {
    let _ = RESOLVER.set(resolver);
}

impl ScanRun {
    /// The run scan code works for: the one the calling thread's send
    /// context names; else the running task's run (tasks run one at a time
    /// for now, so a Stop or a progress read from the UI reaches it); else
    /// the default run.
    pub fn run(&self) -> Arc<TaskRun> {
        if let Some(run) = RESOLVER.get().and_then(|resolve| resolve()) {
            return run;
        }
        let id = self.running_task.load(Ordering::SeqCst);
        if id != 0
            && let Some(run) = self.task_run(id)
        {
            return run;
        }
        Arc::clone(&self.default_run)
    }

    /// The scan task the calling thread works for: its send context's task
    /// run, else the running task; 0 when none (#1428). With tasks side by
    /// side, the first answer is the one that tells them apart.
    pub fn current_task(&self) -> u64 {
        match RESOLVER.get().and_then(|resolve| resolve()) {
            Some(run) if run.id != 0 => run.id,
            _ => self.running_task.load(Ordering::SeqCst),
        }
    }

    /// The scan task that what the calling thread reports belongs to: an
    /// issue, a line of the event log, an out-of-band payload (#2175).
    ///
    /// A thread that works for a task's run reports as that task, whether a
    /// scan holds the run at that moment or not: a batch that audits several
    /// items at once holds only its workers' runs, and an item's passive
    /// checks run before its scan claims the run. A thread without a task's
    /// run reports as the running task while any scan is busy, and as no
    /// task otherwise.
    pub fn owner(&self) -> Option<u64> {
        match RESOLVER.get().and_then(|resolve| resolve()) {
            Some(run) if run.id != 0 => Some(run.id),
            _ => self
                .is_busy()
                .then(|| self.running_task.load(Ordering::SeqCst)),
        }
    }

    /// Give task `id` a fresh run of its own, replacing any earlier one.
    pub fn open_task_run(&self, id: u64) -> Arc<TaskRun> {
        let run = Arc::new(TaskRun {
            id,
            ..TaskRun::default()
        });
        self.runs.lock().insert(id, Arc::clone(&run));
        run
    }

    /// Task `id`'s run while it is open.
    pub fn task_run(&self, id: u64) -> Option<Arc<TaskRun>> {
        self.runs.lock().get(&id).cloned()
    }

    /// Scanner requests of the calling thread's run must wait: task
    /// execution is paused, or the run's own task is.
    pub fn held(&self) -> bool {
        self.engine_paused.load(Ordering::SeqCst) || self.run().is_paused()
    }

    /// Task `id` started running; it is also the `running_task` from now.
    pub fn begin_task(&self, id: u64) {
        let mut active = self.active.lock();
        if !active.contains(&id) {
            active.push(id);
        }
        self.running_task.store(id, Ordering::SeqCst);
    }

    /// Task `id` stopped running; `running_task` names the newest task
    /// still running, or 0.
    pub fn end_task(&self, id: u64) {
        let mut active = self.active.lock();
        active.retain(|t| *t != id);
        self.running_task
            .store(active.last().copied().unwrap_or(0), Ordering::SeqCst);
    }

    /// Task `id` is running now.
    pub fn is_active(&self, id: u64) -> bool {
        self.active.lock().contains(&id)
    }

    /// The tasks running now, oldest first.
    pub fn active_tasks(&self) -> Vec<u64> {
        self.active.lock().clone()
    }

    /// Forget every task's run (the task list was cleared).
    pub fn close_all_task_runs(&self) {
        self.runs.lock().clear();
    }

    /// Task `id` ended: forget its run.
    pub fn close_task_run(&self, id: u64) {
        self.runs.lock().remove(&id);
    }

    /// The default run, whatever the calling thread works for.
    pub fn default_run(&self) -> Arc<TaskRun> {
        Arc::clone(&self.default_run)
    }

    /// One Scanner request sent: counted for the task that is running.
    pub fn count_send(&self) {
        let id = self.current_task();
        if id != 0 {
            *self.task_sends.lock().entry(id).or_default() += 1;
        }
    }

    /// Scanner requests sent while task `id` ran.
    pub fn sends_of(&self, id: u64) -> usize {
        self.task_sends.lock().get(&id).copied().unwrap_or(0)
    }

    /// Set task `id`'s send count (a reopened project's ended task).
    pub fn set_sends(&self, id: u64, sends: usize) {
        if id != 0 && sends != 0 {
            self.task_sends.lock().insert(id, sends);
        }
    }

    /// Forget the send counts of tasks that are gone.
    pub fn forget_sends(&self, ids: &[u64]) {
        let mut map = self.task_sends.lock();
        for id in ids {
            map.remove(id);
        }
    }

    /// One more unit of work finished; the total never trails the done count.
    pub fn bump_progress(&self) {
        let run = self.run();
        let done = run.done.fetch_add(1, Ordering::SeqCst) + 1;
        run.total.fetch_max(done, Ordering::SeqCst);
    }

    /// Keep what scan task `id` raises from now on, until
    /// [`Self::forget_collected`].
    pub fn collect_task(&self, id: u64) {
        self.collected.lock().entry(id).or_default();
    }

    /// Issues the calling thread's scan raised: kept when its task is one
    /// that is collected.
    pub fn collect(&self, issues: &[webprobe_support::issues::ScanIssue]) {
        if issues.is_empty() || self.collected.lock().is_empty() {
            return;
        }
        let Some(task) = self.owner() else { return };
        if let Some(set) = self.collected.lock().get_mut(&task) {
            let room = MAX_COLLECTED.saturating_sub(set.len());
            set.extend(issues.iter().take(room).cloned());
        }
    }

    /// How many issues collected task `id` has raised so far.
    pub fn collected_count(&self, id: u64) -> usize {
        self.collected.lock().get(&id).map_or(0, Vec::len)
    }

    /// At most `most` of the issues that collected task `id` raised, from the
    /// one at `from` on. A place in this list never changes.
    pub fn collected(
        &self,
        id: u64,
        from: usize,
        most: usize,
    ) -> Vec<webprobe_support::issues::ScanIssue> {
        let sets = self.collected.lock();
        let of_task = sets.get(&id).into_iter().flatten();
        of_task.skip(from).take(most).cloned().collect()
    }

    /// Drop what task `id` raised.
    pub fn forget_collected(&self, id: u64) {
        self.collected.lock().remove(&id);
    }

    pub fn record_dom(&self, mut record: DomScanRecord) {
        record.url = record.url.chars().take(500).collect();
        record.diagnostic = record.diagnostic.chars().take(500).collect();
        record.proven_hits.truncate(50);
        let mut records = self.dom_outcomes.lock();
        if let Some(old) = records.iter_mut().find(|r| r.url == record.url) {
            *old = record;
        } else if records.len() < 100 {
            records.push(record);
        }
    }

    /// A scan runs in any run: the default run, a task's, or a run that
    /// audits items for one of them.
    pub fn is_busy(&self) -> bool {
        self.default_run.is_working() || self.runs.lock().values().any(|r| r.is_working())
    }

    /// Fence off every open task run (#1482, a project switch): each is
    /// told to stop, and anything its threads, or a scan reporting as one
    /// of those tasks, write from now on is dropped (see [`Self::fenced`]).
    /// Returns the runs fenced, for [`Self::wait_runs_idle`].
    pub fn fence_task_runs(&self) -> Vec<Arc<TaskRun>> {
        let runs: Vec<Arc<TaskRun>> = self.runs.lock().values().cloned().collect();
        {
            let mut fenced = self.fenced_tasks.lock();
            for run in &runs {
                run.fenced.store(true, Ordering::SeqCst);
                run.paused.store(false, Ordering::SeqCst);
                run.stop.store(true, Ordering::SeqCst);
                fenced.insert(run.id);
            }
        }
        // A fenced task no longer counts as running: a thread with no run
        // of its own (the live audit) would otherwise report as it and
        // have its issues dropped.
        for run in &runs {
            self.end_task(run.id);
        }
        runs
    }

    /// Fence off tasks that have no run of their own (agent tasks): what
    /// they report for themselves from now on is dropped.
    pub fn fence_task_ids(&self, ids: impl IntoIterator<Item = u64>) {
        self.fenced_tasks
            .lock()
            .extend(ids.into_iter().filter(|id| *id != 0));
    }

    /// A write for `owner` (the scan task that reported it, if any) from
    /// the calling thread belongs to a fenced run: the thread works for a
    /// fenced task run, or the owner is a fenced task. Writes from threads
    /// with no task run of their own (the live proxy audit, a direct scan)
    /// are never fenced: they cannot be told apart from the opened
    /// project's own.
    pub fn fenced(&self, owner: Option<u64>) -> bool {
        if RESOLVER
            .get()
            .and_then(|resolve| resolve())
            .is_some_and(|run| run.fenced.load(Ordering::SeqCst))
        {
            return true;
        }
        owner.is_some_and(|id| id != 0 && self.fenced_tasks.lock().contains(&id))
    }

    /// Block until none of `runs` and not the default run is held by a
    /// scan, or until `timeout` passes in all. True when all are idle.
    pub fn wait_runs_idle(&self, runs: &[Arc<TaskRun>], timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        runs.iter()
            .chain(std::iter::once(&self.default_run))
            .all(|run| run.wait_idle(Some(deadline.saturating_duration_since(Instant::now()))))
    }

    /// Clear a stop left over from a cancelled scan. Cancelling sets the
    /// stop flag and only the next scan start clears it, so work that
    /// honours the flag without being a scan task (a crawl an extension or
    /// the REST API starts) would otherwise stop before it began. Nothing
    /// is cleared while a task or a scan is running: then the flag is
    /// theirs.
    pub fn clear_stale_stop(&self) {
        if self.running_task.load(Ordering::SeqCst) == 0 && !self.is_busy() {
            self.run().stop.store(false, Ordering::SeqCst);
        }
    }

    /// Block until no scan holds the calling thread's run, or until
    /// `timeout` passes. True when idle.
    pub fn wait_idle(&self, timeout: Option<Duration>) -> bool {
        self.run().wait_idle(timeout)
    }
}

/// Holds a run's scanner; dropping it (however the scan ends, a panic
/// included) releases it and wakes everyone waiting for idle.
pub struct ScanGuard {
    run: Arc<TaskRun>,
}

impl Drop for ScanGuard {
    fn drop(&mut self) {
        self.run.release();
    }
}

/// Claim the scanner of the calling thread's run (#1428: each task's run
/// has its own), or `None` when a scan already holds it.
pub fn try_claim(scan: &Arc<ScanRun>) -> Option<ScanGuard> {
    let run = scan.run();
    if !run.claim() {
        return None;
    }
    scan.dom_outcomes.lock().clear();
    Some(ScanGuard { run })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_says_what_is_counted() {
        let run = TaskRun::default();
        assert_eq!(run.progress_text(), "Crawling and auditing");
        run.set_progress(Counting::Pages, 3, 12);
        assert_eq!(run.progress_text(), "Crawling: page 3 of 12 found");
        run.set_progress(Counting::Items, 1, 4);
        assert_eq!(run.progress_text(), "Auditing: item 1 of 4");
        run.set_progress(Counting::Requests, 0, 250);
        assert_eq!(run.progress_text(), "Auditing: request 0 of 250");
    }

    #[test]
    fn one_claim_at_a_time_and_idle_waits_wake() {
        let scan = Arc::new(ScanRun::default());
        let g = try_claim(&scan).expect("first claim");
        assert!(try_claim(&scan).is_none(), "second claim refused");
        assert!(scan.is_busy());
        assert!(
            !scan.wait_idle(Some(Duration::from_millis(50))),
            "still busy"
        );
        let s2 = Arc::clone(&scan);
        let waiter = std::thread::spawn(move || s2.wait_idle(Some(Duration::from_secs(10))));
        std::thread::sleep(Duration::from_millis(50));
        scan.run().done.store(7, Ordering::SeqCst);
        drop(g);
        assert!(waiter.join().unwrap(), "waiter woken by the release");
        assert_eq!(scan.run().total.load(Ordering::SeqCst), 7, "total settled");
        // Released by a panic too.
        let s3 = Arc::clone(&scan);
        let _ = std::thread::spawn(move || {
            let _g = try_claim(&s3).unwrap();
            panic!("check failed");
        })
        .join();
        assert!(!scan.is_busy());
    }
}

#[cfg(test)]
mod task_run_tests {
    use super::*;

    /// With no send context naming a run, the running task's run is used;
    /// once the task's run closes, the default run is back.
    #[test]
    fn the_running_task_run_is_used_until_it_closes() {
        let scan = ScanRun::default();
        let run = scan.open_task_run(7);
        assert!(
            Arc::ptr_eq(&scan.run(), &scan.default_run()),
            "no task running"
        );
        scan.running_task.store(7, Ordering::SeqCst);
        assert!(Arc::ptr_eq(&scan.run(), &run));
        assert_eq!(scan.run().id, 7);
        scan.close_task_run(7);
        assert!(Arc::ptr_eq(&scan.run(), &scan.default_run()));
    }
}

#[cfg(test)]
mod stale_stop_tests {
    use super::*;

    /// Stopping the scan wakes a wait on its token at once (AR-06): the
    /// pacing and polling waits inside a scan end with the stop, not after
    /// their timer.
    #[test]
    fn a_stop_wakes_a_scan_wait() {
        let scan = Arc::new(ScanRun::default());
        let waiter = {
            let scan = Arc::clone(&scan);
            std::thread::spawn(move || {
                let t0 = std::time::Instant::now();
                (scan.run().stop.sleep(Duration::from_secs(30)), t0.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        scan.run().stop.store(true, Ordering::SeqCst);
        let (stopped, waited) = waiter.join().unwrap();
        assert!(stopped, "the wait reports the stop");
        assert!(waited < Duration::from_secs(5), "woken by the stop");
    }

    /// A stop left by a cancelled scan is cleared for work that starts with
    /// nothing running, and left alone while a task or a scan runs.
    #[test]
    fn a_stale_stop_is_cleared_only_when_nothing_is_running() {
        let scan = Arc::new(ScanRun::default());
        scan.run().stop.store(true, Ordering::SeqCst);
        scan.clear_stale_stop();
        assert!(!scan.run().stop.load(Ordering::SeqCst), "stale: cleared");

        scan.run().stop.store(true, Ordering::SeqCst);
        scan.running_task.store(4, Ordering::SeqCst);
        scan.clear_stale_stop();
        assert!(scan.run().stop.load(Ordering::SeqCst), "a task is running");
        scan.running_task.store(0, Ordering::SeqCst);

        let guard = try_claim(&scan).unwrap();
        scan.clear_stale_stop();
        assert!(scan.run().stop.load(Ordering::SeqCst), "a scan is running");
        drop(guard);
        scan.clear_stale_stop();
        assert!(!scan.run().stop.load(Ordering::SeqCst));
    }
}

#[cfg(test)]
mod child_run_tests {
    use super::*;

    #[test]
    fn a_child_run_shares_stop_and_pause_but_not_busy() {
        let parent = Arc::new(TaskRun {
            id: 7,
            ..TaskRun::default()
        });
        let child = parent.child();
        assert_eq!(child.id, 7);
        assert!(Arc::ptr_eq(&child.stored, &parent.stored));
        parent.stop.store(true, Ordering::SeqCst);
        assert!(child.stop.load(Ordering::SeqCst));
        parent.paused.store(true, Ordering::SeqCst);
        assert!(child.is_paused() && !child.paused.load(Ordering::SeqCst));
        assert!(child.claim());
        assert!(!parent.is_busy());
        child.release();
        assert!(!child.is_busy());
    }

    /// #2175: while a batch audits several items at once, only the runs of
    /// its workers are held. The scan is busy all the same, a wait on the
    /// task's own run does not get longer, and without a thread's run the
    /// owner is the running task.
    #[test]
    fn a_scan_is_busy_while_a_run_that_works_for_a_task_is_held() {
        let scan = ScanRun::default();
        let parent = scan.open_task_run(7);
        let (first, second) = (parent.child(), parent.child());
        assert!(!scan.is_busy() && scan.owner().is_none());
        assert!(first.claim() && second.claim());
        assert!(scan.is_busy() && parent.is_working());
        assert!(!parent.is_busy(), "the task's own run is not held");
        assert!(parent.wait_idle(Some(Duration::ZERO)), "no wait for it");
        scan.running_task.store(7, Ordering::SeqCst);
        assert_eq!(scan.owner(), Some(7));
        first.release();
        assert!(scan.is_busy(), "the second worker still audits");
        second.release();
        assert!(!scan.is_busy() && !parent.is_working());
        assert_eq!(scan.owner(), None, "nothing is busy: nobody's");
        // The default run's workers count too (a scan outside the queue).
        let child = scan.default_run().child();
        assert!(child.claim() && scan.is_busy());
        child.release();
        assert!(!scan.is_busy());
    }

    /// #1819: a project switch knows the task's run only, and its workers are
    /// waiting for responses by then.
    #[test]
    fn fencing_a_run_fences_the_workers_it_has_already() {
        let scan = ScanRun::default();
        let run = scan.open_task_run(7);
        let child = run.child();
        let grandchild = child.child();
        assert!(!child.fenced.load(Ordering::SeqCst));
        scan.fence_task_runs();
        assert!(child.fenced.load(Ordering::SeqCst));
        assert!(grandchild.fenced.load(Ordering::SeqCst));
    }
}
