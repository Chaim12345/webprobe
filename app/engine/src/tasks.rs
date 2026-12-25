//! The scan task queue (Burp's Dashboard tasks): scans are queued and run one
//! at a time by a single runner thread, and each task can be paused,
//! resumed or cancelled. Unfinished tasks are saved with the project and
//! queued again when it is opened.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use std::any::Any;
use std::sync::OnceLock;

use crate::net::{HistEntry, Shared};

use webprobe_support::tasks::SmtpOob;
pub use webprobe_support::tasks::{ScanTask, SendFirst, TaskKind, TaskState};

/// The scan engine's entry points the task runner drives. scan registers
/// them (scan::register_task_ops) when the engine is linked in; with none
/// registered the runner records the task as done without scanning, as the
/// proxy-only build behaves.
/// OOB payload slots pooled for one request: (point, token, host) triples.
pub type OobSlots = Vec<(String, String, String)>;

/// The start_active_scan op: one request with its prepared payloads.
pub type StartActiveScan = fn(Arc<Shared>, HistEntry, &[(String, String, String)], &[SmtpOob]);

pub struct ScanOps {
    pub crawl_and_audit: fn(&Arc<Shared>, &[String], bool),
    /// New scan > Crawl (#1153).
    pub crawl_only: fn(&Arc<Shared>, &[String]),
    pub start_active_scan: StartActiveScan,
    pub pooled_oob: fn(&Shared, &[u8]) -> OobSlots,
    /// SMTP header injection pairs for a plain audit (F-05, #1299).
    pub pooled_smtp: fn(&Shared, &[u8]) -> Vec<SmtpOob>,
    /// Open the stored-input batch for one task (dropped as the task ends).
    pub open_stored_batch: fn(&Arc<Shared>) -> Box<dyn Any>,
    /// Before an audit item is scanned: true to scan it, false when the
    /// audit's plan leaves nothing to attack (passive, or no point under
    /// its ranges). M4 rows 9-10.
    pub audit_gate: fn(&Shared, u64, &HistEntry) -> bool,
}

static SCAN_OPS: OnceLock<ScanOps> = OnceLock::new();

/// Pause/resume/cancel as the agent hook sees them (F-22).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentHookChange {
    Pause,
    Resume,
    Cancel,
}

/// Agent task state changes route through the agent module's steering
/// channel instead of the scanner flags. The agent module registers the
/// hook when it is built in; unset (feature off), nothing changes.
pub type AgentStateHook = fn(&Shared, u64, AgentHookChange) -> bool;

static AGENT_STATE_HOOK: OnceLock<AgentStateHook> = OnceLock::new();

/// Register the agent module's state-change handler (idempotent).
pub fn register_agent_state_hook(h: AgentStateHook) {
    let _ = AGENT_STATE_HOOK.set(h);
}

/// Register the scan engine's task entry points (app and headless startup).
pub fn register_scan_ops(ops: ScanOps) {
    let _ = SCAN_OPS.set(ops);
}

fn scan_ops() -> Option<&'static ScanOps> {
    SCAN_OPS.get()
}

/// AR-06: wakes the runner and paused scanner threads when the queue or a
/// task's state changes, instead of them sleeping in a loop. Kept in a
/// tool-state slot (ADR 0002).
#[derive(Clone, Default)]
struct TaskSignal(Arc<(std::sync::Mutex<u64>, std::sync::Condvar)>);

pub(crate) fn notify_change(shared: &Shared) {
    let signal: TaskSignal = shared.tool_state.get_or_insert();
    let (count, changed) = &*signal.0;
    *count
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
    changed.notify_all();
}

/// Wait for the next queue or task-state change, at most `at_most`. The
/// bound covers what is not signalled here: the scanner going idle and the
/// stop flag, which other modules set.
pub(crate) fn wait_for_change(shared: &Shared, at_most: Duration) {
    let signal: TaskSignal = shared.tool_state.get_or_insert();
    let (count, changed) = &*signal.0;
    let guard = count
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    drop(
        changed
            .wait_timeout(guard, at_most)
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
}

/// The scanner settings a task runs with (#875): taken when it is queued and
/// put in force when it starts, so what changes while it waits (another New
/// scan's configuration, an edit in Settings) does not reach it.
#[derive(Clone, Debug, PartialEq)]
pub struct TaskScanSettings {
    pub config: crate::scan_config::ScanConfig,
    /// Audit speed and accuracy, as in [`crate::net::ScanSettings`].
    pub speed: u8,
    pub accuracy: u8,
    /// WebProbe extra checks, and insertion points audited at once.
    pub extra_checks: bool,
    pub concurrency: usize,
    /// The named resource pool the task is assigned to; None for the
    /// default one.
    pub pool: Option<String>,
}

impl TaskScanSettings {
    /// The settings in force now, read as one: under the configuration
    /// lock, which [`TaskScanSettings::install`] also holds while it writes.
    pub fn current(shared: &Shared) -> Self {
        let slot = crate::scan_config::shared_config(shared);
        let config = slot.lock();
        TaskScanSettings {
            config: config.clone(),
            speed: shared.scan_cfg.speed.load(Ordering::SeqCst).min(2),
            accuracy: shared.scan_cfg.accuracy.load(Ordering::SeqCst).min(2),
            extra_checks: shared.scan_cfg.extra_checks.load(Ordering::SeqCst),
            concurrency: shared.scan_cfg.concurrency(),
            pool: None,
        }
    }

    /// Put these settings in force (they stay after the task, as the last
    /// scan configuration applied). Only a scan's own settings: the BChecks
    /// loaded in the Extensions tab, kept in the same slot, are project-wide
    /// (as in Burp) and stay as they are now.
    pub fn install(&self, shared: &Shared) {
        let slot = crate::scan_config::shared_config(shared);
        let mut live = slot.lock();
        // The whole configuration but for that one field, so a setting
        // added later is not left behind (#1835).
        *live = crate::scan_config::ScanConfig {
            bchecks: std::mem::take(&mut live.bchecks),
            ..self.config.clone()
        };
        shared.scan_cfg.speed.store(self.speed, Ordering::SeqCst);
        shared
            .scan_cfg
            .accuracy
            .store(self.accuracy, Ordering::SeqCst);
        shared
            .scan_cfg
            .extra_checks
            .store(self.extra_checks, Ordering::SeqCst);
        shared
            .scan_cfg
            .concurrency
            .store(self.concurrency, Ordering::SeqCst);
    }

    /// The form a project file keeps with a queued task.
    pub fn to_saved(&self) -> crate::scan_config::ProjectScanner {
        let mut s = crate::scan_config::ProjectScanner {
            speed: self.speed,
            accuracy: self.accuracy,
            extra_checks: self.extra_checks,
            concurrency: Some(self.concurrency),
            pool_name: self.pool.clone(),
            ..Default::default()
        };
        self.config.save_into(&mut s);
        // Not a scan's (see `install`).
        s.bchecks.clear();
        s.crawl_exclude = self.config.crawl.exclude.clone();
        s.crawl_within = self.config.crawl.within.clone();
        s
    }

    /// A queued task's settings read back from a project file.
    pub fn from_saved(s: &crate::scan_config::ProjectScanner) -> Self {
        TaskScanSettings {
            config: crate::scan_config::ScanConfig::from_saved(s),
            speed: s.speed.min(2),
            accuracy: s.accuracy.min(2),
            extra_checks: s.extra_checks,
            concurrency: s
                .concurrency
                .unwrap_or(crate::net::DEFAULT_SCAN_CONCURRENCY)
                .clamp(1, crate::net::MAX_SCAN_CONCURRENCY),
            pool: s.pool_name.clone(),
        }
    }
}

/// The settings task `id` runs with: its queued settings, or for a task
/// running now, its own copy of them.
pub fn settings_of(shared: &Shared, id: u64) -> Option<TaskScanSettings> {
    let mut settings = queued_settings(shared, id).or_else(|| {
        shared.scan.is_active(id).then(|| {
            let mut settings = TaskScanSettings::current(shared);
            if let Some(own) = crate::scan_config::settings_of_run(shared, id) {
                settings.config = own.config.lock().clone();
                settings.speed = own.speed;
                settings.accuracy = own.accuracy;
                settings.extra_checks = own.extra_checks;
            }
            settings
        })
    })?;
    // The pool may have been changed since the task was queued.
    settings.pool = crate::resource_pool::assigned_pool(shared, id);
    Some(settings)
}

crate::net::tool_slot!(
    /// The settings of each task that has not started yet (#875).
    QueuedSettings(webprobe_support::sync::Mutex<std::collections::HashMap<u64, TaskScanSettings>>)
);

/// The settings task `id` was queued with, if it has not started.
pub fn queued_settings(shared: &Shared, id: u64) -> Option<TaskScanSettings> {
    let queued: QueuedSettings = shared.tool_state.get_or_insert();
    queued.lock().get(&id).cloned()
}

fn take_queued_settings(shared: &Shared, id: u64) -> Option<TaskScanSettings> {
    let queued: QueuedSettings = shared.tool_state.get_or_insert();
    queued.lock().remove(&id)
}

/// Add a scan to the queue and make sure the runner is going. Returns its id.
/// It runs with the scanner settings in force now (#875).
pub fn enqueue(shared: &Arc<Shared>, name: impl Into<String>, kind: TaskKind) -> u64 {
    let settings = TaskScanSettings::current(shared);
    enqueue_with(shared, name, kind, settings)
}

/// [`enqueue`] with the scanner settings the task runs with given (a New
/// scan with a configuration from the library).
pub fn enqueue_with(
    shared: &Arc<Shared>,
    name: impl Into<String>,
    kind: TaskKind,
    settings: TaskScanSettings,
) -> u64 {
    // New task auto-start: "Pause tasks" holds it until it is resumed.
    let state = if crate::tool_settings::get(shared).pause_new_tasks {
        TaskState::Paused
    } else {
        TaskState::Queued
    };
    enqueue_as(shared, name, kind, settings, state, None)
}

/// [`enqueue_with`] for a task that must not start yet: it enters the queue
/// as paused, so the runner can never claim it between the enqueue and a
/// separate pause (#1313). A project restore uses it for tasks saved paused.
pub fn enqueue_paused(
    shared: &Arc<Shared>,
    name: impl Into<String>,
    kind: TaskKind,
    settings: TaskScanSettings,
) -> u64 {
    enqueue_as(shared, name, kind, settings, TaskState::Paused, None)
}

/// Take `count` task ids in a row for tasks about to be restored: a
/// reopened project gives its rows their tasks' new ids before the tasks
/// can run (#1476). The first of them.
pub fn reserve_ids(shared: &Shared, count: u64) -> u64 {
    shared.ids.next_task.fetch_add(count, Ordering::SeqCst)
}

/// [`enqueue_with`] or [`enqueue_paused`] under an id from [`reserve_ids`].
pub fn enqueue_reserved(
    shared: &Arc<Shared>,
    id: u64,
    name: impl Into<String>,
    kind: TaskKind,
    settings: TaskScanSettings,
    paused: bool,
) -> u64 {
    let state = if paused {
        TaskState::Paused
    } else {
        TaskState::Queued
    };
    enqueue_as(shared, name, kind, settings, state, Some(id))
}

fn enqueue_as(
    shared: &Arc<Shared>,
    name: impl Into<String>,
    kind: TaskKind,
    settings: TaskScanSettings,
    state: TaskState,
    reserved: Option<u64>,
) -> u64 {
    let id = reserved.unwrap_or_else(|| shared.ids.next_task.fetch_add(1, Ordering::SeqCst));
    // Before the task is listed: the runner may claim it at once.
    if let Some(pool) = &settings.pool {
        crate::resource_pool::assign_task(shared, id, Some(pool));
    }
    {
        let queued: QueuedSettings = shared.tool_state.get_or_insert();
        queued.lock().insert(id, settings);
    }
    let total = match &kind {
        TaskKind::Audit(e) => Some(e.len()),
        TaskKind::Single { .. } => Some(1),
        // An agent task's turn budget is its bound; there is no request
        // count to show.
        TaskKind::Agent(_)
        | TaskKind::CrawlAudit { .. }
        | TaskKind::Crawl { .. }
        | TaskKind::Send(_) => None,
    };
    shared.tasks.lock().push(ScanTask {
        config_name: None,
        id,
        name: name.into(),
        kind,
        state,
        done: 0,
        total,
        issues_found: 0,
        errors: 0,
        created: webprobe_support::util::now_secs(),
        finished: None,
    });
    ensure_runner(shared);
    notify_change(shared);
    shared.wake();
    id
}

/// List a task that already ended (a reopened project's finished or
/// cancelled scan): it is never run. It takes the id it is given when
/// that is not 0 (one from [`reserve_ids`]), a fresh one otherwise.
pub fn insert_ended(shared: &Arc<Shared>, mut task: ScanTask, settings: TaskScanSettings) -> u64 {
    debug_assert!(!task.state.is_open());
    let id = match task.id {
        0 => shared.ids.next_task.fetch_add(1, Ordering::SeqCst),
        reserved => reserved,
    };
    {
        let queued: QueuedSettings = shared.tool_state.get_or_insert();
        queued.lock().insert(id, settings);
    }
    task.id = id;
    shared.tasks.lock().push(task);
    notify_change(shared);
    id
}

/// Give a task the name the user typed (Burp's "Rename task"); the project
/// keeps it. False, and nothing changes, for a blank name or an unknown task.
pub fn rename(shared: &Shared, id: u64, name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    let renamed = shared
        .tasks
        .lock()
        .iter_mut()
        .find(|t| t.id == id)
        .map(|t| t.name = name.to_string())
        .is_some();
    if renamed {
        notify_change(shared);
        shared.wake();
    }
    renamed
}

/// Record the scan configuration a task was started with (#830), so the
/// Dashboard can name it and a saved project keeps it.
pub fn set_config_name(shared: &Shared, id: u64, name: Option<String>) {
    if let Some(t) = shared.tasks.lock().iter_mut().find(|t| t.id == id) {
        t.config_name = name;
    }
    notify_change(shared);
}

/// Queue an extension audit of one request under its plan (M4 rows 9-10).
pub fn enqueue_audit(
    shared: &Arc<Shared>,
    name: String,
    entry: HistEntry,
    plan: crate::audit_plan::AuditPlan,
) -> u64 {
    crate::audit_plan::register(shared, plan, || {
        enqueue(shared, name, TaskKind::Audit(vec![entry]))
    })
}

/// [`enqueue_audit`] for an audit that starts when `ready` says so, or after
/// [`EXTENSION_WAIT`].
pub fn enqueue_audit_when(
    shared: &Arc<Shared>,
    name: String,
    entry: HistEntry,
    plan: crate::audit_plan::AuditPlan,
    ready: crate::audit_plan::Ready,
) -> u64 {
    crate::audit_plan::queue_with_wait(shared, ready, || enqueue_audit(shared, name, entry, plan))
}

/// How long an audit waits for the extension that asked for it to be listed.
/// One that waits for its own audit while it loads goes on after that.
const EXTENSION_WAIT: Duration = Duration::from_secs(30);

/// #1991: an extension can start an audit before WebProbe has it in its list,
/// and then none of its scan checks would run.
fn wait_for_extension(shared: &Shared, id: u64) {
    let Some(ready) = crate::audit_plan::take_wait(shared, id) else {
        return;
    };
    let until = std::time::Instant::now() + EXTENSION_WAIT;
    while !ready() {
        if state_of(shared, id) == Some(TaskState::Cancelled) {
            return;
        }
        if std::time::Instant::now() >= until {
            shared.log_for_task(
                id,
                &format!(
                    "Task {id}: the extension that started this audit is still loading; its own scan checks do not run in it"
                ),
            );
            return;
        }
        wait_for_change(shared, Duration::from_millis(100));
    }
}

fn state_of(shared: &Shared, id: u64) -> Option<TaskState> {
    shared
        .tasks
        .lock()
        .iter()
        .find(|t| t.id == id)
        .map(|t| t.state)
}

/// Pause a task: a running one stops sending at its next request.
///
/// Every transition below is decided and written under one acquisition of the
/// tasks lock, and only from the state it read (#673). The runner claims a
/// queued task under the same lock (`claim_next`), so a pause, resume or
/// cancel can neither be overwritten by a start that read an older state nor
/// overwrite a state that already ended.
pub fn pause(shared: &Shared, id: u64) {
    // Agent tasks own their transitions (F-22): no scanner flags, and
    // the steering channel is tripped so the loop actually parks. The
    // hook is a fn pointer (the ScanOps pattern): tasks never references
    // the agent module, keeping the module graph one-directional.
    if let Some(h) = AGENT_STATE_HOOK.get()
        && h(shared, id, AgentHookChange::Pause)
    {
        return;
    }
    let changed = {
        let mut tasks = shared.tasks.lock();
        match tasks.iter_mut().find(|t| t.id == id) {
            Some(t) if t.state == TaskState::Running => {
                if let Some(run) = shared.scan.task_run(id) {
                    run.paused.store(true, Ordering::SeqCst);
                }
                t.state = TaskState::Paused;
                true
            }
            Some(t) if t.state == TaskState::Queued => {
                t.state = TaskState::Paused;
                true
            }
            _ => false,
        }
    };
    if changed {
        notify_change(shared);
        shared.wake();
    }
}

/// Resume a paused task (a queued-then-paused one goes back in the queue).
pub fn resume(shared: &Shared, id: u64) {
    if let Some(h) = AGENT_STATE_HOOK.get()
        && h(shared, id, AgentHookChange::Resume)
    {
        return;
    }
    let changed = {
        let mut tasks = shared.tasks.lock();
        match tasks.iter_mut().find(|t| t.id == id) {
            Some(t) if t.state == TaskState::Paused => {
                let running = shared.scan.is_active(id);
                if running && let Some(run) = shared.scan.task_run(id) {
                    run.paused.store(false, Ordering::SeqCst);
                }
                t.state = if running {
                    TaskState::Running
                } else {
                    TaskState::Queued
                };
                true
            }
            _ => false,
        }
    };
    if changed {
        notify_change(shared);
        shared.wake();
    }
}

/// Cancel a task; a running one is stopped. A task that already finished or
/// was cancelled keeps that state.
pub fn cancel(shared: &Shared, id: u64) {
    if let Some(h) = AGENT_STATE_HOOK.get()
        && h(shared, id, AgentHookChange::Cancel)
    {
        return;
    }
    let changed = {
        let mut tasks = shared.tasks.lock();
        match tasks.iter_mut().find(|t| t.id == id) {
            Some(t) if t.state.is_open() => {
                if shared.scan.is_active(id)
                    && let Some(run) = shared.scan.task_run(id)
                {
                    run.stop.store(true, Ordering::SeqCst);
                    run.paused.store(false, Ordering::SeqCst);
                    // A request blocked on a slow server ends now (AR-06).
                    crate::net::abort_scanner_sends(shared);
                }
                t.state = TaskState::Cancelled;
                t.finished = Some(webprobe_support::util::now_secs());
                true
            }
            _ => false,
        }
    };
    if changed {
        // A task cancelled before it started never needs its settings.
        if !shared.scan.is_active(id) {
            take_queued_settings(shared, id);
        }
        notify_change(shared);
        shared.wake();
    }
}

/// Pause or resume task execution (#1433), as Burp's Dashboard button and
/// Montoya's `TaskExecutionEngine.setState` do: while paused, no scanner
/// request of any task starts and no queued task is claimed. Requests in
/// flight finish.
pub fn set_engine_paused(shared: &Shared, paused: bool) {
    shared.scan.engine_paused.store(paused, Ordering::SeqCst);
    notify_change(shared);
    shared.wake();
}

/// Pause or resume task execution as the Dashboard's button does: the
/// live audit and every scan task together (#1433).
pub fn set_task_execution_paused(shared: &Shared, paused: bool) {
    shared.scan_cfg.enabled.store(!paused, Ordering::SeqCst);
    set_engine_paused(shared, paused);
}

crate::net::tool_slot!(
    /// #1313: set by the desktop app's start-up. Burp 2026.11.3 starts with
    /// task execution paused at every start, a reopened project included
    /// (`qa/burp-captures-2026-12-10/restart-2026.11.3/`), so every project
    /// the desktop app opens comes up paused. Off elsewhere (headless, tests).
    PauseOnOpen(AtomicBool)
);

/// Whether opening a project pauses task execution (see [`PauseOnOpen`]).
pub fn set_pause_on_open(shared: &Shared, on: bool) {
    let slot: PauseOnOpen = shared.tool_state.get_or_insert();
    slot.store(on, Ordering::SeqCst);
}

/// A project was opened: pause task execution when the desktop app asked
/// for it (see [`PauseOnOpen`]).
pub fn project_opened(shared: &Shared) {
    let slot: PauseOnOpen = shared.tool_state.get_or_insert();
    if slot.load(Ordering::SeqCst) {
        set_task_execution_paused(shared, true);
    }
}

/// Task execution is paused.
pub fn engine_paused(shared: &Shared) -> bool {
    shared.scan.engine_paused.load(Ordering::SeqCst)
}

/// End the outgoing project's scan work before another project replaces
/// it (#1482). Every task run is fenced off first, so whatever a task
/// still reports after the switch (its issues, crawl items and Logger
/// rows) is dropped, even when it outlasts `wait`. Then the open tasks are
/// cancelled, a scan outside the queue is told to stop, blocked sends are
/// aborted, and the scans are given `wait` to stop. False when one was
/// still stopping at the end.
pub fn fence_for_project_switch(shared: &Shared, wait: std::time::Duration) -> bool {
    // UG-2: no live audit may queue a new scan task from the old project's
    // items behind the fence.
    crate::net::live_tasks(shared).clear_queues();
    // Under the tasks lock, so the runner cannot claim a task (and open
    // its run) between the fence and the list of tasks to cancel.
    let (fenced, open) = {
        let tasks = shared.tasks.lock();
        let fenced = shared.scan.fence_task_runs();
        let open: Vec<u64> = tasks
            .iter()
            .filter(|t| t.state.is_open())
            .map(|t| t.id)
            .collect();
        // Agent tasks have no run; their own writes check the id.
        shared.scan.fence_task_ids(
            tasks
                .iter()
                .filter(|t| t.state.is_open() && matches!(t.kind, TaskKind::Agent(_)))
                .map(|t| t.id),
        );
        (fenced, open)
    };
    for id in open {
        cancel(shared, id);
    }
    // No early return when nothing holds the scanner yet: a task still
    // starting is covered by the wait on its run.
    let default = shared.scan.default_run();
    if default.is_busy() {
        default.stop.store(true, Ordering::SeqCst);
        default.paused.store(false, Ordering::SeqCst);
    }
    // Requests blocked on a slow server end now (AR-06).
    crate::net::abort_scanner_sends(shared);
    shared.scan.wait_runs_idle(&fenced, wait)
}

/// Remove a finished or cancelled task from the list.
pub fn remove(shared: &Shared, id: u64) {
    let removed = {
        let mut tasks = shared.tasks.lock();
        let before = tasks.len();
        tasks.retain(|t| t.id != id || t.state.is_open());
        tasks.len() < before
    };
    // #1428: a finished task keeps its run (progress, stored inputs) until
    // it leaves the list.
    if removed {
        shared.scan.close_task_run(id);
    }
    shared.wake();
}

/// Block while the scanner is paused (called before every scanner request).
pub fn wait_while_paused(shared: &Shared) {
    while shared.scan.held() && !shared.scan.run().stop.load(Ordering::SeqCst) {
        wait_for_change(shared, Duration::from_millis(100));
    }
}

crate::net::tool_slot!(
    /// Held while a starting task installs its queued settings and takes its
    /// own copy of them (#1428).
    SettingsHandOff(webprobe_support::sync::Mutex<()>)
);

crate::net::tool_slot!(
    /// Set once the runner thread has been started for this `Shared`.
    RunnerStarted(AtomicBool)
);

/// Start the runner thread once per `Shared`.
pub fn ensure_runner(shared: &Arc<Shared>) {
    let started: RunnerStarted = shared.tool_state.get_or_insert();
    if started.swap(true, Ordering::SeqCst) {
        return;
    }
    let shared = shared.clone();
    webprobe_support::util::try_spawn_named("scan-tasks", move || {
        loop {
            match claim_next(&shared) {
                // #1428: each task on its own thread, so the next queued
                // audit starts while this one runs.
                Some((id, kind)) => {
                    let worker = shared.clone();
                    let started = webprobe_support::util::try_spawn_named("scan-task", move || {
                        run(&worker, id, kind);
                        notify_change(&worker);
                    });
                    if started.is_err() {
                        // No thread: end the claimed task rather than leave
                        // it running forever.
                        shared.scan.end_task(id);
                        cancel(&shared, id);
                    }
                }
                None => wait_for_change(&shared, Duration::from_millis(200)),
            }
        }
    })
    .expect("scan task runner thread");
}

/// Take the next queued task for the runner: the lock that finds it also
/// marks it running and points the scan state at it, so a pause that lands
/// after the pick cannot be overwritten by the start (#673). `None` while the
/// scanner is busy or nothing is queued.
fn claim_next(shared: &Shared) -> Option<(u64, TaskKind)> {
    let claimed = {
        let mut tasks = shared.tasks.lock();
        // #1428: tasks run side by side, as in Burp (the resource pool
        // bounds their requests); crawls too, each with its own login
        // session and settings.
        let active = shared.scan.active_tasks();
        if shared.scan.engine_paused.load(Ordering::SeqCst)
            || (active.is_empty() && shared.scan.is_busy())
        {
            None
        } else {
            tasks
                .iter_mut()
                // Agent tasks are claimed by the dedicated agent worker,
                // never by the scan runner (F-22 D1, design 5.1).
                .find(|t| t.state == TaskState::Queued && !matches!(t.kind, TaskKind::Agent(_)))
                .map(|t| {
                    // #1428: the task's own run (stop and pause clear),
                    // open before the id points at it.
                    shared.scan.open_task_run(t.id);
                    shared.scan.begin_task(t.id);
                    t.state = TaskState::Running;
                    (t.id, t.kind.clone())
                })
        }
    };
    if claimed.is_some() {
        notify_change(shared);
        shared.wake();
    }
    claimed
}

/// The audit items of one run that failed (`scanner.error_handling`): it
/// pauses the task past the configured limits, and keeps the failed items
/// for the follow-up passes.
#[derive(Default)]
pub(crate) struct ItemErrors {
    pub(crate) in_a_row: u64,
    failed: u64,
    done: u64,
    pub(crate) failed_items: Vec<HistEntry>,
}

impl ItemErrors {
    /// Before an item's audit: an earlier item's outcome is not this one's.
    pub(crate) fn begin(shared: &Shared) {
        shared.scan.run().item_failed.store(false, Ordering::SeqCst);
    }

    /// The item just audited (the run's `item_failed` says how it went).
    pub(crate) fn record(&mut self, shared: &Shared, id: u64, entry: &HistEntry) {
        let failed = shared.scan.run().item_failed.swap(false, Ordering::SeqCst);
        self.done += 1;
        if !failed {
            self.in_a_row = 0;
            return;
        }
        self.failed += 1;
        self.in_a_row += 1;
        self.failed_items.push(entry.clone());
        let limits = crate::scan_config::run_config(shared).lock().audit_errors;
        if id != 0 && limits.pauses(self.in_a_row, self.failed, self.done) {
            shared.log_for_task(
                id,
                &format!(
                    "Task {id} paused: {} of {} audit item(s) failed ({} in a row)",
                    self.failed, self.done, self.in_a_row
                ),
            );
            pause(shared, id);
        }
    }

    /// An item audited again in a follow-up pass: failed again, it is kept
    /// for the next pass; the task is not paused for it.
    pub(crate) fn record_retry(&mut self, shared: &Shared, entry: &HistEntry) {
        if shared.scan.run().item_failed.swap(false, Ordering::SeqCst) {
            self.failed_items.push(entry.clone());
        }
    }

    pub(crate) fn follow_up_passes(&self, shared: &Shared) -> u64 {
        crate::scan_config::run_config(shared)
            .lock()
            .audit_errors
            .follow_up_passes
    }
}

fn errors_of_run(shared: &Shared, id: u64) -> usize {
    shared
        .scan
        .task_run(id)
        .map_or(0, |run| run.errors.load(Ordering::SeqCst))
}

/// The failed probe requests of a task so far (#661): counted live on the
/// open task's own run (#1428), the stored figure for the others. A
/// Scanner request sent on a thread with no task run while one task runs
/// (an extension's crawl, a direct scan) is counted with it.
pub fn errors_of(shared: &Shared, task: &ScanTask) -> usize {
    match shared.scan.task_run(task.id) {
        Some(run) if task.state.is_open() => run.errors.load(Ordering::SeqCst),
        _ => task.errors,
    }
}

fn wait_idle(shared: &Shared) {
    shared.scan.wait_idle(None);
}

/// Run task `id` and end it.
fn run(shared: &Arc<Shared>, id: u64, kind: TaskKind) {
    run_to_the_end(shared, id, || work(shared, id, kind));
}

/// Do task `id`'s `work` and end the task, also when the work panics: it
/// would be listed as running for ever (#1836).
fn run_to_the_end(shared: &Shared, id: u64, work: impl FnOnce()) {
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).is_ok();
    let run = shared
        .scan
        .task_run(id)
        .unwrap_or_else(|| shared.scan.default_run());
    if !done {
        // What it started must not go on without it.
        run.stop.store(true, Ordering::SeqCst);
        shared.log_for_task(id, &format!("Task {id} stopped by an internal error"));
    }
    run.paused.store(false, Ordering::SeqCst);
    shared.scan.end_task(id);
    let found = crate::net::issue_owners::issues_owned_by(shared, id);
    if let Some(t) = shared.tasks.lock().iter_mut().find(|t| t.id == id) {
        t.issues_found = found;
        t.errors = errors_of_run(shared, id);
        if t.state.is_open() {
            t.state = if done {
                TaskState::Finished
            } else {
                TaskState::Cancelled
            };
            t.finished = Some(webprobe_support::util::now_secs());
        }
    }
    shared.log_for_task(id, &format!("Task {id} ended: {found} issue(s)"));
    shared.wake();
}

/// Put the settings task `id` was queued with in force, and give its run its
/// own copy. The calling thread works for the task's run already: the copy is
/// kept under it.
fn take_settings(shared: &Shared, id: u64) {
    // #875: a task cancelled between the claim and here leaves the settings
    // alone.
    // #1428: with tasks starting side by side, installing a task's settings
    // and taking its own copy of them is one step, so another task's install
    // cannot land between them.
    // UG-2: a live audit's scan task runs with its own settings and leaves
    // the ones in force as they were: it starts again with every new item.
    let live_batch = crate::net::live_tasks(shared).is_batch(id);
    let hand_off: SettingsHandOff = shared.tool_state.get_or_insert();
    let _held = hand_off.lock();
    let mut before = None;
    let mut own = None;
    if let Some(mut settings) = take_queued_settings(shared, id)
        && state_of(shared, id).is_some_and(TaskState::is_open)
    {
        before = live_batch.then(|| TaskScanSettings::current(shared));
        own = Some(settings.config.crawl.clone());
        // #1027, #1154, #1836, #1885: excluded URL prefixes, a call's origins,
        // the login and the session cookies are this scan's only. They go to its own copy and
        // are never in force, where a scan that starts now would take them.
        let crawl = &mut settings.config.crawl;
        crawl.exclude.clear();
        crawl.within.clear();
        crawl.login = None;
        crawl.session_cookies = None;
        settings.install(shared);
    }
    crate::scan_config::begin_run(shared);
    if let Some(own) = own {
        crate::scan_config::run_config(shared).lock().crawl = own;
    }
    if let Some(before) = before {
        before.install(shared);
    }
}

/// What task `id` does, start to end; [`run_to_the_end`] ends it.
fn work(shared: &Arc<Shared>, id: u64, kind: TaskKind) {
    // #1428: the task works for its own run; the threads it starts carry it
    // in their send context. Entered first, so its settings below are keyed
    // to it and dropped while it is still entered.
    let _in_run = shared.scan.task_run(id).map(crate::net::enter_task_run);
    // #1120: the task reads its own copy from here on; edits made while it
    // runs are for later tasks.
    struct RunGuard<'a>(&'a Shared);
    impl Drop for RunGuard<'_> {
        fn drop(&mut self) {
            crate::scan_config::end_run(self.0);
        }
    }
    let _run = RunGuard(shared);
    // Before anything is sent.
    take_settings(shared, id);
    // The failed sends counted on the task's own run are its own (#661).
    let errors = || errors_of_run(shared, id);
    let _tool = crate::net::tool_scope("Scanner");
    // One stored-input store for the whole task; stage A4 runs as the
    // task ends (scan::StoredBatch).
    let stored = scan_ops().map(|ops| (ops.open_stored_batch)(shared));
    // One (entry, prepared payloads) item per request; plain audits draw
    // their OOB payloads from the pool when they reach it.
    type Prepared = Option<(Vec<(String, String, String)>, Vec<SmtpOob>)>;
    let items: Vec<(HistEntry, Prepared)> = match kind {
        TaskKind::Audit(entries) => {
            wait_for_extension(shared, id);
            entries.into_iter().map(|e| (e, None)).collect()
        }
        TaskKind::Single { entry, oob, smtp } => vec![(*entry, Some((oob, smtp)))],
        TaskKind::CrawlAudit { urls, audit_only } => {
            if let Some(ops) = scan_ops() {
                (ops.crawl_and_audit)(shared, &urls, audit_only);
            }
            wait_idle(shared);
            Vec::new()
        }
        TaskKind::Crawl { urls } => {
            if let Some(ops) = scan_ops() {
                (ops.crawl_only)(shared, &urls);
            }
            wait_idle(shared);
            Vec::new()
        }
        TaskKind::Send(first) => {
            let entries = (first.send)(&|| {
                wait_while_paused(shared);
                state_of(shared, id) != Some(TaskState::Cancelled)
            });
            if let Some(t) = shared.tasks.lock().iter_mut().find(|t| t.id == id) {
                t.total = Some(entries.len());
                t.kind = TaskKind::Audit(entries.clone());
            }
            entries.into_iter().map(|e| (e, None)).collect()
        }
        // claim_next never claims agent tasks (the dedicated agent worker
        // is their only claimant); a queued one stays queued.
        TaskKind::Agent(_) => Vec::new(),
    };
    if !items.is_empty() {
        let _wanted = shared.oob.want();
        let mut outcomes = ItemErrors::default();
        // The audit of one item; true when it ran.
        let audit_one = |e: HistEntry, prepared: Prepared| -> bool {
            wait_while_paused(shared);
            if state_of(shared, id) == Some(TaskState::Cancelled) {
                return false;
            }
            ItemErrors::begin(shared);
            let (oob, smtp) = prepared.unwrap_or_else(|| {
                scan_ops().map_or_else(Default::default, |ops| {
                    (
                        (ops.pooled_oob)(shared, &e.req_raw),
                        (ops.pooled_smtp)(shared, &e.req_raw),
                    )
                })
            });
            // start_active_scan marks the scanner busy before it returns,
            // so waiting for idle cannot miss the scan it just started.
            // An extension audit may be passive (nothing is sent) or have
            // no insertion point left under its ranges (M4 rows 9-10).
            if let Some(ops) = scan_ops()
                && (ops.audit_gate)(shared, id, &e)
            {
                (ops.start_active_scan)(shared.clone(), e, &oob, &smtp);
                wait_idle(shared);
            }
            true
        };
        for (e, prepared) in items {
            let again = e.clone();
            if !audit_one(e, prepared) {
                break;
            }
            outcomes.record(shared, id, &again);
            // The task's own findings, read before `tasks` is locked.
            let found = crate::net::issue_owners::issues_owned_by(shared, id);
            if let Some(t) = shared.tasks.lock().iter_mut().find(|t| t.id == id) {
                // An item cut short by Cancel was not audited.
                if t.state != TaskState::Cancelled {
                    t.done += 1;
                }
                t.issues_found = found;
                t.errors = errors();
            }
            shared.wake();
        }
        // scanner.error_handling.number_of_follow_up_passes: the failed
        // items again, once the others are done.
        for _ in 0..outcomes.follow_up_passes(shared) {
            let retry = std::mem::take(&mut outcomes.failed_items);
            if retry.is_empty() {
                break;
            }
            shared.log_for_task(
                id,
                &format!(
                    "Task {id}: follow-up pass over {} failed audit item(s)",
                    retry.len()
                ),
            );
            outcomes.in_a_row = 0;
            for e in retry {
                let again = e.clone();
                if !audit_one(e, None) {
                    break;
                }
                outcomes.record_retry(shared, &again);
            }
            let found = crate::net::issue_owners::issues_owned_by(shared, id);
            if let Some(t) = shared.tasks.lock().iter_mut().find(|t| t.id == id) {
                t.issues_found = found;
                t.errors = errors();
            }
        }
    }
    drop(stored);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use webprobe_support::sync::Mutex;

    /// #1313: a task enqueued paused is listed paused from the start, so
    /// the runner can never claim it between the enqueue and a separate
    /// pause; the scanner-wide pause flag is not engaged by it.
    #[test]
    fn enqueue_paused_lists_the_task_paused_from_the_start() {
        let shared = Shared::in_memory();
        let id = enqueue_paused(
            &shared,
            "paused",
            TaskKind::Crawl {
                urls: vec!["http://127.0.0.1:9/".into()],
            },
            TaskScanSettings::current(&shared),
        );
        let state_and_done = |shared: &Shared| {
            let tasks = shared.tasks.lock();
            let task = tasks.iter().find(|t| t.id == id).unwrap();
            (task.state, task.done)
        };
        assert_eq!(
            state_and_done(&shared),
            (TaskState::Paused, 0),
            "paused at return, deterministically"
        );
        // The runner is going but can never claim a paused task: once it
        // idles, nothing ran and the scanner-wide pause flag stayed clear.
        assert!(
            shared
                .scan
                .wait_idle(Some(std::time::Duration::from_secs(10)))
        );
        assert!(!shared.scan.run().paused.load(Ordering::SeqCst));
        assert_eq!(state_and_done(&shared), (TaskState::Paused, 0));
    }

    /// New task auto-start, "Pause tasks": a task enters the queue paused.
    #[test]
    fn a_new_task_waits_when_new_tasks_start_paused() {
        let shared = Shared::in_memory();
        crate::tool_settings::set(
            &shared,
            crate::tool_settings::ToolSettings {
                pause_new_tasks: true,
                ..Default::default()
            },
        );
        let id = enqueue(
            &shared,
            "held",
            TaskKind::Crawl {
                urls: vec!["http://127.0.0.1:9/".into()],
            },
        );
        let state = shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.state);
        assert_eq!(state, Some(TaskState::Paused));
    }

    /// #1027: a queued task keeps its excluded prefixes through a project
    /// file; the project's own scanner settings never carry them.
    #[test]
    fn a_saved_task_keeps_its_excluded_prefixes() {
        let shared = Shared::in_memory();
        let mut s = TaskScanSettings::current(&shared);
        s.config.crawl.exclude = vec!["/admin".into()];
        s.config.crawl.within = vec!["https://a.test/app/".into()];
        let saved = s.to_saved();
        assert_eq!(saved.crawl_exclude, ["/admin"]);
        let back = TaskScanSettings::from_saved(&saved).config.crawl;
        assert_eq!(back.exclude, ["/admin"]);
        assert_eq!(back.within, ["https://a.test/app/"]);
        let mut project = crate::scan_config::ProjectScanner::default();
        s.config.save_into(&mut project);
        assert!(project.crawl_exclude.is_empty() && project.crawl_within.is_empty());
    }

    /// A local site whose requests are counted.
    fn origin() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
            }
        });
        (port, hits)
    }

    fn entry(port: u16, path: &str) -> HistEntry {
        HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        }
    }

    fn wait_for(shared: &Shared, id: u64, want: TaskState, secs: u64) -> bool {
        let t0 = std::time::Instant::now();
        while t0.elapsed() < Duration::from_secs(secs) {
            if state_of(shared, id) == Some(want) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// #2006: the requests a task sends first are held and ended with it, and
    /// audited when they are all sent.
    #[test]
    fn a_task_that_sends_first_can_be_stopped_while_it_sends() {
        crate::scan::register_task_ops();
        let shared = Shared::in_memory();
        let (port, hits) = origin();
        let (sent, sending) = std::sync::mpsc::channel();
        let (go, gate) = std::sync::mpsc::channel::<()>();
        let gate = Mutex::new(gate);
        let send = move |go_on: &dyn Fn() -> bool| {
            let mut entries = Vec::new();
            for path in ["/a?x=1", "/b?y=2"] {
                if !go_on() {
                    break;
                }
                entries.push(entry(port, path));
                sent.send(path).unwrap();
                gate.lock().recv().unwrap();
            }
            entries
        };
        let first = webprobe_support::tasks::SendFirst {
            count: 2,
            send: Arc::new(send),
        };
        let listed = |id: u64| {
            let tasks = shared.tasks.lock();
            let task = tasks.iter().find(|t| t.id == id).unwrap();
            (task.kind.label(), task.total)
        };

        let stopped = enqueue(&shared, "stopped", TaskKind::Send(first.clone()));
        sending.recv().unwrap();
        assert_eq!(listed(stopped), ("api_scan", None));
        cancel(&shared, stopped);
        go.send(()).unwrap();

        let whole = enqueue(&shared, "whole", TaskKind::Send(first));
        for _ in 0..2 {
            sending.recv_timeout(Duration::from_secs(20)).unwrap();
            assert_eq!(hits.load(Ordering::SeqCst), 0, "audited too early");
            go.send(()).unwrap();
        }
        assert!(wait_for(&shared, whole, TaskState::Finished, 120));
        assert_eq!(listed(whole), ("audit", Some(2)));
        assert_eq!(listed(stopped), ("audit", Some(1)), "one was sent");
        assert_eq!(state_of(&shared, stopped), Some(TaskState::Cancelled));
        assert!(hits.load(Ordering::SeqCst) > 0);
    }

    /// #1433: pausing task execution holds a running task's requests and
    /// keeps queued tasks queued; resuming lets both go on (Burp 2026.7.1,
    /// `qa/burp-captures-2026-12-11/pause-running`).
    #[test]
    fn pausing_task_execution_holds_running_and_queued_tasks() {
        crate::scan::register_task_ops();
        let shared = Shared::in_memory();
        let (port, hits) = origin();
        let a = enqueue(
            &shared,
            "a",
            TaskKind::Audit(vec![entry(port, "/a?x=1"), entry(port, "/b?y=2")]),
        );
        assert!(wait_for(&shared, a, TaskState::Running, 10));
        set_engine_paused(&shared, true);
        assert!(engine_paused(&shared));
        let b = enqueue(&shared, "b", TaskKind::Audit(vec![entry(port, "/c?z=3")]));
        std::thread::sleep(Duration::from_millis(400));
        let held_at = hits.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(800));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            held_at,
            "no request while paused"
        );
        assert_eq!(
            state_of(&shared, b),
            Some(TaskState::Queued),
            "nothing is claimed"
        );
        assert_eq!(
            state_of(&shared, a),
            Some(TaskState::Running),
            "a task's own state is kept"
        );
        set_engine_paused(&shared, false);
        assert!(wait_for(&shared, a, TaskState::Finished, 120));
        assert!(wait_for(&shared, b, TaskState::Finished, 120));
        assert!(hits.load(Ordering::SeqCst) > held_at);
    }

    /// #1428: two audit tasks run side by side, as in Burp (eight active
    /// audits started together all ran at once in Burp 2026.7.1). Each
    /// counts its progress on its own run.
    #[test]
    fn two_audit_tasks_run_side_by_side() {
        crate::scan::register_task_ops();
        let shared = Shared::in_memory();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 8192];
                    let _ = s.read(&mut buf);
                    // Slow enough that both tasks are mid-scan together.
                    std::thread::sleep(Duration::from_millis(150));
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
        let a = enqueue(&shared, "a", TaskKind::Audit(vec![entry(port, "/a?x=1")]));
        let b = enqueue(&shared, "b", TaskKind::Audit(vec![entry(port, "/b?y=2")]));
        let t0 = std::time::Instant::now();
        let mut together = false;
        while t0.elapsed() < Duration::from_secs(60) {
            if state_of(&shared, a) == Some(TaskState::Running)
                && state_of(&shared, b) == Some(TaskState::Running)
            {
                together = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(together, "both tasks were running at the same time");
        let (ra, rb) = (
            shared.scan.task_run(a).unwrap(),
            shared.scan.task_run(b).unwrap(),
        );
        assert!(!std::sync::Arc::ptr_eq(&ra, &rb), "each has its own run");
        for id in [a, b] {
            cancel(&shared, id);
        }
        assert!(wait_for(&shared, a, TaskState::Cancelled, 5));
        assert!(wait_for(&shared, b, TaskState::Cancelled, 5));
    }

    /// #1483: two audit tasks that overlap each count the issues they
    /// reported themselves, not the growth of the project's whole list.
    #[test]
    fn overlapping_audit_tasks_count_their_own_issues() {
        crate::scan::register_task_ops();
        let shared = Shared::in_memory();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    // The request target, echoed unescaped into HTML.
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let target = head.split(' ').nth(1).unwrap_or("/");
                    let target = webprobe_support::util::url_decode(target);
                    let body = format!("<html><body>You asked for {target}</body></html>");
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                });
            }
        });
        let a = enqueue(&shared, "a", TaskKind::Audit(vec![entry(port, "/a?x=1")]));
        let b = enqueue(&shared, "b", TaskKind::Audit(vec![entry(port, "/b?y=2")]));
        assert!(wait_for(&shared, a, TaskState::Finished, 120));
        assert!(wait_for(&shared, b, TaskState::Finished, 120));
        let found = |id: u64| {
            shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.issues_found)
                .unwrap()
        };
        let owners = crate::scan::issue_owners(&shared);
        let owned = |id: u64| owners.values().filter(|o| **o == id).count();
        assert!(found(a) > 0 && found(b) > 0, "{} {}", found(a), found(b));
        assert_eq!((found(a), found(b)), (owned(a), owned(b)));
        assert_eq!(found(a) + found(b), shared.issues.lock().len());
    }

    /// The review's R-6 at Burp's default: eight audit tasks started
    /// together share one pool of 10 requests in flight (never more on the
    /// wire), and each gets a fair share of it while all eight run (Burp
    /// 2026.7.1 gave eight active audits equal shares).
    #[test]
    fn eight_audit_tasks_share_the_default_pool_fairly() {
        crate::scan::register_task_ops();
        let shared = Shared::in_memory();
        assert_eq!(shared.scan_cfg.concurrency(), 10, "Burp's default pool");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let per_task = Arc::new(Mutex::new([0usize; 8]));
        {
            let (open, most, per_task) = (open.clone(), most.clone(), per_task.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut s) = stream else { continue };
                    let (open, most, per_task) = (open.clone(), most.clone(), per_task.clone());
                    std::thread::spawn(move || {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 8192];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let head = String::from_utf8_lossy(&buf[..n]).to_string();
                        if let Some(i) = head
                            .split_whitespace()
                            .nth(1)
                            .and_then(|t| t.strip_prefix("/t"))
                            .and_then(|t| t.chars().next())
                            .and_then(|c| c.to_digit(10))
                        {
                            per_task.lock()[i as usize] += 1;
                        }
                        let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(40));
                        open.fetch_sub(1, Ordering::SeqCst);
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    });
                }
            });
        }
        let ids: Vec<u64> = (0..8)
            .map(|i| {
                enqueue(
                    &shared,
                    format!("t{i}"),
                    TaskKind::Audit(vec![entry(port, &format!("/t{i}?q=1&r=2"))]),
                )
            })
            .collect();
        // Let all eight run against the pool for a while, counted from when
        // the last of them has started.
        let t0 = std::time::Instant::now();
        while t0.elapsed() < Duration::from_secs(60) && per_task.lock().contains(&0) {
            std::thread::sleep(Duration::from_millis(5));
        }
        // On a busy machine the shares of a few seconds differ by chance
        // (#1964). They level out over more requests; those of a pool that
        // keeps a task waiting do not.
        let fair = |counts: &[usize; 8]| {
            let share = counts.iter().sum::<usize>() / 8;
            share >= 10 && counts.iter().all(|c| *c * 2 >= share)
        };
        let before = *per_task.lock();
        let mut counts = [0; 8];
        for second in 1..=30 {
            std::thread::sleep(Duration::from_secs(1));
            let now = *per_task.lock();
            counts = std::array::from_fn(|i| now[i] - before[i]);
            if second >= 4 && fair(&counts) {
                break;
            }
        }
        // Read before the cancel: a cancel cuts every scanner send short at
        // once, so the server's threads still count sockets the client has
        // already closed and given back to the pool.
        let most = most.load(Ordering::SeqCst);
        for id in &ids {
            cancel(&shared, *id);
        }
        for id in &ids {
            assert!(wait_for(&shared, *id, TaskState::Cancelled, 10));
        }
        assert!(most <= 10, "at most 10 on the wire, saw {most}");
        assert!(most >= 8, "the pool was used, not run one by one: {most}");
        assert!(
            fair(&counts),
            "each task got at least half an equal share: {counts:?}"
        );
    }

    /// A site with a login form for `user`: a good login sets `sid=<sid>`,
    /// the pages behind it need that cookie. Each answer is slow enough that
    /// two crawls overlap. Every request's Cookie header is logged.
    fn login_site(user: &'static str, sid: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cookies = Arc::new(Mutex::new(Vec::new()));
        let log = cookies.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let log = log.clone();
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut got = Vec::new();
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&got).into_owned();
                        if let Some(h) = text.find("\r\n\r\n") {
                            let len = text[..h]
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if got.len() >= h + 4 + len {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&got).into_owned();
                    let target = req
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    let cookie = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                        .unwrap_or_default()
                        .to_string();
                    log.lock().push(cookie.clone());
                    let logged_in = cookie.contains(&format!("sid={sid}"));
                    std::thread::sleep(Duration::from_millis(60));
                    let page = |body: &str| {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let found = |to: &str, cookie: &str| {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: {to}\r\n{cookie}Content-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    };
                    let resp = match target.as_str() {
                        "/" => page("<html><body><a href=\"/login\">Log in</a></body></html>"),
                        "/login" => page(
                            "<html><body><form method=\"post\" action=\"/session\">\
                             <input type=\"text\" name=\"username\">\
                             <input type=\"password\" name=\"password\">\
                             </form></body></html>",
                        ),
                        "/session" if req.ends_with(&format!("username={user}&password=pw")) => {
                            found("/account", &format!("Set-Cookie: sid={sid}; Path=/\r\n"))
                        }
                        "/account" | "/account/settings" if logged_in => page(
                            "<html><body><a href=\"/account/settings\">settings</a></body></html>",
                        ),
                        "/account" | "/account/settings" => found("/login", ""),
                        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string(),
                    };
                    let _ = s.write_all(resp.as_bytes());
                });
            }
        });
        (port, cookies)
    }

    /// #1428: crawl tasks run side by side as audits do, each logged in with
    /// its own credentials and session: neither task's session cookie
    /// reaches the other's site (cookies are not kept apart by port), and
    /// one task ending does not end the other's session.
    #[test]
    fn two_logged_in_crawl_tasks_run_side_by_side_with_their_own_sessions() {
        crate::scan::register_task_ops();
        let shared = Shared::in_memory();
        let (port_a, cookies_a) = login_site("alice", "aaa");
        let (port_b, cookies_b) = login_site("bob", "bbb");
        let login = |user: &str| {
            let slot = crate::scan_config::shared_config(&shared);
            let mut c = slot.lock();
            c.crawl.engine = "none".into();
            c.crawl.login = Some(crate::crawl_login::LoginCredentials {
                username: user.into(),
                password: "pw".into(),
            });
        };
        login("alice");
        let settings_a = TaskScanSettings::current(&shared);
        login("bob");
        let settings_b = TaskScanSettings::current(&shared);
        let crawl = |port: u16| TaskKind::Crawl {
            urls: vec![format!("http://127.0.0.1:{port}/")],
        };
        let a = enqueue_with(&shared, "a", crawl(port_a), settings_a);
        let b = enqueue_with(&shared, "b", crawl(port_b), settings_b);
        let t0 = std::time::Instant::now();
        let mut together = false;
        while t0.elapsed() < Duration::from_secs(60) && !together {
            together = state_of(&shared, a) == Some(TaskState::Running)
                && state_of(&shared, b) == Some(TaskState::Running);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(together, "both crawl tasks were running at the same time");
        assert!(wait_for(&shared, a, TaskState::Finished, 120));
        assert!(wait_for(&shared, b, TaskState::Finished, 120));
        let items = shared.crawl.items.snapshot();
        for (port, sid) in [(port_a, "sid=aaa"), (port_b, "sid=bbb")] {
            let settings = items
                .iter()
                .find(|e| e.port == port && e.path == "/account/settings")
                .unwrap_or_else(|| panic!("the page behind the login on {port} was not reached"));
            assert_eq!(settings.status, "200");
            assert!(String::from_utf8_lossy(&settings.req_raw).contains(sid));
        }
        assert!(
            !cookies_b.lock().iter().any(|c| c.contains("sid=aaa")),
            "task a's session never reached task b's site"
        );
        assert!(
            !cookies_a.lock().iter().any(|c| c.contains("sid=bbb")),
            "task b's session never reached task a's site"
        );
    }

    /// `scanner.error_handling`: audit items whose probes all go
    /// unanswered fail; the configured count of failed items in a row
    /// pauses the task, and once resumed the failed items get a follow-up
    /// pass at the end.
    #[test]
    fn failed_audit_items_pause_the_task_and_get_a_follow_up_pass() {
        crate::scan::register_task_ops();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                // Only the base requests are answered.
                if head.starts_with("GET ") && ["/a?x=1&q=2", "/b?y=1&q=2"].contains(&target) {
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
            }
        });
        let shared = Shared::in_memory();
        shared.scan_cfg.concurrency.store(1, Ordering::SeqCst);
        crate::scan_config::shared_config(&shared)
            .lock()
            .audit_errors = crate::scan_config::AuditErrorHandling {
            pause_after_items: 2,
            ..Default::default()
        };
        let id = enqueue(
            &shared,
            "flaky",
            TaskKind::Audit(vec![entry(port, "/a?x=1&q=2"), entry(port, "/b?y=1&q=2")]),
        );
        assert!(
            wait_for(&shared, id, TaskState::Paused, 120),
            "{:?}",
            state_of(&shared, id)
        );
        let logged = |needle: &str| shared.events.lock().iter().any(|l| l.contains(needle));
        assert!(logged("2 of 2 audit item(s) failed (2 in a row)"));
        resume(&shared, id);
        assert!(
            wait_for(&shared, id, TaskState::Finished, 120),
            "{:?}",
            state_of(&shared, id)
        );
        assert!(logged("follow-up pass over 2 failed audit item(s)"));
    }

    /// A check's request holds the host's timing gate while it is sent. It
    /// must not wait there for a pause: a paused task parked on the gate
    /// kept another task's requests to the same host waiting until the
    /// resume (seen once on CI as a second task that never finished).
    #[test]
    fn a_request_holding_the_timing_gate_does_not_wait_for_a_pause() {
        let shared = Shared::in_memory();
        let (port, hits) = origin();
        shared.scan.engine_paused.store(true, Ordering::SeqCst);
        assert!(shared.scan.held());
        let up = crate::scan_send::exchange_one_gated_with(
            &shared,
            &crate::net::SendContext::capture(),
            false,
            "127.0.0.1",
            port,
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(up.resp.is_some());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn tasks_run_in_order_and_can_be_paused_resumed_and_cancelled() {
        crate::scan::register_task_ops();
        let shared = Shared::new();
        let (port, hits) = origin();
        let a = enqueue(
            &shared,
            "first",
            TaskKind::Audit(vec![entry(port, "/a?x=1"), entry(port, "/b?y=2")]),
        );
        assert!(wait_for(&shared, a, TaskState::Running, 10));
        // Pause: no further requests reach the site.
        pause(&shared, a);
        std::thread::sleep(Duration::from_millis(400));
        let paused_at = hits.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(800));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            paused_at,
            "no traffic while paused"
        );
        // #1428: tasks run side by side, as in Burp, so a task queued behind
        // a paused one still runs, and the paused one stays paused.
        let b = enqueue(
            &shared,
            "second",
            TaskKind::Audit(vec![entry(port, "/c?z=3")]),
        );
        assert!(
            wait_for(&shared, b, TaskState::Finished, 120),
            "{:?}",
            state_of(&shared, b)
        );
        assert_eq!(state_of(&shared, a), Some(TaskState::Paused));
        let paused_at = hits.load(Ordering::SeqCst);
        resume(&shared, a);
        assert!(
            wait_for(&shared, a, TaskState::Finished, 120),
            "{:?}",
            state_of(&shared, a)
        );
        let t = shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.id == a)
            .cloned()
            .unwrap();
        assert_eq!((t.done, t.total), (2, Some(2)));
        assert!(hits.load(Ordering::SeqCst) > paused_at);
        let b = enqueue(
            &shared,
            "third",
            TaskKind::Audit(vec![entry(port, "/d?w=4")]),
        );
        // The second then runs; cancel it. Its one-request scan can finish
        // before the 50ms poll sees Running on a loaded or fast machine, so
        // wait for it to leave the queue, then cancel it if it is still open.
        let t0 = std::time::Instant::now();
        while state_of(&shared, b) == Some(TaskState::Queued)
            && t0.elapsed() < Duration::from_secs(30)
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        match state_of(&shared, b) {
            Some(TaskState::Running) => {
                cancel(&shared, b);
                assert_eq!(state_of(&shared, b), Some(TaskState::Cancelled));
                assert!(wait_for(&shared, b, TaskState::Cancelled, 5));
                // Let the interrupted item wind down. An item the cancel stopped
                // does not count as audited (done 0), but its one request can
                // finish just before the cancel takes effect on a loaded
                // machine, and then it counts (done 1, #673).
                std::thread::sleep(Duration::from_millis(800));
                let done = shared.tasks.lock().iter().find(|t| t.id == b).unwrap().done;
                assert!(done <= 1, "a one-request task audited {done} items");
            }
            // It ran to completion before the cancel landed: the run order
            // and the audit are still proven by its done count. Cancelling
            // a running task is covered by cancel_stops_a_running_task.
            Some(TaskState::Finished) => {
                assert_eq!(
                    shared.tasks.lock().iter().find(|t| t.id == b).unwrap().done,
                    1
                );
            }
            other => panic!("the second task should be running or finished, got {other:?}"),
        }
        // A cancelled or finished task can be removed; an open one cannot.
        let c = enqueue(&shared, "third", TaskKind::Audit(Vec::new()));
        pause(&shared, c);
        // The empty task can finish before the pause lands; Paused and
        // Finished are both stable, so read which one it is before removing.
        let c_state = state_of(&shared, c);
        remove(&shared, c);
        remove(&shared, a);
        let ids: Vec<u64> = shared.tasks.lock().iter().map(|t| t.id).collect();
        assert!(!ids.contains(&a) && ids.contains(&b));
        match c_state {
            Some(TaskState::Paused) => assert!(ids.contains(&c), "an open task is not removed"),
            Some(TaskState::Finished) => assert!(!ids.contains(&c), "a finished task is removed"),
            other => panic!("the third task should be paused or finished, got {other:?}"),
        }
    }

    /// A task in the queue without starting the runner thread, so a test can
    /// drive the state machine step by step (#673).
    fn parked(shared: &Shared, state: TaskState) -> u64 {
        let id = shared.ids.next_task.fetch_add(1, Ordering::SeqCst);
        shared.tasks.lock().push(ScanTask {
            config_name: None,
            id,
            name: "parked".into(),
            kind: TaskKind::Audit(Vec::new()),
            state,
            done: 0,
            total: Some(0),
            issues_found: 0,
            errors: 0,
            created: webprobe_support::util::now_secs(),
            finished: None,
        });
        id
    }

    /// #1835: every setting of the configuration a task was queued with
    /// reaches its run. The configuration is written out field by field, so
    /// that a new one has to be given a value here.
    #[test]
    fn a_task_runs_with_all_of_its_configuration() {
        use crate::scan_config::{
            AuditErrorHandling, AuditOptimization, CrawlLimits, DynamicJs, FrequentPoints,
            ParamMoves, ScanConfig, TimeoutOverrides, run_config, shared_config,
        };
        let rule = |expression: &str| webprobe_support::insertion::ParamRule {
            enabled: true,
            parameter: "any_parameter".into(),
            item: "name".into(),
            match_type: "is".into(),
            expression: expression.into(),
        };
        let config = ScanConfig {
            disabled_checks: ["off".to_string()].into(),
            parallel_timing: true,
            static_js: true,
            static_js_seconds: 7,
            disabled_insertion: ["cookie".to_string()].into(),
            crawl: CrawlLimits {
                max_depth: 2,
                ..Default::default()
            },
            issues: Some(webprobe_support::scan_filter::IssueFilter {
                types_on: webprobe_support::scan_filter::CAT_PASSIVE,
                selected: None,
                only_selected: false,
                methods_off: Default::default(),
            }),
            bchecks: Vec::new(),
            skip_all: Some(vec![rule("leave-me")]),
            skip_server_side: Some(vec![rule("me-too")]),
            max_points: 999,
            all_array_elements: true,
            audit_timeouts: TimeoutOverrides {
                connect_secs: Some(3),
                normal_secs: Some(4),
            },
            audit_errors: AuditErrorHandling {
                follow_up_passes: 5,
                ..Default::default()
            },
            frequent_points: FrequentPoints {
                url_params: false,
                ..Default::default()
            },
            audit_optimization: AuditOptimization {
                follow_redirections: false,
                ..Default::default()
            },
            dynamic_js: DynamicJs {
                seconds: 9,
                ..Default::default()
            },
            max_task_minutes: 11,
            maintain_session: false,
            param_moves: ParamMoves {
                url_to_body: true,
                ..Default::default()
            },
            stored_dom: true,
            reset_mailbox: "http://mail.test/{identity}".into(),
        };
        let shared = Shared::in_memory();
        let settings = TaskScanSettings {
            config: config.clone(),
            ..TaskScanSettings::current(&shared)
        };
        // Also after a project was closed and opened with the task waiting.
        let reopened = TaskScanSettings::from_saved(&settings.to_saved());
        for settings in [settings, reopened] {
            // The project's own BChecks stay, whatever the task has.
            *shared_config(&shared).lock() = ScanConfig {
                bchecks: vec!["the project's".into()],
                ..Default::default()
            };
            settings.install(&shared);
            crate::scan_config::begin_run(&shared);
            let runs_with = run_config(&shared).lock().clone();
            crate::scan_config::end_run(&shared);
            assert_eq!(
                runs_with,
                ScanConfig {
                    bchecks: vec!["the project's".into()],
                    ..config.clone()
                }
            );
        }
    }

    /// #875: a queued task runs with the settings in force when it was
    /// queued, not with what changed while it waited; project HTTP options
    /// changed meanwhile are left as they are.
    #[test]
    fn a_queued_task_runs_with_the_settings_it_was_queued_with() {
        let shared = Shared::in_memory();
        let speed = |shared: &Shared| shared.scan_cfg.speed.load(Ordering::SeqCst);
        let disabled = |shared: &Shared| {
            crate::scan_config::shared_config(shared)
                .lock()
                .disabled_checks
                .clone()
        };
        // Something else holds the scanner: both tasks wait.
        let busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
        shared.scan_cfg.speed.store(0, Ordering::SeqCst);
        shared.scan_cfg.concurrency.store(3, Ordering::SeqCst);
        crate::scan_config::shared_config(&shared)
            .lock()
            .disabled_checks
            .insert("first-off".into());
        let a = enqueue(&shared, "a", TaskKind::Audit(Vec::new()));
        // A later New scan with its own configuration.
        let mut later = TaskScanSettings::current(&shared);
        later.speed = 2;
        later.config.disabled_checks = ["second-off".to_string()].into();
        let b = enqueue_with(&shared, "b", TaskKind::Audit(Vec::new()), later.clone());
        pause(&shared, b);
        // Edits while they wait.
        shared.scan_cfg.speed.store(1, Ordering::SeqCst);
        shared.scan_cfg.concurrency.store(9, Ordering::SeqCst);
        shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
        crate::scan_config::shared_config(&shared)
            .lock()
            .disabled_checks
            .clear();
        let h2 = !shared.conn.http2.load(Ordering::SeqCst);
        shared.conn.http2.store(h2, Ordering::SeqCst);
        assert_eq!(queued_settings(&shared, a).unwrap().speed, 0);
        assert_eq!(queued_settings(&shared, b), Some(later));
        drop(busy);
        notify_change(&shared);
        assert!(wait_for(&shared, a, TaskState::Finished, 20));
        assert_eq!(speed(&shared), 0, "a ran with its own speed");
        assert_eq!(shared.scan_cfg.concurrency(), 3);
        assert!(!shared.scan_cfg.extra_checks.load(Ordering::SeqCst));
        assert_eq!(disabled(&shared), ["first-off".to_string()].into());
        assert_eq!(
            shared.conn.http2.load(Ordering::SeqCst),
            h2,
            "not a scan setting"
        );
        assert_eq!(queued_settings(&shared, a), None, "taken when it started");
        resume(&shared, b);
        assert!(wait_for(&shared, b, TaskState::Finished, 20));
        assert_eq!(speed(&shared), 2);
        assert_eq!(disabled(&shared), ["second-off".to_string()].into());
        // A task cancelled while queued drops its settings.
        let busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
        let c = enqueue(&shared, "c", TaskKind::Audit(Vec::new()));
        cancel(&shared, c);
        assert_eq!(queued_settings(&shared, c), None);
        drop(busy);
    }

    /// #1836: the excluded prefixes, login and session cookies of a scan go
    /// to its own run. A scan that starts beside or after it does not get
    /// them, and a project saved meanwhile still has the prefixes.
    #[test]
    fn what_belongs_to_one_scan_is_never_in_force() {
        let shared = Shared::in_memory();
        let id = parked(&shared, TaskState::Queued);
        let mut theirs = TaskScanSettings::current(&shared);
        theirs.config.crawl.max_depth = 2;
        theirs.config.crawl.exclude = vec!["/admin".into()];
        theirs.config.crawl.login = Some(crate::crawl_login::LoginCredentials {
            username: "ana".into(),
            password: "pw".into(),
        });
        theirs.config.crawl.session_cookies =
            Some(crate::crawl_login::SessionCookies("sid=1".into()));
        {
            let queued: QueuedSettings = shared.tool_state.get_or_insert();
            queued.lock().insert(id, theirs.clone());
        }
        assert_eq!(claim_next(&shared).map(|(id, _)| id), Some(id));
        {
            let run = shared.scan.task_run(id).expect("its run");
            let _in_run = crate::net::enter_task_run(run);
            take_settings(&shared, id);
            let own = crate::scan_config::run_config(&shared);
            assert_eq!(own.lock().crawl, theirs.config.crawl);
            let next = TaskScanSettings::current(&shared).config.crawl;
            assert_eq!(next.max_depth, 2, "the scan's configuration is in force");
            assert!(next.exclude.is_empty());
            assert_eq!((next.login, next.session_cookies), (None, None));
            let saved = settings_of(&shared, id).expect("it runs").to_saved();
            assert_eq!(saved.crawl_exclude, ["/admin"]);
            crate::scan_config::end_run(&shared);
        }
    }

    /// #1836: a task whose thread panics is ended, not left running.
    #[test]
    fn a_task_that_panics_is_ended() {
        let shared = Shared::in_memory();
        let id = parked(&shared, TaskState::Queued);
        assert!(claim_next(&shared).is_some());
        run_to_the_end(&shared, id, || panic!("a check went wrong"));
        assert_eq!(state_of(&shared, id), Some(TaskState::Cancelled));
        assert!(!shared.scan.is_active(id));
        let run = shared.scan.task_run(id).expect("kept until it is removed");
        assert!(run.stop.load(Ordering::SeqCst), "its threads stop too");
    }

    /// #875 review: a task cancelled after the claim and before it starts
    /// does not put its settings in force.
    #[test]
    fn a_task_cancelled_before_it_starts_leaves_the_settings_alone() {
        let shared = Shared::in_memory();
        let id = parked(&shared, TaskState::Queued);
        let mut theirs = TaskScanSettings::current(&shared);
        theirs.speed = 0;
        {
            let queued: QueuedSettings = shared.tool_state.get_or_insert();
            queued.lock().insert(id, theirs);
        }
        let (claimed, kind) = claim_next(&shared).expect("claimed");
        assert_eq!(claimed, id);
        cancel(&shared, id);
        run(&shared, id, kind);
        assert_eq!(shared.scan_cfg.speed.load(Ordering::SeqCst), 1, "unchanged");
        assert_eq!(queued_settings(&shared, id), None);
    }

    /// As Burp, a finished or cancelled task stays on the Dashboard of the
    /// reopened project with its counts, and is not run again.
    #[test]
    fn a_renamed_task_keeps_its_name_when_the_project_is_reopened() {
        let shared = Shared::in_memory();
        let _busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
        let open = enqueue(&shared, "Audit of one", TaskKind::Audit(Vec::new()));
        let ended = enqueue(&shared, "Audit of two", TaskKind::Audit(Vec::new()));
        cancel(&shared, ended);
        assert!(rename(&shared, open, "  Login pages  "));
        assert!(rename(&shared, ended, "Old run"));
        assert!(!rename(&shared, open, "   "), "a blank name is refused");
        assert!(!rename(&shared, ended + 100, "nobody"));
        let text =
            serde_json::to_string(&crate::project::ProjectScanTask::save_all(&shared)).unwrap();
        let back: Vec<crate::project::ProjectScanTask> = serde_json::from_str(&text).unwrap();
        let reopened = Shared::in_memory();
        let _busy2 = webprobe_scan_state::scan_run::try_claim(&reopened.scan).unwrap();
        crate::project::ProjectScanTask::restore_all(&back, &reopened);
        let names: Vec<String> = reopened
            .tasks
            .lock()
            .iter()
            .map(|t| t.name.clone())
            .collect();
        assert_eq!(names, ["Login pages", "Old run"]);
    }

    #[test]
    fn rows_follow_their_task_to_its_new_id_on_reopen() {
        let shared = Shared::in_memory();
        let _busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
        // Ids with gaps: tasks 1 and 3 are kept, 2 was removed.
        let first = enqueue(&shared, "first", TaskKind::Audit(Vec::new()));
        let gone = enqueue(&shared, "gone", TaskKind::Audit(Vec::new()));
        let third = enqueue(&shared, "third", TaskKind::Audit(Vec::new()));
        for id in [first, gone, third] {
            cancel(&shared, id);
        }
        shared.tasks.lock().retain(|t| t.id != gone);
        let text =
            serde_json::to_string(&crate::project::ProjectScanTask::save_all(&shared)).unwrap();
        let back: Vec<crate::project::ProjectScanTask> = serde_json::from_str(&text).unwrap();
        // The reopening session has handed out ids of its own already.
        let reopened = Shared::in_memory();
        let _busy2 = webprobe_scan_state::scan_run::try_claim(&reopened.scan).unwrap();
        for name in ["other", "another"] {
            let other = enqueue(&reopened, name, TaskKind::Audit(Vec::new()));
            cancel(&reopened, other);
        }
        reopened.tasks.lock().clear();
        let ids = crate::project::RestoredTaskIds::reserve(&back, &reopened);
        crate::project::ProjectScanTask::restore_reserved(&back, &reopened, &ids);
        let now = |name: &str| {
            reopened
                .tasks
                .lock()
                .iter()
                .find(|t| t.name == name)
                .map(|t| t.id)
                .unwrap()
        };
        assert_ne!(now("third"), third, "the id changed, which is the case");
        assert_eq!(ids.logger_task(first), now("first"));
        assert_eq!(ids.logger_task(third), now("third"));
        assert_eq!(ids.audit_task(Some(third)), Some(now("third")));
        // A row of the removed task: its old number is not left to match
        // another task's new id. A Logger row belongs to no task; an
        // Audit log row keeps a task id, one that no task has.
        assert_eq!(ids.logger_task(gone), 0);
        let orphan = ids.audit_task(Some(gone)).unwrap();
        assert!(orphan != 0 && reopened.tasks.lock().iter().all(|t| t.id != orphan));
        // No task, the live audit and a scan outside the queue stay.
        assert_eq!(ids.logger_task(0), 0);
        assert_eq!(
            (ids.audit_task(None), ids.audit_task(Some(0))),
            (None, Some(0))
        );
        // A file with every task removed: no row keeps a task's number.
        let none = crate::project::RestoredTaskIds::reserve(&[], &reopened);
        assert_eq!(none.logger_task(7), 0);
        // An older file, saved without ids: rows keep their number.
        let mut old = back.clone();
        old.iter_mut().for_each(|t| t.id = 0);
        let ids = crate::project::RestoredTaskIds::reserve(&old, &reopened);
        assert_eq!((ids.logger_task(7), ids.audit_task(Some(7))), (7, Some(7)));
    }

    #[test]
    fn an_ended_task_is_kept_with_the_project_and_not_rerun() {
        let shared = Shared::in_memory();
        let busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
        let id = enqueue(&shared, "done one", TaskKind::Audit(Vec::new()));
        {
            let mut tasks = shared.tasks.lock();
            let t = tasks.iter_mut().find(|t| t.id == id).unwrap();
            t.state = TaskState::Finished;
            t.done = 1;
            t.total = Some(1);
            t.issues_found = 3;
            t.errors = 2;
            t.finished = Some(1_760_000_000);
        }
        shared.scan.set_sends(id, 214);
        let cancelled = enqueue(&shared, "stopped", TaskKind::Audit(Vec::new()));
        cancel(&shared, cancelled);
        let saved = crate::project::ProjectScanTask::save_all(&shared);
        assert_eq!(saved.len(), 2);
        let text = serde_json::to_string(&saved).unwrap();
        let back: Vec<crate::project::ProjectScanTask> = serde_json::from_str(&text).unwrap();
        let reopened = Shared::in_memory();
        let busy2 = webprobe_scan_state::scan_run::try_claim(&reopened.scan).unwrap();
        crate::project::ProjectScanTask::restore_all(&back, &reopened);
        let tasks = reopened.tasks.lock().clone();
        assert_eq!(tasks.len(), 2);
        let t = &tasks[0];
        assert_eq!(
            (
                t.name.as_str(),
                t.state,
                t.done,
                t.total,
                t.issues_found,
                t.errors,
                t.finished
            ),
            (
                "done one",
                TaskState::Finished,
                1,
                Some(1),
                3,
                2,
                Some(1_760_000_000)
            )
        );
        assert_eq!(reopened.scan.sends_of(t.id), 214);
        assert_eq!(tasks[1].state, TaskState::Cancelled);
        assert!(
            claim_next(&reopened).is_none(),
            "an ended task is never run"
        );
        drop((busy, busy2));
    }

    /// #875 review: a saved queued task keeps its settings when the project
    /// is opened again, whatever is in force then.
    #[test]
    fn a_saved_queued_task_keeps_its_settings() {
        let shared = Shared::in_memory();
        let busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
        let mut theirs = TaskScanSettings::current(&shared);
        theirs.speed = 2;
        theirs.accuracy = 0;
        theirs.extra_checks = true;
        theirs.concurrency = 4;
        theirs.config.disabled_checks = ["off".to_string()].into();
        theirs.config.crawl.max_depth = 3;
        let id = enqueue_with(&shared, "q", TaskKind::Audit(Vec::new()), theirs.clone());
        let saved = crate::project::ProjectScanTask::save_all(&shared);
        assert_eq!(saved.len(), 1);
        let text = serde_json::to_string(&saved).unwrap();
        let back: Vec<crate::project::ProjectScanTask> = serde_json::from_str(&text).unwrap();
        let reopened = Shared::in_memory();
        let busy2 = webprobe_scan_state::scan_run::try_claim(&reopened.scan).unwrap();
        crate::project::ProjectScanTask::restore_all(&back, &reopened);
        let new_id = reopened.tasks.lock()[0].id;
        let got = queued_settings(&reopened, new_id).expect("restored with its settings");
        assert_eq!(
            (got.speed, got.accuracy, got.extra_checks, got.concurrency),
            (2, 0, true, 4)
        );
        assert_eq!(got.config.disabled_checks, theirs.config.disabled_checks);
        assert_eq!(got.config.crawl.max_depth, 3);
        // An older file's task (no settings) takes what is in force.
        let mut old = back.clone();
        old[0].settings = None;
        crate::project::ProjectScanTask::restore_all(&old, &reopened);
        let older = reopened.tasks.lock()[1].id;
        assert_eq!(
            queued_settings(&reopened, older),
            Some(TaskScanSettings::current(&reopened))
        );
        drop((busy, busy2));
        let _ = id;
    }

    #[test]
    fn a_pause_before_the_claim_is_not_overwritten_by_the_start() {
        let shared = Shared::new();
        let id = parked(&shared, TaskState::Queued);
        pause(&shared, id);
        assert_eq!(state_of(&shared, id), Some(TaskState::Paused));
        assert!(
            claim_next(&shared).is_none(),
            "a paused task is not claimed"
        );
        assert_eq!(state_of(&shared, id), Some(TaskState::Paused));
        // Back in the queue, it is claimed once and marked running with it.
        resume(&shared, id);
        assert_eq!(state_of(&shared, id), Some(TaskState::Queued));
        let (claimed, _) = claim_next(&shared).expect("the queued task is claimed");
        assert_eq!(claimed, id);
        assert_eq!(state_of(&shared, id), Some(TaskState::Running));
        assert_eq!(shared.scan.running_task.load(Ordering::SeqCst), id);
    }

    /// Claiming a task stores its error base before the scan state points at
    /// it, so a status read right after the claim does not report the
    /// previous task's failures (#735 G1).
    #[test]
    fn a_claimed_task_starts_with_no_errors_from_the_previous_one() {
        let shared = Shared::new();
        // The previous task left 9 failed sends.
        shared.scan.probe_errors.store(9, Ordering::SeqCst);
        let id = parked(&shared, TaskState::Queued);
        claim_next(&shared).unwrap();
        let tasks = shared.tasks.lock();
        let task = tasks.iter().find(|t| t.id == id).unwrap();
        assert_eq!(errors_of(&shared, task), 0);
        // And a failure after the claim, on its run, is this task's.
        shared
            .scan
            .task_run(id)
            .unwrap()
            .errors
            .fetch_add(1, Ordering::SeqCst);
        assert_eq!(errors_of(&shared, task), 1);
    }

    #[test]
    fn pause_and_resume_of_a_claimed_task_keep_the_scan_flag_in_step() {
        let shared = Shared::new();
        let id = parked(&shared, TaskState::Queued);
        claim_next(&shared).unwrap();
        pause(&shared, id);
        assert_eq!(state_of(&shared, id), Some(TaskState::Paused));
        assert!(shared.scan.run().paused.load(Ordering::SeqCst));
        resume(&shared, id);
        assert_eq!(state_of(&shared, id), Some(TaskState::Running));
        assert!(!shared.scan.run().paused.load(Ordering::SeqCst));
        // A transition that does not fit the current state does nothing.
        resume(&shared, id);
        assert_eq!(state_of(&shared, id), Some(TaskState::Running));
    }

    #[test]
    fn cancel_never_overwrites_a_state_that_already_ended() {
        let shared = Shared::new();
        let done = parked(&shared, TaskState::Finished);
        cancel(&shared, done);
        assert_eq!(state_of(&shared, done), Some(TaskState::Finished));
        let gone = parked(&shared, TaskState::Cancelled);
        pause(&shared, gone);
        resume(&shared, gone);
        assert_eq!(state_of(&shared, gone), Some(TaskState::Cancelled));
        let open = parked(&shared, TaskState::Queued);
        cancel(&shared, open);
        assert_eq!(state_of(&shared, open), Some(TaskState::Cancelled));
        assert!(
            shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.id == open)
                .unwrap()
                .finished
                .is_some()
        );
    }

    /// Cancelling a running task stops it: the item in flight is not
    /// counted as audited and the items after it never start.
    #[test]
    fn cancel_stops_a_running_task() {
        crate::scan::register_task_ops();
        let shared = Shared::new();
        let (port, _hits) = origin();
        let entries: Vec<HistEntry> = (0..20)
            .map(|i| entry(port, &format!("/item{i}?x=1")))
            .collect();
        let a = enqueue(&shared, "long", TaskKind::Audit(entries));
        assert!(wait_for(&shared, a, TaskState::Running, 30));
        cancel(&shared, a);
        assert_eq!(state_of(&shared, a), Some(TaskState::Cancelled));
        // Let the item in flight wind down; a cancelled item is not counted.
        std::thread::sleep(Duration::from_millis(2500));
        let done = shared.tasks.lock().iter().find(|t| t.id == a).unwrap().done;
        assert!(
            done < 20,
            "a cancelled task stops before its last item, done={done}"
        );
        std::thread::sleep(Duration::from_millis(1000));
        assert_eq!(
            shared.tasks.lock().iter().find(|t| t.id == a).unwrap().done,
            done,
            "no further items run after a cancel"
        );
    }

    /// A one-request scan started while another task runs waits its turn
    /// instead of being dropped ("a scan is already running"), and is saved
    /// with the project as a plain audit of that request.
    #[test]
    fn single_scan_queues_behind_a_running_task() {
        crate::scan::register_task_ops();
        let shared = Shared::new();
        let (port, hits) = origin();
        let a = enqueue(
            &shared,
            "first",
            TaskKind::Audit(vec![entry(port, "/a?x=1")]),
        );
        assert!(wait_for(&shared, a, TaskState::Running, 10));
        let s = enqueue(
            &shared,
            "single",
            TaskKind::Single {
                entry: Box::new(entry(port, "/only?q=1")),
                oob: Vec::new(),
                smtp: Vec::new(),
            },
        );
        let saved = crate::project::ProjectScanTask::save_all(&shared);
        let single = saved
            .iter()
            .find(|t| t.name == "single")
            .expect("open single task saved");
        assert_eq!((single.entries.len(), single.urls.len()), (1, 0));
        assert!(
            wait_for(&shared, s, TaskState::Finished, 120),
            "{:?}",
            state_of(&shared, s)
        );
        let t = shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.id == s)
            .cloned()
            .unwrap();
        assert_eq!((t.done, t.total), (1, Some(1)));
        assert!(hits.load(Ordering::SeqCst) > 0);
    }

    /// #1482: a project switch fences off the outgoing task runs. What a
    /// task's thread still writes after the switch, even past the wait
    /// (inert fake work holding its run, no network), is dropped, while the
    /// live audit's writes (no task run) still land.
    #[test]
    fn a_fenced_task_run_writes_nothing_after_a_project_switch() {
        let shared = Shared::in_memory();
        let issue = |name: &str| webprobe_support::issues::ScanIssue {
            name: name.into(),
            ..webprobe_support::issues::ScanIssue::default()
        };
        let run = shared.scan.open_task_run(9001);
        // Running, as the runner marks a claimed task.
        shared.scan.begin_task(9001);
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let worker = {
            let shared = Arc::clone(&shared);
            let run = Arc::clone(&run);
            std::thread::spawn(move || {
                let _in_run = crate::net::enter_task_run(run);
                let _claim = webprobe_scan_state::scan_run::try_claim(&shared.scan).expect("claim");
                crate::scan::add_issues(&shared, vec![issue("before")]);
                held_tx.send(()).unwrap();
                // The fake scan ignores its stop and outlives the wait.
                go_rx.recv().unwrap();
                crate::scan::add_issues(&shared, vec![issue("after")]);
                shared.add_crawl_items([HistEntry::default()]);
            })
        };
        held_rx.recv().unwrap();
        assert!(
            !fence_for_project_switch(&shared, Duration::from_millis(50)),
            "the fake scan is still holding its run"
        );
        assert!(
            run.stop.load(Ordering::SeqCst),
            "the fenced run was told to stop"
        );
        assert_eq!(
            shared.scan.current_task(),
            0,
            "the fenced task no longer runs"
        );
        // The live proxy audit (a thread with no task run) still reports.
        crate::scan::add_issues(&shared, vec![issue("live")]);
        // A Collaborator finding owned by the fenced task is dropped.
        crate::scan::add_owned_issues(&shared, vec![(issue("oob"), Some(9001))]);
        go_tx.send(()).unwrap();
        worker.join().unwrap();
        let names: Vec<String> = shared
            .issues
            .lock()
            .iter()
            .map(|i| i.name.clone())
            .collect();
        assert_eq!(names, ["before", "live"]);
        assert!(
            shared.crawl.items.snapshot().is_empty(),
            "no crawl item from the fenced run"
        );
        assert!(!shared.scan.is_busy());
    }
}
