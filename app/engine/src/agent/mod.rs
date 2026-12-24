//! The agentic task engine (F-22, Route A): a bounded frontier loop
//! inside WebProbe, feature-gated behind the engine's `agent` feature.
//! D1 landed the call schema, rails, journal, v1 tools, turn loop and
//! steering channel plus the TaskKind wiring; D2 (this file) is the
//! task lifecycle: the registry the Dashboard card talks to, the
//! dedicated worker that claims queued agent tasks, and the production
//! model seam. The card itself is `src/agent_card.rs`.

pub mod artex;
pub mod call;
pub mod journal;
pub mod r#loop;
pub mod rails;
pub mod steering;
pub mod tools;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use webprobe_support::sync::Mutex;
use webprobe_support::tasks::{AgentSpec, TaskKind, TaskState};

use crate::ai::{AiError, AiMessage, AiOptions};
use crate::net::Shared;
use r#loop::AgentTask;
use steering::SteeringChannel;

/// What the card and the worker share for one task: its channels, the
/// journal path and the project the evidence belongs to. In a registry
/// slot (ADR 0002), never a Shared field.
#[derive(Clone)]
pub struct AgentHandles {
    pub steering: Arc<SteeringChannel>,
    pub cancel: Arc<AtomicBool>,
    pub journal: PathBuf,
    pub project: String,
}

/// The agent tasks of this session. They never persist into the project
/// file (the journal is their record), so every claimable task has its
/// handles here.
#[derive(Clone, Default)]
struct Registry {
    handles: Arc<Mutex<HashMap<u64, AgentHandles>>>,
    /// Paused tasks, waiting for a resume or a cancel while the worker runs
    /// others. Whoever takes a task out carries it on or ends it.
    parked: Arc<Mutex<HashMap<u64, LiveTask>>>,
    /// The task the worker runs now, 0 for none. Changed under the lock of
    /// the task list only, together with the task's state.
    running: Arc<AtomicU64>,
}

/// A task the worker has begun.
struct LiveTask {
    task: AgentTask,
    issues_before: usize,
}

fn registry(shared: &Shared) -> Registry {
    shared.tool_state.get_or_insert()
}

/// The card's handle lookup (journal path and steering channel).
pub fn handles(shared: &Shared, id: u64) -> Option<AgentHandles> {
    registry(shared).handles.lock().get(&id).cloned()
}

/// Queue an agent task and register its handles. `journal` is the base
/// journal path the caller derived from the open project
/// (`<project>.agent.json`); the task's own journal is a new file beside
/// it (see [`new_journal`]). `project` is the project name the evidence
/// carries.
pub fn enqueue(
    shared: &Arc<Shared>,
    name: impl Into<String>,
    spec: AgentSpec,
    journal: PathBuf,
    project: String,
) -> u64 {
    let id = crate::tasks::reserve_ids(shared, 1);
    let journal = new_journal(shared, &journal, id, &spec);
    // Before the task is listed: a waiting worker claims it at once.
    registry(shared).handles.lock().insert(
        id,
        AgentHandles {
            steering: Arc::new(SteeringChannel::new()),
            cancel: Arc::new(AtomicBool::new(false)),
            journal,
            project,
        },
    );
    crate::tasks::enqueue_reserved(
        shared,
        id,
        name,
        TaskKind::Agent(spec),
        crate::tasks::TaskScanSettings::current(shared),
        crate::tool_settings::get(shared).pause_new_tasks,
    );
    ensure_worker(shared);
    id
}

/// Start the task's journal in a file of its own and return its path:
/// `<base stem>-<id>.json` beside the base (`<project>.agent.json` becomes
/// `<project>.agent-3.json`), or `-3-2`, `-3-3` and so on when that file
/// exists. Task ids start at 1 in every session, so an earlier session's
/// journal often has the plain name.
fn new_journal(shared: &Shared, base: &std::path::Path, id: u64, spec: &AgentSpec) -> PathBuf {
    let journal = journal::AgentJournal::new(journal::TaskSpec::from(spec));
    let mut n = 1;
    loop {
        let path = journal_path(base, id, n);
        match journal::create_new(&path, &journal) {
            Ok(()) => return path,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => {
                shared.events.lock().push(format!(
                    "agent task {id}: its journal {} could not be written: {e}",
                    path.display()
                ));
                return path;
            }
        }
    }
}

fn journal_path(base: &std::path::Path, id: u64, n: u32) -> PathBuf {
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "agent".to_string());
    base.with_file_name(match n {
        1 => format!("{stem}-{id}.json"),
        _ => format!("{stem}-{id}-{n}.json"),
    })
}

/// Post redirect text on the task's card; the loop drains it at the
/// next turn boundary (design 5.4). False when the task is unknown.
pub fn steer(shared: &Shared, id: u64, text: String) -> bool {
    match handles(shared, id) {
        Some(h) => {
            h.steering.steer(text);
            true
        }
        None => false,
    }
}

/// A task-state change routed through the agent module when the task is
/// an agent task (every pause/resume/cancel entry point funnels here
/// from tasks.rs): the state transition never touches the scanner's
/// pause/stop flags, and the steering channel is tripped so the loop
/// actually parks, resumes or stops. True when the task is an agent
/// task and the change was handled here.
pub fn state_change(shared: &Shared, id: u64, change: crate::tasks::AgentHookChange) -> bool {
    let mut tasks = shared.tasks.lock();
    let Some(t) = tasks.iter_mut().find(|t| t.id == id) else {
        return false;
    };
    if !matches!(t.kind, TaskKind::Agent(_)) {
        return false;
    }
    let changed = match change {
        crate::tasks::AgentHookChange::Pause
            if t.state == TaskState::Running || t.state == TaskState::Queued =>
        {
            t.state = TaskState::Paused;
            true
        }
        // A resumed agent task goes back to Queued, for the worker to
        // claim, unless it had not reached its pause yet.
        crate::tasks::AgentHookChange::Resume if t.state == TaskState::Paused => {
            let running = registry(shared).running.load(Ordering::SeqCst) == id;
            t.state = if running {
                TaskState::Running
            } else {
                TaskState::Queued
            };
            true
        }
        crate::tasks::AgentHookChange::Cancel if t.state.is_open() => {
            t.state = TaskState::Cancelled;
            t.finished = Some(webprobe_support::util::now_secs());
            true
        }
        _ => false,
    };
    drop(tasks);
    if changed {
        if let Some(h) = handles(shared, id) {
            match change {
                crate::tasks::AgentHookChange::Pause => h.steering.pause(),
                crate::tasks::AgentHookChange::Resume => h.steering.resume(),
                crate::tasks::AgentHookChange::Cancel => {
                    // The live cancel flag as well as the channel: an
                    // in-flight send's port polls the flag between read
                    // slices and aborts instead of running to the wall
                    // (reviewer, #1373 r1).
                    h.cancel.store(true, Ordering::SeqCst);
                    h.steering.cancel();
                    end_parked(shared, id);
                }
            }
        }
        crate::tasks::notify_change(shared);
        shared.wake();
    }
    true
}

/// The production model seam: one blocking chat completion through the
/// session's AI connection (the AI tab's endpoint/model/key, env or
/// session configured; the key lives here for the run and is never
/// journaled).
struct PromptModel {
    shared: Arc<Shared>,
    endpoint: String,
    model: String,
    key: String,
}

impl r#loop::Model for PromptModel {
    fn complete(&self, messages: &[AiMessage]) -> Result<String, AiError> {
        crate::ai::prompt(
            &self.shared,
            &self.endpoint,
            &self.model,
            &self.key,
            AiOptions::default(),
            messages,
        )
    }
}

/// Spawn the agent worker once per process. v1 runs one agent task at a
/// time: the worker is a single dedicated thread, so an LLM-paced task
/// never blocks the scan runner's queue (design 5.1).
pub fn ensure_worker(shared: &Arc<Shared>) {
    #[derive(Clone, Default)]
    struct Started(Arc<AtomicBool>);
    let started: Started = shared.tool_state.get_or_insert();
    crate::tasks::register_agent_state_hook(state_change);
    if started.0.swap(true, Ordering::SeqCst) {
        return;
    }
    let shared = shared.clone();
    webprobe_support::util::spawn_contained("agent-worker", move || worker_loop(shared));
}

fn worker_loop(shared: Arc<Shared>) {
    loop {
        match claim(&shared) {
            Some((id, spec)) => run_task(&shared, id, spec),
            // No queued agent task: wait for the next queue/state change
            // (enqueue, resume). The timeout covers what the signal
            // misses; the loop does no polling of its own.
            None => crate::tasks::wait_for_change(&shared, Duration::from_secs(30)),
        }
    }
}

/// Claim the oldest queued agent task. The scan runner's claim_next
/// skips agent tasks; this worker is their only claimant.
fn claim(shared: &Shared) -> Option<(u64, AgentSpec)> {
    let mut tasks = shared.tasks.lock();
    let t = tasks
        .iter_mut()
        .find(|t| t.state == TaskState::Queued && matches!(t.kind, TaskKind::Agent(_)))?;
    let spec = match &t.kind {
        TaskKind::Agent(s) => s.clone(),
        _ => return None,
    };
    let id = t.id;
    t.state = TaskState::Running;
    registry(shared).running.store(id, Ordering::SeqCst);
    drop(tasks);
    crate::tasks::notify_change(shared);
    Some((id, spec))
}

/// Run one claimed task until it ends or pauses (CEO D4: between turns,
/// never mid-send).
fn run_task(shared: &Arc<Shared>, id: u64, spec: AgentSpec) {
    let Some(h) = handles(shared, id) else {
        // Enqueued without handles (a bug, or a path other than
        // agent::enqueue): finish it rather than leave it Running.
        set_state(shared, id, TaskState::Finished, 0);
        shared
            .events
            .lock()
            .push(format!("agent task {id}: no registered handles; not run"));
        return;
    };
    let parked = registry(shared).parked.lock().remove(&id);
    let live = parked.unwrap_or_else(|| {
        let task_spec = journal::TaskSpec::from(&spec);
        let budgets = task_spec.budgets();
        LiveTask {
            task: AgentTask::new(
                id, task_spec, h.project, budgets, h.journal, h.steering, h.cancel,
            ),
            issues_before: shared.issues.lock().len(),
        }
    });
    let config = crate::ext_ai::ext_ai().config();
    let model = PromptModel {
        shared: shared.clone(),
        endpoint: config.endpoint,
        model: config.model,
        key: config.key,
    };
    run_live(shared, live, &model);
}

fn run_live(shared: &Shared, mut live: LiveTask, model: &dyn r#loop::Model) {
    let id = live.task.id;
    // One task's panic must not end the worker all tasks share.
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        r#loop::run(shared, &mut live.task, model)
    }));
    let terminal = ran.unwrap_or_else(|_| {
        shared
            .events
            .lock()
            .push(format!("agent task {id}: stopped by an internal error"));
        let detail = "an internal error stopped the task".into();
        r#loop::finish(
            shared,
            &mut live.task,
            journal::TerminalState::Error { detail },
        )
    });
    match terminal {
        journal::TerminalState::Paused => park(shared, live),
        journal::TerminalState::Cancelled => set_state(shared, id, TaskState::Cancelled, 0),
        // Done, a spent budget, parse failures or an error all end the
        // task Finished; the journal's terminal entry says which.
        _ => {
            let found = shared.issues.lock().len();
            let found = found.saturating_sub(live.issues_before);
            set_state(shared, id, TaskState::Finished, found);
        }
    }
}

/// Put a paused task aside until the card resumes or cancels it, so the
/// worker can run the next one. Steering text queued meanwhile stays queued
/// for the first turn after the resume.
fn park(shared: &Shared, live: LiveTask) {
    let id = live.task.id;
    let registry = registry(shared);
    registry.parked.lock().insert(id, live);
    let cancelled = {
        let mut tasks = shared.tasks.lock();
        registry.running.store(0, Ordering::SeqCst);
        let task = tasks.iter_mut().find(|t| t.id == id);
        // The card may have changed its mind before the pause was reached.
        match task {
            Some(t) if t.state == TaskState::Running => {
                t.state = TaskState::Queued;
                false
            }
            Some(t) => t.state == TaskState::Cancelled,
            None => true,
        }
    };
    if cancelled {
        end_parked(shared, id);
    }
    crate::tasks::notify_change(shared);
    shared.wake();
}

/// End a task that was cancelled while parked: its journal, the durable
/// record of exactly the task the user stopped, must say how it ended
/// (reviewer, #1373 r1).
fn end_parked(shared: &Shared, id: u64) {
    let parked = registry(shared).parked.lock().remove(&id);
    if let Some(mut live) = parked {
        r#loop::finish(shared, &mut live.task, journal::TerminalState::Cancelled);
    }
}

/// Record how the running task ended, with its issues count and the time,
/// then wake the queue listeners and the front end.
fn set_state(shared: &Shared, id: u64, state: TaskState, issues_found: usize) {
    {
        let mut tasks = shared.tasks.lock();
        registry(shared).running.store(0, Ordering::SeqCst);
        if let Some(t) = tasks.iter_mut().find(|t| t.id == id) {
            t.state = state;
            t.finished = Some(webprobe_support::util::now_secs());
            t.issues_found = issues_found;
        }
    }
    crate::tasks::notify_change(shared);
    shared.wake();
}

/// An AgentSpec with the default 5.6 budgets: the New agent task dialog
/// offers no budget editing in v1.
pub fn default_spec(
    goal: String,
    scope_origins: Vec<String>,
    model_endpoint: String,
    model_name: String,
) -> AgentSpec {
    let b = rails::Budgets::default();
    AgentSpec {
        goal,
        scope_origins,
        max_turns: b.max_turns,
        max_sends: b.max_sends,
        max_response_bytes_total: b.max_response_bytes_total,
        max_response_bytes: b.max_response_bytes as u64,
        wall_secs: b.wall.as_secs(),
        max_parse_retries: b.max_parse_retries,
        model_endpoint,
        model_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_task(id: u64) -> webprobe_support::tasks::ScanTask {
        webprobe_support::tasks::ScanTask {
            config_name: None,
            id,
            name: "Agent task".into(),
            kind: TaskKind::Agent(default_spec(
                "goal".into(),
                vec!["http://127.0.0.1:1/".into()],
                String::new(),
                "mock".into(),
            )),
            state: TaskState::Queued,
            done: 0,
            total: None,
            issues_found: 0,
            errors: 0,
            created: 0,
            finished: None,
        }
    }

    /// The card rail's ordinary pause/resume/cancel route agent tasks
    /// through the steering channel: the state flips and the channel is
    /// tripped, so the loop parks, resumes or stops at its next turn
    /// boundary. Scan tasks keep the scanner-flag path.
    #[test]
    fn state_changes_route_agent_tasks_through_the_channel() {
        let shared = crate::net::Shared::new();
        crate::tasks::register_agent_state_hook(state_change);
        let steering = Arc::new(SteeringChannel::new());
        let cancel = Arc::new(AtomicBool::new(false));
        shared.tasks.lock().push(agent_task(7));
        registry(&shared).handles.lock().insert(
            7,
            AgentHandles {
                steering: steering.clone(),
                cancel: cancel.clone(),
                journal: PathBuf::from("/tmp/unused.agent.json"),
                project: "p".into(),
            },
        );
        crate::tasks::pause(&shared, 7);
        assert_eq!(
            shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.id == 7)
                .unwrap()
                .state,
            TaskState::Paused
        );
        assert!(steering.pause_requested());
        crate::tasks::resume(&shared, 7);
        assert_eq!(
            shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.id == 7)
                .unwrap()
                .state,
            TaskState::Queued
        );
        assert!(!steering.pause_requested());
        crate::tasks::cancel(&shared, 7);
        assert_eq!(
            shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.id == 7)
                .unwrap()
                .state,
            TaskState::Cancelled
        );
        assert!(steering.cancelled());
        // The live cancel flag is set too, so an in-flight send aborts
        // (reviewer, #1373 r1 item 3).
        assert!(cancel.load(Ordering::SeqCst));
        // A scan task is untouched by the hook.
        shared.tasks.lock().push(webprobe_support::tasks::ScanTask {
            kind: TaskKind::Audit(vec![]),
            ..agent_task(8)
        });
        crate::tasks::pause(&shared, 8);
        assert_eq!(
            shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.id == 8)
                .unwrap()
                .state,
            TaskState::Paused
        );
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("agent-{name}-test-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn spec(goal: &str) -> AgentSpec {
        let origins = vec!["http://127.0.0.1:1/".into()];
        default_spec(goal.into(), origins, String::new(), "mock".into())
    }

    /// #1843: task ids start at 1 in every session. A new task leaves the
    /// journal an earlier session wrote under the same id alone.
    #[test]
    fn an_earlier_sessions_journal_is_kept() {
        let dir = temp_dir("journal-name");
        let base = dir.join("proj.agent.json");
        let shared = Shared::new();
        let first = new_journal(&shared, &base, 3, &spec("yesterday"));
        assert_eq!(first, dir.join("proj.agent-3.json"));
        let second = new_journal(&shared, &base, 3, &spec("today"));
        assert_eq!(second, dir.join("proj.agent-3-2.json"));
        assert_eq!(journal::read(&first).unwrap().spec.goal, "yesterday");
        assert_eq!(journal::read(&second).unwrap().spec.goal, "today");
        assert_eq!(
            journal_path(std::path::Path::new("agent.json"), 9, 1),
            PathBuf::from("agent-9.json")
        );
        // A folder that is not there: said once, not in silence.
        assert!(shared.events.lock().is_empty());
        new_journal(&shared, &dir.join("gone/proj.agent.json"), 3, &spec("x"));
        assert!(shared.events.lock()[0].contains("could not be written"));
        std::fs::remove_dir_all(&dir).ok();
    }

    struct TestModel(Box<dyn Fn() + Send>);

    impl r#loop::Model for TestModel {
        fn complete(&self, _: &[AiMessage]) -> Result<String, AiError> {
            (self.0)();
            let done = r#loop::DONE_TOOL;
            Ok(format!(
                r#"{{"schema":1,"tool":"{done}","args":{{}},"id":"d"}}"#
            ))
        }
    }

    /// List task `id` with its handles and claim it, as the worker does.
    fn claimed(shared: &Shared, id: u64, dir: &std::path::Path) -> LiveTask {
        crate::tasks::register_agent_state_hook(state_change);
        shared.tasks.lock().push(agent_task(id));
        let h = AgentHandles {
            steering: Arc::new(SteeringChannel::new()),
            cancel: Arc::new(AtomicBool::new(false)),
            journal: dir.join(format!("p.agent-{id}.json")),
            project: "p".into(),
        };
        registry(shared).handles.lock().insert(id, h.clone());
        assert_eq!(claim(shared).unwrap().0, id);
        let spec = journal::TaskSpec::from(&spec("goal"));
        let budgets = spec.budgets();
        LiveTask {
            task: AgentTask::new(
                id, spec, h.project, budgets, h.journal, h.steering, h.cancel,
            ),
            issues_before: 0,
        }
    }

    fn state(shared: &Shared, id: u64) -> TaskState {
        let tasks = shared.tasks.lock();
        tasks.iter().find(|t| t.id == id).unwrap().state
    }

    fn last_entry(dir: &std::path::Path, id: u64) -> journal::JournalEntry {
        let journal = journal::read(&dir.join(format!("p.agent-{id}.json"))).unwrap();
        journal.entries.last().unwrap().clone()
    }

    /// #1843: a paused task steps aside. The worker is free for the next
    /// one, and a resume queues the task again to go on where it was.
    #[test]
    fn a_paused_task_does_not_hold_the_others_up() {
        let dir = temp_dir("aside");
        let shared = Arc::new(Shared::new());
        let first = claimed(&shared, 7, &dir);
        crate::tasks::pause(&shared, 7);
        run_live(&shared, first, &TestModel(Box::new(|| {})));
        assert_eq!(state(&shared, 7), TaskState::Paused);

        let second = claimed(&shared, 8, &dir);
        run_live(&shared, second, &TestModel(Box::new(|| {})));
        assert_eq!(state(&shared, 8), TaskState::Finished);

        crate::tasks::resume(&shared, 7);
        assert_eq!(claim(&shared).unwrap().0, 7);
        let first = registry(&shared).parked.lock().remove(&7).unwrap();
        run_live(&shared, first, &TestModel(Box::new(|| {})));
        assert_eq!(state(&shared, 7), TaskState::Finished);
        assert!(matches!(
            last_entry(&dir, 7),
            journal::JournalEntry::Terminal {
                state: journal::TerminalState::Done,
                ..
            }
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A pause taken back before the turn ended: the task runs on, and is
    /// never listed as queued while it does.
    #[test]
    fn a_pause_taken_back_in_time_changes_nothing() {
        let dir = temp_dir("pause-back");
        let shared = Arc::new(Shared::new());
        let live = claimed(&shared, 7, &dir);
        let card = shared.clone();
        let model = TestModel(Box::new(move || {
            crate::tasks::pause(&card, 7);
            assert_eq!(state(&card, 7), TaskState::Paused);
            crate::tasks::resume(&card, 7);
            assert_eq!(state(&card, 7), TaskState::Running);
        }));
        run_live(&shared, live, &model);
        assert_eq!(state(&shared, 7), TaskState::Finished);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// #1843: a panic ends its own task, in the list and in the journal,
    /// and not the worker.
    #[test]
    fn a_panic_ends_only_its_own_task() {
        let dir = temp_dir("panic");
        let shared = Arc::new(Shared::new());
        let live = claimed(&shared, 7, &dir);
        run_live(&shared, live, &TestModel(Box::new(|| panic!("test"))));
        assert_eq!(state(&shared, 7), TaskState::Finished);
        assert!(matches!(
            last_entry(&dir, 7),
            journal::JournalEntry::Terminal {
                state: journal::TerminalState::Error { .. },
                ..
            }
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// #1373 r1 item 4: a cancel while a task is parked journals the
    /// Terminal line and flips the task Cancelled.
    #[test]
    fn a_cancel_while_parked_journals_the_terminal_entry() {
        let dir = temp_dir("park");
        let shared = Arc::new(Shared::new());
        for cancel_first in [false, true] {
            let id = 7 + u64::from(cancel_first);
            let live = claimed(&shared, id, &dir);
            crate::tasks::pause(&shared, id);
            if cancel_first {
                // Cancelled between the pause and the parking.
                crate::tasks::cancel(&shared, id);
                park(&shared, live);
            } else {
                park(&shared, live);
                crate::tasks::cancel(&shared, id);
            }
            assert_eq!(state(&shared, id), TaskState::Cancelled);
            assert!(registry(&shared).parked.lock().is_empty());
            assert!(matches!(
                last_entry(&dir, id),
                journal::JournalEntry::Terminal {
                    state: journal::TerminalState::Cancelled,
                    ..
                }
            ));
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
