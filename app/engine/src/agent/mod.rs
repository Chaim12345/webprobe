//! The agentic task engine (F-22, Route A): a bounded frontier loop
//! inside WebProbe, feature-gated behind the engine's `agent` feature.
//! D1 landed the call schema, rails, journal, v1 tools, turn loop and
//! steering channel plus the TaskKind wiring; D2 (this file) is the
//! task lifecycle: the registry the Dashboard card talks to, the
//! dedicated worker that claims queued agent tasks, and the production
//! model seam. The card itself is `src/agent_card.rs`.

pub mod call;
pub mod journal;
pub mod r#loop;
pub mod rails;
pub mod steering;
pub mod tools;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// task id -> handles, for tasks enqueued this session. Agent tasks
/// never persist into the project file (the journal is their record),
/// so every claimable task has an entry here.
#[derive(Clone, Default)]
struct Registry(Arc<Mutex<HashMap<u64, AgentHandles>>>);

fn registry(shared: &Shared) -> Registry {
    shared.tool_state.get_or_insert()
}

/// The card's handle lookup (journal path and steering channel).
pub fn handles(shared: &Shared, id: u64) -> Option<AgentHandles> {
    registry(shared).0.lock().get(&id).cloned()
}

/// Queue an agent task and register its handles. `journal` is the
/// `<project>.agent.json` path the caller derived from the open
/// project; `project` is the project name the evidence carries.
pub fn enqueue(
    shared: &Arc<Shared>,
    name: impl Into<String>,
    spec: AgentSpec,
    journal: PathBuf,
    project: String,
) -> u64 {
    let id = crate::tasks::enqueue(shared, name, TaskKind::Agent(spec));
    registry(shared).0.lock().insert(
        id,
        AgentHandles {
            steering: Arc::new(SteeringChannel::new()),
            cancel: Arc::new(AtomicBool::new(false)),
            journal,
            project,
        },
    );
    ensure_worker(shared);
    id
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
        // A resumed agent task goes back to Queued: the worker (re)claims
        // it, or the parked worker re-runs it and marks it Running.
        crate::tasks::AgentHookChange::Resume if t.state == TaskState::Paused => {
            t.state = TaskState::Queued;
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
                crate::tasks::AgentHookChange::Cancel => h.steering.cancel(),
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
    t.state = TaskState::Running;
    let spec = match &t.kind {
        TaskKind::Agent(s) => s.clone(),
        _ => return None,
    };
    let id = t.id;
    drop(tasks);
    crate::tasks::notify_change(shared);
    Some((id, spec))
}

/// Run one claimed task to a terminal state, parking and resuming at
/// turn boundaries as the card asks (CEO D4: between turns, never
/// mid-send).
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
    let task_spec = journal::TaskSpec::from(&spec);
    let budgets = task_spec.budgets();
    let mut task = AgentTask::new(
        id,
        task_spec,
        h.project.clone(),
        budgets,
        h.journal.clone(),
        h.steering.clone(),
        h.cancel.clone(),
    );
    let config = crate::ext_ai::ext_ai().config();
    let model = PromptModel {
        shared: shared.clone(),
        endpoint: config.endpoint,
        model: config.model,
        key: config.key,
    };
    let issues_before = shared.issues.lock().len();
    let mut terminal = r#loop::run(shared, &mut task, &model);
    loop {
        match terminal {
            journal::TerminalState::Paused => {
                set_state(shared, id, TaskState::Paused, 0);
                // Park until the card resumes or cancels. Steering text
                // queued while parked stays queued for the next turn
                // after the resume.
                let mut seen = h.steering.generation();
                loop {
                    seen = h.steering.wait_from(seen, Duration::from_secs(30));
                    if h.steering.cancelled() {
                        set_state(shared, id, TaskState::Cancelled, 0);
                        return;
                    }
                    // state_change(Resume) set the task Queued again.
                    let queued = shared
                        .tasks
                        .lock()
                        .iter()
                        .any(|t| t.id == id && t.state == TaskState::Queued);
                    if queued {
                        break;
                    }
                }
                set_state(shared, id, TaskState::Running, 0);
                terminal = r#loop::run(shared, &mut task, &model);
            }
            journal::TerminalState::Cancelled => {
                set_state(shared, id, TaskState::Cancelled, 0);
                return;
            }
            // Done, a spent budget, parse failures or an error all end
            // the task Finished; the journal's terminal entry says which.
            _ => {
                let found = shared.issues.lock().len().saturating_sub(issues_before);
                set_state(shared, id, TaskState::Finished, found);
                return;
            }
        }
    }
}

/// Set the task's state (and, on finish, its issues count and end
/// timestamp), then wake the queue listeners and the front end.
fn set_state(shared: &Shared, id: u64, state: TaskState, issues_found: usize) {
    {
        let mut tasks = shared.tasks.lock();
        if let Some(t) = tasks.iter_mut().find(|t| t.id == id) {
            t.state = state;
            if state == TaskState::Finished || state == TaskState::Cancelled {
                t.finished = Some(webprobe_support::util::now_secs());
                t.issues_found = issues_found;
            }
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
        shared.tasks.lock().push(agent_task(7));
        registry(&shared).0.lock().insert(
            7,
            AgentHandles {
                steering: steering.clone(),
                cancel: Arc::new(AtomicBool::new(false)),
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
}
