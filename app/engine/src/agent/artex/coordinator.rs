//! The coordinator: one task's planner/worker lifecycle over the graph.
//! It runs synchronously on the task's worker thread; pause/cancel is the
//! same `AtomicBool` the rest of the agent uses.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::net::ScopeRules;
use crate::net::Shared;
use crate::net::oneshot::MemoryIntentLog;

use super::graph::Graph;
use super::model::Model;
use super::roles;
use super::session::{Budgets, Outcome, Session, Terminal, Usage};
use super::tools::{self, ToolCtx};

pub struct Coordinator<'a> {
    pub graph: Graph,
    pub scope: ScopeRules,
    pub origins: Vec<String>,
    pub budgets: Budgets,
    pub usage: Usage,
    pub cancel: Arc<AtomicBool>,
    pub intents: MemoryIntentLog,
    pub touched: BTreeSet<u64>,
    pub model: &'a dyn Model,
    pub shared: &'a Arc<Shared>,
    pub project: String,
}

impl<'a> Coordinator<'a> {
    pub fn new(
        model: &'a dyn Model,
        shared: &'a Arc<Shared>,
        task: u64,
        goal: impl Into<String>,
        project: impl Into<String>,
        origins: &[String],
    ) -> Self {
        let scope = crate::agent::r#loop::build_scope(origins);
        let graph = Graph::new(task, goal);
        Self {
            graph,
            scope,
            origins: origins.to_vec(),
            budgets: Budgets::default(),
            usage: Usage::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            intents: MemoryIntentLog::default(),
            touched: BTreeSet::new(),
            model,
            shared,
            project: project.into(),
        }
    }

    /// Run one planner round with an explicit trigger.
    pub fn planner_round(&mut self, trigger: &str) -> Outcome {
        let model = self.model;
        let system = roles::with_constraints(roles::planner_system(&self.graph.goal), &self.graph);
        let input = roles::planner_input(&self.graph.overview().to_string(), trigger);
        let mut session = Session::new(
            model,
            system,
            tools::planner_specs(),
            tools::settle_specs(),
            self.budgets.clone(),
        );
        session.usage = self.usage.clone();
        let outcome = {
            let mut ctx = self.ctx(None);
            session.run(&mut ctx, &input)
        };
        self.usage = session.usage.clone();
        outcome
    }

    /// Run one worker round for one claimed intent.
    pub fn worker_round(&mut self, intent: u64) -> Outcome {
        let Some(node) = self.graph.nodes.get(&intent).cloned() else {
            return Outcome {
                terminal: Terminal::ModelError(format!("intent #{intent} does not exist")),
                text: String::new(),
            };
        };
        let model = self.model;
        let system = roles::with_constraints(
            roles::worker_system(&self.graph.goal, &node.title),
            &self.graph,
        );
        let input = roles::worker_input(&node.title);
        let mut session = Session::new(
            model,
            system,
            tools::worker_specs(),
            tools::settle_specs(),
            self.budgets.clone(),
        );
        session.usage = self.usage.clone();
        let outcome = {
            let mut ctx = self.ctx(Some(intent));
            session.run(&mut ctx, &input)
        };
        self.usage = session.usage.clone();
        outcome
    }

    /// Run one main-agent (human interface) round.
    pub fn main_round(&mut self, message: &str) -> Outcome {
        let model = self.model;
        let system = roles::with_constraints(roles::main_system(&self.graph.goal), &self.graph);
        let mut session = Session::new(
            model,
            system,
            tools::main_specs(),
            tools::settle_specs(),
            self.budgets.clone(),
        );
        session.usage = self.usage.clone();
        let outcome = {
            let mut ctx = self.ctx(None);
            session.run(&mut ctx, message)
        };
        self.usage = session.usage.clone();
        outcome
    }

    /// Drive the planner/worker loop to a terminal state.
    pub fn run(&mut self) -> Outcome {
        let mut last = self.planner_round("task start");
        for _round in 0..32 {
            if self.cancel.load(Ordering::Relaxed) {
                return Outcome {
                    terminal: Terminal::Cancelled,
                    text: last.text,
                };
            }
            if self.graph.all_goals_met() {
                return Outcome {
                    terminal: Terminal::Done,
                    text: last.text,
                };
            }
            if self.budgets.max_turns > 0 && self.usage.turns >= self.budgets.max_turns {
                return Outcome {
                    terminal: Terminal::MaxTurns,
                    text: last.text,
                };
            }
            let Some(intent) = self.graph.claim_next_intent() else {
                return last;
            };
            let worker = self.worker_round(intent);
            let trigger = format!(
                "intent #{intent} ({}) finished with {:?}: {}",
                self.graph
                    .nodes
                    .get(&intent)
                    .map(|n| n.title.clone())
                    .unwrap_or_default(),
                worker.terminal,
                worker.text
            );
            last = self.planner_round(&trigger);
        }
        last
    }

    pub fn graph_json(&self) -> String {
        self.graph.to_json()
    }

    fn ctx(&mut self, intent: Option<u64>) -> ToolCtx<'_> {
        let task = self.graph.task;
        ToolCtx {
            shared: self.shared,
            graph: &mut self.graph,
            task,
            project: &self.project,
            scope: &self.scope,
            origins: &self.origins,
            cancel: &self.cancel,
            deadline: self.usage.started + self.budgets.wall,
            max_response_bytes: self.budgets.max_response_bytes,
            sends_left: self.budgets.max_sends.saturating_sub(self.usage.sends),
            intents: &self.intents,
            touched: &mut self.touched,
            intent,
        }
    }
}

/// Convenience entry point: build a coordinator for one task, run it to a
/// terminal state and return the outcome plus the persisted graph JSON.
pub fn run_task(
    model: &dyn Model,
    shared: &Arc<Shared>,
    task: u64,
    goal: &str,
    project: &str,
    origins: &[String],
) -> (Outcome, String) {
    let mut coordinator = Coordinator::new(model, shared, task, goal, project, origins);
    let outcome = coordinator.run();
    (outcome, coordinator.graph_json())
}
