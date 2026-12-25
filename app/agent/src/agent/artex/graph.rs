//! The exploration graph the three ARTEX roles share: goals, intents,
//! facts and findings, with parent/yield edges and an activity feed.
//! It is plain serde so the coordinator can persist it as project JSON.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    Goal,
    Intent,
    Fact,
    Finding,
    Hint,
}

impl NodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Goal => "goal",
            Self::Intent => "intent",
            Self::Fact => "fact",
            Self::Finding => "finding",
            Self::Hint => "hint",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeState {
    Open,
    Running,
    Done,
    Exhausted,
    Blocked,
    Met,
    Removed,
}

impl NodeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Running => "running",
            Self::Done => "done",
            Self::Exhausted => "exhausted",
            Self::Blocked => "blocked",
            Self::Met => "met",
            Self::Removed => "removed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: u64,
    pub kind: NodeKind,
    pub state: NodeState,
    pub title: String,
    pub body: String,
    pub parents: Vec<u64>,
    pub yields: Vec<u64>,
    pub confidence: Option<String>,
    pub evidence: Option<String>,
    /// A finding's: high, medium, low or info.
    #[serde(default)]
    pub severity: Option<String>,
    pub priority: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeKind {
    Spawns,
    Yields,
    Supports,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub from: u64,
    pub to: u64,
    pub kind: EdgeKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Activity {
    pub seq: u64,
    pub task: u64,
    pub intent: Option<u64>,
    pub kind: String,
    pub tool: Option<String>,
    pub summary: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Constraint {
    /// `allow` or `deny`.
    pub kind: String,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Graph {
    pub task: u64,
    pub goal: String,
    pub next_id: u64,
    pub nodes: BTreeMap<u64, Node>,
    pub edges: Vec<Edge>,
    pub activities: Vec<Activity>,
    pub constraints: Vec<Constraint>,
    pub hints: Vec<String>,
}

impl Graph {
    pub fn new(task: u64, goal: impl Into<String>) -> Self {
        let goal = goal.into();
        let mut graph = Self {
            task,
            goal: goal.clone(),
            next_id: 1,
            nodes: BTreeMap::new(),
            edges: Vec::new(),
            activities: Vec::new(),
            constraints: Vec::new(),
            hints: Vec::new(),
        };
        graph.add_goal(goal);
        graph
    }

    fn alloc(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn insert(
        &mut self,
        kind: NodeKind,
        state: NodeState,
        title: String,
        body: String,
        parents: Vec<u64>,
        priority: u8,
    ) -> u64 {
        let id = self.alloc();
        self.nodes.insert(
            id,
            Node {
                id,
                kind,
                state,
                title,
                body,
                parents: parents.clone(),
                yields: Vec::new(),
                confidence: None,
                evidence: None,
                severity: None,
                priority,
            },
        );
        for parent in parents {
            self.add_edge(parent, id, EdgeKind::Spawns);
        }
        id
    }

    pub fn add_goal(&mut self, title: impl Into<String>) -> u64 {
        self.insert(
            NodeKind::Goal,
            NodeState::Open,
            title.into(),
            String::new(),
            Vec::new(),
            0,
        )
    }

    pub fn add_intent(
        &mut self,
        summary: impl Into<String>,
        parents: Vec<u64>,
        priority: u8,
    ) -> u64 {
        self.insert(
            NodeKind::Intent,
            NodeState::Open,
            summary.into(),
            String::new(),
            parents,
            priority,
        )
    }

    pub fn add_fact(
        &mut self,
        intent: u64,
        summary: impl Into<String>,
        detail: impl Into<String>,
        confidence: impl Into<String>,
        evidence: impl Into<String>,
    ) -> u64 {
        let id = self.insert(
            NodeKind::Fact,
            NodeState::Done,
            summary.into(),
            detail.into(),
            vec![intent],
            0,
        );
        if let Some(node) = self.nodes.get_mut(&id) {
            node.confidence = Some(confidence.into());
            node.evidence = Some(evidence.into());
        }
        self.add_edge(intent, id, EdgeKind::Yields);
        if let Some(parent) = self.nodes.get_mut(&intent) {
            parent.yields.push(id);
        }
        id
    }

    pub fn add_finding(
        &mut self,
        intent: u64,
        title: impl Into<String>,
        severity: Option<String>,
        detail: impl Into<String>,
        evidence: impl Into<String>,
    ) -> u64 {
        let id = self.insert(
            NodeKind::Finding,
            NodeState::Done,
            title.into(),
            detail.into(),
            vec![intent],
            0,
        );
        if let Some(node) = self.nodes.get_mut(&id) {
            node.evidence = Some(evidence.into());
            node.severity = severity;
        }
        self.add_edge(intent, id, EdgeKind::Yields);
        if let Some(parent) = self.nodes.get_mut(&intent) {
            parent.yields.push(id);
        }
        id
    }

    pub fn add_hint(&mut self, text: impl Into<String>) {
        self.hints.push(text.into());
    }

    pub fn add_constraint(&mut self, kind: impl Into<String>, text: impl Into<String>) {
        self.constraints.push(Constraint {
            kind: kind.into(),
            text: text.into(),
        });
    }

    fn add_edge(&mut self, from: u64, to: u64, kind: EdgeKind) {
        if !self
            .edges
            .iter()
            .any(|e| e.from == from && e.to == to && e.kind == kind)
        {
            self.edges.push(Edge { from, to, kind });
        }
    }

    /// Highest-priority open intent, oldest first on ties.
    pub fn claim_next_intent(&mut self) -> Option<u64> {
        let id = self
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::Intent && n.state == NodeState::Open)
            .max_by(|a, b| a.priority.cmp(&b.priority).then(b.id.cmp(&a.id)))
            .map(|n| n.id)?;
        if let Some(node) = self.nodes.get_mut(&id) {
            node.state = NodeState::Running;
        }
        Some(id)
    }

    pub fn finish_intent(&mut self, id: u64, state: NodeState) {
        if let Some(node) = self.nodes.get_mut(&id)
            && node.kind == NodeKind::Intent
        {
            node.state = state;
        }
    }

    pub fn prove_goal(
        &mut self,
        goal: u64,
        evidence: impl Into<String>,
        reason: impl Into<String>,
    ) -> bool {
        let Some(node) = self.nodes.get_mut(&goal) else {
            return false;
        };
        if node.kind != NodeKind::Goal {
            return false;
        }
        node.state = NodeState::Met;
        node.evidence = Some(evidence.into());
        node.body = reason.into();
        true
    }

    pub fn all_goals_met(&self) -> bool {
        let mut any = false;
        for node in self.nodes.values().filter(|n| n.kind == NodeKind::Goal) {
            any = true;
            if node.state != NodeState::Met {
                return false;
            }
        }
        any
    }

    pub fn open_intents(&self) -> Vec<&Node> {
        self.nodes
            .values()
            .filter(|n| n.kind == NodeKind::Intent && n.state == NodeState::Open)
            .collect()
    }

    pub fn running_intents(&self) -> Vec<&Node> {
        self.nodes
            .values()
            .filter(|n| n.kind == NodeKind::Intent && n.state == NodeState::Running)
            .collect()
    }

    pub fn recent_done(&self, limit: usize) -> Vec<&Node> {
        let mut done: Vec<&Node> = self
            .nodes
            .values()
            .filter(|n| {
                n.kind == NodeKind::Intent
                    && matches!(
                        n.state,
                        NodeState::Done | NodeState::Exhausted | NodeState::Blocked
                    )
            })
            .collect();
        done.sort_by_key(|n| std::cmp::Reverse(n.id));
        done.into_iter().take(limit).collect()
    }

    pub fn record_activity(
        &mut self,
        intent: Option<u64>,
        kind: &str,
        tool: Option<&str>,
        summary: &str,
        detail: &str,
    ) {
        let seq = self.activities.len() as u64 + 1;
        self.activities.push(Activity {
            seq,
            task: self.task,
            intent,
            kind: kind.to_string(),
            tool: tool.map(str::to_string),
            summary: summary.to_string(),
            detail: detail.to_string(),
        });
    }

    fn node_json(node: &Node) -> serde_json::Value {
        serde_json::json!({
            "id": node.id,
            "kind": node.kind.as_str(),
            "state": node.state.as_str(),
            "summary": node.title,
            "body": node.body,
            "parents": node.parents,
            "yields": node.yields,
            "confidence": node.confidence,
            "evidence": node.evidence,
            "priority": node.priority,
        })
    }

    /// The planner's situational snapshot, the same shape `graph_overview`
    /// returns.
    pub fn overview(&self) -> serde_json::Value {
        let goals: Vec<_> = self
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::Goal)
            .map(Self::node_json)
            .collect();
        let open: Vec<_> = self
            .open_intents()
            .into_iter()
            .map(Self::node_json)
            .collect();
        let running: Vec<_> = self
            .running_intents()
            .into_iter()
            .map(Self::node_json)
            .collect();
        let recent_done: Vec<_> = self
            .recent_done(8)
            .into_iter()
            .map(Self::node_json)
            .collect();
        let mut facts: Vec<&Node> = self
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::Fact)
            .collect();
        facts.sort_by_key(|n| std::cmp::Reverse(n.id));
        let facts_total = facts.len();
        let recent_facts: Vec<_> = facts.iter().take(10).map(|n| Self::node_json(n)).collect();
        let findings: Vec<_> = self
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::Finding)
            .map(Self::node_json)
            .collect();
        serde_json::json!({
            "task": self.task,
            "goal": self.goal,
            "goals": goals,
            "open_intents": open,
            "running_intents": running,
            "recent_done": recent_done,
            "frontier_open": self.open_intents().len(),
            "facts_total": facts_total,
            "recent_facts": recent_facts,
            "findings_total": findings.len(),
            "findings": findings,
            "constraints": self.constraints,
            "hints": self.hints,
        })
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }
}
