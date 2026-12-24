//! The agent journal (F-22 D1, design 5.5): `<project>.agent-<task
//! id>.json`, the durable record of one agent task (per-task since the
//! #1373 r1 review: two tasks sharing one path would rewrite each
//! other's file at every turn boundary). Written with the project save
//! discipline - temp file, fsync, atomic rename, single writer (the
//! task's worker). Request and response bodies stay in the history
//! store; the journal references history ids only. Provider keys and
//! captured credentials are never journaled.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::call::ToolCall;
use super::rails::BudgetKind;

/// The task as the user created it: the spec the journal replays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSpec {
    /// The goal in the user's words.
    pub goal: String,
    /// The origins the task scope was built from, as URLs
    /// (`http://host:port/`). The in-memory snapshot is advanced-mode
    /// with the port named (#1347 item 4): a simple scope cannot
    /// authorize agent traffic on a non-default port, so the origins are
    /// what the journal records and a reload rebuilds from them. The
    /// task may narrow the project scope, never widen it.
    pub scope_origins: Vec<String>,
    /// The confirmed 5.6 budgets, flattened for the file.
    pub max_turns: u32,
    pub max_sends: u32,
    pub max_response_bytes_total: u64,
    pub max_response_bytes: u64,
    pub wall_secs: u64,
    pub max_parse_retries: u32,
    /// Where the model calls go. Never the key.
    pub model_endpoint: String,
    pub model_name: String,
}

/// A journaled tool outcome. Bodies stay in the history store; `history`
/// carries the exchange ids an outcome produced or read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeRecord {
    /// What happened, in the typed vocabulary: `ok`, `denied:<kind>`,
    /// `rejected:<kind>`, or the one-shot port's certainty ladder
    /// (`not_started`, `possibly_sent`, `response_received`).
    pub result: String,
    /// Bytes the outcome added to the model context (counts against the
    /// total budget).
    pub context_bytes: u64,
    /// History exchange ids this outcome touched.
    #[serde(default)]
    pub history: Vec<u64>,
    /// Human context; never carries secrets (provider keys, captured
    /// credentials, Cookie/Authorization values).
    #[serde(default)]
    pub detail: Option<String>,
    /// The bounded, redacted context the model saw for this outcome
    /// (design 5.2: the journal is the loop's memory - without it a
    /// resumed task is blind, and the reviewer caught exactly that:
    /// the model saw the bare word "ok" every turn). Tool-bounded and
    /// redaction-passed; full bodies remain in the history store.
    #[serde(default)]
    pub context: String,
    /// Requests a multi-send tool (`intruder.attack`) put on the wire,
    /// counted against the sends budget (#1388); absent for the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sends: Option<u32>,
}

/// One line of the journal, in loop order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JournalEntry {
    /// The loop asked the model for one call. The prompt itself is
    /// rebuildable from the journal prefix, so it is not stored.
    ModelCall { turn: u32 },
    /// The parsed call that ran.
    ToolCall { turn: u32, call: ToolCall },
    /// Its outcome.
    ToolOutcome {
        turn: u32,
        id: String,
        outcome: OutcomeRecord,
    },
    /// A model reply that was not a runnable call.
    Rejection { turn: u32, reason: String },
    /// Steering text from the user, appended to the next turn's context.
    Steering { turn: u32, text: String },
    /// The loop's terminal state.
    Terminal { turn: u32, state: TerminalState },
}

/// How the loop ended (or parked).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TerminalState {
    /// The model declared the work done.
    Done,
    /// A budget ran out.
    Budget { kind: BudgetKind },
    /// The parse-retry budget ran out.
    ParseFailures,
    /// Parked between turns; resume continues from this journal.
    Paused,
    /// Cancelled by the user.
    Cancelled,
    /// An error the loop could not retry.
    Error { detail: String },
}

/// The whole journal: the spec plus every entry, in order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentJournal {
    pub spec: TaskSpec,
    #[serde(default)]
    pub entries: Vec<JournalEntry>,
}

impl AgentJournal {
    pub fn new(spec: TaskSpec) -> Self {
        Self {
            spec,
            entries: Vec::new(),
        }
    }

    pub fn push(&mut self, entry: JournalEntry) {
        self.entries.push(entry);
    }
}

/// Serialize and durably replace `path` with the journal: a sibling temp
/// file, fsync, rename, directory sync - the project save discipline
/// (design 5.5), so a crash mid-write keeps the previous journal.
pub fn write_atomic(path: &Path, journal: &AgentJournal) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let temporary = temporary_path(path)?;
    {
        let mut file = std::fs::File::create(&temporary)?;
        use std::io::Write;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, path)?;
    sync_parent(path);
    Ok(())
}

/// Write the journal to `path`, which must not exist yet. The journal is an
/// agent task's only record, so a new task never takes an old one's file.
pub fn create_new(path: &Path, journal: &AgentJournal) -> io::Result<()> {
    use std::io::Write;
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()
}

/// Read a journal back.
pub fn read(path: &Path) -> io::Result<AgentJournal> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// A unique sibling of the destination, so rename stays on one
/// filesystem.
fn temporary_path(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "the journal path has no name")
    })?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok(path.with_file_name(format!(
        ".{}.{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id(),
        stamp
    )))
}

/// Flush the directory entry after a rename (POSIX only; best effort).
fn sync_parent(path: &Path) {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

impl TaskSpec {
    /// The loop's rails budgets from the spec's flattened fields.
    pub fn budgets(&self) -> super::rails::Budgets {
        super::rails::Budgets {
            max_turns: self.max_turns,
            max_sends: self.max_sends,
            max_response_bytes_total: self.max_response_bytes_total,
            max_response_bytes: self.max_response_bytes as usize,
            wall: std::time::Duration::from_secs(self.wall_secs),
            max_parse_retries: self.max_parse_retries,
        }
    }
}

impl From<&webprobe_support::tasks::AgentSpec> for TaskSpec {
    fn from(s: &webprobe_support::tasks::AgentSpec) -> Self {
        Self {
            goal: s.goal.clone(),
            scope_origins: s.scope_origins.clone(),
            max_turns: s.max_turns,
            max_sends: s.max_sends,
            max_response_bytes_total: s.max_response_bytes_total,
            max_response_bytes: s.max_response_bytes,
            wall_secs: s.wall_secs,
            max_parse_retries: s.max_parse_retries,
            model_endpoint: s.model_endpoint.clone(),
            model_name: s.model_name.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> TaskSpec {
        TaskSpec {
            goal: "test the lab app".into(),
            scope_origins: vec!["http://127.0.0.1:8080/".into()],
            max_turns: 32,
            max_sends: 16,
            max_response_bytes_total: 1024 * 1024,
            max_response_bytes: 64 * 1024,
            wall_secs: 600,
            max_parse_retries: 3,
            model_endpoint: "http://127.0.0.1:9".into(),
            model_name: "mock".into(),
        }
    }

    #[test]
    fn a_journal_round_trips_through_the_atomic_write() {
        let dir = std::env::temp_dir().join(format!(
            "agent-journal-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.agent.json");
        let mut journal = AgentJournal::new(spec());
        journal.push(JournalEntry::ModelCall { turn: 1 });
        journal.push(JournalEntry::ToolCall {
            turn: 1,
            call: ToolCall {
                schema: 1,
                tool: "proxy.history_list".into(),
                args: serde_json::json!({"page": 0}),
                id: "t1".into(),
            },
        });
        journal.push(JournalEntry::ToolOutcome {
            turn: 1,
            id: "t1".into(),
            outcome: OutcomeRecord {
                result: "ok".into(),
                context_bytes: 512,
                history: vec![1, 2],
                detail: None,
                context: "2 exchanges in scope".into(),
                sends: None,
            },
        });
        journal.push(JournalEntry::Terminal {
            turn: 2,
            state: TerminalState::Done,
        });
        write_atomic(&path, &journal).unwrap();
        let back = read(&path).unwrap();
        assert_eq!(back, journal);
        // No temp file is left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }
}
