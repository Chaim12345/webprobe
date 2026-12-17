//! Scan-task queue vocabulary shared by the core crates.

use crate::hist::HistEntry;

/// Collaborator ids for Burp's SMTP header injection check on one
/// parameter: `simple` and `enclosed` (burp.Zrok, Zpu2
/// SMTP_HEADER_INJECTION_SIMPLE_PAYLOAD / _ENCLOSED_PAYLOAD), each with the
/// public host its id lives under.
#[derive(Clone, Debug)]
pub struct SmtpOob {
    pub param: String,
    pub simple: (String, String),
    pub enclosed: (String, String),
}

/// What a queued task will do.
#[derive(Clone)]
pub enum TaskKind {
    /// Actively audit these requests.
    Audit(Vec<HistEntry>),
    /// Actively audit one request with Collaborator payloads the caller has
    /// already generated (per-parameter OOB slots and Burp's SMTP header
    /// injection pairs), as the "Do active scan" action does. Saved with a
    /// project as a plain `Audit`: payloads belong to the session.
    Single {
        entry: Box<HistEntry>,
        oob: Vec<(String, String, String)>,
        smtp: Vec<SmtpOob>,
    },
    /// Fetch the URLs, crawl from them unless `audit_only`, audit what is found.
    CrawlAudit { urls: Vec<String>, audit_only: bool },
    /// New scan > Crawl (#1153): crawl from the URLs and fill the site map;
    /// nothing is audited.
    Crawl { urls: Vec<String> },
    /// An agentic task (F-22 D1): the engine's agent loop runs it on a
    /// dedicated worker, never on the scan runner, and the agent journal
    /// is its durable record - it is never saved with the project.
    Agent(AgentSpec),
}

impl TaskKind {
    /// A short stable name for the API/MCP/CLI surfaces.
    pub fn label(&self) -> &'static str {
        match self {
            TaskKind::Audit(_) => "audit",
            TaskKind::Single { .. } => "single",
            TaskKind::CrawlAudit { .. } => "crawl_audit",
            TaskKind::Crawl { .. } => "crawl",
            TaskKind::Agent(_) => "agent",
        }
    }
}

/// An agentic task's specification (F-22 D1, design 5.1). The engine
/// rebuilds the advanced-mode scope snapshot (the port named) from
/// `scope_origins`; the budgets are the confirmed 5.6 caps, flattened.
/// `model_endpoint`/`model_name` say where the model calls go; the key
/// is never carried here.
#[derive(Clone, Debug)]
pub struct AgentSpec {
    /// The goal in the user's words.
    pub goal: String,
    /// Origin URLs (`http://host:port/`) the task scope was built from.
    pub scope_origins: Vec<String>,
    pub max_turns: u32,
    pub max_sends: u32,
    pub max_response_bytes_total: u64,
    pub max_response_bytes: u64,
    pub wall_secs: u64,
    pub max_parse_retries: u32,
    pub model_endpoint: String,
    pub model_name: String,
}

/// Lifecycle state of a queued task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    Queued,
    Running,
    Paused,
    Finished,
    Cancelled,
}

impl TaskState {
    pub fn label(self) -> &'static str {
        match self {
            TaskState::Queued => "Waiting to start",
            TaskState::Running => "Running",
            TaskState::Paused => "Paused",
            TaskState::Finished => "Finished",
            TaskState::Cancelled => "Cancelled",
        }
    }

    pub fn is_open(self) -> bool {
        matches!(
            self,
            TaskState::Queued | TaskState::Running | TaskState::Paused
        )
    }
}

/// One queued scan task.
#[derive(Clone)]
pub struct ScanTask {
    pub id: u64,
    pub name: String,
    pub kind: TaskKind,
    pub state: TaskState,
    /// Requests audited so far and in all (Audit tasks; a crawl does not
    /// know its total in advance).
    pub done: usize,
    pub total: Option<usize>,
    /// Issues reported while the task ran.
    pub issues_found: usize,
    /// Requests of the task that failed to get a response (#661).
    pub errors: usize,
    pub created: u64,
    pub finished: Option<u64>,
    /// The scan configuration the task was started with, as the Dashboard
    /// names it ("Current scan settings" or the library configurations);
    /// None when it was not recorded, as for tasks from older projects (#830).
    pub config_name: Option<String>,
}
