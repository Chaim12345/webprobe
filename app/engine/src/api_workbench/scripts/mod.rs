//! The pre-request and post-response scripts of a collection or an API
//! scan: what running one gives back, and the interpreter that runs it.

mod legacy;

pub use legacy::{ScriptRun, run_script};

/// Why a script statement was skipped.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ScriptErr(pub String);

impl From<String> for ScriptErr {
    fn from(s: String) -> ScriptErr {
        ScriptErr(s)
    }
}

impl From<&str> for ScriptErr {
    fn from(s: &str) -> ScriptErr {
        ScriptErr(s.to_string())
    }
}

/// How a `pm.test` ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestOutcome {
    Passed,
    /// An assertion failed, with its message.
    Failed(String),
    /// A statement in it was not understood, so it could not be judged.
    NotRun(String),
}

/// One `pm.test` of one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestResult {
    pub operation: String,
    pub name: String,
    pub outcome: TestOutcome,
}

impl TestResult {
    /// One line for a log: `PASS`, `FAIL` or `NOT RUN`, the operation and
    /// the test's name.
    pub fn line(&self) -> String {
        match &self.outcome {
            TestOutcome::Passed => format!("PASS {}: {}", self.operation, self.name),
            TestOutcome::Failed(why) => format!("FAIL {}: {}: {why}", self.operation, self.name),
            TestOutcome::NotRun(why) => format!("NOT RUN {}: {}: {why}", self.operation, self.name),
        }
    }
}
