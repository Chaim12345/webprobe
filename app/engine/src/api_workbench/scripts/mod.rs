//! The pre-request and post-response scripts of a collection or an API
//! scan.
//!
//! A script never sees WebProbe's state. It gets a [`ScriptInput`]: its own
//! copies of the variables, the request and the response. What it did comes
//! back as a list of [`Effect`]s in a [`ScriptOutcome`], and the caller
//! applies them. The engine that runs it stands behind [`ScriptEngine`], so
//! nothing else knows which one it is: it is QuickJS (`quickjs.rs`), with
//! the `pm` object of `prelude.js`. [`run_script`] runs a script on a
//! thread of its own, with a deadline.

#[cfg(test)]
mod corpus;
mod host;
#[cfg(test)]
mod host_tests;
#[cfg(test)]
mod legacy;
mod quickjs;
#[cfg(test)]
mod quickjs_tests;
mod run;
#[cfg(test)]
mod run_tests;

pub use run::{DEFAULT_TIME, REFRESH_TIME, run_script};

use super::Vars;
use std::sync::Arc;
use std::time::Duration;
use webprobe_support::util;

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

/// What a script starts from: copies, so it can touch nothing else.
#[derive(Clone, Debug, Default)]
pub struct ScriptInput {
    pub vars: Vars,
    /// The request: editable before it is sent, read-only after.
    pub request: Vec<u8>,
    /// The response, for a post-response script.
    pub response: Option<Arc<[u8]>>,
    /// How long it may run, not counting the requests it asks for.
    pub time: Duration,
}

/// One thing a script did, in the order it did them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    SetVar {
        name: String,
        value: String,
    },
    UnsetVar {
        name: String,
    },
    /// Replaces the header if the request has it.
    SetHeader {
        name: String,
        value: String,
    },
    RemoveHeader {
        name: String,
    },
}

impl Effect {
    /// Do it to `vars` and `request`.
    pub fn apply(&self, vars: &mut Vars, request: &mut Vec<u8>) {
        match self {
            Effect::SetVar { name, value } => vars.set(name, value),
            Effect::UnsetVar { name } => vars.unset(name),
            Effect::SetHeader { name, value } => {
                *request = util::replace_or_add_header(request, name, value);
            }
            Effect::RemoveHeader { name } => *request = util::remove_header(request, name),
        }
    }
}

/// What a script did and how it went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptOutcome {
    pub effects: Vec<Effect>,
    /// The `pm.test`s run, with how each ended.
    pub tests: Vec<(String, TestOutcome)>,
    /// What was skipped, and why.
    pub notes: Vec<String>,
    /// What the script printed, a line each.
    pub console: Vec<String>,
    /// Why the script ended before its last statement, if it did. What it
    /// had done by then stands.
    pub ended: Option<String>,
}

impl ScriptOutcome {
    /// The outcome of a script that did nothing but end.
    fn ended(why: impl Into<String>) -> ScriptOutcome {
        ScriptOutcome {
            ended: Some(why.into()),
            ..ScriptOutcome::default()
        }
    }

    /// The tests of a post-response script. One that ended early counts as
    /// a failed test: tests it did not get to must not pass by silence.
    pub fn take_results(&mut self) -> Vec<(String, TestOutcome)> {
        let mut tests = std::mem::take(&mut self.tests);
        if let Some(why) = self.ended.take() {
            tests.push(("post-response script".into(), TestOutcome::Failed(why)));
        }
        tests
    }
}

/// A request a script asks for (`pm.sendRequest`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// The raw response to it, or why there is none.
pub type ScriptReply = Result<Vec<u8>, ScriptErr>;

/// The one way out of a script: the caller sends its requests, on the
/// caller's own thread and under the caller's own rules.
pub trait ScriptPort {
    fn send(&mut self, request: ScriptRequest) -> ScriptReply;
}

/// For a run whose scripts may not send.
pub struct NoSending;

impl ScriptPort for NoSending {
    fn send(&mut self, _: ScriptRequest) -> ScriptReply {
        Err("a script cannot send requests here".into())
    }
}

/// Something that runs scripts. It must end a script that runs longer than
/// `input.time`; [`run_script`] gives up on one that does not.
pub trait ScriptEngine: Send + Sync {
    fn run(&self, script: &str, input: ScriptInput, port: &mut dyn ScriptPort) -> ScriptOutcome;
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
