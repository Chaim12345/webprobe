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
mod send;
#[cfg(test)]
mod send_tests;

pub use run::run_script;
pub use send::{GuardedPort, Outgoing, ScriptHosts};

use super::Vars;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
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

/// How long a script may run.
pub const DEFAULT_TIME: Duration = Duration::from_secs(5);
/// The same while an expired credential is refreshed: the scanner's other
/// requests wait for that.
pub const REFRESH_TIME: Duration = Duration::from_secs(2);

/// What `pm.info` tells a script about its request.
#[derive(Clone, Debug, Default)]
pub struct About {
    pub request_name: String,
    pub request_id: String,
    /// From 0, as in Postman.
    pub iteration: usize,
    pub iterations: usize,
}

/// What the scripts of one run are told and held to.
#[derive(Clone, Debug)]
pub struct ScriptRules {
    pub about: About,
    /// How long each may run, not counting the requests it asks for.
    pub time: Duration,
    /// Set when the user stops the run: the script going on then stops too.
    pub stop: Option<Arc<AtomicBool>>,
}

impl ScriptRules {
    pub fn within(time: Duration) -> ScriptRules {
        ScriptRules {
            about: About::default(),
            time,
            stop: None,
        }
    }

    /// The same for the scripts of the request with this name.
    pub fn named(mut self, request_name: &str) -> ScriptRules {
        self.about.request_name = request_name.to_string();
        self.about.iterations = 1;
        self
    }
}

impl Default for ScriptRules {
    fn default() -> ScriptRules {
        ScriptRules::within(DEFAULT_TIME)
    }
}

/// The response a post-response script is about.
#[derive(Clone, Debug)]
pub struct Answer {
    pub raw: Arc<[u8]>,
    /// How long it took, where that is known.
    pub time_ms: Option<u64>,
}

impl From<&[u8]> for Answer {
    fn from(raw: &[u8]) -> Answer {
        Answer {
            raw: raw.into(),
            time_ms: None,
        }
    }
}

/// What a script starts from: copies, so it can touch nothing else.
#[derive(Clone, Debug, Default)]
pub struct ScriptInput {
    pub vars: Vars,
    /// The request: editable before it is sent, read-only after.
    pub request: Vec<u8>,
    /// The response, for a post-response script.
    pub response: Option<Answer>,
    pub rules: ScriptRules,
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

/// Where a script wants the run to go on (`pm.execution.setNextRequest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    /// With the request of this name or id.
    Request(String),
    /// With no other request of this iteration.
    End,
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
    pub next: Option<Next>,
    /// The request is not to be sent (`pm.execution.skipRequest`).
    pub skip: bool,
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

    /// What to tell the user of an API scan beside the tests: what was
    /// skipped and what the script printed.
    pub fn take_remarks(&mut self) -> Vec<String> {
        let mut out = std::mem::take(&mut self.notes);
        let console = std::mem::take(&mut self.console);
        out.extend(console.into_iter().map(|line| format!("console: {line}")));
        if self.next.is_some() || self.skip {
            out.push("an API scan sends each request in order: pm.execution has no effect".into());
        }
        out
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

/// The response to it, or why there is none.
pub type ScriptReply = Result<Answer, ScriptErr>;

/// The one way out of a script: the caller sends its requests, on the
/// caller's own thread and under the caller's own rules.
pub trait ScriptPort {
    fn send(&mut self, request: ScriptRequest) -> ScriptReply;

    /// What the user should know about the requests since the last call.
    fn take_notes(&mut self) -> Vec<String> {
        Vec::new()
    }
}

/// For a run whose scripts may not send.
pub struct NoSending;

impl ScriptPort for NoSending {
    fn send(&mut self, _: ScriptRequest) -> ScriptReply {
        Err("a script cannot send requests here".into())
    }
}

/// Something that runs scripts. It must end a script that runs longer than
/// `input.rules.time`; [`run_script`] gives up on one that does not.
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
