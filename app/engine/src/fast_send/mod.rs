//! High-rate sending (ledger NX-18): one request template with a word list,
//! over a few connections that are kept open, with optional HTTP/1.1
//! pipelining, and gates that hold back the end of several requests and
//! release them together for race conditions. A sandboxed script (NX-19,
//! [`script`]) can take the place of the word list and decide from each
//! answer what to send next.
//!
//! This runs against client systems where denial of service is forbidden, so
//! the ceilings live here and not in a front end:
//!
//! - [`Limits`] is the only way to give a rate and a total, it has no "off",
//!   and every request of every kind passes the one [`limits::Limiter`].
//! - One run at a time for each `Shared`, so two runs cannot add up.
//! - Each request is one message: a payload that would make it two is
//!   refused, or the count would be wrong (see [`request`]).
//! - Each request is checked against the Target scope as it is about to go,
//!   and nothing is sent while no scope is set.
//! - A request that got no answer is never sent again.
//!
//! Requests go out as written: the cookie jar, session handling rules,
//! extensions and platform authentication would each cost or add requests
//! that no ceiling counts.

use std::sync::Arc;
use std::time::Duration;

use webprobe_intruder::intruder::{AttackType, IntruderError, SetSpec, Template, requests_specs};

use crate::intruder_run::PayloadEncoding;
use crate::net::{ScopeRules, Shared, tool_slot};

mod baseline;
mod connection;
mod limits;
mod request;
mod run;
pub mod script;

pub use limits::{
    DEFAULT_RATE, DEFAULT_REQUESTS, Limits, MAX_CONNECTIONS, MAX_GATE, MAX_PIPELINE, MAX_RATE,
    MAX_REQUESTS,
};
pub use request::Refused;
pub use run::{Row, Run, State, Status};
pub use script::{Script, ScriptError};

/// The tool name in the Logger.
pub const TOOL: &str = "High-rate attack";

/// Why a run did not start.
#[derive(Debug, thiserror::Error)]
pub enum FastSendError {
    #[error("{what} must be between {min} and {max}")]
    Range {
        what: &'static str,
        min: usize,
        max: usize,
    },
    #[error(transparent)]
    Template(#[from] IntruderError),
    #[error("enter a target such as https://example.com")]
    Target,
    #[error("the target scope is empty: add the target to the scope first")]
    NoScope,
    #[error("{0}")]
    Refused(#[from] Refused),
    #[error("the run would send {wanted} requests and its cap is {cap}")]
    TooMany { wanted: usize, cap: usize },
    #[error("there is nothing to send: add a payload")]
    Nothing,
    #[error("a gate must hold at least 2 requests")]
    SmallGate,
    #[error("a gate cannot hold more requests than the run may send in a second ({0})")]
    GateOverRate(u32),
    #[error("HTTP/2 needs an https target")]
    CleartextHttp2,
    #[error("a high-rate attack is already running")]
    Busy,
    #[error(transparent)]
    Script(#[from] ScriptError),
    #[error("could not start the sending thread: {0}")]
    Thread(#[from] std::io::Error),
}

/// How a run sends.
#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    /// Connections kept open side by side. A gate over HTTP/1 opens one more
    /// for each request it holds.
    pub connections: usize,
    /// Requests written on a connection before its answers are read; over
    /// HTTP/2, streams opened together.
    pub pipeline: usize,
    /// Hold this many requests and release them together; 0 for no gate.
    pub gate: usize,
    pub limits: Limits,
    /// Answers the baseline is learned from; 0 for no baseline.
    pub learn: usize,
    /// List only the answers that differ from the baseline.
    pub only_different: bool,
    /// The longest wait for one answer.
    pub timeout: Duration,
    /// HTTP/2 or HTTP/1.1; `None` as the request line says.
    pub http2: Option<bool>,
    pub encoding: PayloadEncoding,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            connections: 5,
            pipeline: 1,
            gate: 0,
            limits: Limits::default(),
            learn: 3,
            only_different: false,
            timeout: Duration::from_secs(10),
            http2: None,
            encoding: PayloadEncoding::default(),
        }
    }
}

impl Options {
    fn check(&self) -> Result<(), FastSendError> {
        let within = |what: &'static str, n: usize, min: usize, max: usize| {
            if (min..=max).contains(&n) {
                Ok(())
            } else {
                Err(FastSendError::Range { what, min, max })
            }
        };
        within("connections", self.connections, 1, MAX_CONNECTIONS)?;
        within("pipelined requests", self.pipeline, 1, MAX_PIPELINE)?;
        within("requests in a gate", self.gate, 0, MAX_GATE)?;
        within("baseline answers", self.learn, 0, 10)?;
        within(
            "the timeout in seconds",
            self.timeout.as_secs() as usize,
            1,
            120,
        )?;
        if self.gate == 1 {
            return Err(FastSendError::SmallGate);
        }
        let rate = self.limits.rate();
        if self.gate > rate as usize || self.pipeline > rate as usize {
            return Err(FastSendError::GateOverRate(rate));
        }
        Ok(())
    }
}

/// Everything a run needs, checked by [`start`].
pub struct Plan {
    template: Template,
    target: (String, u16, bool),
    /// The value of each position, for each request in order.
    values: Vec<Vec<Option<String>>>,
    pub options: Options,
    /// Takes the place of `values` when there is one.
    pub script: Option<Box<dyn Script>>,
    /// A narrower scope than the project's (an agent call's origins).
    pub allowed: Option<ScopeRules>,
}

impl Plan {
    /// `words` into every marked position of `request`, each word sent
    /// `repeat` times in a row. A request with no position is sent as it is,
    /// `repeat` times.
    pub fn from_words(
        request: &str,
        target: &str,
        words: &[String],
        repeat: usize,
        options: Options,
    ) -> Result<Self, FastSendError> {
        let mut plan = Self::empty(request, target, options)?;
        let positions = plan.template.positions();
        plan.values = if positions == 0 {
            vec![Vec::new()]
        } else {
            words
                .iter()
                .map(|w| vec![Some(w.clone()); positions])
                .collect()
        };
        plan.repeated(repeat)
    }

    /// Every request `times` times in a row, which is what a gate wants.
    pub fn repeated(mut self, times: usize) -> Result<Self, FastSendError> {
        let times = times.max(1);
        let wanted = self.values.len().saturating_mul(times);
        let cap = self.options.limits.total();
        if wanted > cap {
            return Err(FastSendError::TooMany { wanted, cap });
        }
        self.values = self
            .values
            .into_iter()
            .flat_map(|v| std::iter::repeat_n(v, times))
            .collect();
        Ok(self)
    }

    /// The payload sets of an Intruder attack, placed as its type says.
    pub fn from_sets(
        request: &str,
        target: &str,
        kind: AttackType,
        specs: &[SetSpec],
        options: Options,
    ) -> Result<Self, FastSendError> {
        let mut plan = Self::empty(request, target, options)?;
        let cap = plan.options.limits.total();
        plan.values = requests_specs(&plan.template, kind, specs, cap)?
            .into_iter()
            .map(|a| a.payloads)
            .collect();
        Ok(plan)
    }

    /// Only what `script` queues.
    pub fn from_script(
        request: &str,
        target: &str,
        script: Box<dyn Script>,
        options: Options,
    ) -> Result<Self, FastSendError> {
        let mut plan = Self::empty(request, target, options)?;
        plan.script = Some(script);
        Ok(plan)
    }

    fn empty(request: &str, target: &str, options: Options) -> Result<Self, FastSendError> {
        options.check()?;
        let template = Template::parse(&request::with_crlf_head(request))?;
        let target = crate::intruder_run::parse_target(target)
            .filter(|(host, port, _)| !host.is_empty() && *port != 0)
            .ok_or(FastSendError::Target)?;
        Ok(Plan {
            template,
            target,
            values: Vec::new(),
            options,
            script: None,
            allowed: None,
        })
    }
}

/// `target` as `scheme://host[:port]`, the port left out when it is the
/// scheme's own: what a scope rule for it starts with.
pub fn origin_of(target: &str) -> Option<String> {
    crate::intruder_run::parse_target(target).map(|t| request::origin(&t))
}

tool_slot!(
    /// The run of this session, the last one once it has ended.
    FastSendSlot(webprobe_support::sync::Mutex<Option<Arc<Run>>>)
);

/// The run going on, or the last one.
pub fn current(shared: &Shared) -> Option<Arc<Run>> {
    let slot: FastSendSlot = shared.tool_state.get_or_insert();
    let held = slot.lock();
    held.clone()
}

/// Start `plan` on threads of its own.
pub fn start(shared: &Arc<Shared>, plan: Plan) -> Result<Arc<Run>, FastSendError> {
    plan.options.check()?;
    if !shared.scope.lock().has_includes() {
        return Err(FastSendError::NoScope);
    }
    if plan.script.is_none() && plan.values.is_empty() {
        return Err(FastSendError::Nothing);
    }
    let slot: FastSendSlot = shared.tool_state.get_or_insert();
    let mut held = slot.lock();
    if held.as_ref().is_some_and(|r| r.is_running()) {
        return Err(FastSendError::Busy);
    }
    let run = run::launch(shared, plan)?;
    *held = Some(run.clone());
    Ok(run)
}

#[cfg(any(test, feature = "test-support"))]
pub mod site_tests;
#[cfg(test)]
mod tests;
