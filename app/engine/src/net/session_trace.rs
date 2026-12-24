//! The sessions tracer: what the session handling rules did to each request,
//! rule by rule, and why a rule did nothing. It records only while it is on,
//! and keeps the last requests in memory; nothing of it goes to the project.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::SessionRule;
use webprobe_support::sync::Mutex;

/// Requests kept, the newest first to be shown.
pub const MAX_TRACES: usize = 100;
/// Bytes kept of each request.
const MAX_KEPT: usize = 32 << 10;

/// What one rule did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub rule: String,
    pub action: String,
    /// Why the rule is not for this request.
    pub skipped: Option<&'static str>,
    /// What the rule reported on its way.
    pub notes: Vec<String>,
    /// The request after the rule, when the rule changed it.
    pub request: Option<Vec<u8>>,
}

/// One request that went through the rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    /// Seconds since 1970.
    pub time: u64,
    pub tool: String,
    pub host: String,
    /// The request before the first rule.
    pub request: Vec<u8>,
    pub steps: Vec<Step>,
    /// Why the request was not sent.
    pub error: Option<String>,
}

#[derive(Default)]
pub struct Tracer {
    on: AtomicBool,
    traces: Mutex<VecDeque<Arc<Trace>>>,
}

impl Tracer {
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    pub fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::Relaxed);
    }

    /// The recorded requests, the newest first.
    pub fn traces(&self) -> Vec<Arc<Trace>> {
        self.traces.lock().iter().rev().cloned().collect()
    }

    pub fn clear(&self) {
        self.traces.lock().clear();
    }

    /// Follow one request; the recording does nothing while the tracer is off.
    pub(super) fn follow(&self, tool: &str, host: &str, request: &[u8]) -> Recording<'_> {
        let open = self.is_on().then(|| Open {
            trace: Trace {
                time: webprobe_support::util::now_secs(),
                tool: tool.to_string(),
                host: host.to_string(),
                request: kept(request),
                ..Trace::default()
            },
            before: None,
        });
        Recording {
            tracer: self,
            open: RefCell::new(open),
        }
    }
}

fn kept(request: &[u8]) -> Vec<u8> {
    request[..request.len().min(MAX_KEPT)].to_vec()
}

struct Open {
    trace: Trace,
    /// The whole request as the rule at work found it.
    before: Option<Vec<u8>>,
}

impl Open {
    fn close_step(&mut self, now: &[u8]) {
        if let Some(before) = self.before.take()
            && before != now
            && let Some(step) = self.trace.steps.last_mut()
        {
            step.request = Some(kept(now));
        }
    }
}

/// The trace of the request at hand. Dropping it stores it.
pub(super) struct Recording<'a> {
    tracer: &'a Tracer,
    open: RefCell<Option<Open>>,
}

impl Recording<'_> {
    /// `rule` is next, and finds the request as it is `now`.
    pub(super) fn rule(&self, rule: &SessionRule, skipped: Option<&'static str>, now: &[u8]) {
        if let Some(open) = self.open.borrow_mut().as_mut() {
            open.close_step(now);
            open.trace.steps.push(Step {
                rule: rule.name.clone(),
                action: rule.action.clone(),
                skipped,
                ..Step::default()
            });
            open.before = skipped.is_none().then(|| now.to_vec());
        }
    }

    pub(super) fn note(&self, text: &str) {
        if let Some(open) = self.open.borrow_mut().as_mut()
            && let Some(step) = open.trace.steps.last_mut()
        {
            step.notes.push(text.to_string());
        }
    }

    /// The rules are through and leave the request as it is `now`.
    pub(super) fn done(&self, now: &[u8]) {
        if let Some(open) = self.open.borrow_mut().as_mut() {
            open.close_step(now);
        }
    }

    pub(super) fn failed(&self, why: &str) {
        if let Some(open) = self.open.borrow_mut().as_mut() {
            open.trace.error = Some(why.to_string());
        }
    }
}

impl Drop for Recording<'_> {
    fn drop(&mut self) {
        if let Some(open) = self.open.get_mut().take() {
            let mut traces = self.tracer.traces.lock();
            if traces.len() == MAX_TRACES {
                traces.pop_front();
            }
            traces.push_back(Arc::new(open.trace));
        }
    }
}
