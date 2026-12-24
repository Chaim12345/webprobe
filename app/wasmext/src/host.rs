//! The wasmtime host that runs a verified Wasm extension (design §5
//! alternative B, §6.4 limits, §6.5 host-call surface, §6.6 data flow).
//!
//! Phase 1 links no WASI at all; the only imports are the four
//! `webprobe.v1` host functions below, so the import list is the whole
//! capability list. A store that traps on fuel or epoch exhaustion is
//! discarded, never resumed: every invocation instantiates a fresh store
//! from the compiled module, and phase-1 guests are stateless across
//! exchanges.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::Duration;

use wasmtime::{Caller, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

use crate::engine::{IMPORT_MODULE, new_engine};
use crate::manifest::{Grant, Verified};

// Phase-1 resource limits (design §6.4).
/// At most this many passive checks per extension.
pub const MAX_CHECKS: usize = 64;
/// Longest passive-check name, in bytes.
pub const MAX_CHECK_NAME: usize = 128;
/// At most this many issues from one check invocation.
pub const MAX_ISSUES_PER_CALL: usize = 32;
/// Longest issue detail, in bytes.
pub const MAX_ISSUE_DETAIL: usize = 16 * 1024;
/// Largest request or response copy handed to a guest; a larger exchange
/// skips the extension with an event-log line, not a trap.
pub const MAX_EXCHANGE_BYTES: usize = 1024 * 1024;
/// Linear memory cap per instance.
pub const MAX_LINEAR_MEMORY: usize = 64 * 1024 * 1024;
/// Table cap per instance, in elements: a table lives in host memory outside
/// [`MAX_LINEAR_MEMORY`]. The sample guest declares 2.
pub const MAX_TABLE_ELEMENTS: usize = 10_000;
/// Fuel budget per store; sized so exhaustion lands well inside the epoch
/// deadline (design open question 11.2: one measurement pass).
pub const FUEL_BUDGET: u64 = 50_000_000;
/// Wall-clock bound per invocation, matching the sidecar's HOOK_TIMEOUT.
pub const HOOK_DEADLINE: Duration = Duration::from_secs(15);
/// How often the host bumps the engine epoch.
pub const EPOCH_TICK: Duration = Duration::from_millis(100);
/// Retained log lines per extension (the Path C stderr precedent).
pub const MAX_LOG_LINES: usize = 200;
/// Longest single log line (the MAX_STDERR_LINE discipline).
pub const MAX_LOG_LINE: usize = 1024;

/// One passive check a guest registered at load time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassiveCheck {
    pub id: u32,
    pub name: String,
    /// ScanIssue vocabulary: "high" | "medium" | "low" | "info".
    pub severity: String,
    /// ScanIssue vocabulary: "Certain" | "Firm" | "Tentative".
    pub confidence: String,
}

/// One issue a guest filed from inside a check invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub check_id: u32,
    pub name: String,
    pub severity: String,
    pub confidence: String,
    pub detail: String,
}

/// How one check invocation ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The check ran; whatever it filed and logged is attached.
    Ran {
        issues: Vec<Issue>,
        log: Vec<String>,
    },
    /// The guest trapped (fuel, epoch, bounds, a host-side rejection).
    /// Log lines up to the trap are kept for the Extensions tab.
    Trapped { reason: String, log: Vec<String> },
    /// The exchange was over [`MAX_EXCHANGE_BYTES`] on a side, or the
    /// check id is unknown: the guest was never invoked.
    Skipped { reason: String },
}

/// Why a load failed; every variant is a distinct Extensions-tab error
/// (design §7 rows 4, 5 and 9).
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("module does not parse: {0}")]
    Malformed(String),
    #[error("component-model module: phase 1 accepts wasm32 core modules only")]
    Component,
    #[error("link failed: {0}")]
    Link(String),
    #[error("the guest exports no `register` function taking no arguments")]
    MissingRegister,
    #[error("the guest exports no `check` function taking one i32")]
    MissingCheck,
    #[error("the guest's register call trapped: {0}")]
    Register(String),
}

/// Where the store is in its lifecycle: imports behave differently during
/// registration (the guest's `register` export) and checking (`check`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Register,
    Check,
}

struct State {
    limits: StoreLimits,
    phase: Phase,
    checks: Vec<PassiveCheck>,
    names: Vec<String>,
    issues: Vec<Issue>,
    log: Vec<String>,
    request: Arc<Vec<u8>>,
    response: Arc<Vec<u8>>,
}

impl State {
    fn new() -> Self {
        Self {
            limits: StoreLimitsBuilder::new()
                .memory_size(MAX_LINEAR_MEMORY)
                .table_elements(MAX_TABLE_ELEMENTS)
                .instances(1)
                .memories(1)
                .tables(1)
                .build(),
            phase: Phase::Register,
            checks: Vec::new(),
            names: Vec::new(),
            issues: Vec::new(),
            log: Vec::new(),
            request: Arc::new(Vec::new()),
            response: Arc::new(Vec::new()),
        }
    }
}

fn severity_name(value: i32) -> Option<&'static str> {
    match value {
        0 => Some("info"),
        1 => Some("low"),
        2 => Some("medium"),
        3 => Some("high"),
        _ => None,
    }
}

fn confidence_name(value: i32) -> Option<&'static str> {
    match value {
        0 => Some("Tentative"),
        1 => Some("Firm"),
        2 => Some("Certain"),
        _ => None,
    }
}

/// Read `len` guest-memory bytes at `ptr`; out-of-range reads trap the
/// guest call (design §6.5).
fn read_mem(
    caller: &mut Caller<'_, State>,
    ptr: i32,
    len: i32,
) -> Result<Vec<u8>, wasmtime::Error> {
    if ptr < 0 || len < 0 {
        return Err(wasmtime::Error::msg("negative pointer or length"));
    }
    let memory = caller
        .get_export("memory")
        .and_then(|export| export.into_memory())
        .ok_or_else(|| wasmtime::Error::msg("the guest exports no memory"))?;
    let mut buf = vec![0u8; len as usize];
    memory
        .read(&*caller, ptr as usize, &mut buf)
        .map_err(|_| wasmtime::Error::msg("out-of-range read"))?;
    Ok(buf)
}

fn write_mem(
    caller: &mut Caller<'_, State>,
    ptr: i32,
    bytes: &[u8],
) -> Result<(), wasmtime::Error> {
    if ptr < 0 {
        return Err(wasmtime::Error::msg("negative pointer"));
    }
    let memory = caller
        .get_export("memory")
        .and_then(|export| export.into_memory())
        .ok_or_else(|| wasmtime::Error::msg("the guest exports no memory"))?;
    memory
        .write(&mut *caller, ptr as usize, bytes)
        .map_err(|_| wasmtime::Error::msg("out-of-range write"))?;
    Ok(())
}

fn push_log(state: &mut State, level: i32, line: String) {
    if state.log.len() >= MAX_LOG_LINES {
        return;
    }
    let mut line = line;
    // The cap can land inside a character, where `truncate` alone panics.
    line.truncate(line.floor_char_boundary(MAX_LOG_LINE));
    state.log.push(format!("l{level}: {line}"));
}

fn link_imports(linker: &mut Linker<State>, grants: &[Grant]) -> Result<(), wasmtime::Error> {
    // log(level, ptr, len) -> (): the one phase-1 grant. A grant not
    // declared is not linked (design §6.3): a module importing `log`
    // without declaring it fails closed at link, naming the import.
    if grants.contains(&Grant::Log) {
        linker.func_wrap(
            IMPORT_MODULE,
            "log",
            |mut caller: Caller<'_, State>,
             level: i32,
             ptr: i32,
             len: i32|
             -> Result<(), wasmtime::Error> {
                // Cap before the read: read_mem allocates `len` bytes
                // before the bounds check, so an uncapped guest length is
                // a host-side allocation DoS (review on #1380). push_log
                // truncates to MAX_LOG_LINE anyway, so the guest-visible
                // line is unchanged; a negative `len` still fails closed.
                let len = len.min(MAX_LOG_LINE as i32 + 1);
                let bytes = read_mem(&mut caller, ptr, len)?;
                let line = String::from_utf8_lossy(&bytes).into_owned();
                push_log(caller.data_mut(), level, line);
                Ok(())
            },
        )?;
    }
    // register_passive_check(name_ptr, name_len, severity, confidence)
    //     -> check_id, or -1 on any bound violation.
    linker.func_wrap(
        IMPORT_MODULE,
        "register_passive_check",
        |mut caller: Caller<'_, State>,
         name_ptr: i32,
         name_len: i32,
         severity: i32,
         confidence: i32|
         -> Result<i32, wasmtime::Error> {
            let state = caller.data_mut();
            if state.phase != Phase::Register {
                return Ok(-1);
            }
            if state.checks.len() >= MAX_CHECKS
                || name_len < 0
                || name_len as usize > MAX_CHECK_NAME
            {
                return Ok(-1);
            }
            let name_bytes = read_mem(&mut caller, name_ptr, name_len)?;
            let Ok(name) = String::from_utf8(name_bytes) else {
                return Ok(-1);
            };
            let state = caller.data_mut();
            if state.names.contains(&name) {
                return Ok(-1);
            }
            let (Some(severity), Some(confidence)) =
                (severity_name(severity), confidence_name(confidence))
            else {
                return Ok(-1);
            };
            let id = state.checks.len() as u32;
            state.names.push(name.clone());
            state.checks.push(PassiveCheck {
                id,
                name,
                severity: severity.into(),
                confidence: confidence.into(),
            });
            Ok(id as i32)
        },
    )?;
    // issue(check_id, detail_ptr, detail_len, severity, confidence) -> ().
    linker.func_wrap(
        IMPORT_MODULE,
        "issue",
        |mut caller: Caller<'_, State>,
         check_id: i32,
         detail_ptr: i32,
         detail_len: i32,
         severity: i32,
         confidence: i32|
         -> Result<(), wasmtime::Error> {
            let state = caller.data_mut();
            if state.phase != Phase::Check {
                return Err(wasmtime::Error::msg("issue outside a check invocation"));
            }
            let Some(check) = state.checks.iter().find(|c| c.id == check_id as u32) else {
                // An unknown check id traps the call, not the engine.
                return Err(wasmtime::Error::msg("unknown check id"));
            };
            let check = check.clone();
            if state.issues.len() >= MAX_ISSUES_PER_CALL {
                // Capped, with a log line, never a trap (design §7 row 8).
                push_log(state, 0, "issue cap reached; further issues dropped".into());
                return Ok(());
            }
            if detail_len < 0 || detail_len as usize > MAX_ISSUE_DETAIL {
                // Oversized detail is rejected, not truncated into a
                // misleading issue.
                return Err(wasmtime::Error::msg("issue detail over the 16 KiB cap"));
            }
            let detail_bytes = read_mem(&mut caller, detail_ptr, detail_len)?;
            let detail = String::from_utf8_lossy(&detail_bytes).into_owned();
            let (Some(severity), Some(confidence)) =
                (severity_name(severity), confidence_name(confidence))
            else {
                return Err(wasmtime::Error::msg("unknown severity or confidence"));
            };
            caller.data_mut().issues.push(Issue {
                check_id: check.id,
                name: check.name,
                severity: severity.into(),
                confidence: confidence.into(),
                detail,
            });
            Ok(())
        },
    )?;
    // exchange_len(which) -> len, or -1 for an unknown side. which: 0 is
    // the request, 1 the response.
    linker.func_wrap(
        IMPORT_MODULE,
        "exchange_len",
        |caller: Caller<'_, State>, which: i32| -> i32 {
            match which {
                0 => caller.data().request.len() as i32,
                1 => caller.data().response.len() as i32,
                _ => -1,
            }
        },
    )?;
    // exchange_read(which, offset, ptr, len) -> bytes copied, or -1.
    linker.func_wrap(
        IMPORT_MODULE,
        "exchange_read",
        |mut caller: Caller<'_, State>,
         which: i32,
         offset: i32,
         ptr: i32,
         len: i32|
         -> Result<i32, wasmtime::Error> {
            let exchange = match which {
                0 => caller.data().request.clone(),
                1 => caller.data().response.clone(),
                _ => return Ok(-1),
            };
            if offset < 0 || len < 0 || offset as usize > exchange.len() {
                return Ok(-1);
            }
            let end = (offset as usize + len as usize).min(exchange.len());
            let slice = &exchange[offset as usize..end];
            write_mem(&mut caller, ptr, slice)?;
            Ok(slice.len() as i32)
        },
    )?;
    Ok(())
}

/// A loaded Wasm extension: the compiled module, its registered checks,
/// and the engine epoch thread. One store per invocation; nothing guest
/// survives a call.
pub struct Host {
    engine: Engine,
    module: Module,
    grants: Vec<Grant>,
    checks: Vec<PassiveCheck>,
    log: Vec<String>,
    stop_epoch: Arc<AtomicBool>,
    epoch_thread: Option<JoinHandle<()>>,
}

impl Host {
    /// Compile and instantiate a verified module, run its `register`
    /// export and keep the checks it declares. A module importing anything
    /// outside the granted set - WASI included - fails here, naming the
    /// import; a malformed or component-model module fails at parse.
    pub fn load(verified: &Verified) -> Result<Self, LoadError> {
        let engine = new_engine();
        let module = Module::new(&engine, &verified.module_bytes).map_err(|error| {
            let text = error.to_string();
            if text.contains("component") {
                LoadError::Component
            } else {
                LoadError::Malformed(text)
            }
        })?;
        let mut store = Store::new(&engine, State::new());
        store
            .set_fuel(FUEL_BUDGET)
            .map_err(|e| LoadError::Link(e.to_string()))?;
        store.epoch_deadline_trap();
        store.set_epoch_deadline(hook_deadline_ticks());
        store.limiter(|state| &mut state.limits);
        let mut linker = Linker::new(&engine);
        link_imports(&mut linker, &verified.manifest.grants)
            .map_err(|e| LoadError::Link(e.to_string()))?;
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|error| LoadError::Link(error.to_string()))?;
        // Register at load is bounded by fuel only: the epoch thread
        // starts after registration returns (below), so the hook cannot be
        // epoch-cut here. Accepted on review (#1380): the fuel budget
        // still bounds the work.
        let register = instance
            .get_typed_func::<(), ()>(&mut store, "register")
            .map_err(|_| LoadError::MissingRegister)?;
        register
            .call(&mut store, ())
            .map_err(|error| LoadError::Register(error.to_string()))?;
        instance
            .get_typed_func::<i32, ()>(&mut store, "check")
            .map_err(|_| LoadError::MissingCheck)?;
        let state = store.into_data();
        let checks = state.checks;
        let log = state.log;
        let stop_epoch = Arc::new(AtomicBool::new(false));
        let epoch_thread = start_epoch_thread(&engine, stop_epoch.clone());
        Ok(Self {
            engine,
            module,
            grants: verified.manifest.grants.clone(),
            checks,
            log,
            stop_epoch,
            epoch_thread: Some(epoch_thread),
        })
    }

    /// The checks the guest registered at load time.
    pub fn checks(&self) -> &[PassiveCheck] {
        &self.checks
    }

    /// Log lines captured at load time.
    pub fn load_log(&self) -> &[String] {
        &self.log
    }

    /// Run one passive check against one exchange. A fresh store per call:
    /// guests are stateless across exchanges (design §6.4).
    pub fn invoke(&self, check_id: u32, request: &[u8], response: &[u8]) -> Outcome {
        if request.len() > MAX_EXCHANGE_BYTES || response.len() > MAX_EXCHANGE_BYTES {
            return Outcome::Skipped {
                reason: format!(
                    "exchange over the {}-byte cap (request {}, response {})",
                    MAX_EXCHANGE_BYTES,
                    request.len(),
                    response.len()
                ),
            };
        }
        if !self.checks.iter().any(|c| c.id == check_id) {
            return Outcome::Skipped {
                reason: format!("unknown check id {check_id}"),
            };
        }
        let mut state = State::new();
        state.phase = Phase::Check;
        state.checks = self.checks.clone();
        state.request = Arc::new(request.to_vec());
        state.response = Arc::new(response.to_vec());
        let mut store = Store::new(&self.engine, state);
        // The top-level Display of an execution failure is the wasm
        // backtrace context; the cause the extension developer needs
        // (fuel exhausted, out of bounds, unreachable) is the chain's
        // root. Lead with it when the chain has one.
        let reason = |error: wasmtime::Error| {
            let mut chain = error.chain();
            let top = chain.next().map(|cause| cause.to_string());
            match chain.last() {
                Some(root) => root.to_string(),
                None => top.unwrap_or_default(),
            }
        };
        if store.set_fuel(FUEL_BUDGET).is_err() {
            return Outcome::Skipped {
                reason: "fuel unavailable".into(),
            };
        }
        store.epoch_deadline_trap();
        store.set_epoch_deadline(hook_deadline_ticks());
        store.limiter(|state| &mut state.limits);
        let mut linker = Linker::new(&self.engine);
        if let Err(error) = link_imports(&mut linker, &self.grants) {
            return Outcome::Skipped {
                reason: reason(error),
            };
        }
        let instance = match linker.instantiate(&mut store, &self.module) {
            Ok(instance) => instance,
            Err(error) => {
                return Outcome::Trapped {
                    reason: reason(error),
                    log: Vec::new(),
                };
            }
        };
        let check = match instance.get_typed_func::<i32, ()>(&mut store, "check") {
            Ok(check) => check,
            Err(error) => {
                return Outcome::Trapped {
                    reason: reason(error),
                    log: Vec::new(),
                };
            }
        };
        match check.call(&mut store, check_id as i32) {
            Ok(()) => {
                let state = store.into_data();
                Outcome::Ran {
                    issues: state.issues,
                    log: state.log,
                }
            }
            Err(error) => {
                let state = store.into_data();
                Outcome::Trapped {
                    reason: reason(error),
                    log: state.log,
                }
            }
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.stop_epoch.store(true, Ordering::Relaxed);
        if let Some(thread) = self.epoch_thread.take() {
            let _ = thread.join();
        }
    }
}

fn hook_deadline_ticks() -> u64 {
    (HOOK_DEADLINE.as_millis() / EPOCH_TICK.as_millis()) as u64
}

// ADR 0002 blessing (CTO ruling, Dec 10): this epoch thread is the
// wasmtime deadline pattern - it ticks the engine epoch so a guest that
// never yields still meets the wall-time bound beside fuel. The arch-gate
// ratchet bump (thread_spawns, thread_sleeps) is recorded in the slice-c PR.
pub(crate) fn start_epoch_thread(engine: &Engine, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    let engine = engine.clone();
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(EPOCH_TICK);
            engine.increment_epoch();
        }
    })
}

#[cfg(test)]
mod tests;
