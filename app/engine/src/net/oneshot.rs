//! The agent's one-shot transport port (F-22, CTO-D04), compiled only with
//! the engine's `agent` feature.
//!
//! One blocking, exact-byte HTTP/1.1 exchange per call: resolve, connect,
//! one counted write, one bounded read, close. The port never runs the
//! ordinary send path's wrappers: no cookie-jar substitution, session rules,
//! macros, redirect following, retries, extension hooks, h2 upgrade,
//! pooling or upstream routing, because it never calls
//! `send_raw`/`send_tls_raw`. It is a separate, deliberately small
//! implementation of the D04 contract, not a reuse of names that do not
//! establish these properties.
//!
//! This slice speaks cleartext HTTP/1.1 to a direct target only. TLS,
//! upstream proxies and HTTP/2 are refused as
//! [`OneShotReason::Unsupported`] before any network activity. TLS support
//! is a later, separately tested mode (D04: pinned HTTP/1.1 ALPN for this
//! byte-preserving mode).
//!
//! Scope is a safety boundary and fails closed. A call reaches the wire
//! only when the task's scope snapshot includes its origin, port included,
//! and so does the live project scope whenever that has include rules. A simple-mode rule carries no port,
//! so it authorizes 80 for http and 443 for https and nothing else: an
//! agent task against a dev server on another port needs an advanced-mode
//! rule that names the port. The agent builds its task snapshot that way
//! (`agent::loop`, one exact advanced rule per origin with its port), so
//! only a hand-made simple scope runs into this (#1347 item 4). Local
//! addresses (loopback, private, link-local, the reserved ranges and the
//! IPv6 forms that carry one) are refused unless the scope names the
//! address itself.
//!
//! Every refusal is journaled, whatever its class (framing, name scope,
//! port, address or an unsupported mode; CEO ruling on #1347 item 3: the
//! audit record of a safety boundary must be complete). The one
//! outcome that cannot be journaled is a refusal caused by the journal
//! itself failing at reserve time, which has nowhere to be written.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::Shared;
use super::scope_rules::ScopeRules;

/// The longest single connect, write or read wait when the call's deadline
/// allows it; the actual wait is always capped by the remaining deadline.
const STAGE_CAP: Duration = Duration::from_secs(30);
/// One read's buffer.
const READ_BUF: usize = 8192;

/// One read's longest wait: shorter than the remaining deadline, so the
/// read loop re-checks the cancel flag between slices and a cancelled
/// call aborts a hung response instead of sitting out the deadline
/// (reviewer, #1373 r1).
const READ_POLL: Duration = Duration::from_millis(100);

/// The scheme, host and port a call targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetOrigin {
    /// TLS. Refused in this slice: cleartext HTTP/1.1 only.
    pub https: bool,
    pub host: String,
    pub port: u16,
}

/// One agent send: its identity, target and exact prepared bytes.
#[derive(Clone, Debug)]
pub struct OneShotCall {
    /// The agent task this send belongs to.
    pub task: u64,
    /// Unique per task. A repeated id returns the recorded outcome of the
    /// same target and request bytes; no second send ever happens under
    /// one id, and a different send under a taken id is refused.
    pub id: String,
    /// The project the call's evidence belongs to.
    pub project: String,
    pub target: TargetOrigin,
    /// The prepared request, sent exactly as given after framing
    /// validation. Never modified: no headers are added or rewritten.
    pub request: Vec<u8>,
}

/// What the host lets one call spend. Part of the host-owned context the
/// model cannot forge (CTO-D04).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepBudget {
    /// The largest response kept, raw head and body bytes together.
    pub max_response_bytes: usize,
}

/// Host-owned execution context: scope, cancellation, deadline and budget,
/// captured by the task runner, never by the model.
pub struct HostContext {
    /// The task's scope, snapshotted when the task started. An empty
    /// snapshot holds nothing (fail closed).
    pub scope: ScopeRules,
    /// The task scope's revision at capture, for the journal.
    pub scope_rev: u64,
    /// Cancellation: checked before resolve, before connect, before the
    /// write and between reads, so a cancelled call never sends late.
    pub cancel: Arc<AtomicBool>,
    /// The absolute end of the call; every stage wait fits inside it.
    pub deadline: Instant,
    pub budget: StepBudget,
}

/// Delivery certainty (CTO-D04). What is known about the request on the
/// wire, never a guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Certainty {
    /// No request bytes were written. Valid only when the write never
    /// happened; a partial write is not NotStarted.
    NotStarted,
    /// Some or all request bytes were written and no response bytes
    /// arrived. A lost response does not prove the origin did not act.
    PossiblySent,
    /// At least one response byte arrived. Says nothing about
    /// completeness; see [`OneShotOutcome::complete`].
    ResponseReceived,
}

/// Why a call ended as it did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OneShotReason {
    #[error("success")]
    Success,
    #[error("cancelled")]
    Cancelled,
    #[error("deadline")]
    Deadline,
    #[error("scope rejection")]
    ScopeRejected,
    #[error("unsupported mode")]
    Unsupported,
    #[error("framing rejection")]
    FramingRejected,
    #[error("I/O failure")]
    Io,
    #[error("response cap")]
    ResponseCapped,
}

/// The record of one call, whether it sent or not.
#[derive(Clone, Debug)]
pub struct OneShotOutcome {
    pub call_id: String,
    pub target: TargetOrigin,
    pub certainty: Certainty,
    pub reason: OneShotReason,
    /// Request bytes actually written to the socket.
    pub bytes_written: u64,
    /// Response bytes actually read from the socket.
    pub bytes_read: u64,
    pub elapsed: Duration,
    /// The response is complete per its own framing. False for capped,
    /// truncated and lengthless-without-EOF bodies.
    pub complete: bool,
    /// The exact bytes the call carried (evidence: what was validated is
    /// what was sent).
    pub request: Arc<[u8]>,
    /// The bounded bytes of the final response, when any arrived. Interim
    /// (1xx) heads before it are left out; `bytes_read` counts them.
    pub response: Option<Arc<[u8]>>,
    /// Human context for non-success outcomes; never carries secrets.
    pub detail: Option<String>,
}

/// Why the intent journal refused a reservation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntentError {
    /// The store itself failed. Dispatch is refused: an unrecorded send
    /// must never happen (CTO-D04).
    #[error("the intent journal failed: {0}")]
    Store(String),
    /// The id is reserved by a call still in flight.
    #[error("call id {0} is already reserved")]
    InFlight(String),
    /// The id is recorded for a different request or target: replaying it
    /// would answer a send that never happened.
    #[error("call id {0} is already recorded for a different request or target")]
    Conflict(String),
}

/// The journal seam. Intent is reserved before any network activity and
/// the outcome recorded after; the project journal (agent D1 lane)
/// implements this over its durable store, and the port ships a memory
/// store for tests and the fixture.
pub trait IntentLog: Send + Sync {
    /// Atomically claim the call id, before any validation runs.
    /// `Ok(None)`: claimed, proceed. `Ok(Some(outcome))`: this id
    /// already ran; the recorded outcome stands in - send or refusal -
    /// and nothing happens again under it. A replay is only honest for
    /// the same call: an implementation must compare the recorded
    /// outcome's target and request bytes against the call and refuse
    /// with [`IntentError::Conflict`] when they differ. `Err`: refused;
    /// nothing may be sent.
    ///
    /// The contract is one id, one recorded outcome, forever (the CEO's
    /// #1347 item-3 ruling): a refused call reserves its id exactly like
    /// a sent one, so a corrected request mints a new id rather than
    /// rewriting the audit record.
    fn reserve(&self, call: &OneShotCall) -> Result<Option<OneShotOutcome>, IntentError>;
    /// Persist the outcome of a claimed call. The port journals every
    /// outcome of a reserved call - sent or refused - through this one
    /// path; the only unjournaled outcome is a refusal forced by the
    /// journal failing at reserve time, which has nothing to record into.
    fn record(&self, outcome: &OneShotOutcome);
}

/// An in-memory [`IntentLog`] for tests and the scripted fixture. Not a
/// durable store: a restart forgets everything, which the project journal
/// must not.
#[derive(Default)]
pub struct MemoryIntentLog {
    entries: Mutex<std::collections::HashMap<String, MemoryEntry>>,
}

enum MemoryEntry {
    InFlight,
    Done(OneShotOutcome),
}

impl IntentLog for MemoryIntentLog {
    fn reserve(&self, call: &OneShotCall) -> Result<Option<OneShotOutcome>, IntentError> {
        let mut entries = self.entries.lock();
        match entries.get(&call.id) {
            Some(MemoryEntry::Done(o)) => {
                if o.target == call.target && &*o.request == call.request.as_slice() {
                    Ok(Some(o.clone()))
                } else {
                    Err(IntentError::Conflict(call.id.clone()))
                }
            }
            Some(MemoryEntry::InFlight) => Err(IntentError::InFlight(call.id.clone())),
            None => {
                entries.insert(call.id.clone(), MemoryEntry::InFlight);
                Ok(None)
            }
        }
    }

    fn record(&self, outcome: &OneShotOutcome) {
        let mut entries = self.entries.lock();
        entries.insert(outcome.call_id.clone(), MemoryEntry::Done(outcome.clone()));
    }
}

/// Run one call of the one-shot port. Blocking; the agent's worker thread
/// drives it, never the UI thread.
pub fn execute(
    shared: &Shared,
    log: &dyn IntentLog,
    call: &OneShotCall,
    host: &HostContext,
) -> OneShotOutcome {
    let t0 = Instant::now();
    let finish = |certainty: Certainty,
                  reason: OneShotReason,
                  bytes_written: u64,
                  bytes_read: u64,
                  complete: bool,
                  response: Option<Arc<[u8]>>,
                  detail: Option<String>|
     -> OneShotOutcome {
        OneShotOutcome {
            call_id: call.id.clone(),
            target: call.target.clone(),
            certainty,
            reason,
            bytes_written,
            bytes_read,
            elapsed: t0.elapsed(),
            complete,
            request: Arc::from(call.request.as_slice()),
            response,
            detail,
        }
    };
    // The intent reservation comes FIRST: one id, one recorded outcome -
    // send or refusal - forever (the CEO's #1347 item-3 ruling; refusals
    // are security-relevant and the audit record must be complete). Every
    // outcome below is journaled; a repeated id replays its recorded
    // outcome, refusal included, and a corrected request mints a new id.
    match log.reserve(call) {
        Ok(Some(recorded)) => return recorded,
        Ok(None) => {}
        Err(e) => {
            // The journal itself failed, so there is nothing to journal
            // into: an unrecorded call must never proceed (CTO-D04), and
            // this outcome is the one kind that cannot be recorded.
            return finish(
                Certainty::NotStarted,
                OneShotReason::Io,
                0,
                0,
                false,
                None,
                Some(format!(
                    "dispatch refused, the intent was not recorded: {e}"
                )),
            );
        }
    }
    let refuse = |reason: OneShotReason, detail: String| {
        let outcome = finish(
            Certainty::NotStarted,
            reason,
            0,
            0,
            false,
            None,
            Some(detail),
        );
        log.record(&outcome);
        outcome
    };

    // --- Refusals before any network activity, in D04's order.

    // Unsupported mode: TLS, and any routed (upstream-proxy) target. The
    // initial implementation is direct and cleartext only.
    if call.target.https {
        return refuse(
            OneShotReason::Unsupported,
            "the one-shot port speaks cleartext HTTP/1.1 only in this slice".into(),
        );
    }
    if shared.upstream_for(&call.target.host).kind
        != webprobe_upstream::upstream::UpstreamKind::None
    {
        return refuse(
            OneShotReason::Unsupported,
            "the one-shot port does not run an upstream-proxy handshake in this slice".into(),
        );
    }

    // Framing: the prepared bytes must be one well-formed HTTP/1.1
    // request naming this target, with an identity body of exactly the
    // declared length.
    let path = match validate_framing(call) {
        Ok(path) => path,
        Err(e) => return refuse(OneShotReason::FramingRejected, e.to_string()),
    };

    // Scope: the task's snapshot decides (an empty snapshot holds
    // nothing); a live project scope with includes is honored on top, so
    // the port never widens what the user scoped while the task ran.
    let in_task_scope = host.scope.has_includes()
        && host
            .scope
            .in_scope_exchange(false, &call.target.host, call.target.port, &path);
    let live = shared.scope.lock().clone();
    let in_live_scope = !live.has_includes()
        || live.in_scope_exchange(false, &call.target.host, call.target.port, &path);
    if !in_task_scope {
        return refuse(
            OneShotReason::ScopeRejected,
            format!(
                "{}:{} is outside the agent task's scope",
                call.target.host, call.target.port
            ),
        );
    }
    if !in_live_scope {
        return refuse(
            OneShotReason::ScopeRejected,
            format!(
                "{}:{} is outside the project scope",
                call.target.host, call.target.port
            ),
        );
    }

    if host.cancel.load(Ordering::SeqCst) {
        return refuse(OneShotReason::Cancelled, "cancelled before resolve".into());
    }
    if Instant::now() >= host.deadline {
        return refuse(
            OneShotReason::Deadline,
            "the deadline passed before resolve".into(),
        );
    }

    let outcome = run(call, host, &live, &path, &finish);
    log.record(&outcome);
    outcome
}

/// The transport itself, after every refusal check passed. Every failure
/// after the reservation is still a journaled outcome.
type FinishFn<'a> = dyn Fn(
        Certainty,
        OneShotReason,
        u64,
        u64,
        bool,
        Option<Arc<[u8]>>,
        Option<String>,
    ) -> OneShotOutcome
    + 'a;

fn run(
    call: &OneShotCall,
    host: &HostContext,
    live: &ScopeRules,
    path: &str,
    finish: &FinishFn<'_>,
) -> OneShotOutcome {
    let head_method = call.request.starts_with(b"HEAD ");
    let is_complete = |buf: &[u8]| framing_complete(buf, head_method);
    let remaining = || -> Option<Duration> {
        let left = host.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            None
        } else {
            Some(left.min(STAGE_CAP))
        }
    };

    // Resolve. std's resolver has no timeout of its own; the deadline
    // bounds the stages around it, and cancellation is honored before
    // and after.
    let address = (call.target.host.as_str(), call.target.port);
    let overridden = webprobe_support::dns::overridden(address.0)
        .map(|ip| vec![std::net::SocketAddr::new(ip, address.1)]);
    let resolved = match overridden {
        Some(addrs) => Ok(addrs),
        None => address.to_socket_addrs().map(Iterator::collect),
    };
    let addrs: Vec<std::net::SocketAddr> = match resolved {
        Ok(a) => a,
        Err(e) => {
            return finish(
                Certainty::NotStarted,
                OneShotReason::Io,
                0,
                0,
                false,
                None,
                Some(format!("resolve failed: {e}")),
            );
        }
    };

    // --- The last checkpoint before the wire (CEO ruling on the #1345
    // review's finding 1; reviewer finding 7). Scope is a safety boundary
    // and fails closed.
    //
    // The port: a scope rule with no port matches NOTHING on a
    // non-default port; 80/443 only when the scheme implies them. The
    // name check above is necessary but not sufficient, because the
    // simple rules ignore the port.
    let port_named =
        host.scope
            .include_names_port(call.target.https, &call.target.host, call.target.port, path)
            && (!live.has_includes()
                || live.include_names_port(
                    call.target.https,
                    &call.target.host,
                    call.target.port,
                    path,
                ));
    if !port_named {
        return finish(
            Certainty::NotStarted,
            OneShotReason::ScopeRejected,
            0,
            0,
            false,
            None,
            Some(format!(
                "port {} is not named by the scope; a scope rule with no port matches nothing on a non-default port",
                call.target.port
            )),
        );
    }
    // The resolved addresses: a scoped name that resolves to a local
    // address (loopback, private, link-local, the metadata address, ...)
    // connects only when the scope names that address directly, on the
    // effective port. A name in scope is not a grant to whatever the
    // resolver answers.
    let mut seen = std::collections::BTreeSet::new();
    for addr in &addrs {
        if !seen.insert(addr.ip()) {
            continue;
        }
        if !is_local_address(addr.ip()) {
            continue;
        }
        let text = addr.ip().to_string();
        let covered = host.scope.has_includes()
            && host
                .scope
                .in_scope_exchange(false, &text, call.target.port, path)
            && host
                .scope
                .include_names_port(false, &text, call.target.port, path)
            && (!live.has_includes()
                || (live.in_scope_exchange(false, &text, call.target.port, path)
                    && live.include_names_port(false, &text, call.target.port, path)));
        if !covered {
            return finish(
                Certainty::NotStarted,
                OneShotReason::ScopeRejected,
                0,
                0,
                false,
                None,
                Some(format!(
                    "{text} is a local address the scope does not name directly; refusing to connect"
                )),
            );
        }
    }
    if host.cancel.load(Ordering::SeqCst) {
        return finish(
            Certainty::NotStarted,
            OneShotReason::Cancelled,
            0,
            0,
            false,
            None,
            Some("cancelled before connect".into()),
        );
    }
    let Some(left) = remaining() else {
        return finish(
            Certainty::NotStarted,
            OneShotReason::Deadline,
            0,
            0,
            false,
            None,
            Some("the deadline passed before connect".into()),
        );
    };
    let mut stream = None;
    let mut last_err = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, left) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let Some(mut stream) = stream else {
        return finish(
            Certainty::NotStarted,
            OneShotReason::Io,
            0,
            0,
            false,
            None,
            Some(format!(
                "connect failed: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no address resolved".into())
            )),
        );
    };

    // Cancellation here must still prevent the send: a delayed worker
    // must not write after the task moved on.
    if host.cancel.load(Ordering::SeqCst) {
        return finish(
            Certainty::NotStarted,
            OneShotReason::Cancelled,
            0,
            0,
            false,
            None,
            Some("cancelled before the write".into()),
        );
    }

    // One counted write of the exact bytes.
    let Some(left) = remaining() else {
        return finish(
            Certainty::NotStarted,
            OneShotReason::Deadline,
            0,
            0,
            false,
            None,
            Some("the deadline passed before the write".into()),
        );
    };
    if let Err(e) = stream.set_write_timeout(Some(left)) {
        return finish(
            Certainty::NotStarted,
            OneShotReason::Io,
            0,
            0,
            false,
            None,
            Some(format!("write timeout not applied: {e}")),
        );
    }
    let mut written = 0usize;
    while written < call.request.len() {
        match stream.write(&call.request[written..]) {
            Ok(0) => {
                return finish(
                    certainty_after_write(written, 0),
                    OneShotReason::Io,
                    written as u64,
                    0,
                    false,
                    None,
                    Some("the socket accepted no more bytes mid-write".into()),
                );
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let reason = if Instant::now() >= host.deadline {
                    OneShotReason::Deadline
                } else {
                    OneShotReason::Io
                };
                return finish(
                    certainty_after_write(written, 0),
                    reason,
                    written as u64,
                    0,
                    false,
                    None,
                    Some(format!("write failed after {written} bytes: {e}")),
                );
            }
        }
    }

    // The bounded read. Cancellation between reads keeps its certainty:
    // what arrived, arrived.
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if host.cancel.load(Ordering::SeqCst) {
            return finish(
                certainty_after_write(written, buf.len()),
                OneShotReason::Cancelled,
                written as u64,
                buf.len() as u64,
                false,
                nonempty(&buf),
                Some("cancelled while reading".into()),
            );
        }
        let Some(left) = remaining() else {
            return finish(
                certainty_after_write(written, buf.len()),
                OneShotReason::Deadline,
                written as u64,
                buf.len() as u64,
                is_complete(&buf),
                nonempty(&buf),
                Some("the deadline passed while reading".into()),
            );
        };
        if let Err(e) = stream.set_read_timeout(Some(left.min(READ_POLL))) {
            return finish(
                certainty_after_write(written, buf.len()),
                OneShotReason::Io,
                written as u64,
                buf.len() as u64,
                is_complete(&buf),
                nonempty(&buf),
                Some(format!("read timeout not applied: {e}")),
            );
        }
        let want = READ_BUF.min(host.budget.max_response_bytes.saturating_sub(buf.len()));
        if want == 0 {
            return finish(
                certainty_after_write(written, buf.len()),
                OneShotReason::ResponseCapped,
                written as u64,
                buf.len() as u64,
                false,
                nonempty(&buf),
                Some(format!(
                    "the response passed the {}-byte cap",
                    host.budget.max_response_bytes
                )),
            );
        }
        let mut chunk = [0u8; READ_BUF];
        match stream.read(&mut chunk[..want]) {
            Ok(0) => {
                // Clean EOF: a lengthless body is complete now; a framed
                // one is truncated.
                let complete = is_complete(&buf) || lengthless(&buf);
                let reason = if complete {
                    OneShotReason::Success
                } else {
                    OneShotReason::Io
                };
                let detail = if complete {
                    None
                } else if nonempty(&buf).is_none() {
                    Some("the connection closed without a response".into())
                } else {
                    Some("the connection closed mid-body".into())
                };
                return finish(
                    certainty_after_write(written, buf.len()),
                    reason,
                    written as u64,
                    buf.len() as u64,
                    complete,
                    nonempty(&buf),
                    detail,
                );
            }
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if is_complete(&buf) {
                    return finish(
                        Certainty::ResponseReceived,
                        OneShotReason::Success,
                        written as u64,
                        buf.len() as u64,
                        true,
                        nonempty(&buf),
                        None,
                    );
                }
                if buf.len() >= host.budget.max_response_bytes {
                    // The cap stops the read; at the cap nothing further
                    // is admitted just to establish EOF, so completeness
                    // unproven at the cap stays incomplete.
                    return finish(
                        Certainty::ResponseReceived,
                        OneShotReason::ResponseCapped,
                        written as u64,
                        buf.len() as u64,
                        false,
                        nonempty(&buf),
                        Some(format!(
                            "the response passed the {}-byte cap",
                            host.budget.max_response_bytes
                        )),
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() < host.deadline {
                    // A poll slice elapsed with no bytes: the top of the
                    // loop re-checks cancel and the deadline.
                    continue;
                }
                return finish(
                    certainty_after_write(written, buf.len()),
                    OneShotReason::Deadline,
                    written as u64,
                    buf.len() as u64,
                    is_complete(&buf),
                    nonempty(&buf),
                    Some(format!("the response stalled: {e}")),
                );
            }
            Err(e) => {
                return finish(
                    certainty_after_write(written, buf.len()),
                    OneShotReason::Io,
                    written as u64,
                    buf.len() as u64,
                    is_complete(&buf),
                    nonempty(&buf),
                    Some(format!("read failed: {e}")),
                );
            }
        }
    }
}

/// The certainty of a call that wrote `written` request bytes and read
/// `read` response bytes.
fn certainty_after_write(written: usize, read: usize) -> Certainty {
    if read > 0 {
        Certainty::ResponseReceived
    } else if written > 0 {
        Certainty::PossiblySent
    } else {
        Certainty::NotStarted
    }
}

/// The final response in what was read, when any of it arrived.
fn nonempty(buf: &[u8]) -> Option<Arc<[u8]>> {
    let buf = &buf[final_start(buf)..];
    if buf.is_empty() {
        None
    } else {
        Some(Arc::from(buf))
    }
}

/// What the framing validator needs back: the request path for the scope
/// check. The error text is the journal's human context.
/// Why the prepared request bytes were refused before any network
/// activity. The detail reaches the journal as the error's display text.
#[derive(Debug, thiserror::Error)]
enum FramingError {
    #[error("the prepared request is empty")]
    Empty,
    #[error("the request head is not CRLF-terminated")]
    HeadNotCrlf,
    #[error("the request line {0:?} is not METHOD path HTTP/1.1")]
    BadRequestLine(String),
    #[error("method {0:?} is not one the one-shot port sends")]
    MethodNotSent(String),
    #[error(
        "the request target {0:?} is not origin-form; the one-shot port sends origin-form only"
    )]
    NotOriginForm(String),
    #[error("the request version {0:?} is not HTTP/1.1")]
    NotHttp11(String),
    #[error("HTTP/2 pseudo-headers are not HTTP/1.1 bytes")]
    PseudoHeader,
    #[error("the header line {0:?} is malformed")]
    MalformedHeader(String),
    #[error("the head holds a bare control byte; only CRLF separators are legal")]
    ControlByte,
    #[error("two Host headers")]
    DuplicateHost,
    #[error("two Content-Length headers")]
    DuplicateContentLength,
    #[error("Content-Length {0:?} is not a number")]
    BadContentLength(String),
    #[error("Transfer-Encoding is not sent by the one-shot port; identity bodies only")]
    TransferEncoding,
    #[error("no Host header")]
    MissingHost,
    #[error("the Host header {authority:?} does not name the target {host}:{port}")]
    HostMismatch {
        authority: String,
        host: String,
        port: u16,
    },
    #[error("Content-Length says {declared} but the prepared body is {actual} bytes")]
    LengthMismatch { declared: usize, actual: usize },
    #[error("{0} body bytes with no Content-Length")]
    BodyWithoutLength(usize),
}

/// The head's lines, split on CRLF pairs only: a bare CR or LF stays
/// inside its line, where the control-byte check finds it.
fn split_crlf(mut buf: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let Some(i) = util::find_sub(buf, b"\r\n") {
        out.push(&buf[..i]);
        buf = &buf[i + 2..];
    }
    out.push(buf);
    out
}

/// An address an agent must never reach unless the scope names it
/// directly (reviewer finding 7): loopback, private, link-local (the
/// cloud metadata address among them), multicast, unspecified and the
/// reserved ranges. A scoped name is not a grant to whatever the
/// resolver answers. Comparing against the scope is the caller's job.
fn is_local_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 0.0.0.0/8, "this host on this network" (the unspecified
            // address among it).
            o[0] == 0
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                // CGNAT 100.64/10.
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                // IETF protocol assignments 192.0.0/24.
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                // Benchmarking 198.18/15.
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                // Reserved 240/4.
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local fc00::/7.
                || (s[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10.
                || (s[0] & 0xffc0) == 0xfe80
                // Local-use IPv4/IPv6 translation 64:ff9b:1::/48 (RFC
                // 8215): the translator is the site's own, and the prefix
                // length that places the IPv4 address inside it is the
                // operator's choice (any RFC 6052 length), so the embedded
                // address cannot be read back. The whole prefix is local.
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
            {
                return true;
            }
            // Translation forms that carry an IPv4 address: the embedded
            // address decides (#1347 item 2).
            let embedded = if let Some(v4) = v6.to_ipv4_mapped() {
                Some(v4)
            } else if s[..6] == [0u16; 6] {
                // IPv4-compatible ::/96 (deprecated).
                Some(v4_from_segments(s[6], s[7]))
            } else if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0u16; 4] {
                // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052). The
                // network-specific prefixes of RFC 6052 (/32 to /96) are
                // carved from an operator's own global space: nothing in
                // the address marks one, so they cannot be told apart from
                // a plain global address without the operator's prefix
                // (#1353; decision recorded there).
                Some(v4_from_segments(s[6], s[7]))
            } else if s[0] == 0x2002 {
                // 6to4 2002::/16.
                Some(v4_from_segments(s[1], s[2]))
            } else {
                None
            };
            embedded.is_some_and(|v4| is_local_address(IpAddr::V4(v4)))
        }
    }
}

/// The IPv4 address two v6 segments hold, high segment first.
fn v4_from_segments(hi: u16, lo: u16) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

fn validate_framing(call: &OneShotCall) -> Result<String, FramingError> {
    let raw = &call.request;
    if raw.is_empty() {
        return Err(FramingError::Empty);
    }
    // Strict CRLF: a bare-LF head is an ambiguity this port does not
    // carry (CTO-D01's capture/forwarding separation).
    let Some(head_end) = util::find_sub(raw, b"\r\n\r\n").map(|i| i + 4) else {
        return Err(FramingError::HeadNotCrlf);
    };
    // Byte-level lines, split on CRLF pairs only. Any control byte left
    // inside a line - a bare CR or LF, a NUL, anything below space or DEL
    // - is an ambiguity this port refuses (reviewer finding 6): the
    // parser and a proxy ahead must never read two heads from one.
    let head_lines = split_crlf(&raw[..head_end - 4]);
    for line in &head_lines {
        if line.iter().any(|b| *b < 0x20 || *b == 0x7f) {
            return Err(FramingError::ControlByte);
        }
    }
    let mut lines = head_lines.iter().map(|l| String::from_utf8_lossy(l));
    let request_line = lines.next().unwrap_or_default();
    let parts: Vec<&str> = request_line.split(' ').collect();
    let [method, path, version] = parts.as_slice() else {
        return Err(FramingError::BadRequestLine(request_line.to_string()));
    };
    if method.is_empty() || method.eq_ignore_ascii_case("connect") {
        return Err(FramingError::MethodNotSent(method.to_string()));
    }
    if !path.starts_with('/') {
        return Err(FramingError::NotOriginForm(path.to_string()));
    }
    if *version != "HTTP/1.1" {
        return Err(FramingError::NotHttp11(version.to_string()));
    }
    let mut host_header = None;
    let mut content_length = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(':') {
            return Err(FramingError::PseudoHeader);
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(FramingError::MalformedHeader(line.to_string()));
        };
        // No whitespace in or around the name: "Host : x" lets a lenient
        // reader take a header the strict reader dropped.
        if name.is_empty() || name.bytes().any(|b| b == b' ' || b == b'\t') {
            return Err(FramingError::MalformedHeader(line.to_string()));
        }
        if name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err(FramingError::DuplicateHost);
            }
            host_header = Some(value.trim().to_string());
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(FramingError::DuplicateContentLength);
            }
            let Ok(n) = value.trim().parse::<usize>() else {
                return Err(FramingError::BadContentLength(value.to_string()));
            };
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(FramingError::TransferEncoding);
        }
    }
    let Some(authority) = host_header else {
        return Err(FramingError::MissingHost);
    };
    let (hh, hp) = super::hist::split_h_p(&authority, 80);
    if !hh.eq_ignore_ascii_case(&call.target.host) || hp != call.target.port {
        return Err(FramingError::HostMismatch {
            authority,
            host: call.target.host.clone(),
            port: call.target.port,
        });
    }
    let body_len = raw.len() - head_end;
    match content_length {
        Some(n) if n != body_len => Err(FramingError::LengthMismatch {
            declared: n,
            actual: body_len,
        }),
        None if body_len > 0 => Err(FramingError::BodyWithoutLength(body_len)),
        _ => Ok(path.to_string()),
    }
}

/// Where the final response starts: past the interim heads that have fully
/// arrived (RFC 9110 15.2: every 1xx but 101 is interim and a further head
/// follows; 101 Switching Protocols is final).
fn final_start(buf: &[u8]) -> usize {
    let mut start = 0;
    while let Some(len) = util::find_sub(&buf[start..], b"\r\n\r\n").map(|i| i + 4) {
        let parts = util::parse_http(&buf[start..start + len]);
        let status: u16 = parts.status.parse().unwrap_or(0);
        if !(100..200).contains(&status) || status == 101 {
            break;
        }
        start += len;
    }
    start
}

/// The final response's head: its end offset in `buf` and its parsed
/// parts, or None while it has not fully arrived.
fn final_head(buf: &[u8]) -> Option<(usize, util::HttpParts)> {
    let start = final_start(buf);
    let end = util::find_sub(&buf[start..], b"\r\n\r\n").map(|i| start + i + 4)?;
    Some((end, util::parse_http(&buf[start..end])))
}

/// The response in `buf` is complete per its own framing. A response
/// that carries no body by definition - the answer to HEAD, a 1xx, a 204
/// or a 304 - is complete at the end of its head, so a keep-alive server
/// never stalls the port waiting for bytes that cannot come (reviewer
/// finding 3). Otherwise the head and exactly the framed body: chunked
/// when Transfer-Encoding says so, because Transfer-Encoding beats
/// Content-Length (RFC 9112 6.3), or exactly the Content-Length body.
/// Lengthless responses are never complete this way; they complete on
/// the peer's EOF, which prepared requests should force with
/// `Connection: close` - the port sends the prepared bytes exactly and
/// adds no header of its own.
fn framing_complete(buf: &[u8], head_method: bool) -> bool {
    let Some((head_end, parts)) = final_head(buf) else {
        return false;
    };
    let status: u16 = parts.status.parse().unwrap_or(0);
    if head_method || (100..200).contains(&status) || status == 204 || status == 304 {
        return true;
    }
    let body = &buf[head_end..];
    let chunked = parts
        .headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
    if chunked {
        return webprobe_codec::codec::decode_chunked(body)
            .map(|(_, used)| used == body.len())
            .unwrap_or(false);
    }
    for (name, value) in &parts.headers {
        if name.eq_ignore_ascii_case("content-length") {
            let Ok(n) = value.trim().parse::<usize>() else {
                return false;
            };
            return body.len() >= n;
        }
    }
    false
}

/// The response in `buf` carries no length at all: it ends at EOF.
fn lengthless(buf: &[u8]) -> bool {
    let Some((_, parts)) = final_head(buf) else {
        return false;
    };
    !parts.headers.iter().any(|(n, _)| {
        n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::scope_rules::{AdvancedScopeRule, ScopeProtocol, ScopeRule};
    use std::net::TcpListener;

    /// One accepted connection's received bytes, for assertions.
    type Capture = Arc<Mutex<Vec<u8>>>;

    /// A loopback origin that accepts exactly one connection, reads the
    /// request head plus any Content-Length body, then runs `respond`.
    fn fixture(
        respond: impl FnOnce(&mut TcpStream) + Send + 'static,
    ) -> (u16, Capture, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let got: Capture = Arc::new(Mutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
            let mut buf = [0u8; 8192];
            let mut req = Vec::new();
            let head_at = loop {
                let n = s.read(&mut buf).unwrap_or(0);
                req.extend_from_slice(&buf[..n]);
                if let Some(i) = util::find_sub(&req, b"\r\n\r\n") {
                    break i + 4;
                }
                if n == 0 {
                    break req.len();
                }
            };
            let head = util::parse_http(&req[..head_at]);
            let cl: usize = head
                .headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
            while req.len() < head_at + cl {
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            *got2.lock() = req;
            respond(&mut s);
        });
        (port, got, t)
    }

    fn ctx(scope: ScopeRules, budget: usize, secs: u64) -> HostContext {
        HostContext {
            scope,
            scope_rev: 1,
            cancel: Arc::new(AtomicBool::new(false)),
            deadline: Instant::now() + Duration::from_secs(secs),
            budget: StepBudget {
                max_response_bytes: budget,
            },
        }
    }

    fn scoped(port: u16) -> ScopeRules {
        // Advanced mode with the port named: the port checkpoint fails
        // closed on a non-default port unless a scope rule names it (CEO
        // ruling on the #1345 review's finding 1).
        ScopeRules::with_advanced(
            vec![],
            vec![AdvancedScopeRule::from_url(&format!("http://127.0.0.1:{port}/"), true).unwrap()],
            true,
        )
    }

    fn call(id: &str, port: u16, request: &str) -> OneShotCall {
        OneShotCall {
            task: 1,
            id: id.into(),
            project: "p".into(),
            target: TargetOrigin {
                https: false,
                host: "127.0.0.1".into(),
                port,
            },
            request: request.as_bytes().to_vec(),
        }
    }

    fn get_request(port: u16) -> String {
        format!("GET /x?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
    }

    #[test]
    fn exact_bytes_reach_the_origin_and_the_response_is_recorded() {
        let (port, got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .unwrap();
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let req = get_request(port);
        let outcome = execute(
            &shared,
            &log,
            &call("c1", port, &req),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(*got.lock(), req.as_bytes(), "byte-exact send");
        assert_eq!(outcome.certainty, Certainty::ResponseReceived);
        assert_eq!(outcome.reason, OneShotReason::Success);
        assert!(outcome.complete);
        assert_eq!(outcome.bytes_written, req.len() as u64);
        let resp = outcome.response.unwrap();
        assert_eq!(&*resp, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        assert_eq!(outcome.bytes_read, resp.len() as u64);
    }

    #[test]
    fn the_cookie_jar_is_not_substituted() {
        let (port, got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let shared = Shared::new();
        shared
            .session
            .cookie_jar
            .lock()
            .cookies
            .push(webprobe_session::cookie_jar::Cookie {
                domain: "127.0.0.1".into(),
                host_only: true,
                path: "/".into(),
                name: "session".into(),
                value: "SECRET".into(),
                secure: false,
                expires: None,
            });
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("c2", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::Success);
        assert!(
            !String::from_utf8_lossy(&got.lock()).contains("SECRET"),
            "the jar's cookie must not appear on the agent path"
        );
    }

    #[test]
    fn out_of_scope_is_rejected_before_any_network_activity() {
        // The fixture would accept, but nothing may reach it: the task
        // scope names another origin entirely.
        let (port, _got, _t) = fixture(|_s| {
            panic!("an out-of-scope call must never connect");
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let mut other = ScopeRules::default();
        // Simple-mode origin rules match by scheme and host and ignore the
        // port, so the other origin has to be another host.
        other.add_origin(false, "10.255.255.1", 80);
        let outcome = execute(
            &shared,
            &log,
            &call("c3", port, &get_request(port)),
            &ctx(other, 65536, 10),
        );
        assert_eq!(outcome.reason, OneShotReason::ScopeRejected);
        assert_eq!(outcome.certainty, Certainty::NotStarted);
        assert_eq!(outcome.bytes_written, 0);
        // The listener thread keeps waiting; do not join it.
    }

    #[test]
    fn https_is_unsupported_before_any_network_activity() {
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let mut c = call("c4", 1, "GET / HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n");
        c.target.https = true;
        let outcome = execute(&shared, &log, &c, &ctx(ScopeRules::default(), 65536, 10));
        assert_eq!(outcome.reason, OneShotReason::Unsupported);
        assert_eq!(outcome.certainty, Certainty::NotStarted);
    }

    #[test]
    fn cancelled_before_anything_writes_nothing() {
        let (port, _got, _t) = fixture(|_s| {
            panic!("a cancelled call must never connect");
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let host = ctx(scoped(port), 65536, 10);
        host.cancel.store(true, Ordering::SeqCst);
        let outcome = execute(&shared, &log, &call("c5", port, &get_request(port)), &host);
        assert_eq!(outcome.reason, OneShotReason::Cancelled);
        assert_eq!(outcome.certainty, Certainty::NotStarted);
        assert_eq!(outcome.bytes_written, 0);
    }

    #[test]
    fn a_past_deadline_is_deadline_not_started() {
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let mut host = ctx(scoped(1), 65536, 10);
        host.deadline = Instant::now() - Duration::from_secs(1);
        let outcome = execute(&shared, &log, &call("c6", 1, &get_request(1)), &host);
        assert_eq!(outcome.reason, OneShotReason::Deadline);
        assert_eq!(outcome.certainty, Certainty::NotStarted);
    }

    #[test]
    fn a_lost_response_is_possibly_sent_and_never_retried() {
        let accepts = Arc::new(Mutex::new(0usize));
        let accepts2 = Arc::clone(&accepts);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            *accepts2.lock() += 1;
            let mut buf = [0u8; 4096];
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.read(&mut buf);
            // Close without answering: the request may have had effects.
            drop(s);
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("c7", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(outcome.certainty, Certainty::PossiblySent);
        assert_eq!(outcome.bytes_written, get_request(port).len() as u64);
        assert_eq!(outcome.bytes_read, 0);
        assert!(outcome.response.is_none());
        assert!(!outcome.complete);
        assert_eq!(*accepts.lock(), 1, "the port never retries");
    }

    #[test]
    fn a_repeated_call_id_returns_the_recorded_outcome() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let first = execute(
            &shared,
            &log,
            &call("dup", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(first.reason, OneShotReason::Success);
        // The same id and args again: the recorded outcome stands in, and
        // nothing is sent (the fixture is gone; a real send would fail).
        let second = execute(
            &shared,
            &log,
            &call("dup", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        assert_eq!(second.reason, OneShotReason::Success);
        assert_eq!(second.bytes_read, first.bytes_read, "the recorded outcome");
    }

    #[test]
    fn an_unrecordable_intent_prevents_dispatch() {
        struct Broken;
        impl IntentLog for Broken {
            fn reserve(&self, _call: &OneShotCall) -> Result<Option<OneShotOutcome>, IntentError> {
                Err(IntentError::Store("disk full".into()))
            }
            fn record(&self, _outcome: &OneShotOutcome) {}
        }
        let (port, _got, _t) = fixture(|_s| {
            panic!("an unrecorded intent must never dispatch");
        });
        let shared = Shared::new();
        let outcome = execute(
            &shared,
            &Broken,
            &call("c9", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        assert_eq!(outcome.reason, OneShotReason::Io);
        assert_eq!(outcome.certainty, Certainty::NotStarted);
        assert!(
            outcome.detail.as_deref().unwrap().contains("disk full"),
            "{:?}",
            outcome.detail
        );
    }

    #[test]
    fn a_response_over_the_cap_is_capped_and_incomplete() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
                .unwrap();
            s.write_all(&[b'x'; 40000]).unwrap();
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("c10", port, &get_request(port)),
            &ctx(scoped(port), 4096, 10),
        );
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::ResponseCapped);
        assert_eq!(outcome.certainty, Certainty::ResponseReceived);
        assert!(!outcome.complete);
        assert_eq!(outcome.bytes_read, 4096);
    }

    #[test]
    fn a_truncated_body_is_received_but_incomplete() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
                .unwrap();
            // EOF with 95 bytes owed.
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("c11", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(outcome.certainty, Certainty::ResponseReceived);
        assert_eq!(outcome.reason, OneShotReason::Io);
        assert!(!outcome.complete);
    }

    #[test]
    fn a_lengthless_response_completes_on_clean_eof() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\nbody until close")
                .unwrap();
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("c12", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::Success);
        assert!(outcome.complete);
    }

    #[test]
    fn framing_refusals_happen_before_any_network_activity() {
        let shared = Shared::new();
        for (id, req, why) in [
            (
                "f1",
                "GET /x HTTP/1.1\r\nHost: 127.0.0.1:1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                "chunked",
            ),
            (
                "f2",
                "POST /x HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
                "two CL",
            ),
            (
                "f3",
                "POST /x HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: 5\r\n\r\nxy",
                "CL mismatch",
            ),
            ("f4", "GET /x HTTP/1.1\r\n\r\n", "no Host"),
            (
                "f5",
                "GET /x HTTP/1.1\r\nHost: other.test:1\r\n\r\n",
                "Host mismatch",
            ),
            (
                "f6",
                ":method: GET\r\n:path: /x\r\n\r\n",
                "h2 pseudo-headers",
            ),
            ("f7", "GET /x HTTP/1.1\nHost: 127.0.0.1:1\n\n", "bare LF"),
            (
                "f9",
                "GET /x HTTP/1.1\r\nX-A: b\nc\r\nHost: 127.0.0.1:1\r\n\r\n",
                "bare LF inside a header line",
            ),
            (
                "f10",
                "GET /x HTTP/1.1\r\nHost: 127.0.0.1:1\r\nX-N: \x00\r\n\r\n",
                "NUL in a header value",
            ),
            (
                "f11",
                "GET /x HTTP/1.1\r\nHost : 127.0.0.1:1\r\n\r\n",
                "whitespace before the colon",
            ),
            (
                "f8",
                "GET /x HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\nSTRAY",
                "body without CL",
            ),
        ] {
            let log = MemoryIntentLog::default();
            let outcome = execute(
                &shared,
                &log,
                &call(id, 1, req),
                &ctx(ScopeRules::default(), 65536, 10),
            );
            assert_eq!(outcome.reason, OneShotReason::FramingRejected, "{why}");
            assert_eq!(outcome.certainty, Certainty::NotStarted, "{why}");
        }
    }

    #[test]
    fn a_non_default_port_the_scope_does_not_name_is_refused_before_the_wire() {
        let (port, got, _t) = fixture(|_s| {
            panic!("a port the scope does not name must never connect");
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        // Simple mode: the rule is for every port of the host, and a rule that
        // does not name the port matches nothing on a non-default port (CEO
        // ruling on the #1345 review's finding 1).
        let simple = ScopeRules::new(vec![ScopeRule::include("http://127.0.0.1", false)]);
        assert!(simple.in_scope_exchange(false, "127.0.0.1", port, "/"));
        let outcome = execute(
            &shared,
            &log,
            &call("p1", port, &get_request(port)),
            &ctx(simple, 65536, 10),
        );
        assert_eq!(outcome.reason, OneShotReason::ScopeRejected);
        assert_eq!(outcome.certainty, Certainty::NotStarted);
        assert_eq!(outcome.bytes_written, 0);
        assert!(got.lock().is_empty(), "nothing reached the origin");
        // The listener thread keeps waiting; do not join it.
    }

    #[test]
    fn the_port_checkpoint_names_only_explicit_ports() {
        let mut simple = ScopeRules::default();
        simple.add_origin(false, "127.0.0.1", 80);
        // Default ports are scheme-implied and need no rule.
        assert!(simple.include_names_port(false, "127.0.0.1", 80, "/"));
        assert!(simple.include_names_port(true, "127.0.0.1", 443, "/"));
        // A rule without its port: nothing on a non-default port.
        assert!(!simple.include_names_port(false, "127.0.0.1", 8080, "/"));
        simple.add_origin(false, "127.0.0.1", 8080);
        assert!(simple.include_names_port(false, "127.0.0.1", 8080, "/"));
        assert!(!simple.include_names_port(false, "127.0.0.1", 9090, "/"));
        // An advanced rule names its port.
        let adv = ScopeRules::with_advanced(
            vec![],
            vec![AdvancedScopeRule::from_url("http://127.0.0.1:8080/", true).unwrap()],
            true,
        );
        assert!(adv.include_names_port(false, "127.0.0.1", 8080, "/x"));
        assert!(!adv.include_names_port(false, "127.0.0.1", 9090, "/x"));
        // An advanced rule with an empty port expression matches nothing
        // on a non-default port either (fail closed).
        let blank_port = ScopeRules::with_advanced(
            vec![],
            vec![AdvancedScopeRule {
                enabled: true,
                include: true,
                protocol: ScopeProtocol::Any,
                host: "^127\\.0\\.0\\.1$".into(),
                port: String::new(),
                file: String::new(),
            }],
            true,
        );
        assert!(!blank_port.include_names_port(false, "127.0.0.1", 8080, "/"));
    }

    #[test]
    fn a_reused_id_with_different_bytes_is_refused_not_replayed() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let first = execute(
            &shared,
            &log,
            &call("r1", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(first.reason, OneShotReason::Success);
        let other = format!("GET /other HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let second = execute(
            &shared,
            &log,
            &call("r1", port, &other),
            &ctx(scoped(port), 65536, 10),
        );
        assert_eq!(second.certainty, Certainty::NotStarted);
        assert!(
            second
                .detail
                .as_deref()
                .unwrap()
                .contains("different request or target"),
            "{:?}",
            second.detail
        );
        // The recorded outcome still replays for the same bytes.
        let third = execute(
            &shared,
            &log,
            &call("r1", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        assert_eq!(third.reason, OneShotReason::Success);
        assert_eq!(third.bytes_read, first.bytes_read);
    }

    #[test]
    fn a_bodiless_status_completes_at_the_head() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            // Keep-alive: the socket stays open; the port must not wait
            // for an EOF that cannot come.
            std::thread::sleep(Duration::from_secs(6));
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let t0 = Instant::now();
        let outcome = execute(
            &shared,
            &log,
            &call("b1", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        // Measured before the join: the fixture sleeps 6s, so an elapsed
        // read after it could never pass.
        let elapsed = t0.elapsed();
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::Success);
        assert!(outcome.complete);
        assert_eq!(
            &*outcome.response.unwrap(),
            b"HTTP/1.1 204 No Content\r\n\r\n"
        );
        assert!(elapsed < Duration::from_secs(4), "no waiting for EOF");
    }

    #[test]
    fn a_head_response_completes_at_the_head() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
                .unwrap();
            std::thread::sleep(Duration::from_secs(6));
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let req = format!("HEAD /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let t0 = Instant::now();
        let outcome = execute(
            &shared,
            &log,
            &call("b2", port, &req),
            &ctx(scoped(port), 65536, 10),
        );
        // Measured before the join: the fixture sleeps 6s, so an elapsed
        // read after it could never pass.
        let elapsed = t0.elapsed();
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::Success);
        assert!(outcome.complete);
        assert_eq!(
            &*outcome.response.unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"
        );
        assert!(elapsed < Duration::from_secs(4), "no waiting for EOF");
    }

    #[test]
    fn transfer_encoding_beats_content_length() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .unwrap();
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("b3", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::Success);
        assert!(
            outcome.complete,
            "chunked framing decides, not the stale Content-Length"
        );
    }

    #[test]
    fn a_zero_response_cap_reports_nothing_received() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("b4", port, &get_request(port)),
            &ctx(scoped(port), 0, 10),
        );
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::ResponseCapped);
        assert_eq!(outcome.certainty, Certainty::PossiblySent);
        assert!(outcome.response.is_none());
    }

    #[test]
    fn a_scoped_name_resolving_to_a_local_address_is_refused_before_the_wire() {
        let (port, got, _t) = fixture(|_s| {
            panic!("a name resolving to an unscoped local address must never connect");
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        // The task scope names localhost and its port: the name and port
        // checks pass. Resolution reaches 127.0.0.1, which the scope does
        // not name directly (reviewer finding 7).
        let scope = ScopeRules::with_advanced(
            vec![],
            vec![AdvancedScopeRule::from_url(&format!("http://localhost:{port}/"), true).unwrap()],
            true,
        );
        let req = format!("GET /x HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
        let mut c = call("l1", port, &req);
        c.target.host = "localhost".into();
        let outcome = execute(&shared, &log, &c, &ctx(scope, 65536, 10));
        assert_eq!(outcome.reason, OneShotReason::ScopeRejected);
        assert_eq!(outcome.certainty, Certainty::NotStarted);
        assert!(got.lock().is_empty(), "nothing reached the origin");
        // The listener thread keeps waiting; do not join it.
    }

    #[test]
    fn an_interim_1xx_head_is_not_the_final_answer() {
        let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
        // The interim head alone is not a complete response.
        assert!(!framing_complete(interim, false));
        // The final head and body after it are.
        let mut full = interim.to_vec();
        full.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        assert!(framing_complete(&full, false));
        // 101 is final: complete at its head.
        assert!(framing_complete(
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            false
        ));
        // A lengthless final response behind an interim head still ends
        // at EOF, not at the interim head.
        let mut len = interim.to_vec();
        len.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\nbody until close");
        assert!(lengthless(&len));
        assert!(!framing_complete(&len, false));
    }

    #[test]
    fn an_interim_continue_is_read_through_to_the_final_response() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .unwrap();
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("i1", port, &get_request(port)),
            &ctx(scoped(port), 65536, 10),
        );
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::Success);
        assert!(outcome.complete);
        assert_eq!(
            &*outcome.response.unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
        );
        assert_eq!(outcome.bytes_read, 68, "the interim head was read too");
    }

    #[test]
    fn the_local_address_policy_covers_translation_forms() {
        use std::net::{IpAddr, Ipv4Addr};
        // 0.0.0.0/8.
        assert!(is_local_address(IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3))));
        // v4-mapped.
        assert!(is_local_address(
            "::ffff:127.0.0.1".parse::<IpAddr>().unwrap()
        ));
        // IPv4-compatible ::/96.
        assert!(is_local_address("::10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!is_local_address("::8.8.8.8".parse::<IpAddr>().unwrap()));
        // NAT64 64:ff9b::/96.
        assert!(is_local_address(
            "64:ff9b::127.0.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_local_address(
            "64:ff9b::8.8.8.8".parse::<IpAddr>().unwrap()
        ));
        // Local-use translation 64:ff9b:1::/48 (RFC 8215), whatever the
        // embedding length: /48 to /96 forms of 8.8.8.8 and 127.0.0.1.
        for a in [
            "64:ff9b:1::",
            "64:ff9b:1:808:8:800::",
            "64:ff9b:1:0:808:808::",
            "64:ff9b:1:0:8:808:800::",
            "64:ff9b:1::808:808",
            "64:ff9b:1::127.0.0.1",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(is_local_address(a.parse::<IpAddr>().unwrap()), "{a}");
        }
        // Next to it, outside the /48: 64:ff9b:2:: and 64:ff9b:0:1:: are
        // plain global addresses (neither the /96 nor the /48).
        assert!(!is_local_address("64:ff9b:2::".parse::<IpAddr>().unwrap()));
        assert!(!is_local_address(
            "64:ff9b:0:1::808:808".parse::<IpAddr>().unwrap()
        ));
        // 6to4 2002::/16: 2002:7f00:0001:: embeds 127.0.0.1.
        assert!(is_local_address(
            "2002:7f00:0001::".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_local_address(
            "2002:0808:0808::".parse::<IpAddr>().unwrap()
        ));
        // Plain global v6 stays reachable.
        assert!(!is_local_address(
            "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
        ));
    }

    #[test]
    fn every_refusal_is_journaled_and_replays_under_its_id() {
        use std::sync::atomic::AtomicUsize;
        struct Counting {
            inner: MemoryIntentLog,
            reserves: AtomicUsize,
            records: AtomicUsize,
        }
        impl IntentLog for Counting {
            fn reserve(&self, call: &OneShotCall) -> Result<Option<OneShotOutcome>, IntentError> {
                self.reserves.fetch_add(1, Ordering::SeqCst);
                self.inner.reserve(call)
            }
            fn record(&self, outcome: &OneShotOutcome) {
                self.records.fetch_add(1, Ordering::SeqCst);
                self.inner.record(outcome);
            }
        }
        let shared = Shared::new();
        let log = Counting {
            inner: MemoryIntentLog::default(),
            reserves: AtomicUsize::new(0),
            records: AtomicUsize::new(0),
        };
        // No Host header: refused, and the refusal is journaled (one id,
        // one recorded outcome - send or refusal - forever).
        let bad = "GET /x HTTP/1.1\r\n\r\n";
        let first = execute(
            &shared,
            &log,
            &call("j1", 1, bad),
            &ctx(ScopeRules::default(), 65536, 10),
        );
        assert_eq!(first.reason, OneShotReason::FramingRejected);
        assert_eq!(
            log.records.load(Ordering::SeqCst),
            1,
            "the refusal is journaled"
        );
        // The same id and bytes replay the recorded refusal.
        let second = execute(
            &shared,
            &log,
            &call("j1", 1, bad),
            &ctx(ScopeRules::default(), 65536, 10),
        );
        assert_eq!(second.reason, OneShotReason::FramingRejected);
        assert_eq!(
            log.records.load(Ordering::SeqCst),
            1,
            "replayed, not re-journaled"
        );
        // Different bytes under the same id conflict, and the conflict
        // overwrites nothing.
        let third = execute(
            &shared,
            &log,
            &call("j1", 1, "GET /y HTTP/1.1\r\n\r\n"),
            &ctx(ScopeRules::default(), 65536, 10),
        );
        assert!(
            third
                .detail
                .as_deref()
                .unwrap()
                .contains("different request or target"),
            "{:?}",
            third.detail
        );
        assert_eq!(log.records.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_stalled_lengthless_response_ends_at_the_deadline() {
        let (port, _got, t) = fixture(|s| {
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\nno length, held open")
                .unwrap();
            // Hold the socket open past the call's deadline.
            std::thread::sleep(Duration::from_secs(5));
        });
        let shared = Shared::new();
        let log = MemoryIntentLog::default();
        let outcome = execute(
            &shared,
            &log,
            &call("c13", port, &get_request(port)),
            &ctx(scoped(port), 65536, 1),
        );
        t.join().unwrap();
        assert_eq!(outcome.reason, OneShotReason::Deadline);
        assert_eq!(outcome.certainty, Certainty::ResponseReceived);
        assert!(!outcome.complete);
        assert!(outcome.response.is_some());
    }
}
