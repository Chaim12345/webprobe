//! `agent.send_one` (F-22 D1, design 5.3): the CTO-D04 one-shot port.
//! Exact request bytes to an explicit scheme/host/port in the task
//! scope; no jar, session rules, macros, redirects, retries or
//! extension hooks. The exchange lands in the proxy history tagged to
//! the task, so the evidence trail is the ordinary one.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use webprobe_support::hist::HistEntry;
use webprobe_support::util;

use crate::net::ScopeRules;
use crate::net::Shared;
use crate::net::oneshot::{
    Certainty, HostContext, IntentLog, OneShotCall, OneShotOutcome, StepBudget, TargetOrigin,
    execute,
};

use super::{ToolResult, redact_for_model};

/// The task state a send needs: its scope snapshot, live cancel token
/// (the port polls it before each stage and between read slices, so a
/// cancel aborts an in-flight send instead of waiting out the wall;
/// reviewer, #1373 r1), deadline, intent log and id. The loop owns one
/// per task.
pub struct SendContext<'a> {
    pub task: u64,
    pub project: &'a str,
    pub scope: &'a ScopeRules,
    pub cancel: &'a Arc<AtomicBool>,
    pub deadline: Instant,
    pub budget: StepBudget,
    pub log: &'a dyn IntentLog,
}

/// Args: `https` (bool), `host`, `port`, `request_b64` (the exact
/// request bytes, standard base64: JSON strings cannot carry arbitrary
/// bytes). The response is journaled by the port (one id, one recorded
/// outcome, forever) and pushed to the proxy history tagged to the
/// task; the model sees the certainty ladder, byte counts and a redacted
/// slice.
pub fn send_one(
    shared: &Shared,
    ctx: &SendContext<'_>,
    args: &serde_json::Value,
    call_id: &str,
) -> ToolResult {
    let parsed = parse_args(args);
    let (https, host, port, request) = match parsed {
        Ok(v) => v,
        Err(e) => {
            return ToolResult {
                result: "rejected:bad_args".into(),
                context: e.to_string(),
                history: vec![],
                sends: None,
            };
        }
    };
    send_request(shared, ctx, https, host, port, request, call_id)
}

/// One request through the one-shot port under the task's scope: what
/// `agent.send_one` runs once and `intruder.attack` runs per payload
/// (#1388). `call_id` is the intent id: one id, one recorded outcome.
pub fn send_request(
    shared: &Shared,
    ctx: &SendContext<'_>,
    https: bool,
    host: String,
    port: u16,
    request: Vec<u8>,
    call_id: &str,
) -> ToolResult {
    // The rails' scope gate, naming the task; the port re-runs its own
    // checkpoints (name, port, resolved addresses) at the wire.
    let path = path_of(&request).unwrap_or_else(|| "/".into());
    let in_scope = ctx.scope.has_includes()
        && ctx.scope.in_scope_exchange(https, &host, port, &path)
        && ctx.scope.include_names_port(https, &host, port, &path);
    if !in_scope {
        return ToolResult {
            result: "denied:out_of_scope".into(),
            context: format!(
                "{}://{host}:{port} is outside the agent task's scope",
                if https { "https" } else { "http" }
            ),
            history: vec![],
            sends: None,
        };
    }
    // The intent id is the ToolCall's own id: one id, one recorded
    // outcome (send or refusal), forever - a refused call reserves its
    // id and a corrected request mints a new one (#1347, CEO ruling).
    let call = OneShotCall {
        task: ctx.task,
        id: call_id.to_string(),
        project: ctx.project.to_string(),
        target: TargetOrigin {
            https,
            host: host.clone(),
            port,
        },
        request,
    };
    // The task's LIVE cancel flag, not a snapshot: the port polls it
    // before each stage and between read slices, so a cancel from the
    // card aborts even a hung send (reviewer, #1373 r1).
    let host_ctx = HostContext {
        scope: ctx.scope.clone(),
        scope_rev: 1,
        cancel: ctx.cancel.clone(),
        deadline: ctx.deadline,
        budget: ctx.budget,
    };
    let outcome = execute(shared, ctx.log, &call, &host_ctx);
    let history = record_exchange(shared, ctx, &call, &outcome);
    let certainty = match outcome.certainty {
        Certainty::NotStarted => "not_started",
        Certainty::PossiblySent => "possibly_sent",
        Certainty::ResponseReceived => "response_received",
    };
    let mut context = format!(
        "send {}: {:?}; wrote {} bytes, read {} bytes; complete={}",
        call.id, outcome.reason, outcome.bytes_written, outcome.bytes_read, outcome.complete
    );
    if let Some(detail) = &outcome.detail {
        context.push_str(&format!("; {detail}"));
    }
    if let Some(resp) = &outcome.response {
        let text = String::from_utf8_lossy(resp);
        context.push_str(&format!("\n--- response ---\n{}", redact_for_model(&text)));
    }
    ToolResult {
        result: certainty.into(),
        context,
        history: history.into_iter().collect(),
        sends: None,
    }
}

/// Why `agent.send_one` args are not runnable. Typed; the model sees
/// the display text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum BadSendArgs {
    #[error("send_one needs a host")]
    NoHost,
    #[error("send_one needs a port 1-65535")]
    NoPort,
    #[error("send_one needs request_b64")]
    NoRequest,
    #[error("request_b64: {0}")]
    BadBase64(String),
}

pub(super) fn parse_args(
    args: &serde_json::Value,
) -> Result<(bool, String, u16, Vec<u8>), BadSendArgs> {
    let https = args
        .get("https")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let host = args
        .get("host")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let port = args
        .get("port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|p| u16::try_from(p).ok());
    let request = args
        .get("request_b64")
        .and_then(serde_json::Value::as_str)
        .map(util::b64_decode);
    match (host.is_empty(), port, request) {
        (true, _, _) => Err(BadSendArgs::NoHost),
        (_, None, _) => Err(BadSendArgs::NoPort),
        (_, _, None) => Err(BadSendArgs::NoRequest),
        (_, _, Some(Err(e))) => Err(BadSendArgs::BadBase64(e)),
        (false, Some(port), Some(Ok(request))) => Ok((https, host.to_string(), port, request)),
    }
}

/// The request path, for the rails' scope gate; the port validates the
/// whole head itself.
pub(super) fn path_of(request: &[u8]) -> Option<String> {
    let head_end = util::find_sub(request, b"\r\n")?;
    let line = String::from_utf8_lossy(&request[..head_end]);
    line.split(' ').nth(1).map(str::to_string)
}

/// The exchange in the proxy history, tagged to the task (design 5.3:
/// the evidence trail is the ordinary one). Returns the history id when
/// anything was written or read.
fn record_exchange(
    shared: &Shared,
    ctx: &SendContext<'_>,
    call: &OneShotCall,
    outcome: &OneShotOutcome,
) -> Option<u64> {
    if outcome.bytes_written == 0 && outcome.response.is_none() {
        return None;
    }
    // The shared history id counter, as live capture mints them:
    // max_id()+1 races with the proxy and corrupts journal evidence
    // refs and Logger mirror dedup (reviewer, #1354 r1).
    let id = shared.ids.next_id.fetch_add(1, Ordering::SeqCst);
    let parts = util::parse_http(&call.request);
    let status = outcome
        .response
        .as_ref()
        .map(|r| util::parse_http(r).status)
        .unwrap_or_default();
    let entry = HistEntry {
        id,
        ts: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        method: parts.method.clone(),
        host: call.target.host.clone(),
        port: call.target.port,
        https: call.target.https,
        path: if parts.path.is_empty() {
            "/".into()
        } else {
            parts.path.clone()
        },
        status,
        resp_len: outcome.bytes_read as usize,
        req_raw: webprobe_support::body::Body::from(call.request.clone()),
        resp_raw: outcome
            .response
            .as_ref()
            .map(|r| webprobe_support::body::Body::from(r.to_vec())),
        note: Some(format!("agent task {}", ctx.task)),
        highlight: None,
        timing: None,
        // F-26 (#1317, #1346): stable item identity at capture when the
        // team-server feature is built in, as live capture assigns it.
        #[cfg(feature = "f26")]
        item_uuid: Some(webprobe_support::ids::new_item_uuid()),
        #[cfg(not(feature = "f26"))]
        item_uuid: None,
        audited: false,
        params: parts.path.contains('?'),
        edited: false,
        orig_req: None,
        orig_resp: None,
        extension: String::new(),
        title: String::new(),
        cookies: String::new(),
        listener_port: 0,
        ip: String::new(),
        diffs: 0,
    };
    // push_history, as live capture does: the front end wakes and the
    // new row shows without a refresh.
    shared.push_history(entry);
    Some(id)
}

#[cfg(test)]
mod tests {
    //! #1373 r1 item 3: a cancel from the card reaches an in-flight
    //! send through the live flag; a hung response aborts between read
    //! slices instead of waiting out the wall.

    use std::io::Read;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    use crate::net::oneshot::MemoryIntentLog;

    use super::*;

    /// The lab app: one connection, the request read, the cancel posted,
    /// then silence until the client hangs up. The send is hung mid-read
    /// with the cancel already posted; it must abort on the flag, not on
    /// an EOF or the wall. No sleeps: the flag is set strictly after the
    /// request bytes arrive, and the read slices (READ_POLL) bound the
    /// wait. The elapsed guard is captured before the fixture joins.
    #[test]
    fn a_cancel_mid_send_aborts_the_hung_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_server = cancel.clone();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let got = buf[..n].to_vec();
            cancel_server.store(true, Ordering::SeqCst);
            // Hold the connection open, unanswered, until the client
            // hangs up: the send must end on the cancel, not on an EOF.
            let mut sink = [0u8; 64];
            let _ = s.read(&mut sink);
            got
        });
        let shared = Shared::new();
        let scope = crate::agent::r#loop::build_scope(&[format!("http://127.0.0.1:{port}/")]);
        let log = MemoryIntentLog::default();
        let ctx = SendContext {
            task: 1,
            project: "p",
            scope: &scope,
            cancel: &cancel,
            deadline: Instant::now() + Duration::from_secs(30),
            budget: StepBudget {
                max_response_bytes: 64 * 1024,
            },
            log: &log,
        };
        // The request head names the target, port included: the port's
        // framing check refuses a Host that does not.
        let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let args = serde_json::json!({
            "https": false,
            "host": "127.0.0.1",
            "port": port,
            "request_b64": util::b64_encode(request.as_bytes()),
        });
        let started = Instant::now();
        let out = send_one(&shared, &ctx, &args, "c1");
        let elapsed = started.elapsed();
        // Outcome first: an early refusal (scope, args) fails here with
        // its reason instead of hanging the fixture's join below.
        assert_eq!(out.result, "possibly_sent", "{}", out.context);
        assert!(
            out.context.contains("cancelled while reading"),
            "{}",
            out.context
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "a cancelled hung send must not run to the wall: {elapsed:?}"
        );
        let got = server.join().unwrap();
        assert!(
            got.starts_with(b"GET / "),
            "the request reached the lab app"
        );
    }
}
