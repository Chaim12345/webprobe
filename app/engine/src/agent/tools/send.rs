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

/// Args: `https` (bool), `host`, `port`, and the exact request bytes as
/// either `request_b64` (standard base64, the precise channel: JSON
/// strings cannot carry arbitrary bytes) or `request` (UTF-8 text;
/// every LF in the head becomes CRLF, because models write plain text but
/// the wire speaks CRLF). The response is journaled by the port (one id, one
/// recorded outcome, forever) and pushed to the proxy history tagged to
/// the task; the model sees the certainty ladder, byte counts and a
/// redacted slice.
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
    #[error("send_one needs a request (request_b64 or request)")]
    NoRequest,
    #[error("request_b64: {0}")]
    BadBase64(String),
}

/// The request bytes a model meant, made wire-legal when they are a
/// near miss. `request` (plain text) wins over `request_b64` when both
/// are present: a model writing the request by hand knows what it meant.
///
/// A real model writes one of three near misses, all unambiguous:
/// bare LFs instead of CRLF; the two-character escape `\r\n` instead
/// of real bytes; or a head with no final blank line. All three are
/// repaired here so the model can complete a task. A request that
/// already carries a proper `\r\n\r\n` head is passed through
/// byte-exact, so an exact request is never rewritten.
pub(super) fn request_bytes(args: &serde_json::Value) -> Option<Result<Vec<u8>, BadSendArgs>> {
    if let Some(text) = args.get("request").and_then(serde_json::Value::as_str) {
        return Some(Ok(normalize_request(text)));
    }
    let b64 = args
        .get("request_b64")
        .and_then(serde_json::Value::as_str)?;
    Some(util::b64_decode(b64).map_err(BadSendArgs::BadBase64).map(
        |bytes| match std::str::from_utf8(&bytes) {
            // Only a UTF-8 head that lacks its terminator is repaired;
            // anything already complete, or any binary body, is kept
            // byte-exact.
            Ok(text) if !text.contains("\r\n\r\n") => normalize_request(text),
            _ => bytes,
        },
    ))
}

/// Turn model text into a wire-legal request: unescape literal `\r\n`
/// when the text holds no real newline, canonicalise the head's line breaks
/// to CRLF, and close a head that is missing its final blank line. The body
/// stays as written, so its Content-Length still holds (#1842).
pub(crate) fn normalize_request(text: &str) -> Vec<u8> {
    let text = unescape_literal_newlines(text);
    if let Some(end) = head_end(&text) {
        let head = normalize_line_endings(&text[..end]);
        return format!("{head}{}", &text[end..]).into_bytes();
    }
    let mut crlf = normalize_line_endings(&text);
    if !crlf.ends_with("\r\n") {
        crlf.push_str("\r\n");
    }
    crlf.push_str("\r\n");
    crlf.into_bytes()
}

/// Where the body starts: after the first blank line, whichever line breaks
/// the text uses.
fn head_end(text: &str) -> Option<usize> {
    ["\r\n\r\n", "\n\n", "\r\r", "\n\r\n"]
        .iter()
        .filter_map(|blank| text.find(blank).map(|at| at + blank.len()))
        .min()
}

/// A model that double-escaped its JSON writes `\r\n` as four literal
/// characters. When the text holds no real newline at all, those escapes
/// are what it meant.
fn unescape_literal_newlines(text: &str) -> String {
    if text.contains('\n') || text.contains('\r') {
        return text.to_string();
    }
    text.replace("\\r\\n", "\r\n")
        .replace("\\n", "\n")
        .replace("\\r", "\r")
}

/// Canonicalise every line break to CRLF: `\r\n` stays, a lone `\r` or
/// a lone `\n` each become `\r\n`.
pub(super) fn normalize_line_endings(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                out.push_str("\r\n");
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
            }
            '\n' => out.push_str("\r\n"),
            _ => out.push(ch),
        }
    }
    out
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
    let request = request_bytes(args);
    match (host.is_empty(), port, request) {
        (true, _, _) => Err(BadSendArgs::NoHost),
        (_, None, _) => Err(BadSendArgs::NoPort),
        (_, _, None) => Err(BadSendArgs::NoRequest),
        (_, _, Some(Err(e))) => Err(e),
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
    // #1482: an agent task of a replaced project leaves no history row in
    // the opened one.
    if (outcome.bytes_written == 0 && outcome.response.is_none())
        || shared.scan.fenced(Some(ctx.task))
    {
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
        diffs: None,
        source: Default::default(),
        mime_memo: Default::default(),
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

    use std::io::{Read, Write};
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
    /// A model writes the request as plain text with bare LFs; the port
    /// needs CRLF. `request` normalises, so the send works instead of
    /// coming back FramingRejected before a byte reaches the wire (#1468:
    /// every real-model `send_one` failed on this).
    #[test]
    fn a_plain_text_request_with_bare_lf_is_sent_as_crlf() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let got = buf[..n].to_vec();
            let body = "<b>x</b>";
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
            got
        });
        let shared = Shared::new();
        let scope = crate::agent::r#loop::build_scope(&[format!("http://127.0.0.1:{port}/")]);
        let log = MemoryIntentLog::default();
        let cancel = Arc::new(AtomicBool::new(false));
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
        let args = serde_json::json!({
            "https": false,
            "host": "127.0.0.1",
            "port": port,
            "request": format!("GET /?q=<b>x</b> HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"),
        });
        let out = send_one(&shared, &ctx, &args, "c-plain");
        assert_eq!(out.result, "response_received", "{}", out.context);
        assert!(out.context.contains("<b>x</b>"), "{}", out.context);
        let got = server.join().unwrap();
        assert!(got.starts_with(b"GET /?q="), "sent: {got:?}");
        let head_end = got
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
            .unwrap_or(got.len());
        assert!(
            !got[..head_end].windows(2).any(|w| w == b"\n\n"),
            "no stray bare LF survives in the head: {:?}",
            String::from_utf8_lossy(&got[..head_end])
        );
    }

    /// #1482: an agent task of a replaced project leaves no history row in
    /// the opened one, even for a send already in flight at the switch.
    #[test]
    fn a_fenced_agent_task_leaves_no_history_row() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).unwrap();
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });
        let shared = Shared::in_memory();
        shared.scan.fence_task_ids([7]);
        let scope = crate::agent::r#loop::build_scope(&[format!("http://127.0.0.1:{port}/")]);
        let log = MemoryIntentLog::default();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = SendContext {
            task: 7,
            project: "p",
            scope: &scope,
            cancel: &cancel,
            deadline: Instant::now() + Duration::from_secs(30),
            budget: StepBudget {
                max_response_bytes: 64 * 1024,
            },
            log: &log,
        };
        let args = serde_json::json!({
            "https": false,
            "host": "127.0.0.1",
            "port": port,
            "request": format!("GET / HTTP/1.1\nHost: 127.0.0.1:{port}\n\n"),
        });
        let out = send_one(&shared, &ctx, &args, "c-fenced");
        server.join().unwrap();
        assert_eq!(out.result, "response_received", "{}", out.context);
        assert!(out.history.is_empty(), "no history id handed out");
        assert_eq!(shared.history.len(), 0, "no row in the opened project");
    }

    #[test]
    fn normalize_line_endings_keeps_crlf_and_adds_cr_before_lone_lf() {
        assert_eq!(normalize_line_endings("a\r\nb"), "a\r\nb");
        assert_eq!(normalize_line_endings("a\nb"), "a\r\nb");
        assert_eq!(normalize_line_endings("a\r\nb\nc"), "a\r\nb\r\nc");
        assert_eq!(normalize_line_endings("head\n\ntail"), "head\r\n\r\ntail");
        assert_eq!(normalize_line_endings("no newline"), "no newline");
    }

    /// The three near misses a real model produced in the #1468 run,
    /// captured from the wire: bare-LF text with no blank line, text
    /// holding literal `\r\n` escapes, and base64 of an LF-only head.
    /// All three must become a wire-legal head.
    #[test]
    fn normalize_request_repairs_the_three_real_model_near_misses() {
        let want = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".to_vec();

        // (a) bare LF, single trailing newline, no blank line.
        assert_eq!(
            normalize_request("GET / HTTP/1.1\nHost: 127.0.0.1:8080\n"),
            want
        );
        // (b) literal backslash escapes, no real newline at all.
        assert_eq!(
            normalize_request("GET / HTTP/1.1\\r\\nHost: 127.0.0.1:8080\\r\\n\\r\\n"),
            want
        );
        // (c) an already-legal head is passed through byte-exact.
        let legal = "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
        assert_eq!(normalize_request(legal), want);
        // A body after the blank line is never touched.
        let with_body = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(normalize_request(with_body), with_body.as_bytes().to_vec());
        // #1842: nor are its line breaks, or Content-Length would be wrong.
        assert_eq!(
            normalize_request("POST / HTTP/1.1\nHost: h\nContent-Length: 4\n\na\nb\n"),
            b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\na\nb\n".to_vec()
        );
    }

    /// A base64 request that decodes to a UTF-8 head missing its blank
    /// line is repaired; the model reaches for base64 too (#1468).
    #[test]
    fn a_base64_head_missing_its_blank_line_is_repaired() {
        let args = serde_json::json!({
            "host": "127.0.0.1",
            "port": 8080,
            "request_b64": util::b64_encode(b"GET / HTTP/1.1\nHost: 127.0.0.1:8080\n"),
        });
        let (_, _, _, request) = parse_args(&args).expect("args parse");
        assert_eq!(
            request,
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".to_vec()
        );
        // A complete base64 request keeps its exact bytes.
        let exact = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-A: b\r\n\r\n";
        let args = serde_json::json!({
            "host": "127.0.0.1",
            "port": 8080,
            "request_b64": util::b64_encode(exact),
        });
        let (_, _, _, request) = parse_args(&args).expect("args parse");
        assert_eq!(request, exact.to_vec());
    }

    #[test]
    fn a_plain_request_and_bad_b64_report_the_expected_errors() {
        let host_only = serde_json::json!({ "host": "example.com", "port": 80 });
        assert_eq!(parse_args(&host_only), Err(BadSendArgs::NoRequest));
        let no_host = serde_json::json!({ "port": 80, "request": "GET / HTTP/1.1\r\n\r\n" });
        assert_eq!(parse_args(&no_host), Err(BadSendArgs::NoHost));
        let no_port =
            serde_json::json!({ "host": "example.com", "request": "GET / HTTP/1.1\r\n\r\n" });
        assert_eq!(parse_args(&no_port), Err(BadSendArgs::NoPort));
        // Plain text wins over base64 when both are present.
        let both = serde_json::json!({
            "host": "example.com",
            "port": 80,
            "request": "GET /plain HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "request_b64": util::b64_encode(b"GET /other HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        });
        let (_, _, _, request) = parse_args(&both).expect("args parse");
        assert_eq!(
            String::from_utf8(request).unwrap(),
            "GET /plain HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
        let bad_b64 = serde_json::json!({
            "host": "example.com",
            "port": 80,
            "request_b64": "!!!!",
        });
        assert!(matches!(
            parse_args(&bad_b64),
            Err(BadSendArgs::BadBase64(_))
        ));
    }
}
