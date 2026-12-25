//! The high-rate attack's tools (ledger NX-18 and NX-19): start a run, watch
//! it, read its results, cancel it. Catalog only (REST, MCP, CLI): no agent
//! role is offered them.
//!
//! A run goes on after the call that started it, so it needs a process that
//! stays: the REST API, the MCP server or the desktop app. The ceilings are the
//! engine's; an argument above them is refused, not cut down.

use std::time::Duration;

use serde_json::{Value, json};

use crate::fast_send::{
    self, Limits, MAX_GATE, MAX_RATE, MAX_REQUESTS, Options, Plan, Row, script,
};

use super::model::{ToolCall, ToolSpec};
use super::suite::{ToolError, ToolReply};
use super::tools::{ToolCtx, ToolOutcome};

/// Rows one `fast_send_results` call returns unless it says otherwise.
const DEFAULT_ROWS: usize = 100;
const MAX_ROWS: usize = 1_000;
/// Characters of a message handed back.
const PREVIEW: usize = 8 * 1024;

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": properties, "required": required})
}

/// Every high-rate tool.
pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "fast_send_start",
            &format!(
                "Send one request template with many payloads over a few reused connections, optionally pipelined, or as gates that release several requests together (race conditions). A sandboxed script can queue the requests and react to each answer instead. Only to targets that are both in the Target scope and named in the call's origins; at most {MAX_RATE} requests a second and {MAX_REQUESTS} in all, whatever is asked. Returns at once: poll fast_send_status, then read fast_send_results. One run at a time."
            ),
            schema(
                json!({
                    "target": {"type": "string", "description": "where to send, e.g. https://api.test"},
                    "request": {"type": "string", "description": "the raw HTTP request; payloads go between \u{a7} marks, e.g. GET /\u{a7}x\u{a7} HTTP/1.1. With no mark the request is sent as it is, repeat times"},
                    "payloads": {"type": "array", "items": {"type": "string"}, "description": "the word list"},
                    "repeat": {"type": "integer", "description": "send each payload this many times (default 1)"},
                    "gate": {"type": "integer", "description": format!("hold back the end of this many requests and release them together (2 to {MAX_GATE}; default 0, no gate)")},
                    "connections": {"type": "integer", "description": "connections kept open (default 5, at most 20)"},
                    "pipeline": {"type": "integer", "description": "requests written on a connection before its answers are read (default 1, at most 20)"},
                    "rate": {"type": "integer", "description": format!("requests a second at most (default 20, at most {MAX_RATE})")},
                    "max_requests": {"type": "integer", "description": format!("requests in all at most (default 1000, at most {MAX_REQUESTS})")},
                    "learn": {"type": "integer", "description": "answers the baseline is learned from (default 3, 0 for none)"},
                    "only_different": {"type": "boolean", "description": "keep only answers that differ from the baseline (default false)"},
                    "url_encode": {"type": "boolean", "description": "URL-encode special characters of payloads (default true)"},
                    "http2": {"type": "boolean", "description": "HTTP/2 or HTTP/1.1; default as the request line says"},
                    "timeout_seconds": {"type": "integer", "description": "the longest wait for one answer (default 10)"},
                    "script": {"type": "string", "description": "a WebAssembly text module that queues the requests and is called with each answer; it sees payloads as its word list"},
                    "example": {"type": "string", "description": "run a script that comes with WebProbe instead: word-list, race or follow-up"},
                }),
                &["target", "request"],
            ),
        ).sends(),
        ToolSpec::new(
            "fast_send_status",
            "The high-rate attack that is running, or the last one: state, requests queued, sent and answered, requests a second, answers that differ from the baseline, its limits, and what its script logged.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "fast_send_results",
            "The rows of the high-rate attack: number, payload, status, length, milliseconds, whether the answer differs from the baseline, gate and connection. Pass row (a number) for that request and response, credentials hidden.",
            schema(
                json!({
                    "only_different": {"type": "boolean", "description": "only answers that differ from the baseline"},
                    "status": {"type": "integer", "description": "only answers with this status"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer", "description": "default 100, at most 1000"},
                    "row": {"type": "integer", "description": "the number of one row, for its messages"},
                }),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "fast_send_cancel",
            "Cancel the high-rate attack: nothing more is sent, and its rows stay readable. With pause true it is held instead, with pause false it goes on again.",
            schema(
                json!({
                    "pause": {"type": "boolean", "description": "hold the run (true) or let it go on (false) instead of cancelling it"},
                }),
                &[],
            ),
        ).destroys(),
    ]
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let args = &call.args;
    let result = match call.name.as_str() {
        "fast_send_start" => start(ctx, args),
        "fast_send_status" => status(ctx),
        "fast_send_results" => results(ctx, args),
        "fast_send_cancel" => cancel(ctx, args),
        _ => return None,
    };
    Some(match result {
        Ok(content) => ToolOutcome::ok(content),
        Err(ToolError(why)) => ToolOutcome::err(why),
    })
}

/// A whole number argument; one that is not is an error, not the default.
fn number(args: &Value, key: &str, default: usize) -> Result<usize, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| ToolError(format!("{key} must be a whole number"))),
    }
}

fn flag(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

fn options(args: &Value) -> Result<Options, ToolError> {
    let base = Options::default();
    let limits = Limits::new(
        number(args, "rate", base.limits.rate() as usize)?,
        number(args, "max_requests", base.limits.total())?,
    )
    .map_err(|e| ToolError(e.to_string()))?;
    let mut encoding = base.encoding.clone();
    encoding.enabled = flag(args, "url_encode").unwrap_or(true);
    Ok(Options {
        connections: number(args, "connections", base.connections)?,
        pipeline: number(args, "pipeline", base.pipeline)?,
        gate: number(args, "gate", base.gate)?,
        limits,
        learn: number(args, "learn", base.learn)?,
        only_different: flag(args, "only_different").unwrap_or(false),
        timeout: Duration::from_secs(number(args, "timeout_seconds", 10)? as u64),
        http2: flag(args, "http2"),
        encoding,
    })
}

fn start(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    if ctx.sends_left == 0 {
        return Err("denied: no sends are left for this call".into());
    }
    let text = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or("");
    let (target, request) = (text("target"), text("request"));
    if target.is_empty() || request.is_empty() {
        return Err("fast_send_start needs a target and a request".into());
    }
    let words: Vec<String> = args
        .get("payloads")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let options = options(args)?;
    let source = match (text("script"), text("example")) {
        ("", "") => None,
        (source, "") => Some(source),
        ("", key) => Some(
            script::example(key)
                .ok_or_else(|| ToolError(format!("there is no example script {key}")))?
                .source,
        ),
        _ => return Err("give either script or example".into()),
    };
    let failed = |e: fast_send::FastSendError| ToolError(e.to_string());
    // The call's origins narrow the project's scope, as for every tool that
    // sends; a call that names none may not send.
    if !ctx.scope.has_includes() {
        return Err("denied: name the target in the call's origins".into());
    }
    let mut plan = match source {
        Some(source) => {
            let script =
                script::load(source.as_bytes(), words).map_err(|e| ToolError(e.to_string()))?;
            Plan::from_script(request, target, script, options)
        }
        None => Plan::from_words(request, target, &words, number(args, "repeat", 1)?, options),
    }
    .map_err(failed)?;
    plan.allowed = Some(ctx.scope.clone());
    let run = fast_send::start(ctx.shared, plan).map_err(failed)?;
    Ok(json!({"started": run.status()}).to_string())
}

fn status(ctx: &ToolCtx<'_>) -> ToolReply {
    let Some(run) = fast_send::current(ctx.shared) else {
        return Ok(json!({"state": "none"}).to_string());
    };
    let mut out = json!(run.status());
    out["script_log"] = json!(run.log());
    Ok(out.to_string())
}

fn row_json(row: &Row) -> Value {
    json!({
        "number": row.number,
        "payload": row.payload,
        "status": row.status,
        "length": row.length,
        "ms": row.ms,
        "different": row.different,
        "gate": row.gate,
        "connection": row.connection,
        "note": row.note,
    })
}

fn message(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let hidden = crate::authz::redacted(raw, &Default::default());
    let text: String = String::from_utf8_lossy(&hidden)
        .chars()
        .take(PREVIEW)
        .collect();
    crate::agent::tools::redact_for_model(&text)
}

fn results(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let run = fast_send::current(ctx.shared).ok_or("no high-rate attack was started")?;
    let rows = run.rows_from(0);
    if let Some(wanted) = args.get("row").and_then(Value::as_u64) {
        let row = rows
            .iter()
            .find(|r| r.number as u64 == wanted)
            .ok_or_else(|| ToolError(format!("there is no row {wanted}")))?;
        let mut out = row_json(row);
        out["request"] = json!(message(&row.request));
        out["response"] = json!(message(&row.response));
        return Ok(out.to_string());
    }
    let different = flag(args, "only_different").unwrap_or(false);
    let status = args.get("status").and_then(Value::as_u64);
    let matching: Vec<_> = rows
        .iter()
        .filter(|r| (!different || r.different) && status.is_none_or(|s| u64::from(r.status) == s))
        .collect();
    let page: Vec<Value> = matching
        .iter()
        .skip(number(args, "offset", 0)?)
        .take(number(args, "limit", DEFAULT_ROWS)?.min(MAX_ROWS))
        .map(|r| row_json(r))
        .collect();
    Ok(json!({
        "state": run.status().state,
        "total": matching.len(),
        "rows": page,
    })
    .to_string())
}

fn cancel(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let run = fast_send::current(ctx.shared).ok_or("no high-rate attack was started")?;
    match flag(args, "pause") {
        Some(paused) => run.set_paused(paused),
        None => {
            run.cancel();
            run.wait(Duration::from_secs(1));
        }
    }
    Ok(json!(run.status()).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fast_send::site_tests::{Site, shared_for};
    use crate::net::Shared;
    use std::sync::Arc;

    fn call(shared: &Arc<Shared>, origin: &str, name: &str, args: Value) -> (bool, Value) {
        let origins = [origin.to_string()];
        let out = super::super::catalog::call(shared, 1, "test", "goal", &origins, name, args);
        let text = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    #[test]
    fn the_tools_start_a_run_and_read_its_results() {
        let site = Site::start();
        let shared = shared_for(&site);
        let url = site.url();
        let call = |name: &str, args: Value| call(&shared, &url, name, args);
        let mut args = json!({
            "target": site.url(),
            "request": "GET /\u{a7}x\u{a7} HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: sid=secret-session\r\n\r\n",
            "payloads": ["a", "found", "b"],
            "rate": 100,
        });
        let (ok, started) = call("fast_send_start", args.clone());
        assert!(ok, "{started}");
        let run = fast_send::current(&shared).unwrap();
        assert!(run.wait(Duration::from_secs(20)));
        let (_, status) = call("fast_send_status", json!({}));
        assert_eq!(status["state"], "finished", "{status}");
        assert_eq!(status["different"], 1, "{status}");
        let (_, found) = call("fast_send_results", json!({"only_different": true}));
        assert_eq!(found["total"], 1, "{found}");
        assert_eq!(found["rows"][0]["payload"], "found");
        let row = found["rows"][0]["number"].clone();
        let (_, one) = call("fast_send_results", json!({"row": row}));
        assert!(one["request"].as_str().unwrap().starts_with("GET /found"));
        assert!(!one.to_string().contains("secret-session"), "{one}");

        // Above the ceiling is an error, and nothing runs.
        args["rate"] = json!(MAX_RATE + 1);
        let (ok, why) = call("fast_send_start", args.clone());
        assert!(!ok, "{why}");
        args["rate"] = json!("all of them");
        assert!(!call("fast_send_start", args).0);
    }

    #[test]
    fn a_call_cannot_reach_what_its_origins_leave_out() {
        let site = Site::start();
        let shared = shared_for(&site);
        let args = json!({
            "target": site.url(),
            "request": "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        });
        // Another origin, and one that is no URL and so names nothing.
        for origin in ["https://api.test/", "none"] {
            let (ok, why) = call(&shared, origin, "fast_send_start", args.clone());
            assert!(!ok, "{origin}: {why}");
        }
        assert!(site.seen().is_empty());
    }
}
