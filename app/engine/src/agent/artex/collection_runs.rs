//! The tools that run a saved collection and test it
//! (docs/specs/API-CLIENT-plan.md, phases 4 and 5): the runner and its
//! results, the scan, the authorization matrix and variable fuzzing.
//! Catalog only (REST, MCP, CLI): no agent role is offered them. Every
//! target must be in the call's origins, as for `api_request_send`: a
//! collection may name any host.

use std::cell::Cell;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_intruder::intruder::{AttackType, PayloadSource, Template, resolve_specs};
use webprobe_support::cancel::CancelToken;

use crate::api_client::{self, Prepared, Reached, RunOptions};
use crate::collection_security::{
    IdentitySpec, Source, fuzz_template, prepare_matrix, prepare_scan,
};
use crate::{authz, intruder_run, tasks};

use super::model::{ToolCall, ToolSpec};
use super::suite::{ToolError, ToolReply};
use super::tools::{ToolCtx, ToolOutcome};

/// Payloads of one `collection_fuzz` call at most.
const MAX_PAYLOADS: usize = 10_000;
/// Rows a result call returns unless it says otherwise.
const DEFAULT_ROWS: usize = 100;
/// Characters of a message handed back.
const PREVIEW: usize = 4096;

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": properties, "required": required})
}

fn prop(kind: &str, description: &str) -> Value {
    json!({"type": kind, "description": description})
}

/// Every collection testing tool.
pub fn specs() -> Vec<ToolSpec> {
    let collection = || prop("string", "collection id or name, from api_collections_list");
    let folder = || {
        prop(
            "string",
            "folder path (Users/Admin) or name; default the whole collection",
        )
    };
    let environment = || prop("string", "environment id or name (default: the active one)");
    vec![
        ToolSpec::new(
            "collection_run",
            "Run a saved collection or folder in order, with its scripts: variables resolved, inherited auth applied, pm.test results per request. Optional iterations, data rows (CSV with a header line, or a JSON array of objects), delay and stop on first failure. Every target must be in the call's origins. Returns the results without the messages; read those with collection_run_results.",
            schema(
                json!({
                    "collection": collection(),
                    "folder": folder(),
                    "environment": environment(),
                    "data": prop("string", "the data file's text"),
                    "iterations": prop("integer", "default: one for each data row, or one"),
                    "delay_ms": prop("integer", "between requests"),
                    "bail": prop("boolean", "stop at the first failure"),
                    "script_hosts": {"type": "array", "items": {"type": "string"}, "description": "hosts the scripts may send to (pm.sendRequest) beside the collection's own, when the project has no scope; they must be in the call's origins too"},
                    "script_timeout_s": prop("integer", "seconds each script may run (default 5, at most 60)"),
                }),
                &["collection"],
            ),
        ).sends(),
        ToolSpec::new(
            "collection_run_results",
            "The last collection run's results: request, status, time and tests. Pass row (its position, from 0) for that request and response and what its scripts printed. Secret variable values are masked.",
            schema(
                json!({
                    "row": prop("integer", "position of one result, for its messages"),
                    "offset": prop("integer", "first result"),
                    "limit": prop("integer", "default 100"),
                }),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "collection_scan",
            "Scan a collection or folder: each request is sent once with the collection's auth (signing in first when the auth has no value yet) and all are queued as one audit that refreshes an expired credential. Every target must be in the call's origins. Returns the task id and the log.",
            schema(
                json!({
                    "collection": collection(),
                    "folder": folder(),
                    "environment": environment(),
                    "name": prop("string", "task name"),
                }),
                &["collection"],
            ),
        ).sends(),
        ToolSpec::new(
            "collection_authz",
            "Authorization matrix from a collection: each request as every identity and with no credential. An identity is {name, environment} (the collection's auth under that environment) or {name, auth} (an auth preset: {type: bearer|basic|api_key, token | username, password | name, value}), highest privilege first. Only GET, HEAD and OPTIONS are sent unless include_state_changing is true; the project's target scope applies. Returns the new rows.",
            schema(
                json!({
                    "collection": collection(),
                    "folder": folder(),
                    "environment": environment(),
                    "identities": {"type": "array", "items": {"type": "object"}, "description": "{name, environment} or {name, auth}; none keeps the project's identities"},
                    "include_state_changing": prop("boolean", "also send POST, PUT, PATCH, DELETE (default false)"),
                    "max_requests": prop("integer", "request cap (default 500, 0 for none)"),
                }),
                &["collection"],
            ),
        ).sends(),
        ToolSpec::new(
            "collection_fuzz",
            "Fuzz one variable of a saved request with a list of payloads through Intruder (sniper). The target must be in the call's origins. Returns status, length and time for the first limit payloads, how many were sent, and in not_listed how many results the answer leaves out.",
            schema(
                json!({
                    "collection": collection(),
                    "request": prop("string", "request id, from api_collection_get"),
                    "variable": prop("string", "the {{variable}} to fuzz"),
                    "payloads": {"type": "array", "items": {"type": "string"}, "description": "one request for each"},
                    "environment": environment(),
                    "limit": prop("integer", "results to return (default 100, at most 10000); they are not kept, so ask for as many as there are payloads to see each"),
                }),
                &["collection", "request", "variable", "payloads"],
            ),
        ).sends(),
    ]
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let args = &call.args;
    Some(match call.name.as_str() {
        "collection_run" => run(ctx, args),
        "collection_run_results" => match results(ctx, args) {
            Ok(content) => ToolOutcome::ok(content),
            Err(ToolError(why)) => ToolOutcome::err(why),
        },
        "collection_scan" => scan(ctx, args),
        "collection_authz" => matrix(ctx, args),
        "collection_fuzz" => fuzz(ctx, args),
        _ => return None,
    })
}

fn text<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn required<'a>(args: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    text(args, key).ok_or_else(|| ToolError(format!("{key} is required")))
}

fn number(args: &Value, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(Value::as_u64)
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
}

fn flag(args: &Value, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn source(ctx: &ToolCtx<'_>, args: &Value) -> Result<Source, ToolError> {
    Source::of(
        &api_client::current(ctx.shared),
        required(args, "collection")?,
        text(args, "folder"),
        text(args, "environment"),
    )
    .map_err(|e| ToolError(e.to_string()))
}

fn stopped(ctx: &ToolCtx<'_>) -> bool {
    ctx.cancel.load(Ordering::SeqCst) || Instant::now() >= ctx.deadline
}

fn redact(value: &mut Value) {
    api_client::rewrite_strings(value, &|s| crate::agent::tools::redact_for_model(s));
}

/// In a list of results, how many lines the scripts printed stands in for
/// the lines: they can be long, and one result alone has them.
fn count_console_lines(report: &mut Value) {
    for row in report["results"].as_array_mut().into_iter().flatten() {
        row["console"] = json!(row["console"].as_array().map_or(0, Vec::len));
    }
}

fn run(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let data = match text(args, "data").map(api_client::parse_data).transpose() {
        Ok(data) => data.unwrap_or_default(),
        Err(e) => return ToolOutcome::err(e.to_string()),
    };
    let options = RunOptions {
        iterations: number(args, "iterations").unwrap_or(0),
        delay: Duration::from_millis(number(args, "delay_ms").unwrap_or(0).min(60_000) as u64),
        bail: flag(args, "bail"),
        data,
        script_time: number(args, "script_timeout_s")
            .map(|n| Duration::from_secs(n.clamp(1, 60) as u64)),
        script_hosts: args
            .get("script_hosts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
    };
    let job = required(args, "collection").and_then(|collection| {
        api_client::job_for(
            ctx.shared,
            collection,
            text(args, "folder"),
            text(args, "environment"),
            options,
        )
        .map_err(|e| ToolError(e.to_string()))
    });
    let job = match job {
        Ok(job) => job,
        Err(ToolError(why)) => return ToolOutcome::err(why),
    };
    let sends = Cell::new(0u32);
    let gate = |p: &Prepared| {
        if !super::collections::in_scope(ctx, p) {
            return Some("outside the call's scope (pass it in origins)".to_string());
        }
        if sends.get() >= ctx.sends_left {
            return Some("no sends are left for this call".to_string());
        }
        sends.set(sends.get() + 1);
        None
    };
    match api_client::run_collection(ctx.shared, &job, &gate, &|| stopped(ctx)) {
        Ok(report) => {
            let mut out = report.to_json();
            count_console_lines(&mut out);
            redact(&mut out);
            ToolOutcome {
                sends: sends.get(),
                ..ToolOutcome::ok(out.to_string())
            }
        }
        Err(e) => ToolOutcome::err(e.to_string()),
    }
}

fn message(report: &api_client::RunReport, raw: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(raw).chars().take(PREVIEW).collect();
    crate::agent::tools::redact_for_model(&report.masked(&text))
}

fn results(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let report = api_client::last_run(ctx.shared);
    if let Some(at) = number(args, "row") {
        let row = report
            .rows
            .get(at)
            .ok_or_else(|| ToolError(format!("there is no result {at}")))?;
        let mut out = report.row_json(row);
        out["request"] = json!(message(&report, &row.request));
        out["response"] = json!(message(&report, &row.response));
        redact(&mut out);
        return Ok(out.to_string());
    }
    let offset = number(args, "offset").unwrap_or(0);
    let limit = number(args, "limit").unwrap_or(DEFAULT_ROWS);
    let mut out = report.to_json();
    if let Some(list) = out["results"].as_array_mut() {
        *list = std::mem::take(list)
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect();
    }
    count_console_lines(&mut out);
    out["running"] = json!(api_client::run_is_going(ctx.shared));
    redact(&mut out);
    Ok(out.to_string())
}

fn scan(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let source = match source(ctx, args) {
        Ok(s) => s,
        Err(ToolError(why)) => return ToolOutcome::err(why),
    };
    if ctx.sends_left == 0 {
        return ToolOutcome::err("denied: no sends are left for this call".into());
    }
    let allowed = |url: &str| super::collections::url_in_scope(ctx, url);
    let set = match prepare_scan(ctx.shared, &source, &allowed, &|| stopped(ctx)) {
        Ok(set) => set,
        Err(e) => return ToolOutcome::err(e.to_string()),
    };
    let name = text(args, "name")
        .unwrap_or(&source.collection.name)
        .to_string();
    let sent = set.entries.len();
    let id = tasks::enqueue(
        ctx.shared,
        name.clone(),
        tasks::TaskKind::Audit(set.entries),
    );
    let mut out = json!({"task_id": id, "name": name, "requests": sent, "log": set.log});
    redact(&mut out);
    ToolOutcome {
        sends: u32::try_from(sent).unwrap_or(u32::MAX),
        ..ToolOutcome::ok(out.to_string())
    }
}

fn matrix(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let source = match source(ctx, args) {
        Ok(s) => s,
        Err(ToolError(why)) => return ToolOutcome::err(why),
    };
    let identities: Vec<IdentitySpec> = match args.get("identities") {
        Some(v) if !v.is_null() => match serde_json::from_value(v.clone()) {
            Ok(list) => list,
            Err(e) => return ToolOutcome::err(format!("identities: {e}")),
        },
        _ => Vec::new(),
    };
    if ctx.sends_left == 0 {
        return ToolOutcome::err("denied: no sends are left for this call".into());
    }
    let include = flag(args, "include_state_changing");
    let allowed = |url: &str| super::collections::url_in_scope(ctx, url);
    let stop = || stopped(ctx);
    let input = match prepare_matrix(ctx.shared, &source, &identities, include, &allowed, &stop) {
        Ok(input) => input,
        Err(e) => return ToolOutcome::err(e.to_string()),
    };
    let options = authz::RunOptions {
        include_state_changing: include,
        max_requests: number(args, "max_requests").unwrap_or(500),
    };
    let done = match authz::run(ctx.shared, &input.items, options, &allowed, &stop) {
        Ok(done) => done,
        Err(e) => return ToolOutcome::err(e.to_string()),
    };
    api_client::mark(
        ctx.shared,
        &source.collection.id,
        &input.replayed,
        Reached::Matrix,
    );
    let section = authz::current(ctx.shared);
    let rows: Vec<Value> = section
        .rows
        .iter()
        .filter(|r| done.rows.contains(&r.id))
        .take(DEFAULT_ROWS)
        .map(|r| super::authz::row_json(r))
        .collect();
    let out = json!({
        "rows": rows,
        "added": done.rows.len(),
        "sent": done.sent,
        "not_sent": done.not_sent,
        "stopped": done.stopped,
        "log": input.log,
    });
    ToolOutcome {
        sends: u32::try_from(done.sent + input.items.len()).unwrap_or(u32::MAX),
        ..ToolOutcome::ok(out.to_string())
    }
}

/// What `collection_fuzz` answers: the first `limit` results, and how many
/// more there are.
fn fuzz_answer(mut results: Vec<Value>, limit: usize) -> Value {
    let sent = results.len();
    results.truncate(limit);
    let not_listed = sent - results.len();
    let mut out = json!({"results": results, "sent": sent, "not_listed": not_listed});
    if not_listed > 0 {
        out["note"] = json!(format!(
            "{not_listed} results are not listed: pass limit (up to {MAX_PAYLOADS}) for more, which sends the payloads again"
        ));
    }
    out
}

fn fuzz(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let payloads: Vec<String> = args
        .get("payloads")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    if payloads.is_empty() || payloads.len() > MAX_PAYLOADS {
        return ToolOutcome::err(format!("payloads takes 1 to {MAX_PAYLOADS} strings"));
    }
    // The payloads and Intruder's baseline request.
    if payloads.len() >= ctx.sends_left as usize {
        return ToolOutcome::err("denied: not enough sends are left for this call".into());
    }
    let prepared = source(ctx, args).and_then(|source| {
        let (request, variable) = (required(args, "request")?, required(args, "variable")?);
        let allowed = |url: &str| super::collections::url_in_scope(ctx, url);
        fuzz_template(ctx.shared, &source, request, variable, &allowed)
            .map_err(|e| ToolError(e.to_string()))
    });
    let target = match prepared {
        Ok(t) => t,
        Err(ToolError(why)) => return ToolOutcome::err(why),
    };
    let specs = Template::parse(&target.template).and_then(|template| {
        resolve_specs(
            &template,
            AttackType::Sniper,
            &[PayloadSource::SimpleList { items: payloads }],
        )
    });
    let specs = match specs {
        Ok(s) => s,
        Err(e) => return ToolOutcome::err(e.to_string()),
    };
    let attack = match intruder_run::start(
        ctx.shared.clone(),
        &target.template,
        AttackType::Sniper,
        specs,
        (target.host, target.port, target.https),
        intruder_run::AttackSettings::default(),
    ) {
        Ok(run) => run,
        Err(why) => return ToolOutcome::err(why),
    };
    let pause = CancelToken::new();
    while attack.is_running() {
        if stopped(ctx) {
            attack.stop.store(true, Ordering::SeqCst);
        }
        attack.drain_rows();
        pause.sleep(Duration::from_millis(50));
    }
    let mut rows = attack.snapshot_rows();
    rows.sort_by_key(|r| r.number);
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "number": r.number,
                "payload": r.payload_text(),
                "status": r.status,
                "length": r.length,
                "time_ms": u64::try_from(r.ms).unwrap_or(u64::MAX),
                "error": r.error,
            })
        })
        .collect();
    let limit = number(args, "limit").unwrap_or(DEFAULT_ROWS);
    let mut out = fuzz_answer(list, limit);
    redact(&mut out);
    ToolOutcome {
        sends: u32::try_from(rows.len()).unwrap_or(u32::MAX),
        ..ToolOutcome::ok(out.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fuzz_answer_says_how_many_results_it_leaves_out() {
        let results = || (0..150).map(|n| json!({"number": n})).collect::<Vec<_>>();
        let cut = fuzz_answer(results(), DEFAULT_ROWS);
        assert_eq!(cut["results"].as_array().unwrap().len(), 100);
        assert_eq!(
            (&cut["sent"], &cut["not_listed"]),
            (&json!(150), &json!(50))
        );
        assert!(cut["note"].as_str().unwrap().contains("limit"), "{cut}");
        let whole = fuzz_answer(results(), 150);
        assert_eq!(whole["results"].as_array().unwrap().len(), 150);
        assert_eq!(whole["not_listed"], 0);
        assert!(whole.get("note").is_none(), "{whole}");
    }
}
