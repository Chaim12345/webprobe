//! Suite-control tools: what a client that never opens the window needs
//! beyond the probe and lifecycle tools. The proxy listener, the whole
//! settings tree in Burp's JSON, history annotations, issue detail,
//! WebSocket history, Sequencer analysis, the cookie jar and the CA
//! certificate.
//!
//! They are in the catalog (REST API, MCP server, CLI) and not in any
//! agent role's tool list: a model-driven task does not get to rebind the
//! proxy or replace the settings.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_session::history::Which;

use crate::net::Shared;

use super::model::{ToolCall, ToolSpec};
use super::tools::{ToolCtx, ToolOutcome};

/// Why a tool call failed, as the text the client is shown.
#[derive(Debug)]
pub struct ToolError(pub String);

impl From<String> for ToolError {
    fn from(reason: String) -> Self {
        Self(reason)
    }
}

impl From<&str> for ToolError {
    fn from(reason: &str) -> Self {
        Self(reason.to_string())
    }
}

/// A tool's result text, or why it failed.
pub type ToolReply = Result<String, ToolError>;

/// A tool a crate above the engine adds to the catalog (the report writer:
/// the report crate depends on the engine, not the other way round).
pub type ExtraTool = fn(&Arc<Shared>, &Value) -> ToolReply;

static EXTRA: std::sync::Mutex<Vec<(ToolSpec, ExtraTool)>> = std::sync::Mutex::new(Vec::new());

fn extra() -> std::sync::MutexGuard<'static, Vec<(ToolSpec, ExtraTool)>> {
    EXTRA
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Add a tool to the catalog. Registering a name again replaces it.
pub fn register_extra(spec: ToolSpec, run: ExtraTool) {
    let mut extra = extra();
    extra.retain(|(known, _)| known.name != spec.name);
    extra.push((spec, run));
}

/// Set once this process has started the proxy thread for a `Shared`.
#[derive(Clone, Default)]
struct ProxyThread(Arc<AtomicBool>);

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": properties, "required": required})
}

fn str_prop(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

fn int_prop(description: &str) -> Value {
    json!({"type": "integer", "description": description})
}

fn bool_prop(description: &str) -> Value {
    json!({"type": "boolean", "description": description})
}

/// Every suite-control tool, registered extras included.
pub fn specs() -> Vec<ToolSpec> {
    let mut specs = vec![
        ToolSpec::new(
            "proxy_start",
            "Start the proxy listener on 127.0.0.1, or move a running one to another port. Port 0 asks the system for a free port. Returns the port it listens on.",
            schema(
                json!({"port": int_prop("TCP port, default the configured one (8080)")}),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "options_export",
            "The project settings WebProbe models, as Burp's project options JSON (proxy listener, HTTP, match and replace, scope, interception rules, response modification, sessions, timeouts, hostname resolution overrides, traffic logging files). paths narrows it, e.g. [\"proxy.match_replace_rules\"].",
            schema(
                json!({"paths": {"type": "array", "items": {"type": "string"}, "description": "dotted option paths; all when empty"}}),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "options_import",
            "Apply Burp project options JSON to this session. Only the keys present change. Returns the event-log lines the import wrote, which name every setting that was applied, skipped or not modelled.",
            schema(
                json!({"json": {
                    "description": "the options, as a JSON object or as JSON text",
                    "anyOf": [{"type": "object"}, {"type": "string"}],
                }}),
                &["json"],
            ),
        ).destroys(),
        ToolSpec::new(
            "history_rows",
            "HTTP history as JSON, newest first, whatever the call's origins: id, time, method, host, port, path, status, sizes, comment, highlight, source (proxy, scanner or crawler) and, for an item imported from a Burp project, burp_number: its number there. q keeps rows whose host or path contains it; source keeps one tool's rows.",
            schema(
                json!({
                    "limit": int_prop("max rows, default 100"),
                    "before_id": int_prop("only rows with a smaller id, to page back"),
                    "q": str_prop("case-insensitive substring of host or path"),
                    "source": str_prop("only rows from this source: proxy, scanner or crawler; default every row"),
                }),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "history_read",
            "One proxy history item in full and unredacted: the request and the response as text, or as base64 with base64 true. max_bytes bounds each.",
            schema(
                json!({
                    "id": int_prop("history id"),
                    "base64": bool_prop("return the bytes as base64 (default false: lossy text)"),
                    "max_bytes": int_prop("bound for each message, default 262144"),
                }),
                &["id"],
            ),
        ).reads(),
        ToolSpec::new(
            "target_scope_list",
            "The Target scope: the simple rules (scope_add, scope_remove), the advanced rules (scope_add_urls) and which of the two lists decides.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "scope_add_urls",
            "Add URLs to the Target scope as Burp's Scope tab does: one advanced rule per URL (that protocol, host and port, every file under that path), and advanced scope control turned on (the simple rules are copied to advanced ones then). Use this for a target on a non-default port: the sending tools only reach such a port through a rule that names it.",
            schema(
                json!({
                    "urls": {"type": "array", "items": {"type": "string"}, "description": "the URLs"},
                    "include": bool_prop("include (default) or exclude"),
                }),
                &["urls"],
            ),
        ).changes(),
        ToolSpec::new(
            "history_annotate",
            "Set or clear the comment and highlight of one proxy history item.",
            schema(
                json!({
                    "id": int_prop("history id"),
                    "comment": str_prop("comment text; empty clears it"),
                    "highlight": str_prop("red, orange, yellow, green, cyan, blue, pink, magenta, gray, or none"),
                }),
                &["id"],
            ),
        ).changes(),
        ToolSpec::new(
            "issue_read",
            "One issue in full: detail, confidence, and the evidence requests and responses (each bounded).",
            schema(
                json!({"id": int_prop("issue id, from issues_list")}),
                &["id"],
            ),
        ).reads(),
        ToolSpec::new(
            "issue_set_false_positive",
            "Mark an issue as a false positive, or clear the mark.",
            schema(
                json!({"id": int_prop("issue id"), "false_positive": bool_prop("default true")}),
                &["id"],
            ),
        ).changes(),
        ToolSpec::new(
            "websocket_list",
            "WebSocket history rows, newest first: id, socket, host, direction, opcode and size.",
            schema(json!({"limit": int_prop("max rows, default 50")}), &[]),
        ).reads(),
        ToolSpec::new(
            "websocket_read",
            "One WebSocket message by id (bounded).",
            schema(json!({"id": int_prop("message id")}), &["id"]),
        ).reads(),
        ToolSpec::new(
            "sequencer_analyze",
            "Sequencer's analysis of a list of tokens. From 100 tokens on: effective entropy in bits at each significance level, a verdict on the randomness, its reliability, and the result of each character and bit test. For any number: unique tokens and statistics of the pooled characters, which describe the alphabet and not how hard a token is to guess.",
            schema(
                json!({
                    "tokens": {"type": "array", "items": {"type": "string"}, "description": "the tokens, in the order they were issued; at most 20000 are analysed"},
                    "base64_decode": {"type": "boolean", "description": "Base64-decode the tokens first; default false"},
                }),
                &["tokens"],
            ),
        ).reads(),
        ToolSpec::new(
            "cookie_jar_list",
            "The session cookie jar: every cookie, and which tools update and use it.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "cookie_jar_set",
            "Store a cookie in the jar from a Set-Cookie header value, as if host had sent it.",
            schema(
                json!({
                    "host": str_prop("the host the cookie comes from"),
                    "path": str_prop("the request path, default /"),
                    "set_cookie": str_prop("a Set-Cookie value, e.g. \"sid=abc; Path=/; Secure\""),
                }),
                &["host", "set_cookie"],
            ),
        ).changes(),
        ToolSpec::new(
            "cookie_jar_clear",
            "Remove every cookie from the jar.",
            schema(json!({}), &[]),
        ).destroys(),
        ToolSpec::new(
            "ca_certificate",
            "The proxy's CA certificate as PEM, for a client or browser to trust.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "logger_rows",
            "The Logger: every exchange of the proxy and the tools (Repeater, Intruder, Scanner, extensions, the API's own sends), oldest first. The desktop app and a window-less instance keep the same rows: the last 5000, the oldest without their messages past the Logger's memory limit. tool and host filter; with messages true each row carries its request and response text.",
            schema(
                json!({
                    "tool": str_prop("only this tool, e.g. Scanner"),
                    "host": str_prop("only this host"),
                    "offset": int_prop("rows to skip, default 0"),
                    "limit": int_prop("rows to return, default 100, at most 1000"),
                    "messages": bool_prop("include request and response text, default false"),
                    "max_bytes": int_prop("bound on each message, default 16384"),
                    "filter": str_prop("only rows this expression is true for, e.g. method == \"POST\" AND status >= 400 AND response.body contains \"admin\". Fields: tool, method, host, path, url, status, length, mime, time, request.body, response.body, request.header.NAME, response.header.NAME. Operators: == != < > <= >= contains, matches /regex/, AND OR NOT and parentheses"),
                }),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "logger_control",
            "Turn the Logger's capture on or off, clear its rows, or set its filter expression, highlight rules and regex columns (kept in the project). Returns the state. While off, traffic makes no rows.",
            schema(
                json!({
                    "on": bool_prop("whether traffic becomes rows; left out: unchanged"),
                    "clear": bool_prop("remove every row, default false"),
                    "expression": str_prop("the filter expression of the Logger tab, empty for none; left out: unchanged"),
                    "highlights": {"type": "array", "description": "replaces the highlight rules; the first that is true colours the row", "items": {"type": "object", "properties": {"expression": {"type": "string"}, "colour": {"type": "string", "description": "red, orange, yellow, green, cyan, blue, pink, magenta or gray"}}}},
                    "columns": {"type": "array", "description": "replaces the extra columns", "items": {"type": "object", "properties": {"name": {"type": "string"}, "field": {"type": "string", "description": "a field of the expression language"}, "pattern": {"type": "string", "description": "a regex; its first group is shown"}}}},
                }),
                &[],
            ),
        ).changes(),
        ToolSpec::new(
            "logger_export_set",
            "Switch the Logger's continuous export on or off: each new row is appended to a CSV or JSON Lines file (by its extension: .csv, .jsonl, .ndjson). Returns the export's state; with no arguments only reads it. Lasts as long as this WebProbe process.",
            schema(
                json!({
                    "on": bool_prop("true starts the export, false stops it; left out: unchanged"),
                    "path": str_prop("the file to append to, needed to start"),
                    "bodies": bool_prop("include the request and response messages (base64), default false"),
                }),
                &[],
            ),
        ).changes(),
        ToolSpec::new(
            "organizer_list",
            "The Organizer's items: id, name, tool, status, note, host and message sizes.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "organizer_add",
            "Send a proxy history exchange to the Organizer. Returns the new item's id.",
            schema(
                json!({"id": int_prop("proxy history id"), "note": str_prop("a note for the item")}),
                &["id"],
            ),
        ).changes(),
        ToolSpec::new(
            "organizer_update",
            "Change an Organizer item's note or status (NEW, IN_PROGRESS, POSTPONED, DONE, IGNORED).",
            schema(
                json!({
                    "id": int_prop("Organizer item id"),
                    "note": str_prop("the new note"),
                    "status": str_prop("the new status"),
                }),
                &["id"],
            ),
        ).changes(),
        ToolSpec::new(
            "organizer_remove",
            "Delete an Organizer item.",
            schema(json!({"id": int_prop("Organizer item id")}), &["id"]),
        ).destroys(),
        ToolSpec::new(
            "collaborator_payload",
            "A fresh Collaborator payload (a host name to plant in a request). Needs a Collaborator server configured; returns its id for collaborator_interactions.",
            schema(json!({}), &[]),
        ).sends(),
        ToolSpec::new(
            "collaborator_interactions",
            "The DNS, HTTP and SMTP interactions seen so far for the given payload ids.",
            schema(
                json!({"ids": {"type": "array", "items": {"type": "string"}, "description": "payload ids from collaborator_payload"}}),
                &["ids"],
            ),
        ).sends(),
        ToolSpec::new(
            "bcheck_import",
            "Add a BCheck script to the scanner. Returns Burp's load status and any errors.",
            schema(
                json!({"script": str_prop("the BCheck source")}),
                &["script"],
            ),
        ).changes(),
        ToolSpec::new(
            "task_engine",
            "Read the task execution engine's state, or pause or resume every scan task at once.",
            schema(
                json!({"paused": bool_prop("true pauses, false resumes; omit to read")}),
                &[],
            ),
        ).changes(),
    ];
    specs.push(super::render::spec());
    specs.push(super::crawled_ops::spec());
    specs.extend(extra().iter().map(|(spec, _)| spec.clone()));
    specs
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let args = &call.args;
    let result = match call.name.as_str() {
        "proxy_start" => proxy_start(ctx.shared, args),
        "options_export" => options_export(ctx.shared, args),
        "options_import" => options_import(ctx.shared, args),
        "history_rows" => history_rows(ctx.shared, args),
        "history_read" => history_read(ctx.shared, args),
        super::render::NAME => super::render::run(ctx.shared, args),
        super::crawled_ops::NAME => super::crawled_ops::run(ctx.shared, args),
        "target_scope_list" => {
            let scope = ctx.shared.scope.lock();
            let rules: Vec<Value> = scope
                .rules()
                .iter()
                .map(|r| {
                    json!({
                        "pattern": r.pattern,
                        "include": r.include,
                        "enabled": r.enabled,
                        "regex": r.is_regex,
                    })
                })
                .collect();
            let advanced = advanced_rule_rows(&scope);
            Ok(json!({
                "advanced_mode": scope.advanced_mode(),
                "rules": rules,
                "advanced_rules": advanced,
            })
            .to_string())
        }
        "scope_add_urls" => scope_add_urls(ctx.shared, args),
        "history_annotate" => history_annotate(ctx.shared, args),
        "issue_read" => issue_read(ctx, args),
        "issue_set_false_positive" => issue_set_false_positive(ctx.shared, args),
        "websocket_list" => websocket_list(ctx.shared, args),
        "websocket_read" => websocket_read(ctx, args),
        "sequencer_analyze" => sequencer_analyze(args),
        "cookie_jar_list" => cookie_jar_list(ctx.shared),
        "cookie_jar_set" => cookie_jar_set(ctx.shared, args),
        "cookie_jar_clear" => {
            let mut jar = ctx.shared.session.cookie_jar.lock();
            let removed = jar.cookies.len();
            jar.cookies.clear();
            Ok(json!({"removed": removed}).to_string())
        }
        "ca_certificate" => Ok(json!({"pem": ctx.shared.mitm.ca_pem()}).to_string()),
        "logger_rows" => logger_rows(ctx.shared, args),
        "logger_control" => logger_control(ctx.shared, args),
        "logger_export_set" => logger_export_set(ctx.shared, args),
        "organizer_list" => organizer_list(ctx.shared),
        "organizer_add" => organizer_add(ctx.shared, args),
        "organizer_update" => organizer_update(ctx.shared, args),
        "organizer_remove" => {
            let found =
                id_of(args, "organizer_remove").map(|id| ctx.shared.organizer().lock().remove(id));
            match found {
                Ok(true) => {
                    ctx.shared.wake();
                    Ok(json!({"removed": true}).to_string())
                }
                Ok(false) => Err("organizer_remove: no item has that id".into()),
                Err(e) => Err(e),
            }
        }
        "collaborator_payload" => bridge(ctx.shared, "collab.payload", &json!({})),
        "collaborator_interactions" => bridge(
            ctx.shared,
            "collab.interactions",
            &json!({"ids": args.get("ids").cloned().unwrap_or_else(|| json!([]))}),
        ),
        "bcheck_import" => bridge(
            ctx.shared,
            "scanner.import-bcheck",
            &json!({"script": args.get("script").and_then(Value::as_str).unwrap_or_default()}),
        ),
        "task_engine" => {
            if let Some(paused) = args.get("paused").and_then(Value::as_bool) {
                crate::tasks::set_engine_paused(ctx.shared, paused);
            }
            Ok(json!({"paused": crate::tasks::engine_paused(ctx.shared)}).to_string())
        }
        name => {
            let run = extra()
                .iter()
                .find(|(spec, _)| spec.name == name)
                .map(|(_, run)| *run)?;
            run(ctx.shared, args)
        }
    };
    Some(match result {
        Ok(content) => ToolOutcome::ok(content),
        Err(reason) => ToolOutcome::err(reason.0),
    })
}

fn id_of(args: &Value, tool: &str) -> Result<u64, ToolError> {
    args.get("id")
        .and_then(Value::as_u64)
        .ok_or_else(|| ToolError(format!("{tool} needs an id")))
}

/// One operation of the extension bridge, as a tool result.
fn bridge(shared: &Arc<Shared>, op: &str, args: &Value) -> ToolReply {
    crate::ext_calls::dispatch(shared, "api", op, args)
        .map(|out| out.to_string())
        .map_err(|e| ToolError(e.to_string()))
}

fn logger_rows(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let text = |name: &str| args.get(name).and_then(Value::as_str);
    let number =
        |name: &str, default: u64| args.get(name).and_then(Value::as_u64).unwrap_or(default);
    let (tool, host) = (text("tool"), text("host"));
    let offset = number("offset", 0) as usize;
    let limit = number("limit", 100).min(1000) as usize;
    let max = number("max_bytes", 16_384) as usize;
    let messages = args
        .get("messages")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let asked = match text("filter").filter(|f| !f.trim().is_empty()) {
        Some(f) => Some(
            crate::log_expr::Expr::parse(f)
                .map_err(|e| ToolError(format!("logger_rows: filter {e}")))?,
        ),
        None => None,
    };
    crate::net::sync_logger(shared);
    let (mut kept, rules): (Vec<_>, _) = {
        let store = crate::net::log_store(shared);
        let mut state = store.lock();
        let items = state.items(&shared.history);
        let rows = state.logger.rows(.., &items);
        let kept = rows
            .filter(|x| tool.is_none_or(|t| x.tool.eq_ignore_ascii_case(t)))
            .filter(|x| host.is_none_or(|h| x.host.eq_ignore_ascii_case(h)))
            .collect();
        (kept, state.rules.clone())
    };
    if let Some(filter) = &asked {
        // Without the lock: a stored body may be read from disk.
        kept.retain(|x| {
            let item = x.hist_id.and_then(|id| shared.history.get(id));
            let exchange = match &item {
                Some(i) => crate::log_expr::Exchange::new(
                    x,
                    i.https,
                    Some(&i.req_raw),
                    i.resp_raw.as_deref(),
                ),
                None => crate::log_expr::Exchange::new(
                    x,
                    x.https,
                    x.request.as_deref(),
                    x.response.as_deref(),
                ),
            };
            filter.matches(&exchange)
        });
    }
    // The stored expression is the tab's view; here only `filter` hides rows.
    let compiled = crate::log_expr::Compiled::new(&rules);
    let total = kept.len();
    let rows: Vec<Value> = kept
        .iter()
        .skip(offset)
        .take(limit)
        .map(|x| {
            // A proxied row's messages and scheme are its history item's.
            let item = x.hist_id.and_then(|id| shared.history.get(id));
            let request_bytes = match &item {
                Some(i) if x.req_len == 0 => i.req_raw.len(),
                _ => x.req_len,
            };
            let mut row = json!({
                "id": x.id,
                "time": x.ts,
                "tool": x.tool,
                "method": x.method,
                "host": x.host,
                "port": x.port,
                "https": item.as_ref().map_or(x.https, |i| i.https),
                "path": x.path,
                "status": x.status,
                "request_bytes": request_bytes,
                "response_bytes": x.resp_len,
                "mime": x.mime,
                "task": x.task,
                "note": x.note,
                "history_id": x.hist_id,
            });
            if messages {
                let (request, response) = match &item {
                    Some(i) => (Some(&*i.req_raw), i.resp_raw.as_deref()),
                    None => (x.request.as_deref(), x.response.as_deref()),
                };
                row["request"] = request.map(|r| bounded(r, max)).into();
                row["response"] = response.map(|r| bounded(r, max)).into();
            }
            if !rules.highlights.is_empty() || !rules.columns.is_empty() {
                let verdict = crate::net::evaluate_logger_row(shared, &compiled, x);
                row["highlight"] = verdict.colour.and_then(colour_name).into();
                row["columns"] = rules
                    .columns
                    .iter()
                    .zip(verdict.cells)
                    .map(|(column, cell)| (column.name.clone(), Value::from(cell)))
                    .collect::<serde_json::Map<_, _>>()
                    .into();
            }
            row
        })
        .collect();
    Ok(json!({"total": total, "rows": rows}).to_string())
}

fn colour_name(colour: u8) -> Option<String> {
    webprobe_support::ext::HIGHLIGHT_COLOURS
        .get(usize::from(colour))
        .map(|c| c.to_ascii_lowercase())
}

/// The Logger's rules after `args`, or why they cannot be used. `None` when
/// no argument changes them.
fn logger_rules_from(
    args: &Value,
    now: &crate::log_expr::LoggerRules,
) -> Result<Option<crate::log_expr::LoggerRules>, ToolError> {
    use crate::log_expr::{Compiled, HighlightRule, LoggerRules, RegexColumn};
    let mut rules: LoggerRules = now.clone();
    let mut changed = false;
    let text = |item: &Value, name: &str| {
        item.get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    if let Some(expression) = args.get("expression").and_then(Value::as_str) {
        rules.expression = expression.to_string();
        changed = true;
    }
    if let Some(list) = args.get("highlights").and_then(Value::as_array) {
        rules.highlights = list
            .iter()
            .map(|item| -> Result<HighlightRule, ToolError> {
                let name = text(item, "colour");
                let colour = webprobe_support::ext::HIGHLIGHT_COLOURS
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(&name))
                    .ok_or_else(|| {
                        ToolError(format!(
                            "logger_control: \"{name}\" is not a highlight colour"
                        ))
                    })?;
                Ok(HighlightRule {
                    expression: text(item, "expression"),
                    colour: colour as u8,
                })
            })
            .collect::<Result<_, ToolError>>()?;
        changed = true;
    }
    if let Some(list) = args.get("columns").and_then(Value::as_array) {
        rules.columns = list
            .iter()
            .map(|item| RegexColumn {
                name: text(item, "name"),
                field: text(item, "field"),
                pattern: text(item, "pattern"),
            })
            .collect();
        changed = true;
    }
    if !changed {
        return Ok(None);
    }
    let errors = Compiled::new(&rules).errors;
    if !errors.is_empty() {
        return Err(ToolError(format!("logger_control: {}", errors.join("; "))));
    }
    Ok(Some(rules))
}

fn logger_export_set(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    match args.get("on").and_then(Value::as_bool) {
        Some(true) => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError("logger_export_set needs a path to start".into()))?;
            let bodies = args.get("bodies").and_then(Value::as_bool).unwrap_or(false);
            crate::logger_export::start(shared, path, bodies)
                .map_err(|e| ToolError(format!("logger_export_set: {e}")))?;
        }
        Some(false) => crate::logger_export::stop(shared),
        None => {}
    }
    let status = crate::logger_export::status(shared);
    Ok(json!({
        "on": status.on,
        "path": status.path,
        "bodies": status.bodies,
        "written": status.written,
        "missed": status.missed,
        "error": status.error,
    })
    .to_string())
}

fn logger_control(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    // What passed until now follows the switch as it was.
    crate::net::sync_logger(shared);
    let store = crate::net::log_store(shared);
    let mut state = store.lock();
    // Checked before anything changes, so a refused call changes nothing.
    if let Some(rules) = logger_rules_from(args, &state.rules)? {
        state.rules = Arc::new(rules);
    }
    if args.get("clear").and_then(Value::as_bool).unwrap_or(false) {
        state.logger.clear();
    }
    if let Some(on) = args.get("on").and_then(Value::as_bool) {
        state.on = on;
    }
    Ok(json!({
        "on": state.on,
        "rows": state.logger.len(),
        "capture": state.logger.capture_filter_text(),
        "rules": *state.rules,
    })
    .to_string())
}

fn organizer_list(shared: &Arc<Shared>) -> ToolReply {
    let slot = shared.organizer();
    let organizer = slot.lock();
    let items: Vec<Value> = organizer
        .list()
        .into_iter()
        .map(|item| {
            let (host, port, https) = item.http_service();
            json!({
                "id": item.id,
                "name": item.name,
                "tool": item.tool,
                "status": item.status.name(),
                "note": item.note,
                "host": host,
                "port": port,
                "https": https,
                "request_bytes": item.request_bytes().len(),
                "response_bytes": item.response_bytes().len(),
            })
        })
        .collect();
    Ok(json!({"items": items}).to_string())
}

fn organizer_add(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let id = id_of(args, "organizer_add")?;
    let entry = shared
        .history
        .get(id)
        .ok_or_else(|| format!("history id {id} does not exist"))?;
    let parts = webprobe_support::util::parse_http(&entry.req_raw);
    let name = format!("{} {}", parts.method, parts.path);
    let note = args.get("note").and_then(Value::as_str).unwrap_or_default();
    let response = entry.resp_raw.as_deref().unwrap_or_default();
    let item = {
        let slot = shared.organizer();
        let mut organizer = slot.lock();
        let item = organizer.add_exchange(
            &name,
            note,
            &entry.req_raw,
            response,
            webprobe_support::util::now_secs(),
            (&entry.host, entry.port, entry.https),
        );
        organizer.set_tool(item, "Proxy");
        item
    };
    shared.wake();
    Ok(json!({"id": item}).to_string())
}

fn organizer_update(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    use webprobe_support::organizer::Status;
    let id = id_of(args, "organizer_update")?;
    let status = match args.get("status").and_then(Value::as_str) {
        None => None,
        Some(name) => Some(
            Status::ALL
                .into_iter()
                .find(|s| s.name().eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("organizer_update: unknown status '{name}'"))?,
        ),
    };
    let slot = shared.organizer();
    let mut organizer = slot.lock();
    if organizer.get(id).is_none() {
        return Err("organizer_update: no item has that id".into());
    }
    if let Some(note) = args.get("note").and_then(Value::as_str) {
        organizer.set_note(id, note);
    }
    if let Some(status) = status {
        organizer.set_status(id, status);
    }
    drop(organizer);
    shared.wake();
    Ok(json!({"updated": true}).to_string())
}

fn proxy_start(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let wanted = match args.get("port") {
        None | Some(Value::Null) => None,
        Some(port) => Some(
            port.as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or("proxy_start: port must be 0-65535")?,
        ),
    };
    let listen = &shared.listen;
    let started = shared.tool_state.get_or_insert::<ProxyThread>().0;
    let running = listen.running.load(Ordering::SeqCst);
    let bound = listen.bound_port.load(Ordering::SeqCst);
    if running && wanted.is_none_or(|p| p != 0 && p == bound) {
        return Ok(json!({"running": true, "port": bound, "changed": false}).to_string());
    }
    if let Some(port) = wanted {
        listen.proxy_port.store(port, Ordering::SeqCst);
    }
    if running || started.swap(true, Ordering::SeqCst) {
        // A listener thread exists: have it bind again.
        listen.running.store(false, Ordering::SeqCst);
        listen.restart.store(true, Ordering::SeqCst);
    } else {
        crate::net::start_proxy(shared.clone());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !listen.running.load(Ordering::SeqCst) || listen.restart.load(Ordering::SeqCst) {
        if Instant::now() > deadline {
            return Err(format!(
                "proxy_start: could not listen on 127.0.0.1:{}",
                listen.proxy_port.load(Ordering::SeqCst)
            )
            .into());
        }
        crate::tasks::wait_for_change(shared, Duration::from_millis(10));
    }
    Ok(json!({
        "running": true,
        "port": listen.bound_port.load(Ordering::SeqCst),
        "changed": true,
    })
    .to_string())
}

fn options_export(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let paths = args.get("paths").cloned().unwrap_or_else(|| json!([]));
    let text = crate::ext_calls::dispatch(
        shared,
        "api",
        "suite.project-options",
        &json!({"paths": paths}),
    )
    .map_err(|e| e.to_string())?;
    Ok(text
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| text.to_string()))
}

fn options_import(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let text = match args.get("json") {
        Some(Value::String(text)) => text.clone(),
        Some(tree @ Value::Object(_)) => tree.to_string(),
        _ => return Err("options_import needs json: an object or JSON text".into()),
    };
    // The import reports through the event log. A marker line finds its
    // lines afterwards: the log is a capped ring, an index would not do.
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let marker = format!(
        "Project options import #{} (API)",
        CALLS.fetch_add(1, Ordering::Relaxed) + 1
    );
    shared.log(&marker);
    crate::ext_calls::dispatch(
        shared,
        "api",
        "suite.import-project-options",
        &json!({"json": text}),
    )
    .map_err(|e| e.to_string())?;
    let events = shared.events.lock();
    let from = events
        .iter()
        .rposition(|line| line.ends_with(&marker))
        .map_or(0, |i| i + 1);
    Ok(json!({"applied": true, "log": &events[from..]}).to_string())
}

/// The advanced rules of a scope, as the scope tools list them.
pub(super) fn advanced_rule_rows(scope: &crate::net::ScopeRules) -> Vec<Value> {
    let rows = scope.advanced_rules().iter().map(|r| {
        json!({
            "include": r.include,
            "enabled": r.enabled,
            "protocol": format!("{:?}", r.protocol),
            "host": r.host,
            "port": r.port,
            "file": r.file,
        })
    });
    rows.collect()
}

fn scope_add_urls(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let urls: Vec<&str> = args
        .get("urls")
        .and_then(Value::as_array)
        .map(|rows| rows.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if urls.is_empty() {
        return Err("scope_add_urls needs urls".into());
    }
    let include = args.get("include").and_then(Value::as_bool).unwrap_or(true);
    let mut scope = shared.scope.lock();
    let switched = !scope.advanced_mode();
    let left_out = scope.turn_advanced_on().map_err(|e| {
        format!(
            "scope_add_urls turns advanced scope control on, where simple rules do not count, and {e}. Remove it with scope_remove and exclude those URLs with scope_add_urls and include=false"
        )
    })?;
    let out = scope.import_url_list(&urls.join("\n"), include);
    let mut answer = json!({
        "added": out.added,
        "already_there": out.present,
        "not_urls": out.bad,
        "advanced_mode": true,
    });
    if switched {
        answer["note"] =
            "advanced scope control was turned on; the simple rules were copied to advanced ones"
                .into();
        answer["simple_rules_left_out"] = json!(left_out);
    }
    Ok(answer.to_string())
}

/// The numbers that rows imported from a Burp project have there (#2356).
fn burp_numbers(shared: &Shared, ids: impl IntoIterator<Item = u64>) -> Vec<Option<u32>> {
    crate::burp_project::with_origin(shared, |origin| {
        let number = |id| origin.and_then(|o| o.any_number_of(id));
        ids.into_iter().map(number).collect()
    })
}

fn history_rows(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    let before = args
        .get("before_id")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let q = args
        .get("q")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let source =
        match args.get("source").and_then(Value::as_str) {
            None => None,
            Some(name) => Some(webprobe_support::hist::HistSource::parse(name).ok_or_else(
                || format!("history_rows: unknown source '{name}': use proxy, scanner or crawler"),
            )?),
        };
    let total = shared.history.len();
    let listed = shared.history.newest(Which::All, limit, |e| {
        e.id < before
            && source.is_none_or(|source| source == e.source)
            && q.as_deref().is_none_or(|q| {
                e.host().to_ascii_lowercase().contains(q)
                    || e.path().to_ascii_lowercase().contains(q)
            })
    });
    let burp_number = burp_numbers(shared, listed.iter().map(|e| e.id));
    let rows: Vec<Value> = listed
        .iter()
        .zip(burp_number)
        .map(|(e, burp_number)| {
                let mut row = json!({
                    "id": e.id,
                    "time": e.ts,
                    "method": e.method,
                    "host": e.host,
                    "port": e.port,
                    "https": e.https,
                    "path": e.path,
                    "status": e.status,
                    "request_bytes": e.req_raw.len(),
                    "response_bytes": e.resp_raw.as_ref().map(|r| r.len()),
                    "edited": e.edited,
                    "source": e.source.key(),
                    "comment": e.note,
                    "highlight": e.highlight.and_then(|i| crate::ext_host::HIGHLIGHT_COLOURS.get(i as usize).copied()),
                });
                if let Some(number) = burp_number {
                    row["burp_number"] = number.into();
                }
                row
        })
        .collect();
    Ok(json!({"total": total, "rows": rows}).to_string())
}

fn history_read(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let id = id_of(args, "history_read")?;
    let max = args
        .get("max_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(262_144) as usize;
    let as_b64 = args.get("base64").and_then(Value::as_bool).unwrap_or(false);
    let entry = shared
        .history
        .get(id)
        .ok_or_else(|| format!("history id {id} does not exist"))?;
    let message = |bytes: &[u8]| {
        let shown = &bytes[..bytes.len().min(max)];
        let mut out = json!({"bytes": bytes.len(), "truncated": bytes.len() > shown.len()});
        if as_b64 {
            out["base64"] = webprobe_support::util::b64_encode(shown).into();
        } else {
            out["text"] = String::from_utf8_lossy(shown).into();
        }
        out
    };
    let mut out = json!({
        "id": entry.id,
        "host": entry.host,
        "port": entry.port,
        "https": entry.https,
        "request": message(&entry.req_raw),
        "response": entry.resp_raw.as_ref().map(|r| message(r)),
    });
    if let Some(number) = burp_numbers(shared, [id])[0] {
        out["burp_number"] = number.into();
    }
    Ok(out.to_string())
}

fn history_annotate(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let id = id_of(args, "history_annotate")?;
    let comment = args.get("comment").and_then(Value::as_str);
    let highlight = match args.get("highlight").and_then(Value::as_str) {
        None => None,
        Some(name) if name.is_empty() || name.eq_ignore_ascii_case("none") => Some(None),
        Some(name) => Some(Some(
            crate::ext_host::HIGHLIGHT_COLOURS
                .iter()
                .position(|c| c.eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("history_annotate: unknown highlight '{name}'"))?
                as u8,
        )),
    };
    if comment.is_none() && highlight.is_none() {
        return Err("history_annotate needs a comment or a highlight".into());
    }
    let found = shared.history.update(id, |entry| {
        if let Some(text) = comment {
            entry.note = (!text.is_empty()).then(|| text.to_string());
        }
        if let Some(colour) = highlight {
            entry.highlight = colour;
        }
    });
    if !found {
        return Err(format!("history id {id} does not exist").into());
    }
    Ok(json!({"id": id, "updated": true}).to_string())
}

pub(super) fn bounded(bytes: &[u8], max: usize) -> Value {
    let shown = &bytes[..bytes.len().min(max)];
    json!({
        "text": String::from_utf8_lossy(shown),
        "bytes": bytes.len(),
        "truncated": bytes.len() > shown.len(),
    })
}

fn issue_read(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolReply {
    let id = id_of(args, "issue_read")?;
    let issues = ctx.shared.issues.lock();
    let issue = issues
        .iter()
        .find(|i| i.id == id)
        .ok_or_else(|| format!("issue id {id} does not exist"))?;
    // The evidence shares one response budget, largest part to the first.
    let each = (ctx.max_response_bytes / 2 / issue.evidence.len().max(1)).max(4096);
    let evidence: Vec<Value> = issue
        .evidence
        .iter()
        .map(|e| {
            json!({
                "request": bounded(&e.request, each),
                "response": e.response.as_ref().map(|r| bounded(r, each)),
            })
        })
        .collect();
    Ok(json!({
        "id": issue.id,
        "name": issue.name,
        "severity": issue.sev,
        "confidence": issue.confidence,
        "host": issue.host,
        "path": issue.path,
        "detail": issue.detail,
        "false_positive": issue.false_positive,
        "time": issue.ts,
        "type_id": issue.type_id,
        "evidence": evidence,
    })
    .to_string())
}

fn issue_set_false_positive(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let id = id_of(args, "issue_set_false_positive")?;
    let value = args
        .get("false_positive")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut issues = shared.issues.lock();
    let issue = issues
        .iter_mut()
        .find(|i| i.id == id)
        .ok_or_else(|| format!("issue id {id} does not exist"))?;
    issue.false_positive = value;
    Ok(json!({"id": id, "false_positive": value}).to_string())
}

fn websocket_list(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
    let total = shared.ws.history.len();
    let rows: Vec<Value> = shared
        .ws
        .history
        .newest(limit, |_| true)
        .iter()
        .map(|m| {
            json!({
                "id": m.id,
                "socket": m.socket,
                "time": m.ts,
                "host": m.host,
                "direction": m.direction,
                "opcode": m.opcode,
                "bytes": m.payload.len(),
            })
        })
        .collect();
    Ok(json!({"total": total, "messages": rows}).to_string())
}

fn websocket_read(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolReply {
    let id = id_of(args, "websocket_read")?;
    let message = ctx
        .shared
        .ws
        .history
        .row(id)
        .ok_or_else(|| format!("websocket message id {id} does not exist"))?;
    Ok(json!({
        "id": message.id,
        "socket": message.socket,
        "time": message.ts,
        "host": message.host,
        "direction": message.direction,
        "opcode": message.opcode,
        "payload": bounded(&message.payload, ctx.max_response_bytes / 2),
    })
    .to_string())
}

/// The desktop Sequencer's tests on `tokens`, or why there are none.
fn randomness(tokens: &[String], base64_decode: bool) -> Value {
    use webprobe_support::seq_bits as sb;
    const MOST: usize = 20_000;
    let samples: Vec<Vec<u8>> = (tokens.iter().filter(|t| !t.is_empty()).take(MOST))
        .map(|t| t.clone().into_bytes())
        .collect();
    let settings = sb::Settings {
        base64_decode,
        ..sb::Settings::default()
    };
    let report = match sb::analyze(&samples, &settings) {
        Ok(report) => report,
        Err(why) => return json!({"not_analysed": why.to_string()}),
    };
    let mut tests = serde_json::Map::new();
    let mut add = |name: &str, significance: &[f64], anomalies: &sb::Anomalies| {
        let random = significance.iter().filter(|p| **p >= 0.01).count();
        tests.insert(
            name.into(),
            json!({
                "positions": significance.len(),
                "random_at_1_percent": random,
                "anomalies": anomalies.total,
                "first_anomalies": anomalies.items.iter().take(3).collect::<Vec<_>>(),
            }),
        );
    };
    for (name, test) in [
        ("character count", &report.count),
        ("character transitions", &report.transitions),
    ] {
        if let Some(t) = test {
            add(name, &t.significance, &t.anomalies);
        }
    }
    for (name, test) in [
        ("FIPS monobit", &report.monobit),
        ("FIPS poker", &report.poker),
        ("FIPS runs", &report.runs),
        ("FIPS long runs", &report.long_run),
        ("spectral", &report.spectral),
        ("bit correlation", &report.correlation),
    ] {
        if let Some(t) = test {
            add(name, &t.significance, &t.anomalies);
        }
    }
    let levels = sb::LEVEL_LABELS.iter().zip(report.overall);
    json!({
        "tokens_analysed": report.samples,
        "token_length": [report.min_length, report.max_length],
        "bits_analysed_per_token": report.total_bits,
        "effective_entropy_bits": report.effective_entropy(),
        "effective_entropy_bits_by_significance": levels
            .map(|(level, bits)| json!([level, bits]))
            .collect::<Vec<_>>(),
        "verdict": report.rating(),
        "reliability": report.reliability(),
        "notes": sb::notes(&report),
        "tests": tests,
    })
}

fn sequencer_analyze(args: &Value) -> ToolReply {
    let tokens: Vec<String> = args
        .get("tokens")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if tokens.is_empty() {
        return Err("sequencer_analyze needs tokens".into());
    }
    let report = webprobe_analysis::analysis::analyze_sequence(&tokens);
    let base64_decode = args.get("base64_decode").and_then(Value::as_bool);
    Ok(json!({
        "randomness": randomness(&tokens, base64_decode.unwrap_or_default()),
        "token_count": report.token_count,
        "unique_tokens": report.unique_tokens,
        "total_characters": report.total_characters,
        "entropy_bits_per_character": report.entropy_bits_per_character,
        "effective_alphabet": report.effective_alphabet,
        "numeric": report.numeric.as_ref().map(|n| format!("{n:?}")),
        "chi_square": report.chi_square.as_ref().map(|c| format!("{c:?}")),
        "character_distribution": report
            .character_distribution
            .iter()
            .map(|(c, n)| json!([c.to_string(), n]))
            .collect::<Vec<_>>(),
    })
    .to_string())
}

fn cookie_jar_list(shared: &Arc<Shared>) -> ToolReply {
    let jar = shared.session.cookie_jar.lock();
    let cookies: Vec<Value> = jar
        .cookies
        .iter()
        .map(|c| {
            json!({
                "domain": c.domain,
                "host_only": c.host_only,
                "path": c.path,
                "name": c.name,
                "value": c.value,
                "secure": c.secure,
                "expires": c.expires,
            })
        })
        .collect();
    Ok(json!({
        "cookies": cookies,
        "update_from": jar.update_from,
        "apply_to": jar.apply_to,
    })
    .to_string())
}

fn cookie_jar_set(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let host = args
        .get("host")
        .and_then(Value::as_str)
        .ok_or("cookie_jar_set needs host")?;
    let header = args
        .get("set_cookie")
        .and_then(Value::as_str)
        .ok_or("cookie_jar_set needs set_cookie")?;
    let path = args.get("path").and_then(Value::as_str).unwrap_or("/");
    let stored = shared.session.cookie_jar.lock().set_cookie(
        host,
        path,
        header,
        webprobe_support::util::now_secs(),
    );
    if !stored {
        return Err("cookie_jar_set: the cookie was rejected (no name, or a Domain the host does not belong to)".into());
    }
    Ok(json!({"stored": true}).to_string())
}
