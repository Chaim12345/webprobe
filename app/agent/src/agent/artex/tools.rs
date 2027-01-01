//! The ARTEX role tools, customised for WebProbe. Graph tools operate on
//! the shared exploration graph; the probe tools reuse the existing
//! scope-checked `agent::tools` implementations.

use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use serde_json::json;
use webprobe_session::history::Which;

use crate::agent::tools as wp;
use crate::net::ScopeRules;
use crate::net::Shared;
use crate::net::oneshot::{MemoryIntentLog, StepBudget};

use super::graph::{Graph, NodeState};
use super::model::{ToolCall, ToolSpec};

/// What one tool run produced.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolOutcome {
    pub content: String,
    pub is_error: bool,
    pub sends: u32,
    pub history: Vec<u64>,
}

impl ToolOutcome {
    pub(super) fn ok(content: String) -> Self {
        Self {
            content,
            is_error: false,
            sends: 0,
            history: Vec::new(),
        }
    }

    pub(super) fn err(content: String) -> Self {
        Self {
            content,
            is_error: true,
            sends: 0,
            history: Vec::new(),
        }
    }
}

/// Everything a tool may touch. The session owns it and passes one mutable
/// borrow per call; the model never sees the host context.
pub struct ToolCtx<'a> {
    pub shared: &'a Arc<Shared>,
    pub graph: &'a mut Graph,
    pub task: u64,
    pub project: &'a str,
    pub scope: &'a ScopeRules,
    /// What `scope` was built from.
    pub origins: &'a [String],
    pub cancel: &'a Arc<AtomicBool>,
    pub deadline: Instant,
    pub max_response_bytes: usize,
    pub sends_left: u32,
    pub intents: &'a MemoryIntentLog,
    pub touched: &'a mut BTreeSet<u64>,
    pub intent: Option<u64>,
}

fn schema(properties: serde_json::Value, required: &[&str]) -> serde_json::Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
    })
}

fn str_prop(description: &str) -> serde_json::Value {
    json!({ "type": "string", "description": description })
}

fn int_prop(description: &str) -> serde_json::Value {
    json!({ "type": "integer", "description": description })
}

fn bool_prop(description: &str) -> serde_json::Value {
    json!({ "type": "boolean", "description": description })
}

fn arr_prop(description: &str, item: &str) -> serde_json::Value {
    json!({ "type": "array", "items": { "type": item }, "description": description })
}

/// Planner tools: read the graph, judge goals, emit intents.
pub fn planner_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "graph_overview",
            "The whole task situation: goals and states, open/running/done intents, recent facts and findings.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "list_facts",
            "Facts recorded by workers, newest first.",
            schema(
                json!({ "q": str_prop("substring filter"), "limit": int_prop("max rows, default 20") }),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "list_findings",
            "All confirmed findings in this task.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "node_detail",
            "Full detail and evidence for one graph node.",
            schema(json!({ "id": int_prop("node id") }), &["id"]),
        ).reads(),
        ToolSpec::new(
            "add_intent",
            "Emit one exploration intent (a direction, not a finished test). Batch the highest-value directions in one call.",
            schema(
                json!({
                    "summary": str_prop("one sentence: target + what to test + why"),
                    "parents": arr_prop("upstream node ids this intent derives from", "integer"),
                    "priority": int_prop("0-10, higher first"),
                }),
                &["summary"],
            ),
        ).changes(),
        ToolSpec::new(
            "prove_goal",
            "Mark one goal met, citing the evidence node id.",
            schema(
                json!({
                    "goal_id": int_prop("goal node id"),
                    "evidence": str_prop("evidence node id or summary"),
                    "reason": str_prop("why the goal is met"),
                }),
                &["goal_id", "evidence", "reason"],
            ),
        ).changes(),
        ToolSpec::new(
            "add_hint",
            "Record a strategic hint for the planner.",
            schema(json!({ "text": str_prop("the hint") }), &["text"]),
        ).changes(),
        ToolSpec::new(
            "set_goals",
            "Add goals the task must reach.",
            schema(
                json!({ "goals": arr_prop("goal texts", "string") }),
                &["goals"],
            ),
        ).changes(),
        ToolSpec::new(
            "set_constraints",
            "Record an operation constraint (allow or deny).",
            schema(
                json!({ "kind": str_prop("allow or deny"), "text": str_prop("the constraint") }),
                &["kind", "text"],
            ),
        ).changes(),
    ]
}

/// Worker tools: probe inside scope and write facts/findings back.
pub fn worker_specs() -> Vec<ToolSpec> {
    let mut specs = vec![
        ToolSpec::new(
            "history_list",
            "HTTP history rows in task scope, newest first, metadata only; each row ends with its source when that is not the proxy.",
            schema(
                json!({
                    "page": int_prop("page, default 0"),
                    "source": str_prop("only rows from this source: proxy, scanner or crawler; default every row"),
                }),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "exchange_read",
            "Read one proxy exchange by id (bounded, redacted).",
            schema(json!({ "id": int_prop("history id") }), &["id"]),
        ).reads(),
        ToolSpec::new(
            "send_one",
            "Send one exact HTTP request to an in-scope host. Pass the request as \"request\" (plain text, preferred) or \"request_b64\" (base64). Every line must end with CRLF; a bare LF in the request line and headers is fixed for you, and the body is sent as written.",
            schema(
                json!({
                    "https": json!({ "type": "boolean" }),
                    "host": str_prop("target host"),
                    "port": int_prop("target port"),
                    "request": str_prop("the exact request as text, e.g. \"GET /path HTTP/1.1\\r\\nHost: example.com\\r\\n\\r\\n\""),
                    "request_b64": str_prop("base64 of the exact request bytes, when you cannot write it as text"),
                }),
                &["host", "port"],
            ),
        ).sends(),
        ToolSpec::new(
            "scanner_passive",
            "Run the passive checks over one exchange; sends nothing.",
            schema(json!({ "id": int_prop("history id") }), &["id"]),
        ).changes(),
        ToolSpec::new(
            "intruder_attack",
            "Run a small Intruder attack against one template (sniper, battering ram, pitchfork or cluster bomb); each request counts against the send budget.",
            schema(
                json!({
                    "https": json!({ "type": "boolean" }),
                    "host": str_prop("target host"),
                    "port": int_prop("target port"),
                    "request": str_prop("the template as text, with section marks around each payload position"),
                    "request_b64": str_prop("base64 of the template, when you cannot write it as text"),
                    "payloads": arr_prop("payload strings", "string"),
                    "attack_type": str_prop("sniper (default), battering_ram, pitchfork or cluster_bomb"),
                    "payload_sets": json!({ "type": "array", "items": { "type": "array", "items": { "type": "string" } }, "description": "one payload set per position, for pitchfork and cluster_bomb, in place of payloads" }),
                    "payload_generators": json!({ "type": "array", "items": { "type": "object" }, "description": "one generator per payload set, in place of payloads and payload_sets: {type: numbers, from, to, step?, min_digits?, hex?} (with hex, from, to and step are hex text), {type: brute_forcer, charset, min_len, max_len}, {type: character_blocks, base, min_len, max_len, step?}, {type: \"null\", count}, {type: list, items}, {type: dates, from, to as YYYY-MM-DD, step?, unit?: days|weeks|months|years, format? (a java.time pattern, yyyy-MM-dd when left out) or preset?: 0 to 5 (Burp's list)}, {type: ecb_block_shuffler, base, block_size, hex?, extra?: [strings]}, {type: illegal_unicode, items, max_encodings, match_char?: *, replace_char?: /, max_bytes?: 2, illegal_utf8?, utf8_permute?, illegal_hex?, hex_permute?, percent_prefix?: true, lowercase?: true}, {type: case_modification, items, no_change?, lower?, upper?, propername?, proper_name?}, {type: custom_iterator, lists, separators?}, {type: character_substitution, items, rules?: {from: to}, case_sensitive?}, {type: username_generator, items, max_per_item?}, {type: character_frobber, base}, {type: bit_flipper, base of at most 8 bytes, hex?}, {type: predefined_list, name (a built-in Intruder list such as \"Fuzzing - quick\" or \"Usernames\"), start?, count? (needed when the list is over 64 entries)}, {type: copy_other, from_position (1-based; pitchfork and cluster_bomb only)} or {type: recursive_grep, initial, max_requests: 1 to 64, extract: {regex with one capture group} or {after, until}, plus case_sensitive?, exclude_headers?, max_len?: 100; stop_on_duplicate?: true} (each payload is extracted from the previous response; the walk ends when nothing is extracted; not for cluster_bomb, one per attack); case_modification with no case named makes all five; numbers are whole, items are at most 64 bytes, a payload is at most 64 KiB" }),
                    "payload_processing": json!({ "type": "array", "items": { "type": "object" }, "description": "rules applied in order to every payload set, each {rule: NAME, ...}: prefix or suffix (text), match_replace (regex, replacement), substring (offset, length), reverse, lowercase, uppercase, hash (algorithm, e.g. MD5 or SHA-256), base64_encode, base64_decode, url_encode_all, url_encode_key, html_encode, hex_encode, skip_if_matches (regex), make_unique. skip_if_matches and make_unique shorten each set on its own, so pitchfork pairs can shift" }),
                    "delay_ms": int_prop("optional fixed delay between requests, 0 to 2000 ms; requests go one at a time"),
                    "grep": str_prop("optional response substring"),
                }),
                &["host", "port"],
            ),
        ).sends(),
        ToolSpec::new(
            "websocket_send",
            "Open a WebSocket to an in-scope origin (WebSocket Repeater), send text messages to the server, and collect what it sends back for a short wait. The upgrade and each message count against the send budget.",
            schema(
                json!({
                    "https": json!({ "type": "boolean", "description": "wss (true) or ws (false)" }),
                    "host": str_prop("target host"),
                    "port": int_prop("target port"),
                    "path": str_prop("request path of the upgrade, default /"),
                    "headers": json!({ "type": "object", "additionalProperties": { "type": "string" }, "description": "extra upgrade headers, such as Cookie or Origin" }),
                    "messages": arr_prop("text messages for the server, at most 16", "string"),
                    "wait_ms": int_prop("how long to collect the server's messages after the last one sent, 0 to 5000 (default 1000)"),
                }),
                &["host", "port"],
            ),
        ).sends(),
        ToolSpec::new(
            "record_fact",
            "Write one exploration fact back to the graph (summary + detail + confidence + evidence).",
            schema(
                json!({
                    "intent_id": int_prop("intent node id; defaults to this worker's intent"),
                    "summary": str_prop("one-sentence conclusion"),
                    "detail": str_prop("supporting detail"),
                    "confidence": str_prop("observed or inferred"),
                    "evidence": str_prop("command + the line that proves it"),
                }),
                &["summary"],
            ),
        ).changes(),
        ToolSpec::new(
            "report_finding",
            "Record a confirmed vulnerability with reproducible evidence.",
            schema(
                json!({
                    "intent_id": int_prop("intent node id"),
                    "name": str_prop("finding name"),
                    "severity": str_prop("high, medium, low or info"),
                    "detail": str_prop("what was triggered and why it matters"),
                    "evidence": str_prop("request/response or command output"),
                }),
                &["name", "severity", "detail", "evidence"],
            ),
        ).changes(),
        ToolSpec::new(
            "findings_write",
            "Write one issue into WebProbe's Issues list, citing history exchange ids: for an agent those its task touched, over the API any in the call's origins.",
            schema(
                json!({
                    "name": str_prop("finding name"),
                    "severity": str_prop("high, medium, low or info"),
                    "detail": str_prop("detail"),
                    "host": str_prop("host"),
                    "path": str_prop("path"),
                    "evidence": arr_prop("history exchange ids", "integer"),
                }),
                &["name", "severity", "host", "path", "evidence"],
            ),
        ).changes(),
        ToolSpec::new(
            "add_hint",
            "Record a strategic hint for the planner.",
            schema(json!({ "text": str_prop("the hint") }), &["text"]),
        ).changes(),
    ];
    specs.sort_by(|a, b| a.name.cmp(&b.name));
    specs
}

/// Main-agent tools: answer the human and steer the system.
pub fn main_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "graph_overview",
            "The whole task situation.",
            schema(json!({}), &[]),
        )
        .reads(),
        ToolSpec::new(
            "list_facts",
            "Facts recorded by workers.",
            schema(
                json!({ "q": str_prop("filter"), "limit": int_prop("max rows") }),
                &[],
            ),
        )
        .reads(),
        ToolSpec::new(
            "list_findings",
            "Confirmed findings.",
            schema(json!({}), &[]),
        )
        .reads(),
        ToolSpec::new(
            "list_assets",
            "Hosts seen in proxy history and their request counts.",
            schema(json!({}), &[]),
        )
        .reads(),
        ToolSpec::new(
            "get_worker_output",
            "The last result a worker wrote for one intent.",
            schema(
                json!({ "intent_id": int_prop("intent node id") }),
                &["intent_id"],
            ),
        )
        .reads(),
        ToolSpec::new(
            "add_hint",
            "Record a strategic hint for the planner.",
            schema(json!({ "text": str_prop("the hint") }), &["text"]),
        )
        .changes(),
        ToolSpec::new(
            "add_intent",
            "Inject one high-priority intent directly into the frontier.",
            schema(
                json!({
                    "summary": str_prop("one sentence"),
                    "parents": arr_prop("upstream node ids", "integer"),
                    "priority": int_prop("8-10 for a direct human intent"),
                }),
                &["summary"],
            ),
        )
        .changes(),
        ToolSpec::new(
            "set_goals",
            "Add goals the task must reach.",
            schema(
                json!({ "goals": arr_prop("goal texts", "string") }),
                &["goals"],
            ),
        )
        .changes(),
        ToolSpec::new(
            "set_constraints",
            "Record an operation constraint.",
            schema(
                json!({ "kind": str_prop("allow or deny"), "text": str_prop("the constraint") }),
                &["kind", "text"],
            ),
        )
        .changes(),
    ]
}

/// Write-back tools available in the settlement round after a budget hit.
pub fn settle_specs() -> Vec<ToolSpec> {
    let mut specs = worker_specs();
    specs.retain(|s| {
        matches!(
            s.name.as_str(),
            "record_fact" | "report_finding" | "findings_write" | "add_intent" | "prove_goal"
        )
    });
    specs.push(
        ToolSpec::new(
            "prove_goal",
            "Mark one goal met, citing evidence.",
            schema(
                json!({
                    "goal_id": int_prop("goal node id"),
                    "evidence": str_prop("evidence node id or summary"),
                    "reason": str_prop("why the goal is met"),
                }),
                &["goal_id", "evidence", "reason"],
            ),
        )
        .changes(),
    );
    specs
}

/// Cross-cutting read tools shared by the agent and the external
/// API/MCP/CLI surfaces.
pub fn proxy_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "history_search",
            "Search request and response text across proxy history in task scope.",
            schema(
                json!({
                    "q": str_prop("text to find (case-insensitive substring unless the options below say otherwise)"),
                    "kind": str_prop("what to find: text (default), comments or scripts (q may be empty for all of them), references (q is an address: https://host/path, host or /path) or parameters (q is in a name, a value or name=value)"),
                    "below": str_prop("only items at this address or below it: https://host/path, host or /path"),
                    "limit": int_prop("max rows, default 20"),
                    "regex": bool_prop("q is a regular expression"),
                    "case_sensitive": bool_prop("match case, default false"),
                    "negative_match": bool_prop("return the items that do NOT match"),
                    "in_request_headers": bool_prop("search request headers, default true"),
                    "in_request_body": bool_prop("search request bodies, default true"),
                    "in_response_headers": bool_prop("search response headers, default true"),
                    "in_response_body": bool_prop("search response bodies, default true"),
                    "tools": arr_prop(
                        "tools to search: proxy, repeater, organizer, scanner, websockets, sitemap (crawled pages); default [\"proxy\"]",
                        "string",
                    ),
                    "source": str_prop("of HTTP history (tool proxy), only rows from this source: proxy, scanner or crawler; default every row"),
                    "whole": bool_prop("with kind comments or scripts: return `findings` instead of `hits`, each text once and uncut with the urls it is at; a hit's excerpt ends after 1000 characters"),
                    "max_bytes": int_prop("with whole: bound for each text, default 262144; one that is cut has `truncated` true"),
                }),
                &["q"],
            ),
        ).reads(),
        ToolSpec::new(
            "sitemap",
            "Unique host and path entries seen in proxy history.",
            schema(json!({ "limit": int_prop("max rows, default 200") }), &[]),
        ).reads(),
        ToolSpec::new(
            "target_analyze",
            "Burp's target analyzer for one host or branch: counts of dynamic and static URLs and parameters, the URLs with their parameter names, and each parameter name with its type and number of URLs. Cookies are listed as type cookie but do not make a URL dynamic; images, scripts, styles, fonts and media without parameters are only counted. Reads captured requests only; sends nothing.",
            schema(
                json!({
                    "host": str_prop("host name, or origin such as http://h.test:8080"),
                    "path": str_prop("branch of the site map, such as /api/; default the whole host"),
                }),
                &["host"],
            ),
        ).reads(),
        ToolSpec::new(
            "issues_list",
            "Issues currently in WebProbe's Issues list.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "repeater_list",
            "Open Repeater tabs and their targets.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "tasks_list",
            "Scan, crawl and agent tasks with progress.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "project_info",
            "Project name, task id and counts of history, issues, repeaters and tasks.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "scope_list",
            "The scope of this call: one rule for each of the origins it was given. target_scope_list shows the Target scope, which bounds the sending tools too.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "compare",
            "Compare two history exchanges in task scope by status, length and body. first_diff is an offset in the bodies; same_response also compares the headers.",
            schema(
                json!({
                    "a": int_prop("first history id"),
                    "b": int_prop("second history id"),
                }),
                &["a", "b"],
            ),
        ).reads(),
    ]
}

/// The whole tool catalog, deduplicated by name, for the agent and every
/// external surface (REST, MCP, CLI).
pub fn catalog_specs() -> Vec<ToolSpec> {
    let mut specs = planner_specs();
    specs.extend(worker_specs());
    specs.extend(main_specs());
    specs.extend(proxy_specs());
    specs.extend(super::ops::specs());
    specs.extend(super::jwt_ops::specs());
    specs.extend(super::viewstate_ops::specs());
    specs.extend(super::short_names_ops::specs());
    specs.extend(super::csrf_ops::specs());
    specs.extend(super::cve_ops::specs());
    specs.extend(super::sensitive_ops::specs());
    specs.extend(super::suite::specs());
    specs.extend(super::collections::specs());
    specs.extend(super::collection_runs::specs());
    specs.extend(super::authz::specs());
    specs.extend(super::fast_send::specs());
    specs.extend(super::graphql::specs());
    specs.sort_by(|a, b| a.name.cmp(&b.name));
    specs.dedup_by(|a, b| a.name == b.name);
    specs
}

/// Rows of each list `target_analyze` returns at most.
const ANALYZE_ROWS: usize = 500;
/// Parameter names it gives for one URL.
const ANALYZE_NAMES: usize = 50;

/// `target_analyze`: [`crate::target_analysis`] over what the site map holds
/// (proxied history and the crawl's items) within the task's scope.
fn target_analyze(ctx: &ToolCtx<'_>, args: &serde_json::Value) -> ToolOutcome {
    use crate::target_analysis::{UrlRow, analyze, selects};
    let Some(host) = as_str(args.get("host")).filter(|h| !h.is_empty()) else {
        return ToolOutcome::err("target_analyze needs a host".to_string());
    };
    let path = as_str(args.get("path")).unwrap_or("");
    let wanted = |e: &webprobe_session::history::Row| {
        selects(e, host, path)
            && (!ctx.scope.has_includes()
                || ctx
                    .scope
                    .in_scope_exchange(e.https, e.host(), e.port, e.path()))
    };
    let mut rows = ctx.shared.history.select(Which::Proxied, wanted);
    rows.extend(ctx.shared.crawl.items.select(Which::All, wanted));
    let found = analyze(rows.iter().map(|e| &**e), ctx.cancel);
    let summary = found.summary().map(|(_, n)| n);
    let urls = |rows: &[UrlRow]| {
        rows.iter()
            .take(ANALYZE_ROWS)
            .map(|u| {
                // Names only: a value may be a password.
                let names: Vec<_> = (u.parameters().take(ANALYZE_NAMES))
                    .map(|t| t.name.as_str())
                    .collect();
                json!({ "url": u.url, "parameters": u.parameters().count(), "names": names })
            })
            .collect::<Vec<_>>()
    };
    let parameters: Vec<_> = found
        .parameters
        .iter()
        .take(ANALYZE_ROWS)
        .map(|p| json!({ "name": p.name, "type": p.kind.label(), "urls": p.urls }))
        .collect();
    let truncated = [
        found.dynamic_urls.len(),
        found.static_urls.len(),
        found.parameters.len(),
    ]
    .iter()
    .any(|n| *n > ANALYZE_ROWS);
    ToolOutcome::ok(
        json!({
            "summary": {
                "dynamic_urls": summary[0],
                "static_urls": summary[1],
                "parameters": summary[2],
                "unique_parameter_names": summary[3],
                "unique_cookie_names": summary[4],
                "assets_not_listed": summary[5],
            },
            "dynamic_urls": urls(&found.dynamic_urls),
            "static_urls": urls(&found.static_urls),
            "parameters": parameters,
            "truncated": truncated,
        })
        .to_string(),
    )
}

/// `history_search`: the Search engine (`crate::search`) over the task's
/// scope. The old arguments (`q`, `limit`) mean what they did: a
/// case-insensitive substring over Proxy history requests and responses.
fn history_search(ctx: &ToolCtx<'_>, args: &serde_json::Value) -> ToolOutcome {
    use crate::search::{
        Address, SearchKind, SearchOptions, SearchProgress, SearchSource, SearchTools,
    };
    let flag = |name: &str, default: bool| {
        args.get(name)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(default)
    };
    let mut tools = SearchTools::only(SearchSource::Proxy);
    if let Some(names) = args.get("tools").and_then(serde_json::Value::as_array) {
        tools = SearchTools::none();
        for name in names {
            let Some(source) = name.as_str().and_then(SearchSource::parse) else {
                return ToolOutcome::err(format!(
                    "unknown tool {name}: use proxy, repeater, organizer, scanner, websockets or sitemap"
                ));
            };
            *tools.slot(source) = true;
        }
    }
    let kind = match as_str(args.get("kind")) {
        None => SearchKind::Text,
        Some(name) => match SearchKind::parse(name) {
            Some(kind) => kind,
            None => {
                return ToolOutcome::err(format!(
                    "unknown kind {name}: use text, comments, scripts, references or parameters"
                ));
            }
        },
    };
    let below = match as_str(args.get("below")) {
        None | Some("") => None,
        Some(text) => match Address::parse(text) {
            Some(address) => Some(address),
            None => {
                return ToolOutcome::err(format!(
                    "below: {text} is not an address, such as https://host/path, host or /path"
                ));
            }
        },
    };
    let whole = flag("whole", false);
    if whole && !kind.lists_all() {
        return ToolOutcome::err("whole is for the kinds comments and scripts".into());
    }
    // #1666: `source` narrows the HTTP history rows to one tool's.
    let history_source = match as_str(args.get("source")) {
        None => None,
        Some(name) => match webprobe_support::hist::HistSource::parse(name) {
            Some(source) => Some(source),
            None => {
                return ToolOutcome::err(format!(
                    "unknown source {name}: use proxy, scanner or crawler"
                ));
            }
        },
    };
    let opts = SearchOptions {
        text: as_str(args.get("q")).unwrap_or("").to_string(),
        regex: flag("regex", false),
        case_sensitive: flag("case_sensitive", false),
        negative_match: flag("negative_match", false),
        in_request_headers: flag("in_request_headers", true),
        in_request_body: flag("in_request_body", true),
        in_response_headers: flag("in_response_headers", true),
        in_response_body: flag("in_response_body", true),
        tools,
        // The task's scope is a boundary, not an option of the call.
        in_scope_only: ctx.scope.has_includes(),
        max_hits: (as_u64(args.get("limit")).unwrap_or(20) as usize).max(1),
        history_source,
        kind,
        below,
        ..Default::default()
    };
    let progress = SearchProgress::default();
    let mut hits = Vec::new();
    let mut listed = Vec::new();
    let outcome = crate::search::search(ctx.shared, &opts, ctx.scope, &progress, &mut |hit| {
        if whole {
            listed.push(hit);
            return !ctx.cancel.load(std::sync::atomic::Ordering::SeqCst)
                && Instant::now() < ctx.deadline;
        }
        hits.push(json!({
            "tool": hit.source.label(),
            "source": hit.history_source.map(webprobe_support::hist::HistSource::key),
            "id": hit.id,
            "method": hit.method,
            "host": hit.host,
            "port": hit.port,
            "path": hit.path,
            "url": hit.url,
            "status": hit.status,
            "length": hit.length,
            "item": hit.label,
            "location": hit.location.map(crate::search::MatchLocation::label),
            "excerpt": hit.excerpt,
        }));
        !ctx.cancel.load(std::sync::atomic::Ordering::SeqCst) && Instant::now() < ctx.deadline
    });
    match outcome {
        Ok(summary) if whole => {
            let max = args.get("max_bytes").and_then(serde_json::Value::as_u64);
            let max = max.map_or(262_144, |n| usize::try_from(n).unwrap_or(usize::MAX));
            let mut findings = Vec::new();
            let read = crate::search::export::findings(ctx.shared, &listed, true, &mut |found| {
                let end = found.text.floor_char_boundary(max);
                findings.push(json!({
                    "text": &found.text[..end],
                    "bytes": found.text.len(),
                    "truncated": end < found.text.len(),
                    "urls": found.urls,
                    "whole": found.whole,
                }));
                Ok(())
            });
            if let Err(e) = read {
                return ToolOutcome::err(e.to_string());
            }
            ToolOutcome::ok(
                json!({
                    "query": opts.text,
                    "findings": findings,
                    "searched": summary.searched,
                    "truncated": summary.truncated,
                    "cancelled": summary.cancelled,
                })
                .to_string(),
            )
        }
        Ok(summary) => ToolOutcome::ok(
            json!({
                "query": opts.text,
                "hits": hits,
                "searched": summary.searched,
                "truncated": summary.truncated,
                "cancelled": summary.cancelled,
            })
            .to_string(),
        ),
        Err(e) => ToolOutcome::err(e.to_string()),
    }
}

fn as_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    value.and_then(serde_json::Value::as_u64)
}

fn as_str(value: Option<&serde_json::Value>) -> Option<&str> {
    value.and_then(serde_json::Value::as_str)
}

fn parents(args: &serde_json::Value) -> Vec<u64> {
    args.get("parents")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().filter_map(serde_json::Value::as_u64).collect())
        .unwrap_or_default()
}

pub(super) fn from_wp(result: wp::ToolResult, count_send: bool) -> ToolOutcome {
    let sends = if count_send && result.result != "not_started" {
        result
            .sends
            .unwrap_or_else(|| u32::from(wp::counted_send_result(&result.result)))
    } else {
        0
    };
    // Nothing reached the wire: the scope, the framing or the connection
    // stopped it.
    let not_started = result.result == "not_started";
    let is_error = not_started
        || result.result.starts_with("denied:")
        || result.result.starts_with("rejected:");
    ToolOutcome {
        content: result.context,
        is_error,
        sends,
        history: result.history,
    }
}

pub(super) fn send_context<'a>(ctx: &'a ToolCtx<'_>) -> wp::send::SendContext<'a> {
    wp::send::SendContext {
        task: ctx.task,
        project: ctx.project,
        scope: ctx.scope,
        cancel: ctx.cancel,
        deadline: ctx.deadline,
        budget: StepBudget {
            max_response_bytes: ctx.max_response_bytes,
        },
        log: ctx.intents,
    }
}

/// Whether a tool reads or writes [`ToolCtx::graph`].
pub fn uses_graph(name: &str) -> bool {
    matches!(
        name,
        "graph_overview"
            | "list_facts"
            | "list_findings"
            | "node_detail"
            | "add_intent"
            | "prove_goal"
            | "record_fact"
            | "report_finding"
            | "add_hint"
            | "set_goals"
            | "set_constraints"
            | "get_worker_output"
    )
}

/// Execute one native tool call.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> ToolOutcome {
    if let Some(outcome) = super::ops::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::jwt_ops::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::viewstate_ops::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::cve_ops::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::short_names_ops::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::csrf_ops::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::sensitive_ops::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::suite::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::authz::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::fast_send::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::collections::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::collection_runs::execute(ctx, call) {
        return outcome;
    }
    if let Some(outcome) = super::graphql::execute(ctx, call) {
        return outcome;
    }
    match call.name.as_str() {
        "graph_overview" => ToolOutcome::ok(ctx.graph.overview().to_string()),
        "list_facts" => {
            let q = as_str(call.args.get("q")).map(str::to_ascii_lowercase);
            let limit = as_u64(call.args.get("limit")).unwrap_or(20) as usize;
            let mut rows: Vec<_> = ctx
                .graph
                .nodes
                .values()
                .filter(|n| n.kind == super::graph::NodeKind::Fact)
                .filter(|n| {
                    q.as_deref()
                        .is_none_or(|q| n.title.to_ascii_lowercase().contains(q))
                })
                .collect();
            rows.sort_by_key(|n| std::cmp::Reverse(n.id));
            let body: Vec<_> = rows
                .iter()
                .take(limit)
                .map(|n| {
                    json!({
                        "id": n.id,
                        "summary": n.title,
                        "confidence": n.confidence,
                        "from_intent": n.parents.first(),
                    })
                })
                .collect();
            ToolOutcome::ok(json!({ "total": rows.len(), "facts": body }).to_string())
        }
        "list_findings" => {
            let rows: Vec<_> = ctx
                .graph
                .nodes
                .values()
                .filter(|n| n.kind == super::graph::NodeKind::Finding)
                .map(|n| {
                    json!({
                        "id": n.id,
                        "name": n.title,
                        "severity": n.severity,
                        "detail": n.body,
                        "evidence": n.evidence,
                    })
                })
                .collect();
            ToolOutcome::ok(json!({ "total": rows.len(), "findings": rows }).to_string())
        }
        "node_detail" => {
            let Some(id) = as_u64(call.args.get("id")) else {
                return ToolOutcome::err("node_detail needs an integer id".into());
            };
            match ctx.graph.nodes.get(&id) {
                Some(node) => ToolOutcome::ok(
                    json!({
                        "id": node.id,
                        "kind": node.kind.as_str(),
                        "state": node.state.as_str(),
                        "summary": node.title,
                        "body": node.body,
                        "parents": node.parents,
                        "yields": node.yields,
                        "confidence": node.confidence,
                        "severity": node.severity,
                        "evidence": node.evidence,
                    })
                    .to_string(),
                ),
                None => ToolOutcome::err(format!("node #{id} does not exist")),
            }
        }
        "add_intent" => {
            let Some(summary) = as_str(call.args.get("summary")) else {
                return ToolOutcome::err("add_intent needs a summary".into());
            };
            let priority = as_u64(call.args.get("priority")).unwrap_or(5) as u8;
            let id = ctx
                .graph
                .add_intent(summary.to_string(), parents(&call.args), priority);
            ToolOutcome::ok(json!({ "intent_id": id, "summary": summary }).to_string())
        }
        "prove_goal" => {
            let Some(goal) = as_u64(call.args.get("goal_id")) else {
                return ToolOutcome::err("prove_goal needs a goal_id".into());
            };
            let evidence = as_str(call.args.get("evidence")).unwrap_or("").to_string();
            let reason = as_str(call.args.get("reason")).unwrap_or("").to_string();
            if ctx.graph.prove_goal(goal, evidence, reason) {
                ToolOutcome::ok(json!({ "goal_id": goal, "met": true }).to_string())
            } else {
                ToolOutcome::err(format!("node #{goal} is not a goal"))
            }
        }
        "record_fact" => {
            let Some(summary) = as_str(call.args.get("summary")) else {
                return ToolOutcome::err("record_fact needs a summary".into());
            };
            let intent = as_u64(call.args.get("intent_id"))
                .or(ctx.intent)
                .unwrap_or(0);
            let id = ctx.graph.add_fact(
                intent,
                summary.to_string(),
                as_str(call.args.get("detail")).unwrap_or("").to_string(),
                as_str(call.args.get("confidence"))
                    .unwrap_or("observed")
                    .to_string(),
                as_str(call.args.get("evidence")).unwrap_or("").to_string(),
            );
            ToolOutcome::ok(json!({ "fact_id": id }).to_string())
        }
        "report_finding" => {
            let Some(name) = as_str(call.args.get("name")) else {
                return ToolOutcome::err("report_finding needs a name".into());
            };
            let Some(severity) =
                as_str(call.args.get("severity")).filter(|s| wp::findings::SEVERITIES.contains(s))
            else {
                return ToolOutcome::err(
                    "report_finding needs a severity: high, medium, low or info".into(),
                );
            };
            let intent = as_u64(call.args.get("intent_id"))
                .or(ctx.intent)
                .unwrap_or(0);
            let id = ctx.graph.add_finding(
                intent,
                name.to_string(),
                Some(severity.to_string()),
                as_str(call.args.get("detail")).unwrap_or("").to_string(),
                as_str(call.args.get("evidence")).unwrap_or("").to_string(),
            );
            ToolOutcome::ok(json!({ "finding_id": id }).to_string())
        }
        "add_hint" => {
            let Some(text) = as_str(call.args.get("text")) else {
                return ToolOutcome::err("add_hint needs text".into());
            };
            ctx.graph.add_hint(text.to_string());
            ToolOutcome::ok(json!({ "hint": text }).to_string())
        }
        "set_goals" => {
            let goals: Vec<String> = call
                .args
                .get("goals")
                .and_then(serde_json::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let ids: Vec<u64> = goals.into_iter().map(|g| ctx.graph.add_goal(g)).collect();
            ToolOutcome::ok(json!({ "goal_ids": ids }).to_string())
        }
        "set_constraints" => {
            let Some(text) = as_str(call.args.get("text")) else {
                return ToolOutcome::err("set_constraints needs text".into());
            };
            let kind = as_str(call.args.get("kind")).unwrap_or("deny");
            ctx.graph.add_constraint(kind.to_string(), text.to_string());
            ToolOutcome::ok(json!({ "kind": kind, "text": text }).to_string())
        }
        "get_worker_output" => {
            let Some(id) = as_u64(call.args.get("intent_id")) else {
                return ToolOutcome::err("get_worker_output needs intent_id".into());
            };
            let rows: Vec<_> = ctx
                .graph
                .activities
                .iter()
                .filter(|a| a.intent == Some(id))
                .map(|a| json!({ "kind": a.kind, "tool": a.tool, "summary": a.summary }))
                .collect();
            ToolOutcome::ok(json!({ "intent_id": id, "activity": rows }).to_string())
        }
        "list_assets" => {
            let mut counts: std::collections::BTreeMap<(String, u16), u64> =
                std::collections::BTreeMap::new();
            ctx.shared.history.walk(Which::Proxied, |row| {
                if ctx.scope.has_includes()
                    && ctx
                        .scope
                        .in_scope_exchange(row.https, row.host(), row.port, row.path())
                {
                    *counts
                        .entry((row.host().to_string(), row.port))
                        .or_insert(0) += 1;
                }
                ControlFlow::Continue(())
            });
            let assets: Vec<_> = counts
                .into_iter()
                .map(|((host, port), requests)| json!({ "host": host, "port": port, "requests": requests }))
                .collect();
            ToolOutcome::ok(json!({ "assets": assets }).to_string())
        }
        "history_list" => from_wp(
            wp::history::history_list(ctx.shared, ctx.scope, &call.args),
            false,
        ),
        "exchange_read" => from_wp(
            wp::history::exchange_read(ctx.shared, ctx.scope, &call.args),
            false,
        ),
        "scanner_passive" => from_wp(
            wp::scanner::passive(ctx.shared, ctx.scope, &call.args),
            false,
        ),
        "send_one" => {
            let ct = send_context(ctx);
            from_wp(
                wp::send::send_one(ctx.shared, &ct, &call.args, &call.id),
                true,
            )
        }
        "intruder_attack" => {
            let ct = send_context(ctx);
            from_wp(
                wp::intruder::attack(ctx.shared, &ct, &call.args, &call.id, ctx.sends_left),
                true,
            )
        }
        "websocket_send" => {
            let ct = send_context(ctx);
            from_wp(
                wp::websocket::websocket_send(
                    ctx.shared,
                    &ct,
                    &call.args,
                    &call.id,
                    ctx.sends_left,
                ),
                true,
            )
        }
        "findings_write" => {
            let touched = ctx.touched.clone();
            from_wp(
                wp::findings::findings_write(ctx.shared, ctx.task, &call.args, move |id| {
                    touched.contains(&id)
                }),
                false,
            )
        }
        "history_search" => history_search(ctx, &call.args),
        "sitemap" => {
            let limit = as_u64(call.args.get("limit")).unwrap_or(200) as usize;
            let mut map: std::collections::BTreeMap<(String, u16, String), (u64, String)> =
                std::collections::BTreeMap::new();
            ctx.shared.history.walk(Which::Proxied, |row| {
                if ctx.scope.has_includes()
                    && !ctx
                        .scope
                        .in_scope_exchange(row.https, row.host(), row.port, row.path())
                {
                    return ControlFlow::Continue(());
                }
                let entry = map
                    .entry((row.host().to_string(), row.port, row.path().to_string()))
                    .or_insert((0, row.method().to_string()));
                entry.0 += 1;
                ControlFlow::Continue(())
            });
            let entries: Vec<_> = map
                .into_iter()
                .take(limit)
                .map(|((host, port, path), (requests, method))| {
                    json!({
                        "host": host,
                        "port": port,
                        "path": path,
                        "method": method,
                        "requests": requests,
                    })
                })
                .collect();
            ToolOutcome::ok(json!({ "entries": entries }).to_string())
        }
        "target_analyze" => target_analyze(ctx, &call.args),
        "issues_list" => {
            let issues = ctx.shared.issues.lock();
            let rows: Vec<_> = issues
                .iter()
                .map(|issue| {
                    json!({
                        "id": issue.id,
                        "severity": issue.sev,
                        "name": issue.name,
                        "host": issue.host,
                        "path": issue.path,
                        "confidence": issue.confidence,
                        "false_positive": issue.false_positive,
                    })
                })
                .collect();
            ToolOutcome::ok(json!({ "total": rows.len(), "issues": rows }).to_string())
        }
        "repeater_list" => {
            let tabs = ctx.shared.repeaters.lock();
            let rows: Vec<_> = tabs
                .iter()
                .map(|tab| {
                    json!({
                        "id": tab.id,
                        "name": tab.name,
                        "host": tab.host,
                        "port": tab.port,
                        "https": tab.https,
                    })
                })
                .collect();
            ToolOutcome::ok(json!({ "total": rows.len(), "repeaters": rows }).to_string())
        }
        "tasks_list" => {
            let tasks = ctx.shared.tasks.lock();
            let rows: Vec<_> = tasks
                .iter()
                .map(|task| {
                    json!({
                        "id": task.id,
                        "name": task.name,
                        "kind": task.kind.label(),
                        "state": task.state.label(),
                        "done": task.done,
                        "total": task.total,
                        "issues_found": task.issues_found,
                    })
                })
                .collect();
            ToolOutcome::ok(json!({ "total": rows.len(), "tasks": rows }).to_string())
        }
        "project_info" => {
            let issues = ctx.shared.issues.lock().len();
            let repeaters = ctx.shared.repeaters.lock().len();
            let tasks = ctx.shared.tasks.lock().len();
            ToolOutcome::ok(
                json!({
                    "task": ctx.task,
                    "project": ctx.project,
                    "history": ctx.shared.history.len(),
                    "issues": issues,
                    "repeaters": repeaters,
                    "tasks": tasks,
                })
                .to_string(),
            )
        }
        "scope_list" => {
            let rules = super::suite::advanced_rule_rows(ctx.scope);
            ToolOutcome::ok(
                json!({ "has_includes": ctx.scope.has_includes(), "rules": rules }).to_string(),
            )
        }
        "compare" => {
            let (Some(a), Some(b)) = (as_u64(call.args.get("a")), as_u64(call.args.get("b")))
            else {
                return ToolOutcome::err("compare needs integer a and b history ids".into());
            };
            let (Some(first), Some(second)) =
                (ctx.shared.history.get(a), ctx.shared.history.get(b))
            else {
                return ToolOutcome::err(format!("history ids {a} and {b} must both exist"));
            };
            for e in [&first, &second] {
                if ctx.scope.has_includes()
                    && !ctx
                        .scope
                        .in_scope_exchange(e.https, &e.host, e.port, &e.path)
                {
                    let id = e.id;
                    return ToolOutcome::err(format!("exchange #{id} is outside the task's scope"));
                }
            }
            let left = first.resp_raw.as_deref().unwrap_or(&[]);
            let right = second.resp_raw.as_deref().unwrap_or(&[]);
            let same_response = left == right;
            let (left_body, right_body) = (body_of(left), body_of(right));
            let same = left_body == right_body;
            let diff = if same {
                serde_json::Value::Null
            } else {
                first_difference(left_body, right_body)
            };
            ToolOutcome::ok(
                json!({
                    "a": a,
                    "b": b,
                    "status_a": first.status,
                    "status_b": second.status,
                    "len_a": left.len(),
                    "len_b": right.len(),
                    "same_body": same,
                    "same_response": same_response,
                    "first_diff": diff,
                })
                .to_string(),
            )
        }
        other => ToolOutcome::err(format!("unknown tool {other}")),
    }
}

/// A response's body; all of it when it has no end of the headers.
fn body_of(response: &[u8]) -> &[u8] {
    webprobe_support::util::find_sub(response, b"\r\n\r\n").map_or(response, |i| &response[i + 4..])
}

fn first_difference(a: &[u8], b: &[u8]) -> serde_json::Value {
    let offset = a
        .iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()));
    let start = offset.saturating_sub(24);
    json!({
        "offset": offset,
        "a": String::from_utf8_lossy(&a[start..(offset + 24).min(a.len())]),
        "b": String::from_utf8_lossy(&b[start..(offset + 24).min(b.len())]),
    })
}

/// Mark an intent's terminal state from the session's terminal reason.
pub fn finish(graph: &mut Graph, intent: Option<u64>, state: NodeState) {
    if let Some(id) = intent {
        graph.finish_intent(id, state);
    }
}
