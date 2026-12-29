//! The authorization matrix's tools (ledger NX-5): set the identities, run
//! requests as each of them and as nobody, read the verdicts. Catalog only
//! (REST, MCP, CLI): no agent role is offered them. No result carries a
//! credential.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use serde_json::{Value, json};

use crate::authz::{self, NONE_LABEL, RunOptions, Verdict, follow};

use super::model::{ToolCall, ToolSpec};
use super::suite::{ToolError, ToolReply};
use super::tools::{ToolCtx, ToolOutcome};

/// Requests one call sends at most unless it says otherwise.
const DEFAULT_MAX_REQUESTS: usize = 500;
/// Rows one `authz_results` call returns at most unless it says otherwise.
const DEFAULT_ROWS: usize = 100;
/// Characters of a response body handed back as evidence.
const PREVIEW: usize = 4096;

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": properties, "required": required})
}

/// Every authorization tool.
pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "authz_identities_set",
            "Replace the identities of the authorization matrix, highest privilege first. Each has a name, the whole Cookie header value and/or headers to send, and further session headers to remove. Values are not written to the project file or returned by any tool. An identity can also sign itself in (a login request) and take values from the answers (rules) into its replays. refused_if says what a refusal looks like when the application refuses with status 200. What is not given stays as it is.",
            schema(
                json!({
                    "identities": {
                        "type": "array",
                        "description": "{name, cookies: \"a=1; b=2\", headers: [{name, value} or \"Name: value\"], remove: [header names], login: \"raw request(s), '### https' before each over TLS\" or login_item: history id (sent as this identity before its first replay and again when its session is judged expired, whatever the method), keep_login: keep its credentials in the project (default false), login_env: environment variable holding the login, expired_if: response text meaning the session is over (default: status 401), rules: [{name, from: header|cookie|regex|json|field|fixed, expr: header/cookie/field name, regex with one group, JSON pointer, or for fixed the value itself, into: cookie|header|parameter|placeholder (fixed: the last two), field, format: \"Bearer {value}\"}], remove_params: [names of query, form and JSON parameters to take out], replace: [{part: url|header|body, find: regex (header: over each whole line, a line replaced by nothing goes), with: text, $1 for a group}], refused_if: what a refusal looks like for this identity, beside the one below}",
                        "items": {"type": "object"},
                    },
                    "refused_if": {"type": "string", "description": "an expression true of an answer that refuses access, as logger_rows takes them, e.g. status == 200 AND response.body contains \"access denied\"; empty takes it away. An answer it is true of is enforced, unless it is true of the original answer too."},
                }),
                &[],
            ),
        ).changes(),
        ToolSpec::new(
            "authz_run",
            "Send requests again as every identity and with no credential at all, and compare each answer with the original: bypassed (same answer), enforced (refused) or unclear (different). Give history items or a scope branch URL. A request is sent only when it is in the project's target scope and in the call's origins, and only GET, HEAD and OPTIONS unless include_state_changing is true. Returns the new rows.",
            schema(
                json!({
                    "items": {"type": "array", "items": {"type": "integer"}, "description": "proxy history ids"},
                    "scope": {"type": "string", "description": "a site map branch, e.g. https://api.test/v1/"},
                    "include_state_changing": {"type": "boolean", "description": "also send POST, PUT, PATCH, DELETE and other methods (default false)"},
                    "max_requests": {"type": "integer", "description": "request cap (default 500, 0 for none)"},
                }),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "authz_live",
            "Live replay: test each proxied request as every identity and with no credential as it arrives, in the background until switched off; read the rows with authz_results. Only requests in the project's target scope and in this call's origins, and only GET, HEAD and OPTIONS unless include_state_changing is true. Without arguments it changes nothing and returns the state.",
            schema(
                json!({
                    "enabled": {"type": "boolean", "description": "switch it on (it starts with the next proxied request) or off"},
                    "paused": {"type": "boolean", "description": "hold what waits, or go on"},
                    "include_state_changing": {"type": "boolean", "description": "with enabled true: also send POST, PUT, PATCH, DELETE and other methods (default false)"},
                    "follow_if": {"type": "string", "description": "which proxied requests it takes, an expression as logger_rows takes them, e.g. path matches /^\\/api\\// AND NOT method == \"HEAD\"; empty: all but scripts, style sheets, fonts and pictures. Saved in the project."},
                }),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "authz_results",
            "The authorization matrix's rows: for each request the verdict per identity and with no credential, and the lowest identity that still gets the original answer. Pass evidence (an id from a row) for that request and response, credentials hidden.",
            schema(
                json!({
                    "verdict": {"type": "string", "enum": ["bypassed", "unclear", "enforced", "not_sent", "error"], "description": "only rows with a replay of this verdict"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer", "description": "default 100"},
                    "evidence": {"type": "integer", "description": "evidence id"},
                    "export": {"type": "string", "enum": ["csv", "html"], "description": "return all rows (of the verdict given) as one table for a report instead"},
                }),
                &[],
            ),
        ).reads(),
    ]
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let args = &call.args;
    let result = match call.name.as_str() {
        "authz_identities_set" => identities_set(ctx, args),
        "authz_run" => return Some(run(ctx, args)),
        "authz_live" => live(ctx, args),
        "authz_results" => results(ctx, args),
        _ => return None,
    };
    Some(match result {
        Ok(content) => ToolOutcome::ok(content),
        Err(ToolError(why)) => ToolOutcome::err(why),
    })
}

fn identities_set(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let failed = |e: authz::AuthzError| ToolError(e.to_string());
    let refused_if = args.get("refused_if");
    if refused_if.is_some_and(|v| !v.is_string()) {
        return Err(ToolError("refused_if is an expression, as text".into()));
    }
    let given = match (args.get("identities"), refused_if) {
        (None, Some(_)) => None,
        (list, _) => Some(
            authz::parse_identities_for(ctx.shared, list.unwrap_or(&Value::Null))
                .map_err(failed)?,
        ),
    };
    // Both are read before either is put in force.
    if let Some(text) = refused_if.and_then(Value::as_str) {
        authz::set_refused_if(ctx.shared, text).map_err(failed)?;
    }
    if let Some(identities) = given {
        authz::set_identities(ctx.shared, identities).map_err(failed)?;
    }
    let section = authz::current(ctx.shared);
    let identities = &section.identities;
    let listed: Vec<Value> = identities
        .iter()
        .map(|i| {
            json!({
                "name": i.name,
                "cookies": !i.cookies.is_empty(),
                "headers": i.headers.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(),
                "remove": i.remove,
                "remove_params": i.remove_params,
                "replacements": i.replace.len(),
                "refused_if": i.refused_if,
                "login": !i.login.is_empty() || !i.login_env.is_empty(),
                "rules": i.rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({"identities": listed, "refused_if": section.refused_if}).to_string())
}

fn live(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let failed = |e: authz::AuthzError| ToolError(e.to_string());
    let flag = |name: &str| match args.get(name) {
        None => Ok(None),
        Some(v) => (v.as_bool().map(Some)).ok_or_else(|| ToolError(format!("{name} is a boolean"))),
    };
    let (enabled, paused) = (flag("enabled")?, flag("paused")?);
    let include = flag("include_state_changing")?;
    if include.is_some() && enabled != Some(true) {
        return Err(ToolError(
            "include_state_changing goes with enabled true".into(),
        ));
    }
    if enabled == Some(true) {
        if follow::status(ctx.shared).enabled {
            return Err(ToolError(
                "live replay is on already: switch it off first".into(),
            ));
        }
        if !ctx.scope.has_includes() {
            return Err(ToolError(
                "name what may be replayed: pass it in origins".into(),
            ));
        }
        if ctx.sends_left == 0 {
            return Err(ToolError("denied: no sends are left for this call".into()));
        }
        authz::check_ready(ctx.shared).map_err(failed)?;
    }
    if let Some(rule) = args.get("follow_if") {
        let rule = rule
            .as_str()
            .ok_or_else(|| ToolError("follow_if is an expression, as text".into()))?;
        authz::set_follow_if(ctx.shared, rule).map_err(failed)?;
    }
    match enabled {
        Some(true) => {
            let scope = ctx.scope.clone();
            let only = Arc::new(move |url: &str| scope.in_scope_or_unscoped(url));
            // For this live replay only: the user's own switch stays as it is.
            let grant = follow::Grant {
                only,
                include_state_changing: include.unwrap_or(false),
            };
            follow::enable_within(ctx.shared, grant).map_err(failed)?;
        }
        Some(false) => {
            // What the call that switched it on allowed ends with it.
            follow::set_enabled(ctx.shared, false).map_err(failed)?;
        }
        None => {}
    }
    if let Some(paused) = paused {
        follow::set_paused(ctx.shared, paused);
    }
    let now = follow::status(ctx.shared);
    let section = authz::current(ctx.shared);
    Ok(json!({
        "enabled": now.enabled,
        "paused": now.paused,
        "include_state_changing": now.granted.unwrap_or(now.include_state_changing),
        "follow_if": section.follow_if,
        "waiting": now.queued,
        "left_out_queue_full": now.dropped,
        "left_out_by_filter": now.filtered,
        "rows": section.rows.len(),
    })
    .to_string())
}

fn run(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let ids: Vec<u64> = args
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .collect();
    let branch = args.get("scope").and_then(Value::as_str);
    let items = match (ids.is_empty(), branch) {
        (false, None) => authz::history_items(ctx.shared, &ids),
        (true, Some(url)) => authz::branch_items(ctx.shared, url),
        _ => return ToolOutcome::err("authz_run takes either items or scope".into()),
    };
    let items = match items {
        Ok(items) => items,
        Err(e) => return ToolOutcome::err(e.to_string()),
    };
    if ctx.sends_left == 0 {
        return ToolOutcome::err("denied: no sends are left for this call".into());
    }
    let options = RunOptions {
        include_state_changing: args
            .get("include_state_changing")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        max_requests: args
            .get("max_requests")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_MAX_REQUESTS, |n| n as usize),
    };
    let (scope, cancel, deadline) = (ctx.scope, ctx.cancel, ctx.deadline);
    let allowed = |url: &str| scope.in_scope_or_unscoped(url);
    let stop = || cancel.load(Ordering::SeqCst) || Instant::now() >= deadline;
    let done = match authz::run(ctx.shared, &items, options, &allowed, &stop) {
        Ok(done) => done,
        Err(e) => return ToolOutcome::err(e.to_string()),
    };
    let section = authz::current(ctx.shared);
    let rows: Vec<Value> = section
        .rows
        .iter()
        .filter(|r| done.rows.contains(&r.id))
        .take(DEFAULT_ROWS)
        .map(|r| row_json(r))
        .collect();
    let out = json!({
        "rows": rows,
        "added": done.rows.len(),
        "sent": done.sent,
        "not_sent": done.not_sent,
        "stopped": done.stopped,
    });
    ToolOutcome {
        sends: u32::try_from(done.sent).unwrap_or(u32::MAX),
        ..ToolOutcome::ok(out.to_string())
    }
}

/// A row without its messages; the query string is shown as recorded.
pub(super) fn row_json(row: &authz::Row) -> Value {
    let cells: Vec<Value> = row
        .cells
        .iter()
        .map(|c| {
            json!({
                "identity": c.identity,
                "verdict": c.verdict.key(),
                "status": c.status,
                "length": c.length,
                "similarity": c.similarity,
                "note": c.note,
                "evidence": c.exchange.as_ref().map(|e| e.id),
            })
        })
        .collect();
    json!({
        "id": row.id,
        "history_id": row.history_id,
        "method": row.method,
        "url": crate::agent::tools::redact_for_model(&row.url),
        "original": {
            "status": row.original_status,
            "length": row.original_length,
            "evidence": row.original.id,
        },
        "cells": cells,
        "lowest_identity_with_the_original_answer": row.lowest(),
        "without_credential": row.cells.iter().find(|c| c.anonymous).map(|c| c.verdict.key()),
        "note": row.note,
    })
}

fn message(row: &authz::Row, raw: &[u8]) -> String {
    let hidden = row.redacted(raw);
    let parts = webprobe_support::util::parse_http(&hidden);
    let head = String::from_utf8_lossy(&hidden[..parts.head_len.min(hidden.len())]);
    let body = if parts.method == "RESPONSE" {
        crate::api_client::decoded_body(&hidden)
    } else {
        hidden[parts.head_len.min(hidden.len())..].to_vec()
    };
    let body: String = String::from_utf8_lossy(&body)
        .chars()
        .take(PREVIEW)
        .collect();
    crate::agent::tools::redact_for_model(&format!("{head}{body}"))
}

fn results(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let section = authz::current(ctx.shared);
    if let Some(id) = args.get("evidence").and_then(Value::as_u64) {
        let (row, found) = section
            .rows
            .iter()
            .find_map(|r| r.exchange(id).map(|e| (r, e)))
            .ok_or_else(|| ToolError(format!("there is no evidence {id}")))?;
        return Ok(json!({
            "evidence": id,
            "row": row.id,
            "request": message(row, &found.request),
            "response": message(row, &found.response),
        })
        .to_string());
    }
    let wanted = match args.get("verdict").and_then(Value::as_str) {
        None => None,
        Some(key) => Some(
            Verdict::ALL
                .into_iter()
                .find(|v| v.key() == key)
                .ok_or_else(|| ToolError(format!("unknown verdict {key}")))?,
        ),
    };
    let listed = |r: &authz::Row| wanted.is_none_or(|v| r.cells.iter().any(|c| c.verdict == v));
    if let Some(name) = args.get("export") {
        let format = (name.as_str().and_then(authz::Format::of))
            .ok_or_else(|| ToolError("export is csv or html".into()))?;
        let text = authz::export(&section, format, &listed);
        return Ok(crate::agent::tools::redact_for_model(&text));
    }
    let number = |key: &str, default: usize| {
        args.get(key)
            .and_then(Value::as_u64)
            .map_or(default, |n| n as usize)
    };
    let matching: Vec<_> = section.rows.iter().filter(|r| listed(r)).collect();
    let rows: Vec<Value> = matching
        .iter()
        .skip(number("offset", 0))
        .take(number("limit", DEFAULT_ROWS))
        .map(|r| row_json(r))
        .collect();
    Ok(json!({
        "identities": section.identities.iter().map(|i| i.name.as_str()).chain([NONE_LABEL]).collect::<Vec<_>>(),
        "refused_if": section.refused_if,
        "total": matching.len(),
        "rows": rows,
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Shared;

    fn call(shared: &Arc<Shared>, origins: &[String], name: &str, args: Value) -> (bool, String) {
        let out = super::super::catalog::call(shared, 1, "test", "goal", origins, name, args);
        (
            out["ok"] == true,
            out["content"].as_str().unwrap_or_default().to_string(),
        )
    }

    #[test]
    fn an_identity_that_signs_in_shows_nothing_secret_in_a_tool_answer() {
        use crate::authz::login_site_tests::{PASS, Site};
        let site = Site::start();
        let shared = site.shared(json!([]));
        shared.history.push(site.entry("GET", "/account", 1));
        let origins = [format!("http://127.0.0.1:{}/", site.port)];
        let (ok, set) = call(
            &shared,
            &origins,
            "authz_identities_set",
            json!({"identities": [site.identity("admin", "alice")]}),
        );
        assert!(ok, "{set}");
        let (ok, run) = call(&shared, &origins, "authz_run", json!({"items": [1]}));
        assert!(ok, "{run}");
        let found: Value = serde_json::from_str(&run).unwrap();
        let evidence = found["rows"][0]["cells"][0]["evidence"].as_u64().unwrap();
        let (ok, seen) = call(
            &shared,
            &origins,
            "authz_results",
            json!({"evidence": evidence}),
        );
        assert!(ok, "{seen}");
        for text in [set, run, seen] {
            for secret in ["sid-alice", "csrf-alice", PASS] {
                assert!(!text.contains(secret), "{secret}: {text}");
            }
        }
    }

    #[test]
    fn the_refusal_rule_is_set_by_itself_and_decides_the_verdict() {
        use crate::authz::site_tests::{Site, proxied, shared_for};
        let site = Site::start();
        let shared = shared_for(&site);
        proxied(&shared, &site, "GET", "/soft", 1);
        let origins = [format!("http://127.0.0.1:{}/", site.port)];
        let set = |args: Value| call(&shared, &origins, "authz_identities_set", args);
        let (ok, text) = set(json!({"refused_if": "status >", "identities": []}));
        assert!(!ok && text.contains("the refusal rule"), "{text}");
        assert!(!set(json!({})).0);
        let (ok, text) = set(json!({"refused_if": "response.body contains \"denied\""}));
        assert!(ok, "{text}");
        assert_eq!(authz::current(&shared).identities.len(), 2, "they stay");
        assert!(!text.contains("user-session"), "{text}");
        let (ok, text) = call(&shared, &origins, "authz_run", json!({"items": [1]}));
        assert!(ok, "{text}");
        assert!(
            text.contains("\"without_credential\":\"enforced\""),
            "{text}"
        );
        let (_, text) = call(&shared, &origins, "authz_results", json!({}));
        assert!(text.contains("refused_if"), "{text}");
        let table = |args| call(&shared, &origins, "authz_results", args);
        let (ok, text) = table(json!({"export": "csv", "verdict": "enforced"}));
        assert!(ok && text.starts_with("History item,") && text.lines().count() == 2);
        let (_, text) = table(json!({"export": "csv", "verdict": "error"}));
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(table(json!({"export": "html"})).1.contains("<table>"));
        assert!(!table(json!({"export": "pdf"})).0);
    }

    /// What one call allows is for that live replay: the user's own switch,
    /// which the user's runs go by, stays as the user has it, also when it is
    /// the user who ends the replay.
    #[test]
    fn a_live_replay_does_not_lend_its_permission_to_the_user() {
        use crate::authz::site_tests::{Site, proxied, shared_for};
        let site = Site::start();
        let shared = shared_for(&site);
        let origins = [format!("http://127.0.0.1:{}/", site.port)];
        let live = |args| {
            let (ok, text) = call(&shared, &origins, "authz_live", args);
            assert!(ok, "{text}");
            serde_json::from_str::<Value>(&text).unwrap()
        };
        let users = || follow::status(&shared).include_state_changing;
        let sent = |id| {
            let before = site.seen().len();
            proxied(&shared, &site, "POST", "/public", id);
            let long = std::time::Duration::from_secs(20);
            assert!(follow::wait_idle(&shared, long));
            site.seen().len() - before
        };
        let now = live(json!({"enabled": true, "include_state_changing": true}));
        assert_eq!(now["include_state_changing"], true);
        assert!(!users(), "while it runs");
        assert!(sent(1) > 0, "the call allowed it");
        // The user ends it at the box, and follows for themselves.
        follow::set_enabled(&shared, false).unwrap();
        assert!(!users(), "after it");
        follow::set_enabled(&shared, true).unwrap();
        assert_eq!(sent(2), 0, "the user did not allow it");
        follow::set_enabled(&shared, false).unwrap();
        // The other way round: the user's switch is no word for an agent.
        follow::set_include_state_changing(&shared, true);
        let now = live(json!({"enabled": true}));
        assert_eq!(now["include_state_changing"], false);
        assert_eq!(sent(3), 0);
        live(json!({"enabled": false}));
        assert!(users(), "it stays as the user has it");
    }

    #[test]
    fn live_replay_is_switched_by_its_tool_and_keeps_to_the_origins() {
        use crate::authz::site_tests::{Site, proxied, shared_for};
        let site = Site::start();
        let shared = shared_for(&site);
        let origins = [format!("http://127.0.0.1:{}/", site.port)];
        let live = |origins: &[String], args| call(&shared, origins, "authz_live", args);
        let (ok, text) = live(&[], json!({"enabled": true}));
        assert!(!ok && text.contains("pass it in origins"), "{text}");
        let other = ["http://127.0.0.1:9/".to_string()];
        assert!(live(&other, json!({"enabled": true})).0);
        proxied(&shared, &site, "GET", "/public", 1);
        assert!(follow::wait_idle(
            &shared,
            std::time::Duration::from_secs(20)
        ));
        assert!(site.seen().is_empty(), "not an origin of the call");
        assert!(!live(&origins, json!({"enabled": true})).0, "it is on");
        assert!(live(&[], json!({"enabled": false})).0);

        let rule = "path == \"/admin\"";
        let (ok, text) = live(&origins, json!({"enabled": true, "follow_if": rule}));
        assert!(ok, "{text}");
        proxied(&shared, &site, "GET", "/public", 2);
        proxied(&shared, &site, "GET", "/admin", 3);
        assert!(follow::wait_idle(
            &shared,
            std::time::Duration::from_secs(20)
        ));
        let (_, text) = live(&[], json!({}));
        let now: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            (&now["rows"], &now["left_out_by_filter"]),
            (&json!(1), &json!(1))
        );
        assert_eq!(now["follow_if"], rule);
        assert!(!live(&origins, json!({"follow_if": "path =="})).0);
        assert!(live(&[], json!({"enabled": false})).0);
        assert!(!follow::status(&shared).enabled);
    }

    #[test]
    fn the_tools_set_run_and_read_the_matrix_without_showing_a_credential() {
        let site = crate::authz::site_tests::Site::start();
        let shared = crate::authz::site_tests::shared_for(&site);
        let origins = [format!("http://127.0.0.1:{}/", site.port)];
        let (ok, text) = call(
            &shared,
            &origins,
            "authz_identities_set",
            json!({"identities": [{"name": "user", "cookies": "sid=user-session"}]}),
        );
        assert!(ok, "{text}");
        assert!(!text.contains("user-session"), "{text}");
        crate::authz::site_tests::proxied(&shared, &site, "GET", "/admin", 1);
        // As for every tool that sends: the call must name the target.
        let (ok, text) = call(&shared, &[], "authz_run", json!({"items": [1]}));
        assert!(ok, "{text}");
        assert!(text.contains("pass it in origins"), "{text}");
        assert!(site.seen().is_empty());
        let (ok, text) = call(&shared, &origins, "authz_run", json!({"items": [1]}));
        assert!(ok, "{text}");
        assert!(
            text.contains("\"without_credential\":\"enforced\""),
            "{text}"
        );
        let enforced = json!({"verdict": "enforced"});
        let (ok, text) = call(&shared, &origins, "authz_results", enforced);
        assert!(ok, "{text}");
        let found: Value = serde_json::from_str(&text).unwrap();
        let evidence = found["rows"][0]["original"]["evidence"].as_u64().unwrap();
        let asked = json!({"evidence": evidence});
        let (ok, text) = call(&shared, &origins, "authz_results", asked);
        assert!(ok, "{text}");
        assert!(!text.contains("admin-session"), "{text}");
        let both = json!({"scope": origins[0], "items": [1]});
        let (ok, text) = call(&shared, &origins, "authz_run", both);
        assert!(!ok, "{text}");
    }
}
