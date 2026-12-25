//! The sensitive data tools: read and change the project's rule list, and
//! run it over the history. They send nothing. A find is given with its
//! middle hidden unless the call asks for it in full.

use serde_json::{Value, json};

use crate::sensitive::{self, Rule, RunControl};

use super::model::{ToolCall, ToolSpec};
use super::tools::{ToolCtx, ToolOutcome};

/// Why a call could not be answered.
#[derive(Debug, thiserror::Error)]
enum ToolError {
    #[error("rules is not a list of rules: {0}")]
    NotRules(#[from] serde_json::Error),
    #[error("{0}")]
    Rule(#[from] sensitive::RuleError),
}

/// Most finds one answer lists.
const LIST_MAX: usize = 500;

pub fn specs() -> Vec<ToolSpec> {
    let rule = json!({
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "pattern": {"type": "string", "description": "a regular expression; its first group, or else the whole match, is the find"},
            "enabled": {"type": "boolean"},
            "severity": {"type": "string", "description": "info (default), low, medium or high"},
            "mask_in_reports": {"type": "boolean", "description": "hide what it finds in reports (default true)"},
            "sections": {"type": "object", "description": "which parts it reads: request_line, request_headers, request_body, response_headers, response_body (default: the two of the response)"},
        },
        "required": ["name", "pattern"],
    });
    vec![
        ToolSpec::new(
            "sensitive_rules_get",
            "The project's sensitive data rules (name, regular expression, parts read, severity) and switches, and any rule that does not compile.",
            json!({"type": "object", "properties": {}, "required": []}),
        )
        .reads(),
        ToolSpec::new(
            "sensitive_rules_set",
            "Replace the project's sensitive data rules, or change the switches. A pattern that is wrong or too large is refused with the reason, and nothing is changed.",
            json!({
                "type": "object",
                "properties": {
                    "rules": {"type": "array", "items": rule, "description": "the whole new list"},
                    "defaults": {"type": "boolean", "description": "true: go back to the built-in list"},
                    "live": {"type": "boolean", "description": "run the rules over new traffic as it is recorded"},
                    "in_scope_only": {"type": "boolean", "description": "read only exchanges in the Target scope"},
                    "record_issues": {"type": "boolean", "description": "record finds as issues (default true)"},
                },
                "required": [],
            }),
        )
        .destroys(),
        ToolSpec::new(
            "sensitive_scan",
            "Run the sensitive data rules over the recorded history (within the task's scope) and list what they find: rule, URL, part and the find with its middle hidden. Finds are also recorded as issues unless that is switched off. Sends nothing.",
            json!({
                "type": "object",
                "properties": {
                    "reveal": {"type": "boolean", "description": "give each find in full (default false)"},
                    "limit": {"type": "integer", "description": "most finds to list (default 100, at most 500)"},
                },
                "required": [],
            }),
        )
        .changes(),
    ]
}

fn rules_get(ctx: &ToolCtx<'_>) -> Value {
    let section = sensitive::current(ctx.shared);
    let rules = section.rules();
    let problems: Vec<Value> = sensitive::Compiled::of(&rules)
        .problems
        .iter()
        .map(|(name, why)| json!({"rule": name, "problem": why}))
        .collect();
    json!({
        "rules": &*rules,
        "built_in_list": section.rules.is_none(),
        "live": section.live,
        "in_scope_only": section.in_scope_only,
        "record_issues": !section.no_issues,
        "problems": problems,
    })
}

fn rules_set(ctx: &ToolCtx<'_>, args: &Value) -> Result<Value, ToolError> {
    let store = sensitive::store(ctx.shared);
    if let Some(rules) = args.get("rules") {
        let rules: Vec<Rule> = serde_json::from_value(rules.clone())?;
        sensitive::set_rules(ctx.shared, rules)?;
    } else if args["defaults"] == true {
        store.update(|s| s.rules = None);
    }
    let flag = |name: &str| args.get(name).and_then(Value::as_bool);
    store.update(|s| {
        if let Some(on) = flag("live") {
            s.live = on;
        }
        if let Some(on) = flag("in_scope_only") {
            s.in_scope_only = on;
        }
        if let Some(on) = flag("record_issues") {
            s.no_issues = !on;
        }
    });
    sensitive::follow_new_traffic(ctx.shared);
    Ok(rules_get(ctx))
}

fn scan(ctx: &ToolCtx<'_>, args: &Value) -> Value {
    let control = RunControl::default();
    let scope = ctx.scope;
    let wanted = |https: bool, host: &str, port: u16, path: &str| {
        !ctx.cancel.load(std::sync::atomic::Ordering::SeqCst)
            && (!scope.has_includes() || scope.in_scope_exchange(https, host, port, path))
    };
    let known = sensitive::matches(ctx.shared).0.len();
    let summary = sensitive::run_history_with(ctx.shared, &wanted, &control);
    let reveal = args["reveal"] == true;
    let limit = args["limit"].as_u64().unwrap_or(100).min(LIST_MAX as u64) as usize;
    let (all, total) = sensitive::matches(ctx.shared);
    let finds: Vec<Value> = all
        .iter()
        .skip(known)
        .take(limit)
        .map(|m| {
            json!({
                "history_id": m.id,
                "rule": m.rule,
                "severity": m.severity,
                "url": m.url,
                "part": m.part.label(),
                "find": if reveal { m.value.clone() } else { crate::js_recon::mask(&m.value) },
            })
        })
        .collect();
    json!({
        "summary": summary.sentence(),
        "exchanges_read": summary.exchanges,
        "new_finds": summary.new_matches,
        "finds_in_all": total,
        "listed": finds.len(),
        "finds": finds,
        "rules_with_problems": summary.problems.len() + summary.left_out.len(),
    })
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let result = match call.name.as_str() {
        "sensitive_rules_get" => Ok(rules_get(ctx)),
        "sensitive_rules_set" => rules_set(ctx, &call.args),
        "sensitive_scan" => Ok(scan(ctx, &call.args)),
        _ => return None,
    };
    Some(match result {
        Ok(v) => ToolOutcome::ok(v.to_string()),
        Err(e) => ToolOutcome::err(e.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::net::Shared;

    const KEY: &str = "AKIAIOSFODNN7EXAMPL1";

    fn call(shared: &Arc<Shared>, origins: &[String], name: &str, args: Value) -> (bool, Value) {
        let out = super::super::catalog::call(shared, 1, "test", "goal", origins, name, args);
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str(&content).unwrap_or(Value::String(content)),
        )
    }

    fn push(shared: &Shared, id: u64, host: &str, body: &str) {
        shared.history.push(crate::net::HistEntry {
            id,
            method: "GET".into(),
            host: host.into(),
            port: 443,
            https: true,
            path: "/a".into(),
            status: "200".into(),
            req_raw: format!("GET /a HTTP/1.1\r\nHost: {host}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes().into()),
            ..Default::default()
        });
    }

    #[test]
    fn rules_are_read_replaced_and_run_over_the_history_in_scope() {
        let shared = Shared::in_memory();
        push(&shared, 1, "in.test", &format!("key {KEY}"));
        push(&shared, 2, "out.test", &format!("key {KEY}"));
        let (ok, got) = call(&shared, &[], "sensitive_rules_get", json!({}));
        assert!(ok, "{got}");
        assert_eq!(got["built_in_list"], true);
        assert!(got["rules"].as_array().unwrap().len() >= 20);
        assert_eq!(got["problems"], json!([]));

        // A bad pattern changes nothing and says why.
        let bad = json!({"rules": [{"name": "a", "pattern": "("}]});
        let (ok, out) = call(&shared, &[], "sensitive_rules_set", bad);
        assert!(!ok);
        assert_eq!(out, "rule \"a\": unclosed group");
        let huge = json!({"rules": [{"name": "a", "pattern": "(?:a{1000}){1000}"}]});
        let (ok, out) = call(&shared, &[], "sensitive_rules_set", huge);
        assert!(
            !ok && out.as_str().unwrap().contains("too large once compiled"),
            "{out}"
        );
        assert!(sensitive::current(&shared).rules.is_none());

        let mine = json!({"rules": [{"name": "AWS key", "pattern": "AKIA[0-9A-Z]{16}", "severity": "high"}], "in_scope_only": false});
        let (ok, got) = call(&shared, &[], "sensitive_rules_set", mine);
        assert!(ok, "{got}");
        assert_eq!(got["built_in_list"], false);
        assert_eq!(got["rules"][0]["severity"], "high");

        // Within the task's scope only, and the find hidden.
        let origins = vec!["https://in.test/".to_string()];
        let (ok, out) = call(&shared, &origins, "sensitive_scan", json!({}));
        assert!(ok, "{out}");
        assert_eq!(out["exchanges_read"], 1);
        assert_eq!(out["new_finds"], 1);
        assert_eq!(out["finds"][0]["url"], "https://in.test/a");
        assert_eq!(out["finds"][0]["find"], "AKIA************MPL1");
        assert!(!out.to_string().contains(KEY));
        assert_eq!(shared.issues.lock().len(), 1);
        // Everything, in full, and only what is new since the run before.
        let (_, out) = call(&shared, &[], "sensitive_scan", json!({"reveal": true}));
        assert_eq!(out["new_finds"], 1);
        assert_eq!(out["finds_in_all"], 2);
        assert_eq!(out["finds"][0]["url"], "https://out.test/a");
        assert_eq!(out["finds"][0]["find"], KEY);

        let (ok, got) = call(
            &shared,
            &[],
            "sensitive_rules_set",
            json!({"defaults": true, "record_issues": false}),
        );
        assert!(ok);
        assert_eq!(
            (&got["built_in_list"], &got["record_issues"]),
            (&json!(true), &json!(false))
        );
    }
}
