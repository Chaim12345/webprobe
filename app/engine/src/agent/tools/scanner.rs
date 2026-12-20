//! `scanner.passive` (#1388): the Scanner's passive checks over one
//! exchange the task can see. Nothing is sent and nothing is added to
//! the Issues list: the model reads what the checks report and writes a
//! finding with `findings.write` when it agrees, citing the exchange.

use crate::net::ScopeRules;
use crate::net::Shared;

use super::ToolResult;

/// How many issues the answer lists.
const MAX_LISTED: usize = 20;

/// The shown cut of an issue's detail, as plain text.
const DETAIL_SHOWN: usize = 300;

/// Args: `id` (a history exchange in the task scope).
pub fn passive(shared: &Shared, scope: &ScopeRules, args: &serde_json::Value) -> ToolResult {
    let fail = |result: &str, context: String| ToolResult {
        result: result.into(),
        context,
        history: vec![],
        sends: None,
    };
    let Some(id) = args.get("id").and_then(serde_json::Value::as_u64) else {
        return fail(
            "rejected:bad_args",
            "scanner.passive needs an integer id".into(),
        );
    };
    let Some(entry) = shared.history.get(id) else {
        return fail("rejected:unknown_id", format!("no exchange #{id}"));
    };
    if !(scope.has_includes()
        && scope.in_scope_exchange(entry.https, &entry.host, entry.port, &entry.path))
    {
        return fail(
            "denied:out_of_scope",
            format!("exchange #{id} is outside the agent task's scope"),
        );
    }
    let issues = crate::scan::passive_check_for(shared, &entry);
    let mut context = format!(
        "scanner.passive on exchange #{id}: {} issue(s)\n",
        issues.len()
    );
    for i in issues.iter().take(MAX_LISTED) {
        let text = plain(&i.detail);
        let cut: String = text.chars().take(DETAIL_SHOWN).collect();
        context.push_str(&format!(
            "- {} ({}, {}) at {}{}: {cut}\n",
            i.name, i.sev, i.confidence, i.host, i.path
        ));
    }
    if issues.len() > MAX_LISTED {
        context.push_str(&format!("... {} more\n", issues.len() - MAX_LISTED));
    }
    ToolResult::ok(context, vec![id])
}

/// An issue detail's text without its markup.
fn plain(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}
