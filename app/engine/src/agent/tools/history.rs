//! `proxy.history_list` and `proxy.exchange_read` (F-22 D1, design 5.3):
//! the agent's read-only view of the proxy history, filtered by the task
//! scope. Metadata rows only for the list; bodies only through
//! `exchange_read`, sliced and redacted before the model sees them.

use webprobe_session::history::Which;

use crate::net::ScopeRules;
use crate::net::Shared;

use super::{ToolResult, redact_for_model};

/// The page cap for `proxy.history_list` (design 5.3: 50 rows).
pub const HISTORY_PAGE_ROWS: usize = 50;

/// The per-message slice cap for `proxy.exchange_read` (design 5.3:
/// 16 KiB).
pub const EXCHANGE_MESSAGE_BYTES: usize = 16 * 1024;

/// Args: `page` (default 0), `source` (`proxy`, `scanner` or `crawler`;
/// default every row, #1666). Rows newest-first, metadata only: id,
/// method, host, port, path, status, response length, and the source of
/// a row that is not the proxy's. Out-of-scope rows the task never sees.
pub fn history_list(shared: &Shared, scope: &ScopeRules, args: &serde_json::Value) -> ToolResult {
    let page = args
        .get("page")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as usize;
    let source = match args.get("source").and_then(serde_json::Value::as_str) {
        None => None,
        Some(name) => match webprobe_support::hist::HistSource::parse(name) {
            Some(source) => Some(source),
            None => {
                return ToolResult {
                    result: "rejected:bad_args".into(),
                    context: format!("unknown source {name}: use proxy, scanner or crawler"),
                    history: vec![],
                    sends: None,
                };
            }
        },
    };
    let mut scoped = shared.history.ids(Which::All, |e| {
        source.is_none_or(|source| source == e.source)
            && scope.has_includes()
            && scope.in_scope_exchange(e.https, e.host(), e.port, e.path())
    });
    scoped.sort_by_key(|id| std::cmp::Reverse(*id));
    let total = scoped.len();
    let start = page * HISTORY_PAGE_ROWS;
    let page_ids = scoped.iter().skip(start).take(HISTORY_PAGE_ROWS);
    let page_rows: Vec<_> = page_ids
        .filter_map(|id| shared.history.entry(*id))
        .collect();
    let mut context = format!(
        "{total} exchanges in scope; page {page} ({} rows)\n",
        page_rows.len()
    );
    let mut history = Vec::new();
    for e in &page_rows {
        history.push(e.id);
        // The list is navigation metadata; query strings can carry
        // tokens, so they stay out of the model context here. The full
        // path comes from exchange_read (redacted) once the model picks
        // an exchange by id (reviewer + CTO, #1354 r1; the loop also
        // re-redacts every tool context centrally).
        let path = e.path.split('?').next().unwrap_or("");
        // A proxied row reads as it always did; another tool's says so.
        let from = if e.source.is_proxy() {
            String::new()
        } else {
            format!(" [{}]", e.source.key())
        };
        context.push_str(&format!(
            "#{} {} {}:{}{} -> {} ({} bytes){from}\n",
            e.id, e.method, e.host, e.port, path, e.status, e.resp_len
        ));
    }
    ToolResult::ok(context, history)
}

/// Args: `id`. One exchange, request and response sliced to
/// [`EXCHANGE_MESSAGE_BYTES`] each and redacted. An id outside the task
/// scope is refused: the agent reads only what its scope covers.
pub fn exchange_read(shared: &Shared, scope: &ScopeRules, args: &serde_json::Value) -> ToolResult {
    let Some(id) = args.get("id").and_then(serde_json::Value::as_u64) else {
        return ToolResult {
            result: "rejected:bad_args".into(),
            context: "exchange_read needs an integer id".into(),
            history: vec![],
            sends: None,
        };
    };
    let Some(entry) = shared.history.get(id) else {
        return ToolResult {
            result: "rejected:unknown_id".into(),
            context: format!("no exchange #{id}"),
            history: vec![],
            sends: None,
        };
    };
    if !(scope.has_includes()
        && scope.in_scope_exchange(entry.https, &entry.host, entry.port, &entry.path))
    {
        return ToolResult {
            result: "denied:out_of_scope".into(),
            context: format!("exchange #{id} is outside the agent task's scope"),
            history: vec![],
            sends: None,
        };
    }
    let req = slice(&entry, true);
    let resp = slice(&entry, false);
    let context = redact_for_model(&format!(
        "exchange #{id} {} {}:{}{} -> {}\n--- request ---\n{req}\n--- response ---\n{resp}",
        entry.method, entry.host, entry.port, entry.path, entry.status
    ));
    ToolResult::ok(context, vec![id])
}

/// The message's first [`EXCHANGE_MESSAGE_BYTES`] as lossy text, with a
/// truncation marker when it was longer.
fn slice(entry: &webprobe_support::hist::HistEntry, request: bool) -> String {
    let bytes: Option<&[u8]> = if request {
        Some(&entry.req_raw[..])
    } else {
        entry.resp_raw.as_deref()
    };
    let Some(bytes) = bytes else {
        return "(none)".into();
    };
    let cut = bytes.len().min(EXCHANGE_MESSAGE_BYTES);
    let mut text = String::from_utf8_lossy(&bytes[..cut]).into_owned();
    if bytes.len() > cut {
        text.push_str(&format!(
            "\n[... {} bytes total, first {cut} shown]",
            bytes.len()
        ));
    }
    text
}
