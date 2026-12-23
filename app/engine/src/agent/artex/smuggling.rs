//! The `smuggling_probe` tool: the request smuggling and desync checks, and
//! no others, on one request (`scan::checks::smuggling_probe`).

use serde_json::{Value, json};

use crate::scan::checks::smuggling_probe::{self as sp, ProbeOptions, ProbeTarget};

use super::model::ToolSpec;
use super::tools::{ToolCtx, ToolOutcome};

pub const NAME: &str = "smuggling_probe";

pub fn spec() -> ToolSpec {
    ToolSpec::new(
        NAME,
        "Run only the HTTP request smuggling and desync checks (CL.TE, TE.CL, H2.TE, H2.CL, CL.0, client-side desync) on one request, given by url, history_id, id (a Repeater tab) or request. Returns a row per technique with its verdict, timing and the requests and responses, and records issues. Takes a minute or more on most hosts. It sends malformed requests: other users of a shared server can be affected, so ask for it only where that is allowed.",
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "URL to test with a GET"},
                "history_id": {"type": "integer", "description": "proxy history row whose request is tested"},
                "id": {"type": "integer", "description": "Repeater tab whose request is tested"},
                "request": {"type": "string", "description": "raw request to test; it goes to its Host header's host"},
                "https": {"type": "boolean", "description": "with request, send it over HTTPS (default true)"},
                "follow_ups": {"type": "boolean", "description": "also run CL.0 and client-side desync, which put a second request in a body and can affect another user of a shared front end (default false)"},
                "record_issues": {"type": "boolean", "description": "record what is found in the Issues list (default true)"}
            },
            "required": []
        }),
    )
    .sends()
}

/// A raw request and the service `origin` names.
fn at_origin(origin: &str, raw: &[u8]) -> Option<ProbeTarget> {
    let (https, host, port, _) = crate::discovery::parse_origin(origin)?;
    Some(ProbeTarget::new(https, &host, port, raw))
}

fn target(ctx: &ToolCtx<'_>, args: &Value) -> Result<ProbeTarget, ToolOutcome> {
    let refuse = |why: String| Err(ToolOutcome::err(why));
    let number = |key: &str| args.get(key).and_then(Value::as_u64);
    let text = |key: &str| args.get(key).and_then(Value::as_str);
    if let Some(id) = number("history_id") {
        return match ctx.shared.history.get(id) {
            Some(e) => Ok(ProbeTarget::new(e.https, &e.host, e.port, &e.req_raw)),
            None => refuse(format!("history id {id} does not exist")),
        };
    }
    if let Some(id) = number("id") {
        let tabs = ctx.shared.repeaters.lock();
        return match tabs.iter().find(|t| t.id == id) {
            Some(t) => Ok(ProbeTarget::new(
                t.https,
                &t.host,
                t.port,
                &webprobe_support::util::restore_binary_body(t.request.as_bytes()),
            )),
            None => refuse(format!("repeater tab {id} does not exist")),
        };
    }
    if let Some(raw) = text("request") {
        let https = args.get("https").and_then(Value::as_bool).unwrap_or(true);
        let raw = crate::param_discovery::crlf_head(raw.as_bytes());
        return match crate::param_discovery::origin_of_request(&raw, https)
            .and_then(|origin| at_origin(&origin, &raw))
        {
            Some(t) => Ok(t),
            None => refuse("the request has no Host header".into()),
        };
    }
    let Some(url) = text("url") else {
        return refuse(format!("{NAME} needs url, history_id, id or request"));
    };
    match crate::param_discovery::request_for_url(url)
        .and_then(|(origin, raw)| at_origin(&origin, &raw))
    {
        Some(t) => Ok(t),
        None => refuse(format!("not a URL: {url}")),
    }
}

pub fn run(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let target = match target(ctx, args) {
        Ok(t) => t,
        Err(refused) => return refused,
    };
    let url = target.url();
    if !ctx.scope.in_scope_or_unscoped(&url) {
        return ToolOutcome::err(format!("{url} is out of scope"));
    }
    let flag = |key: &str| args.get(key).and_then(Value::as_bool).unwrap_or(true);
    let options = ProbeOptions {
        // Off unless asked for: they can affect another user of the target.
        follow_ups: args
            .get("follow_ups")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        record: flag("record_issues"),
        ..ProbeOptions::default()
    };
    match sp::run_on(ctx.shared, &target, &options, ctx.cancel, &mut |_| {}) {
        Ok(done) => {
            let rows: Vec<Value> = done.rows.iter().map(sp::ProbeRow::to_json).collect();
            ToolOutcome::ok(
                json!({
                    "url": url,
                    "techniques": rows,
                    "findings": done.findings(),
                    "requests_sent": done.requests(),
                    "issues_recorded": done.issues_recorded,
                    "stopped": done.stopped,
                    "warning": sp::WARNING,
                })
                .to_string(),
            )
        }
        Err(e) => ToolOutcome::err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Shared;
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Refuses every request with 400 and counts the connections.
    fn server() -> (u16, Arc<AtomicUsize>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(AtomicUsize::new(0));
        let count = seen.clone();
        webprobe_support::util::spawn_contained("smuggling-tool-server", move || {
            for mut s in l.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = s.read(&mut [0u8; 8192]);
                let _ = s.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        (port, seen)
    }

    #[test]
    fn the_tool_probes_a_request_in_scope_and_refuses_one_that_is_not() {
        let (port, seen) = server();
        let shared = Shared::in_memory();
        let origin = format!("http://127.0.0.1:{port}");
        let call = |args: Value| {
            super::super::catalog::call(
                &shared,
                1,
                "test",
                "goal",
                std::slice::from_ref(&origin),
                NAME,
                args,
            )
        };
        let refused = call(json!({"url": "http://elsewhere.test/"}));
        assert_eq!(refused["ok"], false, "{refused}");
        let missing = call(json!({}));
        assert_eq!(missing["ok"], false, "{missing}");
        assert_eq!(seen.load(Ordering::SeqCst), 0);

        let request = format!("GET /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let out = call(json!({"request": request, "https": false, "follow_ups": false}));
        assert_eq!(out["ok"], true, "{out}");
        let content: Value = out["content"].as_str().unwrap().parse().unwrap();
        let rows = content["techniques"].as_array().unwrap();
        assert_eq!(rows.len(), 19, "{content}");
        assert_eq!(rows[0]["technique"], "CL.TE, plain header");
        assert_eq!(rows[0]["verdict"], "Not found");
        assert_eq!(rows[0]["exchanges"][0]["role"], "Attack");
        assert_eq!(rows[18]["tried"], false);
        // At least one attack per HTTP/1 technique.
        assert!(content["requests_sent"].as_u64().unwrap() >= 14);
        assert_eq!(content["findings"], 0);
        assert!(shared.issues.lock().is_empty());
    }
}
