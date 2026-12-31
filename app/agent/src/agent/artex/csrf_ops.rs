//! The `csrf_poc` tool: the page that makes a browser send a request again,
//! as a form or as a script. It sends nothing.

use serde_json::{Value, json};

use webprobe_support::csrf_poc::{self, Options, Technique};
use webprobe_support::ext::HttpService;

use super::model::{ToolCall, ToolSpec};
use super::tools::{ToolCtx, ToolOutcome};

pub fn specs() -> Vec<ToolSpec> {
    let text = |d: &str| json!({"type": "string", "description": d});
    vec![
        ToolSpec::new(
            "csrf_poc",
            "An HTML page that makes a browser send a request again (a CSRF proof of concept): a form of the technique asked for, or a fetch script that sends the exact bytes. Returns the page, the technique it uses and what it cannot reproduce. Sends nothing.",
            json!({
                "type": "object",
                "properties": {
                    "request": text("a raw HTTP request (give this, or history_id)"),
                    "history_id": {"type": "integer", "description": "a history item whose request to use"},
                    "url": text("the address the page sends to (default: where the request went)"),
                    "technique": text("automatic (default), urlencoded, multipart, plaintext or script"),
                    "auto_submit": {"type": "boolean", "description": "submit the page as soon as it opens (default true)"},
                    "https": {"type": "boolean", "description": "with request: it was sent over TLS (default false)"},
                },
            }),
        )
        .reads(),
    ]
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    if call.name != "csrf_poc" {
        return None;
    }
    Some(run(ctx, &call.args))
}

fn arg<'a>(args: &'a Value, name: &str) -> Option<&'a str> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn run(ctx: &ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let https = args["https"].as_bool().unwrap_or(false);
    let (request, origin) = match (
        arg(args, "request"),
        args.get("history_id").and_then(Value::as_u64),
    ) {
        (Some(text), _) => {
            let request = text.as_bytes().to_vec();
            let origin = match arg(args, "url") {
                Some(url) => origin_of(url),
                None => match crate::param_discovery::origin_of_request(&request, https) {
                    Some(origin) => origin,
                    None => {
                        return ToolOutcome::err("the request has no Host header: give url".into());
                    }
                },
            };
            (request, origin)
        }
        (None, Some(id)) => {
            let Some(entry) = ctx.shared.history.get(id) else {
                return ToolOutcome::err(format!("history id {id} does not exist"));
            };
            if ctx.scope.has_includes()
                && !ctx
                    .scope
                    .in_scope_exchange(entry.https, &entry.host, entry.port, &entry.path)
            {
                return ToolOutcome::err(format!("history id {id} is out of scope"));
            }
            let origin = match arg(args, "url") {
                Some(url) => origin_of(url),
                None => HttpService::new(&entry.host, entry.port, entry.https).origin(),
            };
            (entry.req_raw.to_vec(), origin)
        }
        (None, None) => return ToolOutcome::err("csrf_poc needs request or history_id".into()),
    };
    let technique = match arg(args, "technique") {
        None => Technique::Automatic,
        Some(name) => match Technique::parse(name) {
            Some(technique) => technique,
            None => {
                let names: Vec<&str> = (Technique::ALL).into_iter().map(Technique::id).collect();
                return ToolOutcome::err(format!(
                    "unknown technique '{name}'; it takes {}",
                    names.join(", ")
                ));
            }
        },
    };
    let auto_submit = args["auto_submit"].as_bool().unwrap_or(true);
    let poc = csrf_poc::generate(
        &request,
        &origin,
        &Options {
            technique,
            auto_submit,
        },
    );
    ToolOutcome::ok(
        json!({
            "technique": poc.technique.id(),
            "auto_submit": auto_submit,
            "warnings": poc.warnings,
            "page": poc.page,
        })
        .to_string(),
    )
}

/// The scheme, host and port of a URL: where its path goes.
fn origin_of(url: &str) -> String {
    let scheme = url.find("://").map_or(0, |at| at + 3);
    match url[scheme..].find('/') {
        Some(at) => url[..scheme + at].to_string(),
        None => url.to_string(),
    }
}
