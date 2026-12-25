//! The API client's tools (docs/specs/API-CLIENT-plan.md): import, read,
//! export and delete collections, set environments, and send one saved
//! request. Catalog only (REST, MCP, CLI): no agent role is offered them.

use std::cell::Cell;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_support::util;

use crate::api_client::{
    self, Collection, EnvVariable, Environment, ImportFormat, Item, Language, Outgoing, Prepared,
    ProjectApiClient, StreamEvent, StreamKind, active_environment, add_collection, counts,
    find_environment, find_request, import_collection, inherited_auth, rewrite_strings, secrets,
    variables,
};

use super::model::{ToolCall, ToolSpec};
use super::suite::{ToolError, ToolReply};
use super::tools::{ToolCtx, ToolOutcome};

/// What stands in for a secret variable's value in anything a tool returns.
const MASK: &str = "********";

/// Characters of a response body handed back.
const PREVIEW: usize = 4096;

/// How long a stream is listened to, unless the call says otherwise.
const STREAM_WAIT_MS: u64 = 2000;
/// The longest wait a call may ask for.
const STREAM_MAX_WAIT_MS: u64 = 10_000;
/// Characters of one streamed message handed back.
const STREAM_PREVIEW: usize = 2048;

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": properties, "required": required})
}

fn str_prop(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

/// Every API client tool.
pub fn specs() -> Vec<ToolSpec> {
    let collection = || str_prop("collection id, from api_collections_list");
    let request = || str_prop("request id, from api_collection_get");
    vec![
        ToolSpec::new(
            "api_collections_list",
            "The project's API collections (id, name, folder and request counts) and environments (id, name, variable count, which is active).",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "api_collection_import",
            "Import a Postman collection (v2.0/v2.1), an OpenAPI 3 / Swagger 2 document (JSON or YAML), a HAR, an Insomnia export (v4 JSON or v5 YAML), a Bruno collection export, curl command lines or one raw HTTP request as a saved collection. Returns the new collection's id and counts, and in not_carried_over what the document has and the collection has not. Nothing is sent and no file the document names is read.",
            schema(
                json!({
                    "format": {"type": "string", "enum": ["postman", "openapi", "har", "insomnia", "bruno", "curl", "raw"]},
                    "text": str_prop("the document itself"),
                    "path": str_prop("or a path to it on the machine running WebProbe"),
                }),
                &["format"],
            ),
        ).changes(),
        ToolSpec::new(
            "api_collection_get",
            "One collection's tree: folders and requests with their ids, names, methods and coverage (sent, scanned, matrix_tested), no bodies.",
            schema(json!({"id": collection()}), &["id"]),
        ).reads(),
        ToolSpec::new(
            "api_request_get",
            "One saved request as structured fields, with the variables in force. Secret variable values are masked.",
            schema(
                json!({"collection": collection(), "request": request()}),
                &["collection", "request"],
            ),
        ).reads(),
        ToolSpec::new(
            "api_collection_export",
            "A collection as a Postman v2.1 document, returned or written to path.",
            schema(
                json!({
                    "id": collection(),
                    "format": {"type": "string", "enum": ["postman"]},
                    "path": str_prop("write the file here, on the machine running WebProbe"),
                }),
                &["id"],
            ),
        ).changes(),
        ToolSpec::new(
            "api_code_generate",
            "Code that sends a saved request: curl, Python requests, JavaScript fetch, Go net/http, Rust reqwest or PowerShell. Secret variables are written as {{name}}, so a signature computed over one is not valid. No OAuth 2.0 token or Digest answer is included. Nothing is sent.",
            schema(
                json!({
                    "collection": collection(),
                    "request": request(),
                    "language": {"type": "string", "enum": ["curl", "python", "javascript", "go", "rust", "powershell"]},
                    "environment": str_prop("environment id or name (default: the active one)"),
                }),
                &["collection", "request", "language"],
            ),
        ).reads(),
        ToolSpec::new(
            "api_collection_diff",
            "Compare a saved collection with a new copy of its definition: the requests added, removed and changed (which fields, not their values). The collection is not changed.",
            schema(
                json!({
                    "id": collection(),
                    "format": {"type": "string", "enum": ["postman", "openapi", "har", "insomnia", "bruno"]},
                    "text": str_prop("the document itself"),
                    "path": str_prop("or a path to it on the machine running WebProbe"),
                }),
                &["id", "format"],
            ),
        ).reads(),
        ToolSpec::new(
            "api_stream_run",
            "Open a saved WebSocket (ws:// or wss://) or server-sent events (Accept: text/event-stream) request, send its messages (WebSocket) and list what comes back within wait_ms. The target must be in the call's origins; the connection and each message count as sends.",
            schema(
                json!({
                    "collection": collection(),
                    "request": request(),
                    "messages": {"type": "array", "items": {"type": "string"}, "description": "WebSocket messages to send (default: the saved ones)"},
                    "wait_ms": {"type": "integer", "description": "how long to listen (default 2000, at most 10000)"},
                    "environment": str_prop("environment id or name (default: the active one)"),
                }),
                &["collection", "request"],
            ),
        ).sends(),
        ToolSpec::new(
            "api_collection_delete",
            "Delete a collection from the project.",
            schema(json!({"id": collection()}), &["id"]),
        ).destroys(),
        ToolSpec::new(
            "api_environment_set",
            "Create an environment, or replace the variables of the one with this name. A variable given without a value keeps the value it had, and one switched off (enabled: false) is kept but not used. Secret values are masked in what the tools return and are not written to the project file.",
            schema(
                json!({
                    "name": str_prop("environment name"),
                    "variables": {
                        "type": "array",
                        "description": "{name, value, secret, enabled}",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "value": {"type": "string"},
                                "secret": {"type": "boolean"},
                                "enabled": {"type": "boolean"},
                            },
                            "required": ["name"],
                        },
                    },
                    "active": {"type": "boolean", "description": "make it the active environment (false: stop it being active)"},
                }),
                &["name", "variables"],
            ),
        ).changes(),
        ToolSpec::new(
            "api_request_send",
            "Send one saved request: variables resolved (environment, then collection), inherited auth applied, sent with the project's upstream proxy and TLS settings and listed in the Logger as API. The target must be in the call's origins. Returns status, headers, a body preview and the time taken. A request that needs a file from disk is refused.",
            schema(
                json!({
                    "collection": collection(),
                    "request": request(),
                    "environment": str_prop("environment id or name (default: the active one)"),
                }),
                &["collection", "request"],
            ),
        ).sends(),
    ]
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let args = &call.args;
    let result = match call.name.as_str() {
        "api_collections_list" => Ok(list(&api_client::current(ctx.shared))),
        "api_collection_import" => import(ctx, args),
        "api_collection_get" => get(&api_client::current(ctx.shared), args),
        "api_request_get" => request_get(&api_client::current(ctx.shared), args),
        "api_collection_export" => export(&api_client::current(ctx.shared), args),
        "api_collection_delete" => delete(ctx, args),
        "api_environment_set" => environment_set(ctx, args),
        "api_request_send" => return Some(send(ctx, args)),
        "api_code_generate" => code(&api_client::current(ctx.shared), args),
        "api_collection_diff" => diff(&api_client::current(ctx.shared), args),
        "api_stream_run" => return Some(stream(ctx, args)),
        _ => return None,
    };
    Some(match result {
        Ok(content) => ToolOutcome::ok(content),
        Err(ToolError(why)) => ToolOutcome::err(why),
    })
}

fn required<'a>(args: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolError(format!("{key} is required")))
}

fn collection<'a>(section: &'a ProjectApiClient, id: &str) -> Result<&'a Collection, ToolError> {
    section
        .collections
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| ToolError(format!("there is no collection {id}")))
}

fn list(section: &ProjectApiClient) -> String {
    let collections: Vec<Value> = section
        .collections
        .iter()
        .map(|c| {
            let (folders, requests) = counts(&c.items);
            json!({"id": c.id, "name": c.name, "folders": folders, "requests": requests})
        })
        .collect();
    let environments: Vec<Value> = section
        .environments
        .iter()
        .map(|e| {
            json!({
                "id": e.id,
                "name": e.name,
                "variables": e.variables.len(),
                "active": section.active_environment_id.as_ref() == Some(&e.id),
            })
        })
        .collect();
    json!({"collections": collections, "environments": environments}).to_string()
}

/// The document a call gives as `text`, or names by `path`.
fn document(args: &Value) -> Result<String, ToolError> {
    match (
        args.get("text").and_then(Value::as_str),
        args.get("path").and_then(Value::as_str),
    ) {
        (Some(text), _) => Ok(text.to_string()),
        (None, Some(path)) => util::read_text_file_capped(std::path::Path::new(path), 32 << 20)
            .map_err(|e| ToolError(format!("could not read {path}: {e}"))),
        (None, None) => Err("give text or path".into()),
    }
}

fn format_of(args: &Value) -> Result<ImportFormat, ToolError> {
    let name = required(args, "format")?;
    ImportFormat::parse(name).ok_or_else(|| {
        ToolError(format!(
            "unknown format {name}: use postman, openapi, har, insomnia, bruno, curl or raw"
        ))
    })
}

fn import(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let format = format_of(args)?;
    let text = document(args)?;
    let imported = import_collection(&text, format).map_err(|e| ToolError(e.to_string()))?;
    let (folders, requests) = counts(&imported.items);
    let name = imported.name.clone();
    let notes = imported.import_notes.clone();
    let id = api_client::update(ctx.shared, |section| {
        Ok::<_, ToolError>(add_collection(section, imported))
    })?;
    Ok(json!({
        "id": id,
        "name": name,
        "folders": folders,
        "requests": requests,
        "not_carried_over": notes,
    })
    .to_string())
}

fn diff(section: &ProjectApiClient, args: &Value) -> ToolReply {
    let old = collection(section, required(args, "id")?)?;
    let format = format_of(args)?;
    let new = import_collection(&document(args)?, format).map_err(|e| ToolError(e.to_string()))?;
    let changes: Vec<Value> = api_client::diff_collections(old, &new)
        .iter()
        .map(|e| {
            json!({
                "change": e.change.label(),
                "method": e.method,
                "path": e.path,
                "name": e.name,
                "fields": e.fields,
            })
        })
        .collect();
    Ok(json!({"id": old.id, "changes": changes}).to_string())
}

/// The request with secret variables left as references and the secrets
/// typed into its auth hidden.
fn code(section: &ProjectApiClient, args: &Value) -> ToolReply {
    let language = required(args, "language")?;
    let language = Language::parse(language).ok_or_else(|| {
        ToolError(format!(
            "unknown language {language}: use curl, python, javascript, go, rust or powershell"
        ))
    })?;
    let c = collection(section, required(args, "collection")?)?;
    let id = required(args, "request")?;
    let mut above = Vec::new();
    let r = find_request(&c.items, id, &mut above)
        .ok_or_else(|| ToolError(format!("collection {} has no request {id}", c.id)))?;
    let env = environment(section, args)?;
    let mut vars = variables(c, env);
    for v in env
        .into_iter()
        .flat_map(|e| &e.variables)
        .filter(|v| v.secret)
    {
        vars.set(&v.name, &format!("{{{{{}}}}}", v.name));
    }
    let mut r = r.clone();
    r.auth.hide_secrets(MASK);
    let mut inherited = inherited_auth(c, &above).clone();
    inherited.hide_secrets(MASK);
    let p = api_client::prepare(&r, &inherited, &vars, &|_: &str| {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    })
    .map_err(|e| ToolError(e.to_string()))?;
    let mut text = api_client::generate(language, &p);
    for (name, value) in secrets(section) {
        text = text.replace(value, &format!("{{{{{name}}}}}"));
    }
    Ok(json!({"language": language.id(), "code": text}).to_string())
}

fn environment<'a>(
    section: &'a ProjectApiClient,
    args: &Value,
) -> Result<Option<&'a Environment>, ToolError> {
    Ok(match args.get("environment").and_then(Value::as_str) {
        Some(wanted) => Some(
            find_environment(section, wanted)
                .ok_or_else(|| ToolError(format!("there is no environment {wanted}")))?,
        ),
        None => active_environment(section),
    })
}

/// Everything to mask in what a send answers: the secret variables, the
/// auth's own secrets and the token it used.
fn hidden<'a>(
    section: &'a ProjectApiClient,
    p: &'a Prepared,
    token: &'a Option<String>,
) -> Vec<(&'a str, &'a str)> {
    let mut out = secrets(section);
    out.extend(p.hidden.iter().chain(token).map(|v| ("", v.as_str())));
    out
}

fn token_of(ctx: &ToolCtx<'_>, p: &Prepared) -> Option<String> {
    match &p.signing {
        Some(api_client::SendAuth::OAuth2(cfg)) => {
            api_client::cached_token(ctx.shared, cfg, &p.environment)
        }
        _ => None,
    }
}

fn tree(section: &ProjectApiClient, collection: &str, items: &[Item]) -> Vec<Value> {
    items
        .iter()
        .map(|item| match item {
            Item::Folder(f) => {
                json!({"folder": f.name, "items": tree(section, collection, &f.items)})
            }
            Item::Request(r) => {
                let reached = section
                    .coverage
                    .get(&api_client::coverage_key(collection, &r.id))
                    .copied()
                    .unwrap_or_default();
                json!({
                    "id": r.id,
                    "name": r.name,
                    "method": r.method,
                    "sent": reached.sent,
                    "scanned": reached.scanned,
                    "matrix_tested": reached.matrix,
                })
            }
        })
        .collect()
}

fn get(section: &ProjectApiClient, args: &Value) -> ToolReply {
    let c = collection(section, required(args, "id")?)?;
    Ok(json!({
        "id": c.id,
        "name": c.name,
        "items": tree(section, &c.id, &c.items),
        "coverage": crate::collection_security::coverage_counts(section, c),
    })
    .to_string())
}

fn mask(text: &str, secrets: &[(&str, &str)]) -> String {
    secrets
        .iter()
        .fold(text.to_string(), |out, (_, value)| out.replace(value, MASK))
}

fn request_get(section: &ProjectApiClient, args: &Value) -> ToolReply {
    let c = collection(section, required(args, "collection")?)?;
    let id = required(args, "request")?;
    let mut above = Vec::new();
    let r = find_request(&c.items, id, &mut above)
        .ok_or_else(|| ToolError(format!("collection {} has no request {id}", c.id)))?;
    let mut shown = r.clone();
    shown.auth.hide_secrets(MASK);
    let mut request = serde_json::to_value(&shown).map_err(|e| ToolError(e.to_string()))?;
    if let Some(fields) = request.as_object_mut() {
        // The kept bytes are base64, which masking could not see into.
        fields.remove("raw");
        if let Some(raw) = &r.raw {
            fields.insert("raw_text".into(), json!(String::from_utf8_lossy(raw)));
        }
    }
    let env = active_environment(section);
    let secret_name =
        |name: &str| env.is_some_and(|e| e.variables.iter().any(|v| v.secret && v.name == name));
    let in_force: Vec<Value> = variables(c, env)
        .0
        .iter()
        .map(|(name, value)| {
            let secret = secret_name(name);
            let shown = if secret { MASK } else { value.as_str() };
            json!({"name": name, "value": shown, "secret": secret})
        })
        .collect();
    let mut out = json!({
        "collection": c.id,
        "folders": above.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        "request": request,
        "variables": in_force,
    });
    let secrets = secrets(section);
    rewrite_strings(&mut out, &|s| mask(s, &secrets));
    Ok(out.to_string())
}

fn export(section: &ProjectApiClient, args: &Value) -> ToolReply {
    let c = collection(section, required(args, "id")?)?;
    if let Some(format) = args.get("format").and_then(Value::as_str)
        && format != "postman"
    {
        return Err(format!("unknown format {format}: use postman").into());
    }
    let doc = api_client::export_without_secrets(section, c);
    let Some(path) = args.get("path").and_then(Value::as_str) else {
        return Ok(doc.to_string());
    };
    let text = serde_json::to_string_pretty(&doc).map_err(|e| ToolError(e.to_string()))?;
    std::fs::write(path, &text).map_err(|e| ToolError(format!("could not write {path}: {e}")))?;
    let mut done = json!({"written": path, "bytes": text.len()});
    if let Some(note) = api_client::export_note(c) {
        done["note"] = json!(note);
    }
    Ok(done.to_string())
}

fn delete(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let id = required(args, "id")?;
    api_client::update(ctx.shared, |section| -> ToolReply {
        let before = section.collections.len();
        section.collections.retain(|c| c.id != id);
        if section.collections.len() == before {
            return Err(ToolError(format!("there is no collection {id}")));
        }
        Ok(json!({"deleted": id}).to_string())
    })
}

fn environment_set(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let name = required(args, "name")?;
    let rows = args
        .get("variables")
        .and_then(Value::as_array)
        .ok_or("variables must be a list of {name, value, secret}")?;
    let make_active = args.get("active").and_then(Value::as_bool);
    api_client::update(ctx.shared, |section| -> ToolReply {
        let at = section.environments.iter().position(|e| e.name == name);
        let held = at
            .map(|i| section.environments[i].variables.clone())
            .unwrap_or_default();
        let mut variables = Vec::new();
        for row in rows {
            let key = required(row, "name")?;
            let old = held.iter().find(|v| v.name == key);
            variables.push(EnvVariable {
                enabled: row
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| old.is_none_or(|v| v.enabled)),
                name: key.to_string(),
                value: row
                    .get("value")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| old.map(|v| v.value.clone()))
                    .unwrap_or_default(),
                secret: row
                    .get("secret")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| old.is_some_and(|v| v.secret)),
            });
        }
        let names: Vec<String> = variables.iter().map(|v| v.name.clone()).collect();
        let id = match at {
            Some(i) => {
                section.environments[i].variables = variables;
                section.environments[i].id.clone()
            }
            None => {
                let id = api_client::new_id();
                section.environments.push(Environment {
                    id: id.clone(),
                    name: name.to_string(),
                    variables,
                    save_secrets: false,
                });
                id
            }
        };
        match make_active {
            Some(true) => section.active_environment_id = Some(id.clone()),
            Some(false) if section.active_environment_id.as_ref() == Some(&id) => {
                section.active_environment_id = None;
            }
            _ => {}
        }
        let is_active = section.active_environment_id.as_ref() == Some(&id);
        Ok(json!({"id": id, "name": name, "variables": names, "active": is_active}).to_string())
    })
}

fn prepare(section: &ProjectApiClient, args: &Value) -> Result<Prepared, ToolError> {
    let c = collection(section, required(args, "collection")?)?;
    let id = required(args, "request")?;
    let mut above = Vec::new();
    let r = find_request(&c.items, id, &mut above)
        .ok_or_else(|| ToolError(format!("collection {} has no request {id}", c.id)))?;
    let env = environment(section, args)?;
    let vars = variables(c, env);
    // No file is read: a collection may name any path.
    api_client::prepare(r, inherited_auth(c, &above), &vars, &|_: &str| {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    })
    .map(|p| p.in_environment(env))
    .map_err(|e| ToolError(e.to_string()))
}

/// Why a send of `next` is not made by this call; counts the one that is.
fn budget(ctx: &ToolCtx<'_>, used: &Cell<u32>, next: &Prepared) -> Option<String> {
    if !in_scope(ctx, next) {
        return Some("outside the call's scope (pass it in origins)".to_string());
    }
    if used.get() >= ctx.sends_left {
        return Some("no sends are left for this call".to_string());
    }
    used.set(used.get() + 1);
    None
}

/// The rule `repeater_send` keeps: the call's origins name the target, port
/// included, and a project scope with includes does too.
pub(super) fn in_scope(ctx: &ToolCtx<'_>, p: &Prepared) -> bool {
    let line = util::parse_http(&p.raw).first;
    let path = line.split_whitespace().nth(1).unwrap_or("/");
    names_target(ctx, p.https, &p.host, p.port, path)
}

/// [`in_scope`] for a URL.
pub(super) fn url_in_scope(ctx: &ToolCtx<'_>, url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let https = scheme.eq_ignore_ascii_case("https");
    let at = rest.find('/').unwrap_or(rest.len());
    let (host, port) = crate::net::split_h_p(&rest[..at], if https { 443 } else { 80 });
    let path = if at == rest.len() { "/" } else { &rest[at..] };
    names_target(ctx, https, &host, port, path)
}

fn names_target(ctx: &ToolCtx<'_>, https: bool, host: &str, port: u16, path: &str) -> bool {
    let live = ctx.shared.scope.lock().clone();
    let names = |rules: &crate::net::ScopeRules| {
        rules.in_scope_exchange(https, host, port, path)
            && rules.include_names_port(https, host, port, path)
    };
    ctx.scope.has_includes() && names(ctx.scope) && (!live.has_includes() || names(&live))
}

fn send(ctx: &ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let section = api_client::current(ctx.shared);
    let secrets = secrets(&section);
    // An error can quote the resolved URL, so it is masked too.
    let p = match prepare(&section, args) {
        Ok(p) => p,
        Err(ToolError(why)) => return ToolOutcome::err(mask(&why, &secrets)),
    };
    let scheme = if p.https { "https" } else { "http" };
    if !in_scope(ctx, &p) {
        return ToolOutcome::err(mask(
            &format!(
                "denied: {scheme}://{}:{} is outside the call's scope (pass it in origins)",
                p.host, p.port
            ),
            &secrets,
        ));
    }
    if ctx.sends_left == 0 || ctx.cancel.load(std::sync::atomic::Ordering::SeqCst) {
        return ToolOutcome::err("denied: no sends are left for this call".into());
    }
    let used = Cell::new(1);
    let (up, time_ms) = api_client::send_with(ctx.shared, &p, &|next| budget(ctx, &used, next));
    let token = token_of(ctx, &p);
    let secrets = hidden(&section, &p, &token);
    if let (Ok(collection), Ok(request)) = (required(args, "collection"), required(args, "request"))
    {
        api_client::mark(
            ctx.shared,
            collection,
            &[request.to_string()],
            api_client::Reached::Sent,
        );
    }
    let resp = match up.resp.filter(|r| !r.is_empty()) {
        Some(resp) => resp,
        None => {
            let why = up.error.unwrap_or_else(|| "no response".into());
            return ToolOutcome {
                sends: used.get(),
                ..ToolOutcome::err(mask(&why, &secrets))
            };
        }
    };
    let mut out = response_json(&resp);
    out["time_ms"] = json!(time_ms);
    out["protocol"] = json!(up.protocol);
    out["url"] = json!(crate::net::request_url(&p.host, p.port, p.https, &p.raw));
    out["unresolved"] = json!(p.missing);
    rewrite_strings(&mut out, &|s| mask(s, &secrets));
    ToolOutcome {
        sends: used.get(),
        ..ToolOutcome::ok(out.to_string())
    }
}

fn event_json(event: &StreamEvent) -> Value {
    let cut = |text: &str| -> String { text.chars().take(STREAM_PREVIEW).collect() };
    match event {
        StreamEvent::Open(status) => json!({"open": status}),
        StreamEvent::Sent(text) => json!({"sent": cut(text)}),
        StreamEvent::Received { kind, data } => match std::str::from_utf8(data) {
            Ok(text) => {
                let text = crate::agent::tools::redact_for_model(text);
                json!({"received": kind, "length": data.len(), "text": cut(&text)})
            }
            Err(_) => {
                let data_b64 = util::b64_encode(&data[..data.len().min(STREAM_PREVIEW)]);
                json!({"received": kind, "length": data.len(), "base64": data_b64})
            }
        },
        StreamEvent::Note(text) => json!({"note": text}),
    }
}

fn stream(ctx: &ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let section = api_client::current(ctx.shared);
    let section_secrets = secrets(&section);
    let p = match prepare(&section, args) {
        Ok(p) => p,
        Err(ToolError(why)) => return ToolOutcome::err(mask(&why, &section_secrets)),
    };
    // `prepare` found both.
    let found = required(args, "collection")
        .and_then(|id| collection(&section, id))
        .ok()
        .and_then(|c| {
            let id = required(args, "request").ok()?;
            let r = find_request(&c.items, id, &mut Vec::new())?;
            let env = environment(&section, args).ok()?;
            Some((c, r, api_client::stream_kind(r, &variables(c, env))))
        });
    let Some((c, r, Some(kind))) = found else {
        return ToolOutcome::err(
            "the request is neither a ws:// or wss:// URL nor accepts text/event-stream".into(),
        );
    };
    let used = Cell::new(0);
    if let Some(why) = budget(ctx, &used, &p) {
        return ToolOutcome::err(mask(&format!("denied: {why}"), &section_secrets));
    }
    let messages: Vec<String> = match args.get("messages").and_then(Value::as_array) {
        Some(list) => list
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        None => {
            let env = environment(&section, args).ok().flatten();
            let vars = variables(c, env);
            r.messages
                .iter()
                .map(|m| crate::api_workbench::resolve(m, &vars))
                .collect()
        }
    };
    let messages = if kind == StreamKind::WebSocket {
        messages
    } else {
        Vec::new()
    };
    let needed = u32::try_from(messages.len()).unwrap_or(u32::MAX);
    if needed > ctx.sends_left.saturating_sub(used.get()) {
        return ToolOutcome::err("denied: no sends are left for every message".into());
    }
    used.set(used.get() + needed);
    let wait = args
        .get("wait_ms")
        .and_then(Value::as_u64)
        .unwrap_or(STREAM_WAIT_MS)
        .min(STREAM_MAX_WAIT_MS);
    let until = Instant::now() + Duration::from_millis(wait);
    let stop = || ctx.cancel.load(Ordering::SeqCst) || Instant::now() >= until.min(ctx.deadline);
    let allow = |next: &Prepared| budget(ctx, &used, next);
    let mut events = Vec::new();
    let mut on = |e: StreamEvent| events.push(event_json(&e));
    let done = match kind {
        StreamKind::WebSocket => {
            let mut queued = messages.into_iter();
            api_client::run_websocket(
                ctx.shared,
                &p,
                &allow,
                &mut || queued.next().map(Outgoing::Text),
                &stop,
                &mut on,
            )
        }
        StreamKind::Events => api_client::run_event_stream(ctx.shared, &p, &allow, &stop, &mut on),
    };
    if let Ok(id) = required(args, "request") {
        api_client::mark(
            ctx.shared,
            &c.id,
            &[id.to_string()],
            api_client::Reached::Sent,
        );
    }
    let token = token_of(ctx, &p);
    let secrets = hidden(&section, &p, &token);
    if let Err(e) = done {
        return ToolOutcome {
            sends: used.get(),
            ..ToolOutcome::err(mask(&e.to_string(), &secrets))
        };
    }
    let mut out = json!({"events": events});
    rewrite_strings(&mut out, &|s| mask(s, &secrets));
    ToolOutcome {
        sends: used.get(),
        ..ToolOutcome::ok(out.to_string())
    }
}

/// Status, headers and the start of the decoded body, redacted as the other
/// send tools redact.
fn response_json(resp: &[u8]) -> Value {
    let parts = util::parse_http(resp);
    let status: u16 = parts
        .first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers: Vec<String> = parts
        .headers
        .iter()
        .map(|(k, v)| crate::agent::tools::redact_for_model(&format!("{k}: {v}")))
        .collect();
    let body = api_client::decoded_body(resp);
    let text = crate::agent::tools::redact_for_model(&String::from_utf8_lossy(&body));
    let preview: String = text.chars().take(PREVIEW).collect();
    json!({
        "status": status,
        "headers": headers,
        "body_length": body.len(),
        "body_truncated": preview.len() < text.len(),
        "body_preview": preview,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    use serde_json::{Value, json};

    use crate::net::Shared;

    const FIXTURE_SECRET: &str = "fixture-secret-value";

    /// The tool's answer: whether it succeeded, and its content.
    fn call(shared: &Arc<Shared>, origins: &[String], name: &str, args: Value) -> (bool, Value) {
        let out = super::super::catalog::call(shared, 1, "test", "goal", origins, name, args);
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str(&content).unwrap_or(Value::String(content)),
        )
    }

    fn postman(url: &str) -> String {
        json!({
            "info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}"}]},
            "item": [{"name": "f", "item": [{"name": "me", "request": {
                "method": "GET",
                "url": url,
                "header": [{"key": "X-Literal", "value": FIXTURE_SECRET}],
            }}]}],
        })
        .to_string()
    }

    /// Imports `url` and returns the collection's and the request's ids.
    fn imported(shared: &Arc<Shared>, url: &str) -> (String, String) {
        let (ok, made) = call(
            shared,
            &[],
            "api_collection_import",
            json!({"format": "postman", "text": postman(url)}),
        );
        assert!(ok, "{made}");
        assert_eq!(made["requests"], 1);
        let id = made["id"].as_str().unwrap().to_string();
        let (ok, tree) = call(shared, &[], "api_collection_get", json!({"id": id}));
        assert!(ok, "{tree}");
        let request = tree["items"][0]["items"][0]["id"].as_str().unwrap();
        (id, request.to_string())
    }

    fn set_token(shared: &Arc<Shared>) {
        let (ok, set) = call(
            shared,
            &[],
            "api_environment_set",
            json!({"name": "staging", "active": true,
                   "variables": [{"name": "token", "value": FIXTURE_SECRET, "secret": true}]}),
        );
        assert!(ok && set["active"] == true, "{set}");
        assert!(!set.to_string().contains(FIXTURE_SECRET));
    }

    #[test]
    fn a_collection_is_imported_listed_exported_and_deleted() {
        let shared = Shared::in_memory();
        let (id, _) = imported(&shared, "https://api.test/me");
        set_token(&shared);
        let (ok, listed) = call(&shared, &[], "api_collections_list", json!({}));
        assert!(ok, "{listed}");
        assert_eq!(listed["collections"][0]["folders"], 1, "{listed}");
        assert_eq!(listed["environments"][0]["active"], true, "{listed}");
        let (ok, doc) = call(&shared, &[], "api_collection_export", json!({"id": id}));
        assert!(ok, "{doc}");
        assert_eq!(doc["item"][0]["name"], "f");
        assert!(!doc.to_string().contains(FIXTURE_SECRET));
        let (ok, gone) = call(&shared, &[], "api_collection_delete", json!({"id": id}));
        assert!(ok, "{gone}");
        for tool in [
            "api_collection_get",
            "api_collection_export",
            "api_collection_delete",
        ] {
            let (ok, why) = call(&shared, &[], tool, json!({"id": id}));
            assert!(!ok, "{tool}: {why}");
        }
    }

    #[test]
    fn what_cannot_be_imported_or_set_is_refused() {
        let shared = Shared::in_memory();
        let (ok, why) = call(
            &shared,
            &[],
            "api_collection_import",
            json!({"format": "openapi", "text": "{}"}),
        );
        assert!(!ok, "{why}");
        let (ok, why) = call(&shared, &[], "api_environment_set", json!({"name": "e"}));
        assert!(!ok, "{why}");
        let (_, listed) = call(&shared, &[], "api_collections_list", json!({}));
        assert_eq!(listed["collections"], json!([]));
        assert_eq!(listed["environments"], json!([]));
    }

    #[test]
    fn a_request_is_shown_with_secrets_masked() {
        let shared = Shared::in_memory();
        let (id, request) = imported(&shared, "https://api.test/me");
        set_token(&shared);
        let args = json!({"collection": id, "request": request});
        let (ok, shown) = call(&shared, &[], "api_request_get", args);
        assert!(ok, "{shown}");
        assert_eq!(shown["request"]["method"], "GET");
        assert_eq!(shown["folders"], json!(["f"]));
        assert!(!shown.to_string().contains(FIXTURE_SECRET), "{shown}");
        let (ok, why) = call(
            &shared,
            &[],
            "api_request_get",
            json!({"collection": id, "request": "none"}),
        );
        assert!(!ok, "{why}");
    }

    #[test]
    fn a_saved_request_is_sent_with_inherited_auth_and_logged_as_api() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            got
        });
        let shared = Shared::in_memory();
        let origin = format!("http://127.0.0.1:{port}/");
        let (id, request) = imported(&shared, &format!("{origin}me"));
        set_token(&shared);
        let args = json!({"collection": id, "request": request});
        let (ok, why) = call(&shared, &[], "api_request_send", args.clone());
        assert!(!ok, "without origins nothing is sent: {why}");
        let (ok, sent) = call(&shared, &[origin], "api_request_send", args);
        assert!(ok, "{sent}");
        assert_eq!(sent["status"], 200, "{sent}");
        assert_eq!(sent["body_preview"], "ok", "{sent}");
        let got = String::from_utf8(server.join().unwrap()).unwrap();
        assert!(got.starts_with("GET /me HTTP/1.1\r\n"), "{got}");
        assert!(
            got.contains(&format!("Authorization: Bearer {FIXTURE_SECRET}\r\n")),
            "{got}"
        );
        let (ok, rows) = call(&shared, &[], "logger_rows", json!({"tool": "API"}));
        assert!(ok && rows.to_string().contains("127.0.0.1"), "{rows}");
    }

    #[test]
    fn a_har_is_imported_written_as_code_and_compared() {
        let shared = Shared::in_memory();
        let har = json!({"log": {"entries": [{"request": {
            "method": "GET", "url": "https://api.test/a", "headers": [{"name": "X-A", "value": "1"}]}}]}})
        .to_string();
        let (ok, made) = call(
            &shared,
            &[],
            "api_collection_import",
            json!({"format": "har", "text": har}),
        );
        assert!(ok, "{made}");
        let id = made["id"].as_str().unwrap().to_string();
        let (_, tree) = call(&shared, &[], "api_collection_get", json!({"id": id}));
        let request = tree["items"][0]["items"][0]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (ok, code) = call(
            &shared,
            &[],
            "api_code_generate",
            json!({"collection": id, "request": request, "language": "python"}),
        );
        assert!(ok, "{code}");
        assert!(
            code["code"]
                .as_str()
                .unwrap()
                .contains("https://api.test/a"),
            "{code}"
        );
        let (ok, same) = call(
            &shared,
            &[],
            "api_collection_diff",
            json!({"id": id, "format": "har", "text": har}),
        );
        assert!(ok, "{same}");
        assert_eq!(same["changes"], json!([]));
    }

    #[test]
    fn code_keeps_secret_variables_as_references() {
        let shared = Shared::in_memory();
        let (id, request) = imported(&shared, "https://api.test/me");
        set_token(&shared);
        let (ok, code) = call(
            &shared,
            &[],
            "api_code_generate",
            json!({"collection": id, "request": request, "language": "curl"}),
        );
        assert!(ok, "{code}");
        assert!(!code.to_string().contains(FIXTURE_SECRET), "{code}");
        assert!(code.to_string().contains("Bearer {{token}}"), "{code}");
    }

    #[test]
    fn a_stream_is_refused_outside_the_origins_and_for_a_plain_request() {
        let shared = Shared::in_memory();
        let (id, request) = imported(&shared, "https://api.test/me");
        let (ok, why) = call(
            &shared,
            &["https://api.test/".to_string()],
            "api_stream_run",
            json!({"collection": id, "request": request}),
        );
        assert!(!ok, "{why}");
        let (id, request) = imported(&shared, "wss://api.test/chat");
        let (ok, why) = call(
            &shared,
            &[],
            "api_stream_run",
            json!({"collection": id, "request": request}),
        );
        assert!(!ok && why.to_string().contains("denied"), "{why}");
    }
}
