//! The API client's tools (docs/specs/API-CLIENT-plan.md): import, read,
//! export and delete collections, set environments, and send one saved
//! request. Catalog only (REST, MCP, CLI): no agent role is offered them.

use serde_json::{Value, json};
use webprobe_support::util;

use crate::api_client::{
    self, Auth, Collection, EnvVariable, Environment, Folder, Item, ProjectApiClient, SavedRequest,
    add_collection, export_postman, import_openapi, import_postman,
};
use crate::api_workbench::{Vars, unresolved};

use super::model::{ToolCall, ToolSpec};
use super::suite::{ToolError, ToolReply};
use super::tools::{ToolCtx, ToolOutcome};

/// What stands in for a secret variable's value in anything a tool returns.
const MASK: &str = "********";

/// The Logger's name for these sends.
const TOOL: &str = "API";

/// Characters of a response body handed back.
const PREVIEW: usize = 4096;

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
        ),
        ToolSpec::new(
            "api_collection_import",
            "Import a Postman collection (v2.0/v2.1) or an OpenAPI 3 / Swagger 2 document (JSON or YAML) as a saved collection, keeping folders, names, bodies and auth. Returns the new collection's id and counts. Nothing is sent.",
            schema(
                json!({
                    "format": {"type": "string", "enum": ["postman", "openapi"]},
                    "text": str_prop("the document itself"),
                    "path": str_prop("or a path to it on the machine running WebProbe"),
                }),
                &["format"],
            ),
        ),
        ToolSpec::new(
            "api_collection_get",
            "One collection's tree: folders and requests with their ids, names and methods, no bodies.",
            schema(json!({"id": collection()}), &["id"]),
        ),
        ToolSpec::new(
            "api_request_get",
            "One saved request as structured fields, with the variables in force. Secret variable values are masked.",
            schema(
                json!({"collection": collection(), "request": request()}),
                &["collection", "request"],
            ),
        ),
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
        ),
        ToolSpec::new(
            "api_collection_delete",
            "Delete a collection from the project.",
            schema(json!({"id": collection()}), &["id"]),
        ),
        ToolSpec::new(
            "api_environment_set",
            "Create an environment, or replace the variables of the one with this name. A variable given without a value keeps the value it had. Secret values are masked in what the tools return and are not written to the project file.",
            schema(
                json!({
                    "name": str_prop("environment name"),
                    "variables": {
                        "type": "array",
                        "description": "{name, value, secret}",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "value": {"type": "string"},
                                "secret": {"type": "boolean"},
                            },
                            "required": ["name"],
                        },
                    },
                    "active": {"type": "boolean", "description": "make it the active environment (false: stop it being active)"},
                }),
                &["name", "variables"],
            ),
        ),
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
        ),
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

/// A request and the folders above it, outermost first.
fn find<'a>(items: &'a [Item], id: &str, above: &mut Vec<&'a Folder>) -> Option<&'a SavedRequest> {
    for item in items {
        match item {
            Item::Request(r) if r.id == id => return Some(r),
            Item::Request(_) => {}
            Item::Folder(f) => {
                above.push(f);
                if let Some(found) = find(&f.items, id, above) {
                    return Some(found);
                }
                above.pop();
            }
        }
    }
    None
}

/// Folders and requests under `items`, at any depth.
fn counts(items: &[Item]) -> (usize, usize) {
    items
        .iter()
        .fold((0, 0), |(folders, requests), item| match item {
            Item::Request(_) => (folders, requests + 1),
            Item::Folder(f) => {
                let (inner_folders, inner_requests) = counts(&f.items);
                (folders + 1 + inner_folders, requests + inner_requests)
            }
        })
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

fn import(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let format = required(args, "format")?;
    let read;
    let text = match (
        args.get("text").and_then(Value::as_str),
        args.get("path").and_then(Value::as_str),
    ) {
        (Some(text), _) => text,
        (None, Some(path)) => {
            read = util::read_text_file_capped(std::path::Path::new(path), 32 << 20)
                .map_err(|e| ToolError(format!("could not read {path}: {e}")))?;
            &read
        }
        (None, None) => return Err("give text or path".into()),
    };
    let imported = match format {
        "postman" => import_postman(text),
        "openapi" => import_openapi(text),
        other => return Err(format!("unknown format {other}: use postman or openapi").into()),
    }
    .map_err(|e| ToolError(e.to_string()))?;
    let (folders, requests) = counts(&imported.items);
    let name = imported.name.clone();
    let id = api_client::update(ctx.shared, |section| {
        Ok::<_, ToolError>(add_collection(section, imported))
    })?;
    Ok(json!({"id": id, "name": name, "folders": folders, "requests": requests}).to_string())
}

fn tree(items: &[Item]) -> Vec<Value> {
    items
        .iter()
        .map(|item| match item {
            Item::Folder(f) => json!({"folder": f.name, "items": tree(&f.items)}),
            Item::Request(r) => json!({"id": r.id, "name": r.name, "method": r.method}),
        })
        .collect()
}

fn get(section: &ProjectApiClient, args: &Value) -> ToolReply {
    let c = collection(section, required(args, "id")?)?;
    Ok(json!({"id": c.id, "name": c.name, "items": tree(&c.items)}).to_string())
}

/// The secret variables of every environment as (name, value), the longest
/// value first so that one secret inside another cannot leave a part behind.
fn secrets(section: &ProjectApiClient) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = section
        .environments
        .iter()
        .flat_map(|e| &e.variables)
        .filter(|v| v.secret && !v.value.is_empty())
        .map(|v| (v.name.as_str(), v.value.as_str()))
        .collect();
    out.sort_by_key(|(_, value)| std::cmp::Reverse(value.len()));
    out
}

fn mask(text: &str, secrets: &[(&str, &str)]) -> String {
    secrets
        .iter()
        .fold(text.to_string(), |out, (_, value)| out.replace(value, MASK))
}

/// `change` applied to every string in `v`.
fn rewrite(v: &mut Value, change: &dyn Fn(&str) -> String) {
    match v {
        Value::String(s) => *s = change(s),
        Value::Array(list) => list.iter_mut().for_each(|v| rewrite(v, change)),
        Value::Object(map) => map.values_mut().for_each(|v| rewrite(v, change)),
        _ => {}
    }
}

fn environment<'a>(section: &'a ProjectApiClient, wanted: &str) -> Option<&'a Environment> {
    section
        .environments
        .iter()
        .find(|e| e.id == wanted)
        .or_else(|| section.environments.iter().find(|e| e.name == wanted))
}

fn active(section: &ProjectApiClient) -> Option<&Environment> {
    let id = section.active_environment_id.as_ref()?;
    section.environments.iter().find(|e| e.id == *id)
}

/// The collection's variables with the environment's over them.
fn variables(c: &Collection, env: Option<&Environment>) -> Vars {
    let mut vars = Vars::default();
    for v in c.variables.iter().filter(|v| v.enabled) {
        vars.set(&v.name, &v.value);
    }
    for v in env.into_iter().flat_map(|e| &e.variables) {
        vars.set(&v.name, &v.value);
    }
    vars
}

fn request_get(section: &ProjectApiClient, args: &Value) -> ToolReply {
    let c = collection(section, required(args, "collection")?)?;
    let id = required(args, "request")?;
    let mut above = Vec::new();
    let r = find(&c.items, id, &mut above)
        .ok_or_else(|| ToolError(format!("collection {} has no request {id}", c.id)))?;
    let mut request = serde_json::to_value(r).map_err(|e| ToolError(e.to_string()))?;
    if let Some(fields) = request.as_object_mut() {
        // The kept bytes are base64, which masking could not see into.
        fields.remove("raw");
        if let Some(raw) = &r.raw {
            fields.insert("raw_text".into(), json!(String::from_utf8_lossy(raw)));
        }
    }
    let env = active(section);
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
    rewrite(&mut out, &|s| mask(s, &secrets));
    Ok(out.to_string())
}

fn export(section: &ProjectApiClient, args: &Value) -> ToolReply {
    let c = collection(section, required(args, "id")?)?;
    if let Some(format) = args.get("format").and_then(Value::as_str)
        && format != "postman"
    {
        return Err(format!("unknown format {format}: use postman").into());
    }
    let mut doc = export_postman(c);
    // A secret written out literally goes back to being a reference, so the
    // export still works and does not carry the value.
    let secrets = secrets(section);
    rewrite(&mut doc, &|s| {
        secrets.iter().fold(s.to_string(), |out, (name, value)| {
            out.replace(value, &format!("{{{{{name}}}}}"))
        })
    });
    let Some(path) = args.get("path").and_then(Value::as_str) else {
        return Ok(doc.to_string());
    };
    let text = serde_json::to_string_pretty(&doc).map_err(|e| ToolError(e.to_string()))?;
    std::fs::write(path, &text).map_err(|e| ToolError(format!("could not write {path}: {e}")))?;
    Ok(json!({"written": path, "bytes": text.len()}).to_string())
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

/// A saved request made ready for the wire.
struct Prepared {
    https: bool,
    host: String,
    port: u16,
    raw: Vec<u8>,
    missing: Vec<String>,
}

fn prepare(section: &ProjectApiClient, args: &Value) -> Result<Prepared, ToolError> {
    let c = collection(section, required(args, "collection")?)?;
    let id = required(args, "request")?;
    let mut above = Vec::new();
    let r = find(&c.items, id, &mut above)
        .ok_or_else(|| ToolError(format!("collection {} has no request {id}", c.id)))?;
    let env = match args.get("environment").and_then(Value::as_str) {
        Some(wanted) => Some(
            environment(section, wanted)
                .ok_or_else(|| ToolError(format!("there is no environment {wanted}")))?,
        ),
        None => active(section),
    };
    let vars = variables(c, env);
    // The nearest folder that says something, else the collection.
    let inherited = above
        .iter()
        .rev()
        .map(|f| &f.auth)
        .find(|a| **a != Auth::Inherit)
        .unwrap_or(&c.auth);
    // No file is read: a collection may name any path.
    let raw = r
        .to_raw_with(&vars, inherited, &|_: &str| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        })
        .map_err(|e| ToolError(e.to_string()))?;
    let (https, host, port) = r.destination(&vars).map_err(|e| ToolError(e.to_string()))?;
    let missing = unresolved(&String::from_utf8_lossy(&raw), &vars);
    Ok(Prepared {
        https,
        host,
        port,
        raw,
        missing,
    })
}

/// The rule `repeater_send` keeps: the call's origins name the target, port
/// included, and a project scope with includes does too.
fn in_scope(ctx: &ToolCtx<'_>, p: &Prepared) -> bool {
    let line = util::parse_http(&p.raw).first;
    let path = line.split_whitespace().nth(1).unwrap_or("/");
    let live = ctx.shared.scope.lock().clone();
    let names = |rules: &crate::net::ScopeRules| {
        rules.in_scope_exchange(p.https, &p.host, p.port, path)
            && rules.include_names_port(p.https, &p.host, p.port, path)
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
    let started = std::time::Instant::now();
    let up = {
        let _tool = crate::net::tool_scope(TOOL);
        if p.https {
            crate::net::send_tls_raw(ctx.shared, &p.host, p.port, &p.raw)
        } else {
            crate::net::send_raw(ctx.shared, &p.host, p.port, &p.raw)
        }
    };
    let time_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let resp = match up.resp.filter(|r| !r.is_empty()) {
        Some(resp) => resp,
        None => {
            let why = up.error.unwrap_or_else(|| "no response".into());
            return ToolOutcome {
                sends: 1,
                ..ToolOutcome::err(mask(&why, &secrets))
            };
        }
    };
    let mut out = response_json(&resp);
    out["time_ms"] = json!(time_ms);
    out["protocol"] = json!(up.protocol);
    out["url"] = json!(crate::net::request_url(&p.host, p.port, p.https, &p.raw));
    out["unresolved"] = json!(p.missing);
    rewrite(&mut out, &|s| mask(s, &secrets));
    ToolOutcome {
        sends: 1,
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
    let mut body = resp[parts.head_len.min(resp.len())..].to_vec();
    if util::get_header(&parts.headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        && let Some((plain, _)) = webprobe_codec::codec::decode_chunked(&body)
    {
        body = plain;
    }
    if let Some(encoding) = util::get_header(&parts.headers, "content-encoding") {
        body = webprobe_codec::codec::decode_content(&body, &encoding);
    }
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
}
