//! Postman Collection v2.1, keeping its folders, descriptions, body modes,
//! auth, variables, scripts and saved examples. (`api_defs` flattens the
//! same format into requests to scan.)

use super::auth::{from_postman, to_postman};
use super::raw::{split_query, url_parts};
use super::{
    ApiClientError, Auth, Body, Collection, Folder, Item, Param, Part, PartValue, SavedRequest,
};
use crate::api_defs::{postman_script, scalar};
use crate::api_workbench::parse_headers;
use serde_json::{Map, Value, json};

const SCHEMA: &str = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json";
/// An item's key for a WebSocket request's saved messages.
const MESSAGES: &str = "webprobeMessages";

fn text(v: &Value, key: &str) -> String {
    v.get(key).map(scalar).unwrap_or_default()
}

/// A description is a string or `{"content": ..., "type": ...}`.
fn description(v: &Value) -> String {
    match v.get("description") {
        Some(d @ Value::Object(_)) => text(d, "content"),
        Some(d) => scalar(d),
        None => String::new(),
    }
}

fn enabled(v: &Value) -> bool {
    v.get("disabled").and_then(Value::as_bool) != Some(true)
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn param(row: &Value) -> Param {
    Param {
        name: text(row, "key"),
        value: text(row, "value"),
        enabled: enabled(row),
        description: description(row),
        no_value: false,
    }
}

fn params(v: &Value, key: &str) -> Vec<Param> {
    list(v, key).map(param).collect()
}

/// One field of an auth: v2.1 writes a list of `{key, value}`, v2.0 an
/// object.
fn auth_field(auth: &Value, kind: &str, name: &str) -> String {
    match auth.get(kind) {
        Some(Value::Array(rows)) => rows
            .iter()
            .find(|p| p.get("key").and_then(Value::as_str) == Some(name))
            .map(|p| text(p, "value"))
            .unwrap_or_default(),
        Some(o) => text(o, name),
        None => String::new(),
    }
}

fn import_auth(holder: &Value) -> Auth {
    let Some(auth) = holder.get("auth") else {
        return Auth::Inherit;
    };
    match auth.get("type").and_then(Value::as_str) {
        None | Some("inherit") => Auth::Inherit,
        Some("noauth") => Auth::None,
        Some("bearer") => Auth::Bearer {
            token: auth_field(auth, "bearer", "token"),
        },
        Some("basic") => Auth::Basic {
            username: auth_field(auth, "basic", "username"),
            password: auth_field(auth, "basic", "password"),
        },
        Some("apikey") => Auth::ApiKey {
            name: auth_field(auth, "apikey", "key"),
            value: auth_field(auth, "apikey", "value"),
            in_query: auth_field(auth, "apikey", "in") == "query",
        },
        Some(_) => match from_postman(auth) {
            // Only when nothing Postman wrote would be dropped.
            Some((own, true)) => own,
            _ => Auth::Other {
                postman: auth.clone(),
            },
        },
    }
}

fn raw_content_type(language: &str) -> &'static str {
    match language {
        "json" => "application/json",
        "xml" => "application/xml",
        "html" => "text/html",
        "javascript" => "application/javascript",
        "text" => "text/plain",
        _ => "",
    }
}

fn raw_language(content_type: &str) -> Option<&'static str> {
    let media = content_type.split(';').next().unwrap_or("").trim();
    Some(match media {
        "" => return None,
        m if m.ends_with("json") => "json",
        m if m.ends_with("xml") => "xml",
        "text/html" => "html",
        m if m.ends_with("javascript") => "javascript",
        _ => "text",
    })
}

/// The parts of one `formdata` row: a file row may name several files.
fn parts(row: &Value) -> Vec<Part> {
    let part = |value: PartValue| Part {
        name: text(row, "key"),
        value,
        content_type: text(row, "contentType"),
        enabled: enabled(row),
        description: description(row),
    };
    if row.get("type").and_then(Value::as_str) != Some("file") {
        return vec![part(PartValue::Text(text(row, "value")))];
    }
    match row.get("src") {
        Some(Value::Array(files)) if !files.is_empty() => files
            .iter()
            .map(|f| part(PartValue::File(scalar(f))))
            .collect(),
        src => vec![part(PartValue::File(src.map(scalar).unwrap_or_default()))],
    }
}

fn import_body(request: &Value) -> Body {
    let Some(body) = request.get("body") else {
        return Body::None;
    };
    match body.get("mode").and_then(Value::as_str) {
        Some("raw") => Body::Raw {
            text: text(body, "raw"),
            content_type: body
                .pointer("/options/raw/language")
                .and_then(Value::as_str)
                .map_or("", raw_content_type)
                .to_string(),
        },
        Some("urlencoded") => Body::Form {
            pairs: params(body, "urlencoded"),
        },
        Some("formdata") => Body::Multipart {
            parts: list(body, "formdata").flat_map(parts).collect(),
        },
        Some("graphql") => {
            let g = body.get("graphql").unwrap_or(&Value::Null);
            Body::GraphQl {
                query: text(g, "query"),
                variables: text(g, "variables"),
                operation_name: text(g, "operationName"),
            }
        }
        Some("file") => Body::BinaryFile {
            path: text(body.get("file").unwrap_or(&Value::Null), "src"),
        },
        _ => Body::None,
    }
}

/// A list of host or path pieces (or the string some tools write) joined.
fn joined(url: &Value, key: &str, separator: &str) -> String {
    match url.get(key) {
        Some(Value::Array(pieces)) => pieces
            .iter()
            .map(scalar)
            .collect::<Vec<_>>()
            .join(separator),
        Some(v) => scalar(v),
        None => String::new(),
    }
}

/// The URL without its query, the query parameters and the path variables.
fn import_url(request: &Value) -> (String, Vec<Param>, Vec<Param>) {
    let Some(url) = request.get("url") else {
        return (String::new(), Vec::new(), Vec::new());
    };
    if let Value::String(s) = url {
        let (base, query) = split_query(s);
        return (base, query, Vec::new());
    }
    let mut raw = text(url, "raw");
    if raw.is_empty() {
        let protocol = text(url, "protocol");
        if !protocol.is_empty() {
            raw = format!("{protocol}://");
        }
        raw.push_str(&joined(url, "host", "."));
        let port = text(url, "port");
        if !port.is_empty() {
            raw = format!("{raw}:{port}");
        }
        let path = joined(url, "path", "/");
        if !path.is_empty() {
            raw = format!("{raw}/{path}");
        }
    }
    let (base, mut query) = split_query(&raw);
    // The list also holds the disabled rows, which `raw` leaves out.
    if url.get("query").is_some() {
        query = list(url, "query")
            .map(|row| Param {
                no_value: row.get("value").is_some_and(Value::is_null),
                ..param(row)
            })
            .collect();
    }
    (base, query, params(url, "variable"))
}

fn import_request(item: &Value, request: &Value) -> SavedRequest {
    let mut out = SavedRequest {
        id: text(item, "id"),
        name: text(item, "name"),
        pre_request_script: postman_script(item, "prerequest"),
        post_response_script: postman_script(item, "test"),
        examples: list(item, "response").cloned().collect(),
        // Postman ignores a key it does not know.
        messages: list(item, MESSAGES).map(scalar).collect(),
        ..SavedRequest::default()
    };
    if let Value::String(url) = request {
        out.method = "GET".into();
        (out.url, out.params) = split_query(url);
        return out;
    }
    out.method = text(request, "method");
    if out.method.is_empty() {
        out.method = "GET".into();
    }
    out.description = description(request);
    (out.url, out.params, out.path_variables) = import_url(request);
    out.headers = match request.get("header") {
        Some(Value::String(lines)) => parse_headers(lines)
            .into_iter()
            .map(|(k, v)| Param::new(k, v))
            .collect(),
        _ => params(request, "header"),
    };
    out.body = import_body(request);
    out.auth = import_auth(request);
    out
}

fn import_items(holder: &Value) -> Vec<Item> {
    list(holder, "item")
        .filter_map(|item| {
            if item.get("item").is_some() {
                Some(Item::Folder(Folder {
                    name: text(item, "name"),
                    description: description(item),
                    auth: import_auth(item),
                    pre_request_script: postman_script(item, "prerequest"),
                    post_response_script: postman_script(item, "test"),
                    items: import_items(item),
                }))
            } else {
                item.get("request")
                    .map(|r| Item::Request(Box::new(import_request(item, r))))
            }
        })
        .collect()
}

/// A Postman v2.1 (or v2.0) collection with its structure.
pub fn import_postman(document: &str) -> Result<Collection, ApiClientError> {
    let doc: Value = serde_json::from_str(document.trim_start_matches('\u{feff}'))
        .map_err(|e| ApiClientError::Json(e.to_string()))?;
    let info = doc
        .get("info")
        .ok_or(ApiClientError::NotPostman("no info object"))?;
    if !doc.get("item").is_some_and(Value::is_array) {
        return Err(ApiClientError::NotPostman("no item list"));
    }
    Ok(Collection {
        id: text(info, "_postman_id"),
        name: text(info, "name"),
        description: description(info),
        variables: params(&doc, "variable"),
        auth: import_auth(&doc),
        pre_request_script: postman_script(&doc, "prerequest"),
        post_response_script: postman_script(&doc, "test"),
        items: import_items(&doc),
        import_notes: Vec::new(),
    })
}

fn put_text(object: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        object.insert(key.into(), Value::String(value.into()));
    }
}

fn row(p: &Param) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("key".into(), json!(p.name));
    let value = if p.no_value {
        Value::Null
    } else {
        json!(p.value)
    };
    o.insert("value".into(), value);
    put_text(&mut o, "description", &p.description);
    if !p.enabled {
        o.insert("disabled".into(), Value::Bool(true));
    }
    o
}

fn rows(list: &[Param]) -> Value {
    Value::Array(list.iter().map(|p| Value::Object(row(p))).collect())
}

fn put_auth(object: &mut Map<String, Value>, auth: &Auth) {
    let field = |key: &str, value: &str| json!({"key": key, "value": value, "type": "string"});
    let value = match auth {
        Auth::Inherit => return,
        Auth::None => json!({"type": "noauth"}),
        Auth::Bearer { token } => json!({"type": "bearer", "bearer": [field("token", token)]}),
        Auth::Basic { username, password } => json!({
            "type": "basic",
            "basic": [field("username", username), field("password", password)],
        }),
        Auth::ApiKey {
            name,
            value,
            in_query,
        } => json!({
            "type": "apikey",
            "apikey": [
                field("key", name),
                field("value", value),
                field("in", if *in_query { "query" } else { "header" }),
            ],
        }),
        Auth::Other { postman } => postman.clone(),
        own @ (Auth::Digest { .. } | Auth::AwsSigV4(_) | Auth::Hmac(_) | Auth::OAuth2(_)) => {
            to_postman(own).unwrap_or_default()
        }
    };
    object.insert("auth".into(), value);
}

fn put_events(object: &mut Map<String, Value>, pre: &str, post: &str) {
    let events: Vec<Value> = [("prerequest", pre), ("test", post)]
        .into_iter()
        .filter(|(_, source)| !source.is_empty())
        .map(|(listen, source)| {
            let lines: Vec<&str> = source.split('\n').collect();
            json!({"listen": listen, "script": {"type": "text/javascript", "exec": lines}})
        })
        .collect();
    if !events.is_empty() {
        object.insert("event".into(), Value::Array(events));
    }
}

fn export_body(body: &Body) -> Option<Value> {
    Some(match body {
        Body::None => return None,
        Body::Raw { text, content_type } => {
            let mut o = json!({"mode": "raw", "raw": text});
            if let Some(language) = raw_language(content_type) {
                o["options"] = json!({"raw": {"language": language}});
            }
            o
        }
        Body::Form { pairs } => {
            let pairs: Vec<Value> = pairs
                .iter()
                .map(|p| {
                    let mut o = row(p);
                    o.insert("type".into(), json!("text"));
                    Value::Object(o)
                })
                .collect();
            json!({"mode": "urlencoded", "urlencoded": pairs})
        }
        Body::Multipart { parts } => {
            let parts: Vec<Value> = parts
                .iter()
                .map(|p| {
                    let mut o = Map::new();
                    o.insert("key".into(), json!(p.name));
                    match &p.value {
                        PartValue::Text(v) => {
                            o.insert("type".into(), json!("text"));
                            o.insert("value".into(), json!(v));
                        }
                        PartValue::File(path) => {
                            o.insert("type".into(), json!("file"));
                            let src = if path.is_empty() {
                                Value::Null
                            } else {
                                json!(path)
                            };
                            o.insert("src".into(), src);
                        }
                    }
                    put_text(&mut o, "contentType", &p.content_type);
                    put_text(&mut o, "description", &p.description);
                    if !p.enabled {
                        o.insert("disabled".into(), Value::Bool(true));
                    }
                    Value::Object(o)
                })
                .collect();
            json!({"mode": "formdata", "formdata": parts})
        }
        Body::GraphQl {
            query,
            variables,
            operation_name,
        } => {
            let mut o =
                json!({"mode": "graphql", "graphql": {"query": query, "variables": variables}});
            if !operation_name.is_empty() {
                o["graphql"]["operationName"] = json!(operation_name);
            }
            o
        }
        Body::BinaryFile { path } => json!({"mode": "file", "file": {"src": path}}),
    })
}

/// `s` split at each `separator` that is not inside `{{...}}` or `[...]`.
fn split_outside(s: &str, separator: char) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut from) = (0_usize, 0);
    for (i, c) in s.char_indices() {
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => depth = depth.saturating_sub(1),
            c if c == separator && depth == 0 => {
                out.push(&s[from..i]);
                from = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[from..]);
    out
}

/// Postman's URL object: the text, and the pieces its app reads.
fn export_url(r: &SavedRequest) -> Value {
    let (main, fragment) = match r.url.split_once('#') {
        Some((m, f)) => (m, Some(f)),
        None => (r.url.as_str(), None),
    };
    let query: Vec<String> = r
        .params
        .iter()
        .filter(|p| p.enabled)
        .map(|p| {
            if p.no_value {
                p.name.clone()
            } else {
                format!("{}={}", p.name, p.value)
            }
        })
        .collect();
    let mut raw = main.to_string();
    if !query.is_empty() {
        raw.push(if raw.contains('?') { '&' } else { '?' });
        raw.push_str(&query.join("&"));
    }
    if let Some(f) = fragment {
        raw.push('#');
        raw.push_str(f);
    }
    let mut o = Map::new();
    o.insert("raw".into(), json!(raw));
    let (scheme, authority, path) = url_parts(main);
    if let Some(scheme) = scheme {
        o.insert("protocol".into(), json!(scheme));
    }
    let pieces = split_outside(authority, ':');
    let (host, port) = match pieces.split_last() {
        Some((port, host)) if !host.is_empty() => (host.join(":"), Some(*port)),
        _ => (authority.to_string(), None),
    };
    if !host.is_empty() {
        o.insert("host".into(), json!(split_outside(&host, '.')));
    }
    if let Some(port) = port {
        o.insert("port".into(), json!(port));
    }
    if let Some(path) = path.strip_prefix('/') {
        o.insert("path".into(), json!(split_outside(path, '/')));
    }
    if !r.params.is_empty() {
        o.insert("query".into(), rows(&r.params));
    }
    if let Some(f) = fragment {
        o.insert("hash".into(), json!(f));
    }
    if !r.path_variables.is_empty() {
        o.insert("variable".into(), rows(&r.path_variables));
    }
    Value::Object(o)
}

/// The Content-Type header a raw body needs in the document: Postman keeps a
/// language only, which says no more than a few plain types.
fn content_type_header(r: &SavedRequest) -> Option<Param> {
    let Body::Raw { content_type, .. } = &r.body else {
        return None;
    };
    let said = raw_language(content_type).map_or("", raw_content_type);
    let written = r
        .headers
        .iter()
        .any(|h| h.enabled && h.name.eq_ignore_ascii_case("content-type"));
    (!written && !content_type.trim().eq_ignore_ascii_case(said))
        .then(|| Param::new("Content-Type", content_type.as_str()))
}

fn export_request(r: &SavedRequest) -> Value {
    let mut request = Map::new();
    let method = if r.method.is_empty() {
        "GET"
    } else {
        &r.method
    };
    request.insert("method".into(), json!(method));
    let mut headers = r.headers.clone();
    headers.extend(content_type_header(r));
    request.insert("header".into(), rows(&headers));
    if let Some(body) = export_body(&r.body) {
        request.insert("body".into(), body);
    }
    request.insert("url".into(), export_url(r));
    put_auth(&mut request, &r.auth);
    put_text(&mut request, "description", &r.description);
    let mut item = Map::new();
    put_text(&mut item, "id", &r.id);
    item.insert("name".into(), json!(r.name));
    put_events(&mut item, &r.pre_request_script, &r.post_response_script);
    item.insert("request".into(), Value::Object(request));
    item.insert("response".into(), Value::Array(r.examples.clone()));
    if !r.messages.is_empty() {
        item.insert(MESSAGES.into(), json!(r.messages));
    }
    Value::Object(item)
}

fn export_items(items: &[Item]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|item| match item {
                Item::Request(r) => export_request(r),
                Item::Folder(f) => {
                    let mut o = Map::new();
                    o.insert("name".into(), json!(f.name));
                    put_text(&mut o, "description", &f.description);
                    o.insert("item".into(), export_items(&f.items));
                    put_auth(&mut o, &f.auth);
                    put_events(&mut o, &f.pre_request_script, &f.post_response_script);
                    Value::Object(o)
                }
            })
            .collect(),
    )
}

/// The collection as a Postman v2.1 document. Postman has no place for the
/// kept bytes of a raw request, so its structured fields are what is written.
pub fn export_postman(c: &Collection) -> Value {
    let mut info = Map::new();
    put_text(&mut info, "_postman_id", &c.id);
    info.insert("name".into(), json!(c.name));
    put_text(&mut info, "description", &c.description);
    info.insert("schema".into(), json!(SCHEMA));
    let mut doc = Map::new();
    doc.insert("info".into(), Value::Object(info));
    doc.insert("item".into(), export_items(&c.items));
    put_auth(&mut doc, &c.auth);
    put_events(&mut doc, &c.pre_request_script, &c.post_response_script);
    if !c.variables.is_empty() {
        doc.insert("variable".into(), rows(&c.variables));
    }
    Value::Object(doc)
}
