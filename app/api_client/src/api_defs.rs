//! API definitions as scan input (roadmap review R-16; Burp's "API-only
//! scan"): an OpenAPI 3.x or Swagger 2.0 document (JSON or YAML), a Postman
//! collection (v2.0 / v2.1) or a SOAP WSDL 1.1 document becomes one HTTP
//! request per operation, with example values where the definition gives
//! none, ready to send for a baseline and audit.
//!
//! A Postman request keeps its `{{variables}}` in headers and bodies, and
//! carries its own and its folders' scripts and auth: the API workbench
//! (`api_workbench`) resolves and runs them when the request is sent, so a
//! value a script sets reaches the requests after it. Variables in the URL
//! are resolved here, from the collection's and the caller's variables,
//! since the host must be known.
//!
//! Not handled: WSDL 2.0, and of an OpenAPI `oneOf` or `anyOf` only one branch is used.

use serde_json::{Map, Value, json};
use webprobe_support::ext::HttpService;

mod media;
#[cfg(test)]
mod request_tests;
pub(crate) use media::{example, first_example, is_binary, is_json, media_type, properties};

/// One operation of a definition as a request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApiRequest {
    /// "GET /pets/1", "SOAP GetQuote": for logs and task names.
    pub name: String,
    pub https: bool,
    /// The raw HTTP/1.1 request, with Host and (for a body) Content-Length.
    pub raw: Vec<u8>,
    /// A Postman request's pre-request scripts: its folders', then its own.
    /// Each is a program of its own: joined, two that declare the same
    /// `const` would be an error.
    pub pre_request_scripts: Vec<String>,
    /// A Postman request's post-response (`test`) scripts, in the same order.
    pub post_response_scripts: Vec<String>,
    /// A Postman request's own auth (or its nearest folder's), as Postman
    /// writes it; `noauth` and `inherit` are left out.
    pub auth: Option<Value>,
    /// What the import left out of the request and why (a curl command's
    /// `@file` body, which is not read): for the user to see.
    pub notes: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApiDefError {
    #[error("a curl command could not be read: {0}")]
    Curl(String),
    #[error("the API definition looks like YAML but could not be read: {0}")]
    Yaml(String),
    #[error("not an OpenAPI, Swagger, Postman or WSDL document: {0}")]
    Unknown(String),
    #[error("the definition names no server URL; give a base URL")]
    NoServer,
    #[error("{0:?} is not an http:// or https:// URL with a host name")]
    BadBase(String),
    #[error("the server URL {0:?} has a variable with no default; give a base URL")]
    ServerVariable(String),
    #[error("the WSDL could not be read: {0}")]
    Xml(String),
    #[error("the definition has no operations")]
    Empty,
}

/// A YAML document as JSON: merge keys (`<<`) applied, mapping keys made
/// strings (OpenAPI's response codes are numbers in YAML), tags dropped.
pub(crate) fn yaml_document(text: &str) -> Result<Value, yaml_serde::Error> {
    let mut y: yaml_serde::Value = yaml_serde::from_str(text)?;
    y.apply_merge()?;
    Ok(yaml_to_json(y))
}

fn yaml_key(k: yaml_serde::Value) -> String {
    match k {
        yaml_serde::Value::String(s) => s,
        yaml_serde::Value::Number(n) => n.to_string(),
        yaml_serde::Value::Bool(b) => b.to_string(),
        yaml_serde::Value::Null => "null".to_string(),
        other => match yaml_to_json(other) {
            Value::String(s) => s,
            v => v.to_string(),
        },
    }
}

fn yaml_to_json(y: yaml_serde::Value) -> Value {
    match y {
        yaml_serde::Value::Null => Value::Null,
        yaml_serde::Value::Bool(b) => Value::Bool(b),
        yaml_serde::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!(i)
            } else if let Some(u) = n.as_u64() {
                json!(u)
            } else {
                n.as_f64()
                    .and_then(serde_json::Number::from_f64)
                    .map_or(Value::Null, Value::Number)
            }
        }
        yaml_serde::Value::String(s) => Value::String(s),
        yaml_serde::Value::Sequence(items) => {
            Value::Array(items.into_iter().map(yaml_to_json).collect())
        }
        yaml_serde::Value::Mapping(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| (yaml_key(k), yaml_to_json(v)))
                .collect::<Map<String, Value>>(),
        ),
        yaml_serde::Value::Tagged(t) => yaml_to_json(t.value),
    }
}

/// The requests of a definition. `base` (e.g. `https://api.test/v1`)
/// replaces the definition's own server URL when given.
pub fn requests(text: &str, base: Option<&str>) -> Result<Vec<ApiRequest>, ApiDefError> {
    requests_with(text, base, &[])
}

/// [`requests`], with variables (an environment's, the user's) that win
/// over a Postman collection's own when its URLs are resolved.
pub fn requests_with(
    text: &str,
    base: Option<&str>,
    vars: &[(String, String)],
) -> Result<Vec<ApiRequest>, ApiDefError> {
    let t = without_bom(text);
    let out = if starts_with_curl(t) {
        curl_commands(t, base)?
    } else if t.starts_with('<') {
        wsdl(t, base)?
    } else {
        let v = document(t)?;
        if v.get("openapi").is_some() || v.get("swagger").is_some() {
            openapi(&v, base)?
        } else if v.get("item").is_some() && v.get("info").is_some() {
            postman(&v, base, vars)?
        } else {
            return Err(ApiDefError::Unknown(
                "no openapi, swagger or item key".into(),
            ));
        }
    };
    if out.is_empty() {
        return Err(ApiDefError::Empty);
    }
    Ok(out)
}

fn without_bom(text: &str) -> &str {
    text.trim_start_matches('\u{feff}').trim_start()
}

/// A JSON or YAML document.
fn document(t: &str) -> Result<Value, ApiDefError> {
    let json = match serde_json::from_str(t) {
        Ok(v) => return Ok(v),
        Err(e) => ApiDefError::Unknown(e.to_string()),
    };
    match yaml_document(t) {
        Ok(v) if v.is_object() => Ok(v),
        Ok(_) => Err(json),
        Err(y) => {
            let says_yaml = t.starts_with("openapi:")
                || t.starts_with("swagger:")
                || t.contains("\nopenapi:")
                || t.contains("\nswagger:");
            Err(if says_yaml {
                ApiDefError::Yaml(y.to_string())
            } else {
                json
            })
        }
    }
}

/// The requests of an OpenAPI or Swagger definition that a server answered
/// with at `url`. As both specifications have it, a server the definition
/// leaves out or gives relative to itself is the one it came from. Of several
/// servers, the one it came from is used.
pub fn requests_at(text: &str, url: &str) -> Result<Vec<ApiRequest>, ApiDefError> {
    let mut doc = document(without_bom(text))?;
    // Swagger UI's own script holds the definition under this name.
    if let Some(inner) = doc.get_mut("swaggerDoc") {
        doc = inner.take();
    }
    let (https, authority, target) = split_url(url)?;
    let (host, port) =
        webprobe_engine_base::net::split_h_p(&authority, if https { 443 } else { 80 });
    let from = HttpService::new(&host, port, https);
    if doc.get("swagger").is_some() {
        place_swagger(&mut doc, &from);
    } else if doc.get("openapi").is_some() {
        if !has_servers(&doc) {
            doc["servers"] = json!([{"url": "/"}]);
        }
        place_servers(&mut doc, &from, &target);
        let paths = doc.get_mut("paths").and_then(Value::as_object_mut);
        for item in paths.into_iter().flat_map(Map::values_mut) {
            place_servers(item, &from, &target);
            for op in item.as_object_mut().into_iter().flat_map(Map::values_mut) {
                place_servers(op, &from, &target);
            }
        }
    } else {
        return Err(ApiDefError::Unknown("no openapi or swagger key".into()));
    }
    openapi(&doc, None)
}

fn has_servers(holder: &Value) -> bool {
    let servers = holder.get("servers").and_then(Value::as_array);
    servers.is_some_and(|s| !s.is_empty())
}

/// Swagger 2.0: `host` and `schemes` default to those of the definition's own
/// URL, whose scheme is also the one used of several.
fn place_swagger(doc: &mut Value, from: &HttpService) {
    let scheme = if from.secure { "https" } else { "http" };
    let named = doc.get("host").and_then(Value::as_str);
    let own = named.is_none_or(|h| h.is_empty() || h.eq_ignore_ascii_case(&from.authority()));
    let listed = doc.get("schemes").and_then(Value::as_array);
    let listed = listed.filter(|l| !l.is_empty());
    if listed.is_none_or(|l| l.iter().any(|s| s.as_str() == Some(scheme))) || named.is_none() {
        doc["schemes"] = json!([scheme]);
    }
    if own {
        doc["host"] = json!(from.authority());
    }
}

/// Work the relative URLs of a holder's `servers` out against the definition's
/// own URL, and put the servers of its origin first.
fn place_servers(holder: &mut Value, from: &HttpService, target: &str) {
    let Some(servers) = holder.get_mut("servers").and_then(Value::as_array_mut) else {
        return;
    };
    for server in servers.iter_mut() {
        let Some(url) = server.get("url").and_then(Value::as_str) else {
            continue;
        };
        // A variable can hold the scheme: that is no relative URL.
        if url.contains("://") || url.starts_with('{') {
            continue;
        }
        // Read by the letter, an empty one is the definition's own address.
        // Connexion writes it for an API at the root of the site.
        let url = if url.trim().is_empty() { "/" } else { url };
        if let Some((at, path)) = webprobe_support::redirect::resolve(from, target, url) {
            server["url"] = json!(format!("{}{path}", at.origin()));
        }
    }
    let origin = from.origin();
    servers.sort_by_key(|server| {
        let rest = (server.get("url").and_then(Value::as_str))
            .and_then(|url| url.strip_prefix(origin.as_str()));
        !rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
}

/// scheme, authority ("host" or "host:port") and target (path and query, as
/// written) of a URL.
fn split_url(url: &str) -> Result<(bool, String, String), ApiDefError> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(ApiDefError::BadBase(url.to_string()));
    };
    let rest = rest.split('#').next().unwrap_or_default();
    let (auth, target) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !plausible_authority(auth) {
        return Err(ApiDefError::BadBase(url.to_string()));
    }
    let target = match target {
        t if t.starts_with('/') => t.to_string(),
        t => format!("/{t}"),
    };
    Ok((https, auth.to_string(), target))
}

fn build(
    name: String,
    https: bool,
    authority: &str,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: Option<(&str, String)>,
) -> ApiRequest {
    let target = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    };
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: {authority}\r\n");
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    match body {
        Some((ctype, b)) => {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                raw.push_str(&format!("Content-Type: {ctype}\r\n"));
            }
            raw.push_str(&format!("Content-Length: {}\r\n\r\n{b}", b.len()));
        }
        None => raw.push_str("\r\n"),
    }
    ApiRequest {
        name,
        https,
        raw: raw.into_bytes(),
        ..ApiRequest::default()
    }
}

/// [`enc`], leaving `{{variable}}` references as they are.
fn enc_keep_vars(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        let Some(j) = rest[i..].find("}}") else { break };
        out.push_str(&enc(&rest[..i]));
        out.push_str(&rest[i..i + j + 2]);
        rest = &rest[i + j + 2..];
    }
    out.push_str(&enc(rest));
    out
}

/// The source of a Postman item's or collection's script for an event
/// (`prerequest` or `test`).
pub fn postman_script(item: &Value, event: &str) -> String {
    item.get("event")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|e| e.get("listen").and_then(Value::as_str) == Some(event))
        .filter_map(|e| e.get("script")?.get("exec"))
        .map(|exec| match exec {
            Value::Array(lines) => lines
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            Value::String(s) => s.clone(),
            _ => String::new(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The scripts from above an item with its own after them.
fn with_item_script(mut above: Vec<String>, item: &Value, event: &str) -> Vec<String> {
    let own = postman_script(item, event);
    if !own.trim().is_empty() {
        above.push(own);
    }
    above
}

/// A Postman `auth` that decides something (not `inherit`).
fn own_auth(v: &Value) -> Option<&Value> {
    v.get("auth").filter(|a| {
        !matches!(
            a.get("type").and_then(Value::as_str),
            None | Some("inherit")
        )
    })
}

/// One field of a Postman auth: v2.1 writes a list of `{key, value}`, v2.0
/// an object.
pub(crate) fn auth_field(auth: &Value, kind: &str, name: &str) -> String {
    let value = match auth.get(kind) {
        Some(Value::Array(rows)) => rows
            .iter()
            .find(|p| p.get("key").and_then(Value::as_str) == Some(name))
            .and_then(|p| p.get("value")),
        Some(fields) => fields.get(name),
        None => None,
    };
    value.map(scalar).unwrap_or_default()
}

fn enc(s: &str) -> String {
    webprobe_support::util::encode_url_param(s)
}

// ---------------------------------------------------------------- OpenAPI

/// Follow a local `$ref` ("#/components/schemas/Pet").
pub(crate) fn deref<'a>(doc: &'a Value, v: &'a Value) -> &'a Value {
    let mut cur = v;
    for _ in 0..16 {
        let Some(r) = cur.get("$ref").and_then(Value::as_str) else {
            return cur;
        };
        let Some(ptr) = r.strip_prefix('#') else {
            return cur;
        };
        match doc.pointer(ptr) {
            Some(next) => cur = next,
            None => return cur,
        }
    }
    cur
}

pub(crate) fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn openapi(doc: &Value, base: Option<&str>) -> Result<Vec<ApiRequest>, ApiDefError> {
    let swagger2 = doc.get("swagger").is_some();
    let swagger_server = || {
        let host = doc.get("host").and_then(Value::as_str)?;
        let scheme = doc
            .get("schemes")
            .and_then(Value::as_array)
            .and_then(|a| {
                a.iter()
                    .find(|s| s.as_str() == Some("https"))
                    .or_else(|| a.first())
            })
            .and_then(Value::as_str)
            .unwrap_or("https");
        let bp = doc.get("basePath").and_then(Value::as_str).unwrap_or("");
        Some(format!("{scheme}://{host}{bp}"))
    };
    let server = match base {
        Some(b) => Some(b.to_string()),
        None if swagger2 => swagger_server(),
        None => server_url(doc)?,
    };
    let mut out = Vec::new();
    let Some(paths) = doc.get("paths").and_then(Value::as_object) else {
        return Ok(out);
    };
    for (path, item) in paths {
        let item = deref(doc, item);
        for method in ["get", "put", "post", "delete", "options", "head", "patch"] {
            let Some(op) = item.get(method) else { continue };
            // The nearest `servers` counts, unless the caller gave a base URL.
            let own = match base {
                Some(_) => None,
                None => server_url(op)?.map_or_else(|| server_url(item), |u| Ok(Some(u)))?,
            };
            let server = own.as_ref().or(server.as_ref());
            let (https, authority, prefix) = split_url(server.ok_or(ApiDefError::NoServer)?)?;
            let prefix = prefix.trim_end_matches('/');
            // The operation's parameter wins over the path's of that name.
            let mut params: Vec<&Value> = Vec::new();
            for param in [item, op]
                .iter()
                .filter_map(|holder| holder.get("parameters")?.as_array())
                .flatten()
            {
                let param = deref(doc, param);
                let same = |key: &str, other: &Value| other.get(key) == param.get(key);
                params.retain(|other| !(same("name", other) && same("in", other)));
                params.push(param);
            }
            let mut notes = Vec::new();
            let mut p = path.clone();
            let mut query = Vec::new();
            let mut headers = Vec::new();
            let mut cookies = Vec::new();
            let mut form = Vec::new();
            let mut body: Option<(String, String)> = None;
            for param in params {
                let name = param.get("name").and_then(Value::as_str).unwrap_or("");
                let schema = param.get("schema").unwrap_or(param);
                let given = param
                    .get("example")
                    .cloned()
                    .or_else(|| first_example(doc, param));
                let value = given.unwrap_or_else(|| example(doc, schema));
                if param.get("in").and_then(Value::as_str) == Some("formData") {
                    form.push((name, value, is_binary(doc, param)));
                    continue;
                }
                let value = scalar(&value);
                match param.get("in").and_then(Value::as_str) {
                    Some("path") => p = p.replace(&format!("{{{name}}}"), &enc(&value)),
                    Some("query") => query.push(format!("{}={}", enc(name), enc(&value))),
                    Some("header") => headers.push((name.to_string(), value)),
                    Some("cookie") => cookies.push(format!("{name}={value}")),
                    Some("body") => {
                        let schema = param.get("schema").unwrap_or(&Value::Null);
                        let ct = consumes(doc, op)
                            .into_iter()
                            .reduce(|a, b| if !is_json(a) && is_json(b) { b } else { a })
                            .unwrap_or("application/json");
                        body = Some(media::typed_body(doc, ct, schema, None, &mut notes));
                    }
                    _ => {}
                }
            }
            if !form.is_empty() && body.is_none() {
                let types = consumes(doc, op);
                let urlencoded =
                    types.is_empty() || types.iter().any(|ct| media_type(ct) == media::URLENCODED);
                let file = form.iter().any(|(_, _, file)| *file);
                body = Some(if file || !urlencoded {
                    media::multipart(form.into_iter())
                } else {
                    let pairs: Vec<String> = form
                        .iter()
                        .map(|(k, v, _)| format!("{}={}", enc(k), enc(&scalar(v))))
                        .collect();
                    (media::URLENCODED.to_string(), pairs.join("&"))
                });
            }
            if let Some(content) = op
                .get("requestBody")
                .and_then(|r| deref(doc, r).get("content"))
                .and_then(Value::as_object)
            {
                body = media::body(doc, content, &mut notes).or(body);
            }
            if !cookies.is_empty() {
                headers.push(("Cookie".into(), cookies.join("; ")));
            }
            let mut target = format!("{prefix}{p}");
            if !query.is_empty() {
                target.push('?');
                target.push_str(&query.join("&"));
            }
            let m = method.to_ascii_uppercase();
            let mut request = build(
                format!("{m} {prefix}{path}"),
                https,
                &authority,
                &m,
                &target,
                &headers,
                body.as_ref().map(|(ct, text)| (ct.as_str(), text.clone())),
            );
            request.notes = notes;
            out.push(request);
        }
    }
    Ok(out)
}

/// The first absolute URL of a holder's `servers`, its variables filled
/// with their defaults.
fn server_url(holder: &Value) -> Result<Option<String>, ApiDefError> {
    let servers = holder.get("servers").and_then(Value::as_array);
    let mut unfilled = None;
    for server in servers.into_iter().flatten() {
        let Some(url) = server.get("url").and_then(Value::as_str) else {
            continue;
        };
        let mut filled = url.to_string();
        let variables = server.get("variables").and_then(Value::as_object);
        for (name, variable) in variables.into_iter().flatten() {
            let value = variable
                .get("default")
                .or_else(|| variable.get("enum").and_then(|e| e.get(0)));
            if let Some(value) = value {
                filled = filled.replace(&format!("{{{name}}}"), &scalar(value));
            }
        }
        if filled.contains('{') {
            unfilled.get_or_insert_with(|| url.to_string());
        } else if filled.starts_with("http://") || filled.starts_with("https://") {
            return Ok(Some(filled));
        }
    }
    unfilled.map_or(Ok(None), |url| Err(ApiDefError::ServerVariable(url)))
}

/// The content types a Swagger 2.0 operation takes.
fn consumes<'a>(doc: &'a Value, op: &'a Value) -> Vec<&'a str> {
    let types = op.get("consumes").or_else(|| doc.get("consumes"));
    let types = types.and_then(Value::as_array).into_iter().flatten();
    types.filter_map(Value::as_str).collect()
}

// ---------------------------------------------------------------- Postman

/// Fill the `:name` segments of a request target with the values the URL's
/// `variable` list gives them. One without a value stays.
fn fill_path_variables(target: &str, url: Option<&Value>) -> String {
    let given = url.and_then(|u| u.get("variable")?.as_array());
    let value = |name: &str| {
        let all = given.into_iter().flatten();
        let mut found = all.filter(|v| v.get("key").and_then(Value::as_str) == Some(name));
        let value = scalar(found.next()?.get("value")?);
        (!value.is_empty()).then(|| enc_keep_vars(&value))
    };
    let (path, query) = target.split_at(target.find('?').unwrap_or(target.len()));
    let segments: Vec<String> = path
        .split('/')
        .map(|s| {
            let filled = s.strip_prefix(':').and_then(value);
            filled.unwrap_or_else(|| s.to_string())
        })
        .collect();
    segments.join("/") + query
}

/// A Postman GraphQL body as the JSON that is sent. The variables are JSON
/// text already, perhaps with `{{names}}` in it, and go in as written.
fn graphql_body(graphql: &Value) -> String {
    let text = |key: &str| graphql.get(key).map(scalar).unwrap_or_default();
    let mut out = format!("{{\"query\":{}", json!(text("query")));
    if !text("operationName").trim().is_empty() {
        out.push_str(&format!(
            ",\"operationName\":{}",
            json!(text("operationName"))
        ));
    }
    if !text("variables").trim().is_empty() {
        out.push_str(&format!(",\"variables\":{}", text("variables").trim()));
    }
    out + "}"
}

/// Replace `{{name}}` with the collection's variables (unknown ones stay).
fn subst(s: &str, vars: &[(String, String)]) -> String {
    let mut out = s.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

fn postman(
    doc: &Value,
    base: Option<&str>,
    extra: &[(String, String)],
) -> Result<Vec<ApiRequest>, ApiDefError> {
    let mut vars: Vec<(String, String)> = extra.to_vec();
    let collection: Vec<(String, String)> = doc
        .get("variable")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| {
                    Some((
                        v.get("key")?.as_str()?.to_string(),
                        scalar(v.get("value").unwrap_or(&Value::Null)),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    vars.extend(collection);
    let mut out = Vec::new();
    // Each item with the scripts and auth its folders hand down.
    type Inherited<'a> = (&'a Value, Vec<String>, Vec<String>, Option<&'a Value>);
    let mut stack: Vec<Inherited> = doc
        .get("item")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .rev()
                .map(|i| (i, Vec::new(), Vec::new(), None))
                .collect()
        })
        .unwrap_or_default();
    // Requests that are left out, for the notes of the one after them.
    let mut left_out: Vec<String> = Vec::new();
    let mut first_problem = None;
    while let Some((item, pre, post, auth)) = stack.pop() {
        let pre = with_item_script(pre, item, "prerequest");
        let post = with_item_script(post, item, "test");
        if let Some(children) = item.get("item").and_then(Value::as_array) {
            let auth = own_auth(item).or(auth);
            stack.extend(
                children
                    .iter()
                    .rev()
                    .map(|c| (c, pre.clone(), post.clone(), auth)),
            );
            continue;
        }
        let Some(req) = item.get("request") else {
            continue;
        };
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("request");
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let url = match req.get("url") {
            Some(Value::String(s)) => s.clone(),
            Some(u) => u
                .get("raw")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            None => continue,
        };
        let url = subst(&url, &vars);
        let url = match base {
            Some(b) => match url.find("://").map(|i| &url[i + 3..]) {
                Some(rest) => format!(
                    "{}{}",
                    b.trim_end_matches('/'),
                    rest.find('/').map_or("", |i| &rest[i..])
                ),
                None => format!(
                    "{}/{}",
                    b.trim_end_matches('/'),
                    url.trim_start_matches('/')
                ),
            },
            None => url,
        };
        let (https, authority, target) = match split_url(&url) {
            Ok(parts) => parts,
            Err(e) => {
                left_out.push(format!("the request {name:?} is left out: {e}"));
                first_problem.get_or_insert(e);
                continue;
            }
        };
        let target = fill_path_variables(&target, req.get("url"));
        let headers: Vec<(String, String)> = req
            .get("header")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|h| h.get("disabled").and_then(Value::as_bool) != Some(true))
                    .filter_map(|h| {
                        Some((
                            h.get("key")?.as_str()?.to_string(),
                            h.get("value")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let body = req.get("body").and_then(|b| {
            let pairs = |key: &str| {
                b.get(key).and_then(Value::as_array).map(|a| {
                    a.iter()
                        .filter(|p| p.get("disabled").and_then(Value::as_bool) != Some(true))
                        .filter_map(|p| {
                            Some(format!(
                                "{}={}",
                                enc(p.get("key")?.as_str()?),
                                enc_keep_vars(p.get("value").and_then(Value::as_str).unwrap_or(""))
                            ))
                        })
                        .collect::<Vec<_>>()
                        .join("&")
                })
            };
            match b.get("mode").and_then(Value::as_str)? {
                "raw" => {
                    let text = b
                        .get("raw")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let lang = b
                        .pointer("/options/raw/language")
                        .and_then(Value::as_str)
                        .unwrap_or("text");
                    let ct = match lang {
                        "json" => "application/json",
                        "xml" => "application/xml",
                        "html" => "text/html",
                        _ => "text/plain",
                    };
                    Some((ct, text))
                }
                "urlencoded" => Some(("application/x-www-form-urlencoded", pairs("urlencoded")?)),
                // Multipart is sent url-encoded: the same parameters, which
                // the scanner attacks the same way.
                "formdata" => Some(("application/x-www-form-urlencoded", pairs("formdata")?)),
                "graphql" => Some(("application/json", graphql_body(b.get("graphql")?))),
                _ => None,
            }
        });
        let mut r = build(
            format!("{method} {name}"),
            https,
            &authority,
            &method,
            &target,
            &headers,
            body,
        );
        r.notes = std::mem::take(&mut left_out);
        r.pre_request_scripts = pre;
        r.post_response_scripts = post;
        r.auth = own_auth(req).or(auth).cloned();
        out.push(r);
    }
    match (out.last_mut(), first_problem) {
        (Some(last), _) => last.notes.append(&mut left_out),
        (None, Some(problem)) => return Err(problem),
        (None, None) => {}
    }
    Ok(out)
}

// ---------------------------------------------------------------- cURL

/// Whether a text is curl commands (comment lines and blank lines first are
/// allowed).
fn starts_with_curl(t: &str) -> bool {
    t.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .is_some_and(|l| l == "curl" || l.starts_with("curl "))
}

/// The text of a `$'...'` quote that opens before `at`, and where the next
/// character is; `None` when it is not closed. Browsers write "Copy as cURL"
/// this way: `!` is `\u0021`, and an emoji is two `\uXXXX` halves.
fn ansi_c_quoted(c: &[char], at: usize) -> Option<(String, usize)> {
    let digits = |from: usize, radix: u32, most: usize| {
        let n = c[from.min(c.len())..]
            .iter()
            .take(most)
            .take_while(|d| d.is_digit(radix))
            .count();
        let text: String = c[from.min(c.len())..][..n].iter().collect();
        (u32::from_str_radix(&text, radix).ok(), from + n)
    };
    // Bytes, since `\xNN` names one and a character may take several.
    let mut out: Vec<u8> = Vec::new();
    let put = |out: &mut Vec<u8>, ch: char| {
        out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
    };
    let mut i = at;
    loop {
        let ch = *c.get(i)?;
        if ch == '\'' {
            return Some((String::from_utf8_lossy(&out).into_owned(), i + 1));
        }
        if ch != '\\' {
            put(&mut out, ch);
            i += 1;
            continue;
        }
        let e = *c.get(i + 1)?;
        let (value, end) = match e {
            'x' => digits(i + 2, 16, 2),
            'u' => digits(i + 2, 16, 4),
            'U' => digits(i + 2, 16, 8),
            '0'..='7' => digits(i + 1, 8, 3),
            _ => (None, i + 2),
        };
        match (e, value) {
            ('x' | '0'..='7', Some(byte)) => out.push(byte as u8),
            ('u' | 'U', Some(high @ 0xD800..=0xDBFF)) if c[end..].starts_with(&['\\', 'u']) => {
                let (low, after) = digits(end + 2, 16, 4);
                let pair = low.filter(|low| (0xDC00..=0xDFFF).contains(low));
                if let Some(low) = pair {
                    let code = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
                    put(&mut out, char::from_u32(code).unwrap_or('\u{fffd}'));
                    i = after;
                    continue;
                }
                put(&mut out, '\u{fffd}');
            }
            ('u' | 'U', Some(code)) => {
                put(&mut out, char::from_u32(code).unwrap_or('\u{fffd}'));
            }
            _ => {
                let plain = match e {
                    'a' => '\u{7}',
                    'b' => '\u{8}',
                    'e' | 'E' => '\u{1b}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'v' => '\u{b}',
                    '\\' | '\'' | '"' | '?' => e,
                    // The shell keeps the backslash of one it does not know.
                    other => {
                        out.push(b'\\');
                        other
                    }
                };
                put(&mut out, plain);
                i += 2;
                continue;
            }
        }
        i = end;
    }
}

/// Shell words, as `sh` splits them: single quotes, double quotes with
/// backslash escapes, `$'...'` with C escapes, and backslash-newline
/// continuations. Each command ends at a newline outside quotes.
fn shell_commands(text: &str) -> Result<Vec<Vec<String>>, ApiDefError> {
    let c: Vec<char> = text.chars().collect();
    let (mut cmds, mut words, mut cur) = (Vec::new(), Vec::new(), String::new());
    let mut in_word = false;
    let mut i = 0;
    let unclosed = || ApiDefError::Curl("a quote is not closed".into());
    while i < c.len() {
        let ch = c[i];
        match ch {
            '\\' if c.get(i + 1) == Some(&'\n') => i += 2,
            '\\' if c.get(i + 1) == Some(&'\r') && c.get(i + 2) == Some(&'\n') => i += 3,
            '\\' => {
                if let Some(&n) = c.get(i + 1) {
                    cur.push(n);
                }
                in_word = true;
                i += 2;
            }
            '\'' => {
                i += 1;
                while i < c.len() && c[i] != '\'' {
                    cur.push(c[i]);
                    i += 1;
                }
                if i >= c.len() {
                    return Err(unclosed());
                }
                in_word = true;
                i += 1;
            }
            '$' if c.get(i + 1) == Some(&'\'') => {
                let (text, end) = ansi_c_quoted(&c, i + 2).ok_or_else(unclosed)?;
                cur.push_str(&text);
                in_word = true;
                i = end;
            }
            '"' => {
                i += 1;
                while i < c.len() && c[i] != '"' {
                    if c[i] == '\\' && matches!(c.get(i + 1), Some('"' | '\\' | '$' | '`')) {
                        i += 1;
                    }
                    cur.push(c[i]);
                    i += 1;
                }
                if i >= c.len() {
                    return Err(unclosed());
                }
                in_word = true;
                i += 1;
            }
            '\n' | ';' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
                if !words.is_empty() {
                    cmds.push(std::mem::take(&mut words));
                }
                i += 1;
            }
            '#' if !in_word => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            w if w.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
                i += 1;
            }
            other => {
                cur.push(other);
                in_word = true;
                i += 1;
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    if !words.is_empty() {
        cmds.push(words);
    }
    Ok(cmds)
}

/// curl's long options that take a value (curl 8.x `curl --help all`),
/// without the leading `--`. Every other long option is a switch.
const CURL_VALUE_OPTIONS: &[&str] = &[
    "abstract-unix-socket",
    "alt-svc",
    "aws-sigv4",
    "cacert",
    "capath",
    "cert",
    "cert-type",
    "ciphers",
    "config",
    "connect-timeout",
    "connect-to",
    "continue-at",
    "cookie",
    "cookie-jar",
    "create-file-mode",
    "crlfile",
    "curves",
    "data",
    "data-ascii",
    "data-binary",
    "data-raw",
    "data-urlencode",
    "delegation",
    "dns-interface",
    "dns-ipv4-addr",
    "dns-ipv6-addr",
    "dns-servers",
    "doh-url",
    "dump-header",
    "ech",
    "egd-file",
    "engine",
    "etag-compare",
    "etag-save",
    "expect100-timeout",
    "form",
    "form-string",
    "ftp-account",
    "ftp-alternative-to-user",
    "ftp-method",
    "ftp-port",
    "ftp-ssl-ccc-mode",
    "happy-eyeballs-timeout-ms",
    "haproxy-clientip",
    "header",
    "hostpubmd5",
    "hostpubsha256",
    "hsts",
    "interface",
    "ip-tos",
    "ipfs-gateway",
    "json",
    "keepalive-cnt",
    "keepalive-time",
    "key",
    "key-type",
    "knownhosts",
    "krb",
    "libcurl",
    "limit-rate",
    "local-port",
    "login-options",
    "mail-auth",
    "mail-from",
    "mail-rcpt",
    "max-filesize",
    "max-redirs",
    "max-time",
    "netrc-file",
    "noproxy",
    "oauth2-bearer",
    "output",
    "output-dir",
    "parallel-max",
    "parallel-max-host",
    "pass",
    "pinnedpubkey",
    "preproxy",
    "proto",
    "proto-default",
    "proto-redir",
    "proxy",
    "proxy-cacert",
    "proxy-capath",
    "proxy-cert",
    "proxy-cert-type",
    "proxy-ciphers",
    "proxy-crlfile",
    "proxy-header",
    "proxy-key",
    "proxy-key-type",
    "proxy-pass",
    "proxy-pinnedpubkey",
    "proxy-service-name",
    "proxy-tls13-ciphers",
    "proxy-tlsauthtype",
    "proxy-tlspassword",
    "proxy-tlsuser",
    "proxy-user",
    "proxy1.0",
    "pubkey",
    "quote",
    "random-file",
    "range",
    "rate",
    "referer",
    "request",
    "request-target",
    "resolve",
    "retry",
    "retry-delay",
    "retry-max-time",
    "sasl-authzid",
    "service-name",
    "sigalgs",
    "socks4",
    "socks4a",
    "socks5",
    "socks5-gssapi-service",
    "socks5-hostname",
    "speed-limit",
    "speed-time",
    "ssl-sessions",
    "stderr",
    "telnet-option",
    "tftp-blksize",
    "time-cond",
    "tls-max",
    "tls13-ciphers",
    "tlsauthtype",
    "tlspassword",
    "tlsuser",
    "trace",
    "trace-ascii",
    "trace-config",
    "unix-socket",
    "upload-file",
    "upload-flags",
    "url",
    "url-query",
    "user",
    "user-agent",
    "variable",
    "vlan-priority",
    "write-out",
];

/// The long name of a short option that takes a value.
fn curl_short_value(c: char) -> Option<&'static str> {
    Some(match c {
        'A' => "user-agent",
        'b' => "cookie",
        'c' => "cookie-jar",
        'C' => "continue-at",
        'd' => "data",
        'D' => "dump-header",
        'e' => "referer",
        'E' => "cert",
        'F' => "form",
        'H' => "header",
        'K' => "config",
        'm' => "max-time",
        'o' => "output",
        'P' => "ftp-port",
        'Q' => "quote",
        'r' => "range",
        't' => "telnet-option",
        'T' => "upload-file",
        'u' => "user",
        'U' => "proxy-user",
        'w' => "write-out",
        'x' => "proxy",
        'X' => "request",
        'y' => "speed-time",
        'Y' => "speed-limit",
        'z' => "time-cond",
        _ => return None,
    })
}

/// One argument of a curl command: an option under its long name (a URL
/// word is `url`), as it was written, and its value (empty for a switch).
struct CurlArg {
    name: String,
    shown: String,
    value: String,
}

/// The arguments of one curl command (`words[0]` is `curl`). A value-taking
/// option consumes its value, whether it is the next word, follows `=`
/// (`--request=PUT`) or follows a short option directly (`-XPUT`); short
/// switches may be combined (`-sSL`, `-sXPUT`).
fn curl_args(words: Vec<String>) -> Result<Vec<CurlArg>, ApiDefError> {
    let mut out = Vec::new();
    let mut it = words.into_iter().skip(1);
    let mut only_urls = false;
    let needs = |shown: &str| ApiDefError::Curl(format!("{shown} needs a value"));
    while let Some(w) = it.next() {
        if w == "-" {
            continue;
        }
        if only_urls || !w.starts_with('-') {
            out.push(CurlArg {
                name: "url".into(),
                shown: String::new(),
                value: w,
            });
            continue;
        }
        if w == "--" {
            only_urls = true;
            continue;
        }
        if let Some(long) = w.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let shown = format!("--{name}");
            let value = if CURL_VALUE_OPTIONS.contains(&name) {
                match inline.or_else(|| it.next()) {
                    Some(v) => v,
                    None => return Err(needs(&shown)),
                }
            } else {
                String::new()
            };
            out.push(CurlArg {
                name: name.to_string(),
                shown,
                value,
            });
            continue;
        }
        let chars: Vec<char> = w.chars().skip(1).collect();
        for (i, &ch) in chars.iter().enumerate() {
            let shown = format!("-{ch}");
            let Some(name) = curl_short_value(ch) else {
                let name = match ch {
                    'G' => "get".to_string(),
                    'I' => "head".to_string(),
                    other => other.to_string(),
                };
                out.push(CurlArg {
                    name,
                    shown,
                    value: String::new(),
                });
                continue;
            };
            let rest: String = chars[i + 1..].iter().collect();
            let value = if rest.is_empty() {
                match it.next() {
                    Some(v) => v,
                    None => return Err(needs(&shown)),
                }
            } else {
                rest
            };
            out.push(CurlArg {
                name: name.to_string(),
                shown,
                value,
            });
            break;
        }
    }
    Ok(out)
}

/// Whether a URL's authority names a host: a host name, an IPv4 address or
/// a bracketed IPv6 address, with an optional port. A bare number (the
/// value of an option, taken for a URL) does not.
fn plausible_authority(authority: &str) -> bool {
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if hostport.contains("{{") {
        return true;
    }
    let port_ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if let Some(r) = hostport.strip_prefix('[') {
        let Some((h, after)) = r.split_once(']') else {
            return false;
        };
        return h.contains(':')
            && h.chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.' | '%'))
            && (after.is_empty() || after.strip_prefix(':').is_some_and(port_ok));
    }
    let host = match hostport.rsplit_once(':') {
        Some((h, p)) if port_ok(p) => h,
        Some(_) => return false,
        None => hostport,
    };
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    };
    let numeric = labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit()));
    labels.iter().all(label_ok) && (!numeric || labels.len() == 4)
}

/// One `--data-urlencode` / `--url-query` value, encoded as curl does:
/// `content`, `=content`, `name=content`, and `@file` / `name@file`, whose
/// file is not read (`Err` holds the name part, if any).
fn curl_urlencode(v: &str) -> Result<String, Option<String>> {
    match v.find(['=', '@']) {
        Some(i) if v[i..].starts_with('@') => Err((i > 0).then(|| v[..i].to_string())),
        Some(0) => Ok(enc(&v[1..])),
        Some(i) => Ok(format!("{}={}", &v[..i], enc(&v[i + 1..]))),
        None => Ok(enc(v)),
    }
}

/// One request per `curl` command: `-X`, `-H`, `-d` and its `--data-*`
/// forms (joined with `&`), `--json`, `-F` (sent url-encoded), `-u`,
/// `--oauth2-bearer`, `-b`, `-A`, `-e`, `-r`, `-G`, `-I`, `-T`, `--url` and
/// `--url-query`; other options are skipped, with their values.
///
/// Local files are never read: where curl would read one (`-d @file`,
/// `--json @file`, `--data-urlencode name@file`, `-F name=@file`,
/// `-b file`, `-T file`, `-H @file`, `-K file`) that part is left out and
/// the request's `notes` say so.
fn curl_commands(text: &str, base: Option<&str>) -> Result<Vec<ApiRequest>, ApiDefError> {
    let mut out = Vec::new();
    for words in shell_commands(text)? {
        if words.first().map(String::as_str) != Some("curl") {
            continue;
        }
        let (mut method, mut url) = (None::<String>, None::<String>);
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut data: Vec<String> = Vec::new();
        let mut query: Vec<String> = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        // `has_data`: a body option was given, even if its file was not read.
        let (mut json, mut has_data, mut get, mut head, mut upload) =
            (false, false, false, false, false);
        let not_read = |shown: &str, value: &str, what: &str| {
            format!(
                "{shown} {value}: curl reads a local file here; the import does not read local files, so {what}"
            )
        };
        for CurlArg { name, shown, value } in curl_args(words)? {
            match name.as_str() {
                "url" => {
                    if url.is_some() {
                        notes.push(format!(
                            "{value}: only the first URL of a command is imported"
                        ));
                    } else {
                        url = Some(value);
                    }
                }
                "request" => method = Some(value.to_ascii_uppercase()),
                "header" => {
                    if value.starts_with('@') {
                        notes.push(not_read(&shown, &value, "its headers are left out"));
                    } else if let Some((k, v)) = value.split_once(':') {
                        headers.push((k.trim().to_string(), v.trim().to_string()));
                    } else if let Some(k) = value.strip_suffix(';') {
                        // curl's form for a header with an empty value.
                        headers.push((k.trim().to_string(), String::new()));
                    }
                }
                "data" | "data-binary" | "data-ascii" | "json" => {
                    has_data = true;
                    json |= name == "json";
                    if value.starts_with('@') {
                        notes.push(not_read(&shown, &value, "that part of the body is empty"));
                    } else {
                        data.push(value);
                    }
                }
                "data-raw" => {
                    has_data = true;
                    data.push(value);
                }
                "data-urlencode" => {
                    has_data = true;
                    match curl_urlencode(&value) {
                        Ok(part) => data.push(part),
                        Err(field) => {
                            notes.push(not_read(&shown, &value, "that value is empty"));
                            data.extend(field.map(|f| format!("{f}=")));
                        }
                    }
                }
                "url-query" => match value.strip_prefix('+') {
                    Some(raw) => query.push(raw.to_string()),
                    None => match curl_urlencode(&value) {
                        Ok(part) => query.push(part),
                        Err(field) => {
                            notes.push(not_read(&shown, &value, "that value is empty"));
                            query.extend(field.map(|f| format!("{f}=")));
                        }
                    },
                },
                "form" | "form-string" => {
                    has_data = true;
                    let (k, val) = value.split_once('=').unwrap_or((value.as_str(), ""));
                    let val = if name == "form" && val.starts_with(['@', '<']) {
                        notes.push(not_read(&shown, &value, "that field is empty"));
                        ""
                    } else {
                        val
                    };
                    data.push(format!("{}={}", enc(k), enc(val)));
                }
                "user" => headers.push((
                    "Authorization".into(),
                    format!(
                        "Basic {}",
                        webprobe_support::util::b64_encode(value.as_bytes())
                    ),
                )),
                "oauth2-bearer" => {
                    headers.push(("Authorization".into(), format!("Bearer {value}")));
                }
                // curl sends a value with `=` as cookies and reads any
                // other as a cookie file.
                "cookie" => {
                    if value.contains('=') {
                        headers.push(("Cookie".into(), value));
                    } else {
                        notes.push(not_read(&shown, &value, "no Cookie header is sent"));
                    }
                }
                "user-agent" => headers.push(("User-Agent".into(), value)),
                "referer" => headers.push(("Referer".into(), value)),
                "range" => headers.push(("Range".into(), format!("bytes={value}"))),
                "upload-file" => {
                    upload = true;
                    notes.push(not_read(&shown, &value, "the body is empty"));
                }
                "config" => {
                    notes.push(not_read(&shown, &value, "its options are not applied"));
                }
                "get" => get = true,
                "head" => head = true,
                // Every other option: its value, if it takes one, was
                // consumed with it.
                _ => {}
            }
        }
        let Some(url) = url else {
            return Err(ApiDefError::Curl("a curl command has no URL".into()));
        };
        let named = url.clone();
        let mut url = match url.split_once("://") {
            Some((scheme, _))
                if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
            {
                format!("{}{}", scheme.to_ascii_lowercase(), &url[scheme.len()..])
            }
            Some(_) => {
                return Err(ApiDefError::Curl(format!(
                    "{named:?} is not an http:// or https:// URL"
                )));
            }
            None => format!("http://{url}"),
        };
        // The authority ends at the path, the query or the fragment.
        let start = url.find("://").map_or(0, |i| i + 3);
        let end = url[start..]
            .find(['/', '?', '#'])
            .map_or(url.len(), |i| start + i);
        // With a base URL a command may name only a path (`curl /v1/x`).
        let path_only = base.is_some() && start == end && url[end..].starts_with('/');
        if !path_only && !plausible_authority(&url[start..end]) {
            return Err(ApiDefError::Curl(format!(
                "{named:?} is not a URL or a host name, so the command is not imported"
            )));
        }
        if !url[end..].starts_with('/') {
            url.insert(end, '/');
        }
        if let Some(i) = url.find('#') {
            url.truncate(i);
        }
        let url = match base {
            Some(b) => format!("{}{}", b.trim_end_matches('/'), &url[end..]),
            None => url,
        };
        let (https, authority, mut path) = split_url(&url)?;
        if get {
            query.append(&mut data);
        }
        if !query.is_empty() {
            path.push(if path.contains('?') { '&' } else { '?' });
            path.push_str(&query.join("&"));
        }
        let body_text = data.join("&");
        let method = method.unwrap_or_else(|| {
            if head {
                "HEAD".into()
            } else if upload {
                "PUT".into()
            } else if has_data && !get {
                "POST".into()
            } else {
                "GET".into()
            }
        });
        let body = if get || !has_data {
            None
        } else if json {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("accept"))
            {
                headers.push(("Accept".into(), "application/json".into()));
            }
            Some(("application/json", body_text))
        } else {
            Some(("application/x-www-form-urlencoded", body_text))
        };
        let name = format!("{method} {}", path.split('?').next().unwrap_or("/"));
        let mut r = build(name, https, &authority, &method, &path, &headers, body);
        r.notes = notes;
        out.push(r);
    }
    Ok(out)
}

// ---------------------------------------------------------------- WSDL

/// A minimal element tree: enough for WSDL's structure.
#[derive(Debug, Default)]
struct El {
    /// Local name (prefix dropped).
    name: String,
    attrs: Vec<(String, String)>,
    kids: Vec<El>,
}

impl El {
    fn attr(&self, k: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a El> + 'a {
        self.kids.iter().filter(move |k| k.name == name)
    }
    /// Every descendant with this name.
    fn find<'a>(&'a self, name: &str, out: &mut Vec<&'a El>) {
        for k in &self.kids {
            if k.name == name {
                out.push(k);
            }
            k.find(name, out);
        }
    }
}

fn local(name: &[u8]) -> String {
    let s = String::from_utf8_lossy(name);
    s.rsplit(':').next().unwrap_or(&s).to_string()
}

fn parse_xml(text: &str) -> Result<El, ApiDefError> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(text);
    let mut stack: Vec<El> = vec![El::default()];
    let attrs_of = |e: &quick_xml::events::BytesStart| -> Vec<(String, String)> {
        e.attributes()
            .flatten()
            .map(|a| {
                (
                    String::from_utf8_lossy(a.key.as_ref()).into_owned(),
                    String::from_utf8_lossy(&a.value).into_owned(),
                )
            })
            .collect()
    };
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => stack.push(El {
                name: local(e.name().as_ref()),
                attrs: attrs_of(&e),
                kids: Vec::new(),
            }),
            Ok(Event::Empty(e)) => {
                let el = El {
                    name: local(e.name().as_ref()),
                    attrs: attrs_of(&e),
                    kids: Vec::new(),
                };
                if let Some(top) = stack.last_mut() {
                    top.kids.push(el);
                }
            }
            Ok(Event::End(_)) => {
                if stack.len() > 1
                    && let Some(done) = stack.pop()
                    && let Some(top) = stack.last_mut()
                {
                    top.kids.push(done);
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(ApiDefError::Xml(e.to_string())),
        }
        if stack.len() > 256 {
            return Err(ApiDefError::Xml("nested too deeply".into()));
        }
    }
    let mut root = stack.into_iter().next().unwrap_or_default();
    root.kids
        .pop()
        .filter(|_| root.kids.is_empty())
        .ok_or_else(|| ApiDefError::Xml("no single root element".into()))
}

fn strip_prefix(qname: &str) -> &str {
    qname.rsplit(':').next().unwrap_or(qname)
}

/// A sample value for an XML Schema type name.
fn xsd_sample(ty: &str) -> &'static str {
    match strip_prefix(ty) {
        "int" | "integer" | "long" | "short" | "byte" | "decimal" | "unsignedInt"
        | "unsignedLong" | "nonNegativeInteger" | "positiveInteger" => "1",
        "double" | "float" => "1.5",
        "boolean" => "true",
        "date" => "2026-01-01",
        "dateTime" => "2026-01-01T00:00:00Z",
        _ => "string",
    }
}

/// The XML for schema element `name` (its sequence of child elements, one
/// level of named complex types followed).
fn element_xml(schemas: &[&El], el: &El, depth: usize) -> String {
    let name = el.attr("name").unwrap_or("value");
    let complex = |type_name: &str| -> Option<&El> {
        schemas.iter().find_map(|s| {
            s.all("complexType")
                .find(|c| c.attr("name") == Some(strip_prefix(type_name)))
        })
    };
    let inner_type = el
        .all("complexType")
        .next()
        .or_else(|| el.attr("type").and_then(complex));
    let body = match inner_type {
        Some(ct) if depth < 5 => {
            let mut fields = Vec::new();
            ct.find("element", &mut fields);
            fields
                .iter()
                .map(|f| match f.attr("ref") {
                    Some(r) => {
                        let target = schemas.iter().find_map(|s| {
                            s.all("element")
                                .find(|e| e.attr("name") == Some(strip_prefix(r)))
                        });
                        target.map_or_else(String::new, |t| element_xml(schemas, t, depth + 1))
                    }
                    None => element_xml(schemas, f, depth + 1),
                })
                .collect::<String>()
        }
        _ => xsd_sample(el.attr("type").unwrap_or("string")).to_string(),
    };
    format!("<{name}>{body}</{name}>")
}

fn wsdl(text: &str, base: Option<&str>) -> Result<Vec<ApiRequest>, ApiDefError> {
    let root = parse_xml(text)?;
    if root.name != "definitions" {
        return Err(ApiDefError::Unknown(format!(
            "root element {:?} is not a WSDL 1.1 definitions",
            root.name
        )));
    }
    let tns = root.attr("targetNamespace").unwrap_or("").to_string();
    let mut schemas = Vec::new();
    root.find("schema", &mut schemas);
    let messages: Vec<&El> = root.all("message").collect();
    let port_types: Vec<&El> = root.all("portType").collect();
    let mut out = Vec::new();
    // Each SOAP port of each service, with its binding.
    for service in root.all("service") {
        for port in service.all("port") {
            let Some(address) = port.kids.iter().find(|k| k.name == "address") else {
                continue;
            };
            let Some(location) = address.attr("location") else {
                continue;
            };
            let Some(binding) = port.attr("binding").and_then(|b| {
                root.all("binding")
                    .find(|x| x.attr("name") == Some(strip_prefix(b)))
            }) else {
                continue;
            };
            // SOAP 1.2 when the port's address is in the soap12 namespace.
            let soap12 = address_is_soap12(text, location);
            let url = match base {
                Some(b) => {
                    let path = location
                        .find("://")
                        .map(|i| &location[i + 3..])
                        .and_then(|r| r.find('/').map(|j| &r[j..]))
                        .unwrap_or("/");
                    format!("{}{}", b.trim_end_matches('/'), path)
                }
                None => location.to_string(),
            };
            let (https, authority, path) = split_url(&url)?;
            let port_type = binding.attr("type").and_then(|t| {
                port_types
                    .iter()
                    .find(|p| p.attr("name") == Some(strip_prefix(t)))
            });
            for op in binding.all("operation") {
                let Some(op_name) = op.attr("name") else {
                    continue;
                };
                let action = op
                    .kids
                    .iter()
                    .find(|k| k.name == "operation")
                    .and_then(|k| k.attr("soapAction"))
                    .unwrap_or("");
                // The input message's parts: an element (document style) or
                // a typed part (rpc style, wrapped in the operation name).
                let input_msg = port_type
                    .and_then(|pt| {
                        pt.all("operation")
                            .find(|o| o.attr("name") == Some(op_name))
                    })
                    .and_then(|o| o.all("input").next())
                    .and_then(|i| i.attr("message"))
                    .and_then(|m| {
                        messages
                            .iter()
                            .find(|x| x.attr("name") == Some(strip_prefix(m)))
                    });
                let mut payload = String::new();
                let mut rpc = Vec::new();
                for part in input_msg
                    .map(|m| m.all("part").collect::<Vec<_>>())
                    .unwrap_or_default()
                {
                    if let Some(el) = part.attr("element") {
                        let target = schemas.iter().find_map(|s| {
                            s.all("element")
                                .find(|e| e.attr("name") == Some(strip_prefix(el)))
                        });
                        payload.push_str(&target.map_or_else(
                            || format!("<{0}></{0}>", strip_prefix(el)),
                            |t| element_xml(&schemas, t, 0),
                        ));
                    } else if let Some(name) = part.attr("name") {
                        rpc.push(format!(
                            "<{name}>{}</{name}>",
                            xsd_sample(part.attr("type").unwrap_or("string"))
                        ));
                    }
                }
                if payload.is_empty() {
                    payload = format!("<{op_name}>{}</{op_name}>", rpc.join(""));
                }
                // The payload's first element carries the target namespace.
                let payload = match payload.find('>') {
                    Some(i) if !tns.is_empty() => {
                        format!("{} xmlns=\"{}\"{}", &payload[..i], tns, &payload[i..])
                    }
                    _ => payload,
                };
                let (env_ns, ctype, mut headers) = if soap12 {
                    (
                        "http://www.w3.org/2003/05/soap-envelope",
                        format!("application/soap+xml; charset=utf-8; action=\"{action}\""),
                        Vec::new(),
                    )
                } else {
                    (
                        "http://schemas.xmlsoap.org/soap/envelope/",
                        "text/xml; charset=utf-8".to_string(),
                        vec![("SOAPAction".to_string(), format!("\"{action}\""))],
                    )
                };
                headers.push(("Content-Type".into(), ctype.clone()));
                let envelope = format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"{env_ns}\"><soap:Body>{payload}</soap:Body></soap:Envelope>"
                );
                out.push(build(
                    format!("SOAP {op_name}"),
                    https,
                    &authority,
                    "POST",
                    &path,
                    &headers,
                    Some((ctype.as_str(), envelope)),
                ));
            }
        }
    }
    Ok(out)
}

/// Whether the `<...:address location="...">` for `location` uses the SOAP
/// 1.2 namespace prefix (the element's prefix is bound to wsdl/soap12/).
fn address_is_soap12(text: &str, location: &str) -> bool {
    let Some(at) = text.find(&format!("location=\"{location}\"")) else {
        return false;
    };
    let Some(open) = text[..at].rfind('<') else {
        return false;
    };
    let tag = &text[open + 1..at];
    let prefix = tag.split(':').next().unwrap_or("");
    !prefix.is_empty()
        && text.contains(&format!(
            "xmlns:{prefix}=\"http://schemas.xmlsoap.org/wsdl/soap12/\""
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(r: &ApiRequest) -> String {
        String::from_utf8_lossy(&r.raw).into_owned()
    }

    #[test]
    fn openapi3_operations_become_requests_with_example_values() {
        let doc = r##"{
          "openapi": "3.0.1",
          "servers": [{"url": "https://api.test/v1"}],
          "components": {"schemas": {"Pet": {"type": "object",
            "properties": {"name": {"type": "string", "example": "rex"}, "age": {"type": "integer"}}}}},
          "paths": {
            "/pets/{id}": {
              "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}],
              "get": {"parameters": [{"name": "verbose", "in": "query", "schema": {"type": "boolean"}},
                                     {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}]}
            },
            "/pets": {"post": {"requestBody": {"content": {"application/json":
              {"schema": {"$ref": "#/components/schemas/Pet"}}}}}}
          }
        }"##;
        let got = requests(doc, None).unwrap();
        assert_eq!(got.len(), 2);
        let get = got.iter().find(|r| r.name.starts_with("GET")).unwrap();
        assert!(get.https);
        assert!(
            text(get).starts_with(
                "GET /v1/pets/1?verbose=true HTTP/1.1\r\nHost: api.test\r\nX-Trace: string\r\n"
            ),
            "{}",
            text(get)
        );
        let post = got.iter().find(|r| r.name.starts_with("POST")).unwrap();
        let t = text(post);
        assert!(t.starts_with("POST /v1/pets HTTP/1.1\r\n"), "{t}");
        assert!(t.contains("Content-Type: application/json\r\n"), "{t}");
        assert!(t.ends_with(r#"{"age":1,"name":"rex"}"#), "{t}");
        // A base URL replaces the server.
        let based = requests(doc, Some("http://127.0.0.1:8080/api")).unwrap();
        assert!(text(&based[0]).contains("Host: 127.0.0.1:8080\r\n"));
        assert!(!based[0].https);
        assert!(
            text(&based[0]).contains(" /api/pets"),
            "{}",
            text(&based[0])
        );
    }

    /// The same document in YAML gives the same requests: response codes
    /// as integer keys, a merge key and a `$ref` all read.
    #[test]
    fn an_openapi_document_in_yaml_reads_as_its_json_twin() {
        let json_doc = r##"{
          "openapi": "3.0.1",
          "servers": [{"url": "https://api.test/v1"}],
          "components": {"schemas": {"Pet": {"type": "object",
            "properties": {"name": {"type": "string", "example": "rex"}, "age": {"type": "integer"}}}}},
          "paths": {
            "/pets/{id}": {
              "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}],
              "get": {"parameters": [{"name": "verbose", "in": "query", "schema": {"type": "boolean"}},
                                     {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}],
                      "responses": {"200": {"description": "ok"}}}
            },
            "/pets": {"post": {"requestBody": {"content": {"application/json":
              {"schema": {"$ref": "#/components/schemas/Pet"}}}}}}
          }
        }"##;
        let yaml_doc = r##"openapi: 3.0.1
servers:
  - url: https://api.test/v1
x-common: &trace
  name: X-Trace
  in: header
components:
  schemas:
    Pet:
      type: object
      properties:
        name: {type: string, example: rex}
        age: {type: integer}
paths:
  /pets/{id}:
    parameters:
      - {name: id, in: path, schema: {type: integer}}
    get:
      parameters:
        - {name: verbose, in: query, schema: {type: boolean}}
        - <<: *trace
          schema: {type: string}
      responses:
        200:
          description: ok
  /pets:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Pet'
"##;
        let from_json = requests(json_doc, None).unwrap();
        let from_yaml = requests(yaml_doc, None).unwrap();
        assert_eq!(from_yaml, from_json);
        assert_eq!(from_yaml.len(), 2);
        // Swagger 2.0 in YAML too.
        let swagger = "swagger: '2.0'\nhost: legacy.test\npaths:\n  /ping:\n    get: {}\n";
        let got = requests(swagger, None).unwrap();
        assert!(
            text(&got[0]).starts_with("GET /ping HTTP/1.1\r\nHost: legacy.test\r\n"),
            "{}",
            text(&got[0])
        );
    }

    #[test]
    fn swagger2_reads_host_base_path_form_and_body_parameters() {
        let doc = r##"{"swagger": "2.0", "host": "legacy.test:8443", "basePath": "/api", "schemes": ["http", "https"],
          "paths": {"/login": {"post": {"parameters": [
             {"name": "user", "in": "formData", "type": "string"},
             {"name": "pin", "in": "formData", "type": "integer"}]}},
           "/items": {"put": {"parameters": [{"name": "b", "in": "body",
             "schema": {"type": "object", "properties": {"q": {"type": "string"}}}}]}}}}"##;
        let got = requests(doc, None).unwrap();
        let login = got.iter().find(|r| r.name.contains("/login")).unwrap();
        assert!(login.https, "https preferred");
        let t = text(login);
        assert!(
            t.starts_with("POST /api/login HTTP/1.1\r\nHost: legacy.test:8443\r\n"),
            "{t}"
        );
        assert!(t.ends_with("user=string&pin=1"), "{t}");
        assert!(
            text(got.iter().find(|r| r.name.contains("/items")).unwrap())
                .ends_with(r#"{"q":"string"}"#)
        );
    }

    #[test]
    fn postman_items_in_folders_with_variables_headers_and_bodies() {
        let doc = r#"{"info": {"name": "c", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
          "variable": [{"key": "base", "value": "http://shop.test"}],
          "item": [
            {"name": "folder", "item": [
              {"name": "search", "request": {"method": "GET", "url": {"raw": "{{base}}/search?q=shoe"},
                "header": [{"key": "X-Key", "value": "k"}, {"key": "X-Off", "value": "x", "disabled": true}]}}]},
            {"name": "login", "request": {"method": "POST", "url": "{{base}}/login",
              "body": {"mode": "urlencoded", "urlencoded": [{"key": "u", "value": "a b"}]}}},
            {"name": "json", "request": {"method": "PUT", "url": "{{base}}/j",
              "body": {"mode": "raw", "raw": "{\"a\":1}", "options": {"raw": {"language": "json"}}}}}
          ]}"#;
        let got = requests(doc, None).unwrap();
        assert_eq!(
            got.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["GET search", "POST login", "PUT json"]
        );
        let s = text(&got[0]);
        assert!(
            s.starts_with("GET /search?q=shoe HTTP/1.1\r\nHost: shop.test\r\nX-Key: k\r\n\r\n"),
            "{s}"
        );
        assert!(
            text(&got[1]).ends_with("u=a%20b") || text(&got[1]).ends_with("u=a+b"),
            "{}",
            text(&got[1])
        );
        let j = text(&got[2]);
        assert!(
            j.contains("Content-Type: application/json\r\n") && j.ends_with("{\"a\":1}"),
            "{j}"
        );
    }

    #[test]
    fn curl_commands_become_requests() {
        let text = r#"# exported from a browser
curl 'https://api.test/v1/users?id=1' \
  -H 'Authorization: Bearer {{token}}' -H "X-A: \"q\"" --compressed
curl -X PUT https://api.test/v1/users/1 --json '{"name": "a b"}'
curl api.test/login -d user=al -d 'pw=x y' -u admin:secret
curl -G https://api.test/s --data-urlencode 'q=a b' -I
"#;
        let got = requests(text, None).unwrap();
        let names: Vec<&str> = got.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            ["GET /v1/users", "PUT /v1/users/1", "POST /login", "HEAD /s"]
        );
        let a = text_of(&got[0]);
        assert!(got[0].https && a.starts_with("GET /v1/users?id=1 HTTP/1.1\r\nHost: api.test\r\nAuthorization: Bearer {{token}}\r\nX-A: \"q\"\r\n"), "{a}");
        let b = text_of(&got[1]);
        assert!(
            b.contains("Content-Type: application/json\r\n") && b.ends_with("{\"name\": \"a b\"}"),
            "{b}"
        );
        let c = text_of(&got[2]);
        assert!(
            !got[2].https
                && c.contains("Authorization: Basic YWRtaW46c2VjcmV0\r\n")
                && c.ends_with("user=al&pw=x y"),
            "{c}"
        );
        let d = text_of(&got[3]);
        assert!(d.starts_with("HEAD /s?q=a%20b HTTP/1.1"), "{d}");
        let based = requests("curl https://api.test/v1/x", Some("http://127.0.0.1:9")).unwrap();
        assert!(text_of(&based[0]).starts_with("GET /v1/x HTTP/1.1\r\nHost: 127.0.0.1:9\r\n"));
        assert!(matches!(
            requests("curl -H", None),
            Err(ApiDefError::Curl(_))
        ));
        assert!(matches!(
            requests("curl 'https://x", None),
            Err(ApiDefError::Curl(_))
        ));
    }

    #[test]
    fn curl_option_values_are_not_urls() {
        // The value of an option the import does not use is skipped with it.
        for cmd in [
            "curl --max-redirs 5 https://api.test/x",
            "curl --limit-rate 100k --retry-delay 2 --retry 3 https://api.test/x",
            "curl -K cfg.txt --aws-sigv4 aws:amz:us-east-1:s3 --interface eth0 https://api.test/x",
            "curl --connect-timeout 5 -m 10 --resolve api.test:443:127.0.0.1 https://api.test/x",
            "curl --cacert ca.pem -E client.pem --key k.pem -x proxy:8080 https://api.test/x",
            "curl -o out.bin -w '%{http_code}' -c jar.txt -D hdr.txt https://api.test/x",
            "curl --ciphers ECDHE --tls-max 1.2 --proto =https --connect-to a:1:b:2 https://api.test/x",
            "curl --dns-servers 1.1.1.1 --local-port 4000 --max-filesize 9 --noproxy x https://api.test/x",
            "curl -U u:p --socks5 s:1080 --socks5-hostname s:1080 --unix-socket /s https://api.test/x",
            "curl -y 5 -Y 10 -z yesterday --trace t.txt --trace-ascii a.txt --stderr e.txt https://api.test/x",
            "curl --variable a=b --proxy-header 'X: 1' -C 10 --max-redirs=5 https://api.test/x",
            "curl -sSL --compressed -k -m5 -oout.bin https://api.test/x",
        ] {
            let got = requests(cmd, None).unwrap_or_else(|e| panic!("{cmd}: {e}"));
            assert_eq!(got.len(), 1, "{cmd}");
            let t = text_of(&got[0]);
            assert!(
                got[0].https && t.starts_with("GET /x HTTP/1.1\r\nHost: api.test\r\n\r\n"),
                "{cmd}: {t}"
            );
        }
    }

    #[test]
    fn curl_short_options_combine_and_long_options_take_equals() {
        let got = requests(
            "curl -sSXPOST -H'X-A: 1' --header='X-B: 2' -dq=1 --url=https://api.test/p",
            None,
        )
        .unwrap();
        let t = text_of(&got[0]);
        assert!(
            t.starts_with("POST /p HTTP/1.1\r\nHost: api.test\r\nX-A: 1\r\nX-B: 2\r\n")
                && t.ends_with("\r\n\r\nq=1"),
            "{t}"
        );
        // -G moves the data to the query; --url-query adds to it.
        let got = requests(
            "curl -sG api.test?a=1 --url-query 'b=x y' -d c=3 -r 0-9",
            None,
        )
        .unwrap();
        let t = text_of(&got[0]);
        assert!(
            t.starts_with(
                "GET /?a=1&b=x%20y&c=3 HTTP/1.1\r\nHost: api.test\r\nRange: bytes=0-9\r\n"
            ),
            "{t}"
        );
    }

    #[test]
    fn curl_url_must_name_a_host() {
        for cmd in [
            // An option this import does not know, with a value.
            "curl --some-new-option 5 https://api.test/x",
            "curl 5",
            "curl 10/x",
            "curl 'not a url'",
            "curl http://",
            "curl ftp://files.test/a",
            "curl api.test:port/x",
        ] {
            assert!(
                matches!(requests(cmd, None), Err(ApiDefError::Curl(_))),
                "{cmd}: {:?}",
                requests(cmd, None)
            );
        }
        for (cmd, host) in [
            ("curl localhost:8080/x", "localhost:8080"),
            ("curl 127.0.0.1/x", "127.0.0.1"),
            ("curl 'http://[::1]:8080/x'", "[::1]:8080"),
            ("curl HTTP://api.test/x", "api.test"),
            ("curl my_host.internal/x", "my_host.internal"),
        ] {
            let got = requests(cmd, None).unwrap_or_else(|e| panic!("{cmd}: {e}"));
            assert!(
                text_of(&got[0]).starts_with(&format!("GET /x HTTP/1.1\r\nHost: {host}\r\n")),
                "{cmd}: {}",
                text_of(&got[0])
            );
        }
        // With a base URL a command may name only the path.
        let got = requests("curl /v1/x", Some("https://api.test")).unwrap();
        assert!(text_of(&got[0]).starts_with("GET /v1/x HTTP/1.1\r\nHost: api.test\r\n"));
    }

    #[test]
    fn curl_data_files_are_not_read_or_sent_as_text() {
        let text = r#"curl https://api.test/a -d @body.json
curl https://api.test/b --data-binary @f.bin -d x=1
curl https://api.test/c --json @f.json
curl https://api.test/d --data-urlencode name@f.txt --data-urlencode '=a b' --data-urlencode @g.txt
curl https://api.test/e --data-raw @literal
curl https://api.test/f -F file=@up.png -F a=b --form-string c=@d
"#;
        let got = requests(text, None).unwrap();
        let body = |r: &ApiRequest| {
            let t = text_of(r);
            t.split_once("\r\n\r\n")
                .map(|(_, b)| b.to_string())
                .unwrap()
        };
        // The file's part of the body is empty, and a note says why.
        assert!(text_of(&got[0]).starts_with("POST /a HTTP/1.1"));
        assert!(text_of(&got[0]).contains("Content-Length: 0\r\n"));
        assert_eq!(body(&got[0]), "");
        assert_eq!(got[0].notes.len(), 1);
        assert!(
            got[0].notes[0].contains("-d @body.json") && got[0].notes[0].contains("local file"),
            "{:?}",
            got[0].notes
        );
        assert_eq!(body(&got[1]), "x=1");
        assert!(got[1].notes[0].contains("--data-binary @f.bin"));
        assert_eq!(body(&got[2]), "");
        assert!(text_of(&got[2]).contains("Content-Type: application/json\r\n"));
        assert!(got[2].notes[0].contains("--json @f.json"));
        assert_eq!(body(&got[3]), "name=&a%20b");
        assert_eq!(got[3].notes.len(), 2, "{:?}", got[3].notes);
        assert!(got[3].notes[0].contains("--data-urlencode name@f.txt"));
        // --data-raw and --form-string take `@` as text.
        assert_eq!(body(&got[4]), "@literal");
        assert!(got[4].notes.is_empty());
        assert_eq!(body(&got[5]), "file=&a=b&c=@d");
        assert_eq!(got[5].notes.len(), 1, "{:?}", got[5].notes);
        // No request carries a file name as its body.
        for r in &got[..4] {
            assert!(!body(r).contains('@'), "{}", text_of(r));
        }
    }

    #[test]
    fn curl_cookie_file_is_not_sent_as_a_cookie() {
        let got = requests(
            "curl -b cookies.txt https://api.test/x\ncurl -b 'sid=1; t=2' https://api.test/x",
            None,
        )
        .unwrap();
        assert!(!text_of(&got[0]).to_ascii_lowercase().contains("cookie"));
        assert!(
            got[0].notes.len() == 1 && got[0].notes[0].contains("-b cookies.txt"),
            "{:?}",
            got[0].notes
        );
        assert!(text_of(&got[1]).contains("Cookie: sid=1; t=2\r\n"));
        assert!(got[1].notes.is_empty());
    }

    #[test]
    fn curl_oauth2_bearer_and_upload_file() {
        let got = requests(
            "curl --oauth2-bearer tok123 https://api.test/me\n\
             curl -T report.pdf https://api.test/files/report.pdf\n\
             curl -X POST --upload-file report.pdf https://api.test/files",
            None,
        )
        .unwrap();
        let a = text_of(&got[0]);
        assert!(
            a.starts_with("GET /me HTTP/1.1") && a.contains("Authorization: Bearer tok123\r\n"),
            "{a}"
        );
        let b = text_of(&got[1]);
        assert!(
            b.starts_with("PUT /files/report.pdf HTTP/1.1")
                && !b.contains("report.pdf\r\n\r\nreport"),
            "{b}"
        );
        assert!(b.ends_with("\r\n\r\n"), "{b}");
        assert!(
            got[1].notes.len() == 1 && got[1].notes[0].contains("-T report.pdf"),
            "{:?}",
            got[1].notes
        );
        // -X wins over the method -T implies.
        assert!(text_of(&got[2]).starts_with("POST /files HTTP/1.1"));
        assert_eq!(got[2].notes.len(), 1);
    }

    fn text_of(r: &ApiRequest) -> String {
        String::from_utf8_lossy(&r.raw).into_owned()
    }

    const WSDL: &str = r#"<?xml version="1.0"?>
<definitions name="Quote" targetNamespace="http://quote.test/ns"
  xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:tns="http://quote.test/ns" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <types><xsd:schema targetNamespace="http://quote.test/ns">
    <xsd:element name="GetQuote"><xsd:complexType><xsd:sequence>
      <xsd:element name="symbol" type="xsd:string"/><xsd:element name="days" type="xsd:int"/>
    </xsd:sequence></xsd:complexType></xsd:element>
  </xsd:schema></types>
  <message name="GetQuoteIn"><part name="parameters" element="tns:GetQuote"/></message>
  <message name="PingIn"><part name="host" type="xsd:string"/></message>
  <portType name="QuotePort">
    <operation name="GetQuote"><input message="tns:GetQuoteIn"/></operation>
    <operation name="Ping"><input message="tns:PingIn"/></operation>
  </portType>
  <binding name="QuoteBinding" type="tns:QuotePort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetQuote"><soap:operation soapAction="urn:GetQuote"/></operation>
    <operation name="Ping"><soap:operation soapAction="urn:Ping"/></operation>
  </binding>
  <service name="QuoteService"><port name="QuotePort" binding="tns:QuoteBinding">
    <soap:address location="http://quote.test:8080/soap/quote"/></port></service>
</definitions>"#;

    #[test]
    fn wsdl_operations_become_soap_requests() {
        let got = requests(WSDL, None).unwrap();
        assert_eq!(
            got.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["SOAP GetQuote", "SOAP Ping"]
        );
        let q = text(&got[0]);
        assert!(q.starts_with("POST /soap/quote HTTP/1.1\r\nHost: quote.test:8080\r\nSOAPAction: \"urn:GetQuote\"\r\nContent-Type: text/xml; charset=utf-8\r\n"), "{q}");
        assert!(
            q.contains("<soap:Body><GetQuote xmlns=\"http://quote.test/ns\"><symbol>string</symbol><days>1</days></GetQuote></soap:Body>"),
            "{q}"
        );
        let p = text(&got[1]);
        assert!(
            p.contains("<Ping xmlns=\"http://quote.test/ns\"><host>string</host></Ping>"),
            "{p}"
        );
        let based = requests(WSDL, Some("https://127.0.0.1:9443")).unwrap();
        assert!(based[0].https && text(&based[0]).contains("Host: 127.0.0.1:9443\r\n"));
    }

    #[test]
    fn unreadable_definitions_say_why() {
        assert!(matches!(
            requests("openapi: 3.0.0\npaths: [\n", None),
            Err(ApiDefError::Yaml(_))
        ));
        assert!(matches!(
            requests("{\"a\":1}", None),
            Err(ApiDefError::Unknown(_))
        ));
        assert_eq!(
            requests(r#"{"openapi":"3.0.0","paths":{"/a":{"get":{}}}}"#, None),
            Err(ApiDefError::NoServer)
        );
        assert_eq!(
            requests(
                r#"{"openapi":"3.0.0","servers":[{"url":"https://a.test"}],"paths":{}}"#,
                None
            ),
            Err(ApiDefError::Empty)
        );
    }
}
