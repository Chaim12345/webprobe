//! OpenAPI 3.x and Swagger 2.0 as a collection that keeps the definition's
//! structure: a folder per tag, named operations, parameters, bodies and
//! auth. (`api_defs` flattens the same documents into requests to scan, and
//! its document reading and example values are reused here.)

use super::{
    ApiClientError, Auth, Body, Collection, Folder, Item, Param, Part, PartValue, SavedRequest,
};
use crate::api_defs::{deref, example, scalar, yaml_document};
use serde_json::{Map, Value, json};

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

const URLENCODED: &str = "application/x-www-form-urlencoded";
const MULTIPART: &str = "multipart/form-data";

fn text(v: &Value, key: &str) -> String {
    v.get(key).map(scalar).unwrap_or_default()
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool) == Some(true)
}

fn media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn is_json(content_type: &str) -> bool {
    let media = media_type(content_type);
    media == "application/json" || media.ends_with("+json") || media == "*/*"
}

// ------------------------------------------------------------- examples

/// The first of a parameter's or media type's `examples`.
fn first_example(doc: &Value, holder: &Value) -> Option<Value> {
    holder
        .get("examples")?
        .as_object()?
        .values()
        .find_map(|e| deref(doc, e).get("value").cloned())
}

/// The value the definition itself gives a parameter. Nothing is made up:
/// an empty field tells the tester there is something to fill in.
fn declared_value(doc: &Value, param: &Value) -> Option<Value> {
    let schema = deref(doc, param.get("schema").unwrap_or(param));
    param
        .get("example")
        .cloned()
        .or_else(|| first_example(doc, param))
        .or_else(|| schema.get("example").cloned())
        .or_else(|| schema.get("default").cloned())
        .or_else(|| param.get("default").cloned())
}

/// A schema's properties, `allOf` branches included.
fn properties<'a>(doc: &'a Value, schema: &'a Value, depth: usize) -> Vec<(&'a String, &'a Value)> {
    let schema = deref(doc, schema);
    let mut out: Vec<(&String, &Value)> = schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|p| p.iter().collect())
        .unwrap_or_default();
    if depth < 6 {
        for branch in list(schema, "allOf") {
            out.extend(properties(doc, branch, depth + 1));
        }
    }
    out
}

fn is_binary(doc: &Value, schema: &Value) -> bool {
    let schema = deref(doc, schema);
    text(schema, "format") == "binary"
        || text(schema, "type") == "file"
        || text(schema, "contentMediaType") == "application/octet-stream"
}

// ----------------------------------------------------------------- auth

/// A name usable inside `{{...}}`.
fn variable_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The auth a `security` requirement list asks for. Only the first scheme of
/// the first alternative is taken: a request has one auth.
fn security_auth(doc: &Value, security: Option<&Value>) -> Auth {
    let Some(requirements) = security.and_then(Value::as_array) else {
        return Auth::Inherit;
    };
    let Some(name) = requirements
        .iter()
        .filter_map(Value::as_object)
        .find_map(|r| r.keys().next())
    else {
        return Auth::None;
    };
    let Some(scheme) = doc
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .or_else(|| doc.get("securityDefinitions"))
        .and_then(|schemes| schemes.get(name.as_str()))
        .map(|s| deref(doc, s))
    else {
        return Auth::Other {
            postman: json!({ "securityScheme": name }),
        };
    };
    let kind = text(scheme, "type");
    let http = text(scheme, "scheme").to_ascii_lowercase();
    let place = text(scheme, "in");
    let basic = || Auth::Basic {
        username: "{{username}}".into(),
        password: "{{password}}".into(),
    };
    match (kind.as_str(), http.as_str()) {
        ("http", "bearer") => Auth::Bearer {
            token: "{{bearerToken}}".into(),
        },
        ("http", "basic") | ("basic", _) => basic(),
        ("apiKey", _) if place == "header" || place == "query" => Auth::ApiKey {
            name: text(scheme, "name"),
            value: format!("{{{{{}}}}}", variable_name(name)),
            in_query: place == "query",
        },
        _ => Auth::Other {
            postman: scheme.clone(),
        },
    }
}

// --------------------------------------------------------------- bodies

fn media_example(doc: &Value, media: &Value) -> Option<Value> {
    media
        .get("example")
        .cloned()
        .or_else(|| first_example(doc, media))
}

/// A text body from the definition's example, else a skeleton of its schema.
fn raw_body(
    doc: &Value,
    content_type: &str,
    given: Option<Value>,
    schema: Option<&Value>,
) -> Body {
    let content_type = if content_type == "*/*" {
        "application/json"
    } else {
        content_type
    };
    let pretty = |v: &Value| serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string());
    let body = match (given, schema) {
        // An example written as text is the body itself.
        (Some(Value::String(s)), _) => s,
        (Some(v), _) => pretty(&v),
        (None, Some(schema)) => {
            let v = example(doc, schema, 0);
            match v {
                _ if is_json(content_type) => pretty(&v),
                Value::String(s) => s,
                Value::Null => String::new(),
                other => other.to_string(),
            }
        }
        (None, None) => String::new(),
    };
    Body::Raw {
        text: body,
        content_type: content_type.to_string(),
    }
}

/// The named fields of a form body with their values and descriptions.
fn form_fields(doc: &Value, given: Option<Value>, schema: &Value) -> Vec<Param> {
    let value = given.unwrap_or_else(|| example(doc, schema, 0));
    let described = properties(doc, schema, 0);
    let describe = |name: &str| {
        described
            .iter()
            .find(|(k, _)| k.as_str() == name)
            .map(|(_, p)| text(deref(doc, p), "description"))
            .unwrap_or_default()
    };
    match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(name, v)| Param {
                description: describe(name),
                ..Param::new(name.clone(), scalar(v))
            })
            .collect(),
        Value::String(encoded) => encoded
            .split('&')
            .filter_map(|p| p.split_once('='))
            .map(|(k, v)| Param::new(k, v))
            .collect(),
        _ => Vec::new(),
    }
}

fn multipart_body(doc: &Value, media: &Value) -> Body {
    let schema = media.get("schema").unwrap_or(&Value::Null);
    let given = media_example(doc, media);
    let parts = properties(doc, schema, 0)
        .into_iter()
        .map(|(name, property)| {
            let property = deref(doc, property);
            let file = is_binary(doc, property)
                || property
                    .get("items")
                    .is_some_and(|i| is_binary(doc, i));
            let value = if file {
                PartValue::File(String::new())
            } else {
                let v = given
                    .as_ref()
                    .and_then(|g| g.get(name.as_str()))
                    .cloned()
                    .unwrap_or_else(|| example(doc, property, 0));
                PartValue::Text(scalar(&v))
            };
            Part {
                name: name.clone(),
                value,
                content_type: media
                    .get("encoding")
                    .and_then(|e| e.get(name.as_str()))
                    .map(|e| text(e, "contentType"))
                    .unwrap_or_default(),
                enabled: true,
                description: text(property, "description"),
            }
        })
        .collect();
    Body::Multipart { parts }
}

/// The first content type that is `wanted`, with its media object.
fn pick<'a>(
    content: &'a Map<String, Value>,
    wanted: impl Fn(&str) -> bool,
) -> Option<(&'a String, &'a Value)> {
    content.iter().find(|(ct, _)| wanted(ct))
}

/// An OpenAPI 3 `requestBody`, in the content type a tester would pick.
fn request_body(doc: &Value, op: &Value) -> Body {
    let Some(content) = op
        .get("requestBody")
        .map(|r| deref(doc, r))
        .and_then(|r| r.get("content"))
        .and_then(Value::as_object)
    else {
        return Body::None;
    };
    let Some((content_type, media)) = pick(content, is_json)
        .or_else(|| pick(content, |ct| media_type(ct) == URLENCODED))
        .or_else(|| pick(content, |ct| media_type(ct) == MULTIPART))
        .or_else(|| pick(content, |ct| media_type(ct).ends_with("xml")))
        .or_else(|| pick(content, |ct| media_type(ct) == "text/plain"))
        .or_else(|| content.iter().next())
    else {
        return Body::None;
    };
    let schema = media.get("schema");
    if media_type(content_type) == URLENCODED {
        return Body::Form {
            pairs: form_fields(
                doc,
                media_example(doc, media),
                schema.unwrap_or(&Value::Null),
            ),
        };
    }
    if media_type(content_type) == MULTIPART {
        return multipart_body(doc, media);
    }
    let given = media_example(doc, media);
    let binary = schema.is_some_and(|s| is_binary(doc, s))
        || media_type(content_type) == "application/octet-stream";
    if binary && given.is_none() {
        return Body::BinaryFile {
            path: String::new(),
        };
    }
    raw_body(doc, content_type, given, schema)
}

/// A Swagger 2 body, which is spelled as parameters.
fn swagger_body(doc: &Value, op: &Value, params: &[&Value]) -> Body {
    let consumes: Vec<String> = list(op, "consumes")
        .chain(
            list(doc, "consumes").filter(|_| op.get("consumes").is_none()),
        )
        .map(scalar)
        .collect();
    if let Some(body) = params.iter().find(|p| text(p, "in") == "body") {
        let content_type = consumes
            .iter()
            .find(|c| is_json(c))
            .or_else(|| consumes.first())
            .map_or("application/json", String::as_str);
        return raw_body(doc, content_type, None, body.get("schema"));
    }
    let fields: Vec<&&Value> = params
        .iter()
        .filter(|p| text(p, "in") == "formData")
        .collect();
    if fields.is_empty() {
        return Body::None;
    }
    let value = |p: &Value| scalar(&declared_value(doc, p).unwrap_or(Value::Null));
    let has_file = fields.iter().any(|p| text(p, "type") == "file");
    if has_file || consumes.iter().any(|c| media_type(c) == MULTIPART) {
        let parts = fields
            .iter()
            .map(|p| Part {
                name: text(p, "name"),
                value: if text(p, "type") == "file" {
                    PartValue::File(String::new())
                } else {
                    PartValue::Text(value(p))
                },
                content_type: String::new(),
                enabled: true,
                description: text(p, "description"),
            })
            .collect();
        return Body::Multipart { parts };
    }
    Body::Form {
        pairs: fields
            .iter()
            .map(|p| Param {
                description: text(p, "description"),
                ..Param::new(text(p, "name"), value(p))
            })
            .collect(),
    }
}

// ----------------------------------------------------------- operations

/// A path as a URL template: a segment that is one `{name}` becomes `:name`
/// (a path variable), and a name inside a longer segment becomes
/// `{{name}}`, which only a variable can fill. Returns both sets of names.
fn path_template(path: &str) -> (String, Vec<String>, Vec<String>) {
    let mut segments = Vec::new();
    let mut whole = Vec::new();
    let mut inside = Vec::new();
    for segment in path.split('/') {
        let name = segment
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .filter(|s| !s.contains(['{', '}']));
        if let Some(name) = name {
            whole.push(name.to_string());
            segments.push(format!(":{name}"));
            continue;
        }
        let mut rest = segment;
        let mut out = String::new();
        while let Some((before, after)) = rest.split_once('{') {
            let Some((name, tail)) = after.split_once('}') else {
                break;
            };
            out.push_str(before);
            out.push_str(&format!("{{{{{name}}}}}"));
            inside.push(name.to_string());
            rest = tail;
        }
        out.push_str(rest);
        segments.push(out);
    }
    (segments.join("/"), whole, inside)
}

/// The path item's parameters with the operation's own over them.
fn parameters<'a>(doc: &'a Value, item: &'a Value, op: &'a Value) -> Vec<&'a Value> {
    let mut out: Vec<&Value> = Vec::new();
    for p in list(item, "parameters").chain(list(op, "parameters")) {
        let p = deref(doc, p);
        out.retain(|q| !(text(q, "name") == text(p, "name") && text(q, "in") == text(p, "in")));
        out.push(p);
    }
    out
}

fn operation(
    doc: &Value,
    path: &str,
    method: &str,
    item: &Value,
    op: &Value,
    variables: &mut Vec<Param>,
) -> SavedRequest {
    let params = parameters(doc, item, op);
    let (template, whole, inside) = path_template(path);
    let declared = |name: &str| {
        params
            .iter()
            .copied()
            .find(|p| text(p, "in") == "path" && text(p, "name") == name)
    };
    let path_value = |name: &str| {
        let param = declared(name);
        Param {
            description: param.map(|p| text(p, "description")).unwrap_or_default(),
            ..Param::new(
                name,
                scalar(
                    &param
                        .and_then(|p| declared_value(doc, p))
                        .unwrap_or(Value::Null),
                ),
            )
        }
    };
    for name in &inside {
        if !variables.iter().any(|v| v.name == *name) {
            variables.push(path_value(name));
        }
    }
    let path_variables = whole.iter().map(|name| path_value(name)).collect();

    let mut query = Vec::new();
    let mut headers = Vec::new();
    let mut cookies: Vec<(String, bool)> = Vec::new();
    for p in &params {
        let name = text(p, "name");
        let value = declared_value(doc, p);
        let row = |value: &Value| Param {
            enabled: flag(p, "required"),
            description: text(p, "description"),
            ..Param::new(name.clone(), scalar(value))
        };
        match text(p, "in").as_str() {
            "query" => match &value {
                // The default style of a list is one parameter per value.
                Some(Value::Array(values)) if !values.is_empty() => {
                    query.extend(values.iter().map(&row));
                }
                v => query.push(row(v.as_ref().unwrap_or(&Value::Null))),
            },
            // The specification says to ignore these three.
            "header"
                if !["accept", "content-type", "authorization"]
                    .contains(&name.to_ascii_lowercase().as_str()) =>
            {
                headers.push(row(value.as_ref().unwrap_or(&Value::Null)));
            }
            "cookie" => cookies.push((
                format!("{name}={}", scalar(value.as_ref().unwrap_or(&Value::Null))),
                flag(p, "required"),
            )),
            _ => {}
        }
    }
    if !cookies.is_empty() {
        // One header: the required cookies, or all of them, switched off.
        let required = cookies.iter().any(|(_, required)| *required);
        let pairs: Vec<&str> = cookies
            .iter()
            .filter(|(_, r)| *r || !required)
            .map(|(pair, _)| pair.as_str())
            .collect();
        headers.push(Param {
            enabled: required,
            ..Param::new("Cookie", pairs.join("; "))
        });
    }

    let method = method.to_ascii_uppercase();
    let name = [text(op, "summary"), text(op, "operationId")]
        .into_iter()
        .find(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{method} {path}"));
    let body = if doc.get("swagger").is_some() {
        swagger_body(doc, op, &params)
    } else {
        request_body(doc, op)
    };
    SavedRequest {
        name,
        description: text(op, "description"),
        method,
        url: format!("{{{{baseUrl}}}}{template}"),
        params: query,
        path_variables,
        headers,
        body,
        auth: security_auth(doc, op.get("security")),
        ..SavedRequest::default()
    }
}

/// The first server's URL, with its variables' defaults; for Swagger 2 the
/// scheme, host and base path.
fn base_url(doc: &Value) -> String {
    let url = if doc.get("swagger").is_some() {
        let base_path = text(doc, "basePath");
        match doc.get("host").and_then(Value::as_str) {
            Some(host) => {
                let scheme = list(doc, "schemes")
                    .find(|s| s.as_str() == Some("https"))
                    .or_else(|| list(doc, "schemes").next())
                    .map_or_else(|| "https".to_string(), scalar);
                format!("{scheme}://{host}{base_path}")
            }
            None => base_path,
        }
    } else {
        let server = list(doc, "servers").next();
        let mut url = server.map(|s| text(s, "url")).unwrap_or_default();
        let variables: Option<&Map<String, Value>> = server
            .and_then(|s| s.get("variables"))
            .and_then(Value::as_object);
        for (name, v) in variables.into_iter().flatten() {
            url = url.replace(&format!("{{{name}}}"), &text(v, "default"));
        }
        url
    };
    url.trim_end_matches('/').to_string()
}

/// An OpenAPI 3.x or Swagger 2.0 document, JSON or YAML, as a collection.
pub fn import_openapi(document: &str) -> Result<Collection, ApiClientError> {
    let t = document.trim_start_matches('\u{feff}');
    let doc: Value = match serde_json::from_str(t) {
        Ok(v) => v,
        Err(_) => yaml_document(t).map_err(|e| ApiClientError::Yaml(e.to_string()))?,
    };
    if doc.get("openapi").is_none() && doc.get("swagger").is_none() {
        return Err(ApiClientError::NotOpenApi("no openapi or swagger key"));
    }
    let paths = doc
        .get("paths")
        .and_then(Value::as_object)
        .ok_or(ApiClientError::NotOpenApi("no paths object"))?;

    // Folders in the order the document lists its tags, then as met.
    let mut folders: Vec<Folder> = list(&doc, "tags")
        .map(|tag| Folder {
            name: text(tag, "name"),
            description: text(tag, "description"),
            ..Folder::default()
        })
        .collect();
    let mut untagged = Vec::new();
    let mut variables = vec![Param::new("baseUrl", base_url(&doc))];
    for (path, item) in paths {
        let item = deref(&doc, item);
        for method in METHODS {
            let Some(op) = item.get(method) else { continue };
            let request = Item::Request(Box::new(operation(
                &doc,
                path,
                method,
                item,
                op,
                &mut variables,
            )));
            let Some(tag) = list(op, "tags").next().map(scalar) else {
                untagged.push(request);
                continue;
            };
            match folders.iter_mut().find(|f| f.name == tag) {
                Some(folder) => folder.items.push(request),
                None => folders.push(Folder {
                    name: tag,
                    items: vec![request],
                    ..Folder::default()
                }),
            }
        }
    }
    let mut items: Vec<Item> = folders
        .into_iter()
        .filter(|f| !f.items.is_empty())
        .map(Item::Folder)
        .collect();
    items.append(&mut untagged);

    let info = doc.get("info").unwrap_or(&Value::Null);
    let title = text(info, "title");
    Ok(Collection {
        name: if title.is_empty() { "API".into() } else { title },
        description: text(info, "description"),
        variables,
        auth: security_auth(&doc, doc.get("security")),
        items,
        ..Collection::default()
    })
}
