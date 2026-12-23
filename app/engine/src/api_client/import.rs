//! Importers beside Postman and OpenAPI: HAR, an Insomnia export, a Bruno
//! collection export, curl command lines and a raw HTTP request. Each makes
//! a [`Collection`]; no file the document names is read.

use serde_json::Value;
use webprobe_support::util;

use super::edit::{crlf_head, wrong_length};
use super::raw::{split_query, url_parts};
use super::{
    ApiClientError, Auth, AwsSigV4, Body, Collection, Folder, Grant, Item, OAuth2, Param, Part,
    PartValue, SavedRequest, import_openapi, import_postman,
};
use crate::api_defs::scalar;

/// What a document to import is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    Postman,
    OpenApi,
    Har,
    Insomnia,
    Bruno,
    Curl,
    Raw,
}

impl ImportFormat {
    pub const ALL: [ImportFormat; 7] = [
        ImportFormat::Postman,
        ImportFormat::OpenApi,
        ImportFormat::Har,
        ImportFormat::Insomnia,
        ImportFormat::Bruno,
        ImportFormat::Curl,
        ImportFormat::Raw,
    ];

    /// The name a tool call uses.
    pub fn id(self) -> &'static str {
        match self {
            ImportFormat::Postman => "postman",
            ImportFormat::OpenApi => "openapi",
            ImportFormat::Har => "har",
            ImportFormat::Insomnia => "insomnia",
            ImportFormat::Bruno => "bruno",
            ImportFormat::Curl => "curl",
            ImportFormat::Raw => "raw",
        }
    }

    pub fn parse(id: &str) -> Option<ImportFormat> {
        ImportFormat::ALL.into_iter().find(|f| f.id() == id)
    }
}

fn bad(format: &'static str, why: impl Into<String>) -> ApiClientError {
    ApiClientError::Import {
        format,
        why: why.into(),
    }
}

fn starts_like_curl(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .is_some_and(|l| l == "curl" || l.starts_with("curl "))
}

/// A request line: `METHOD target HTTP/x`.
fn starts_like_request(text: &str) -> bool {
    let line = text.lines().next().unwrap_or("").trim_end();
    let mut words = line.split(' ');
    words
        .next()
        .is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase() || b == b'-'))
        && words.next().is_some()
        && words.next().is_some_and(|v| v.starts_with("HTTP/"))
}

/// The format of `text`, from what it holds; OpenAPI (which may be YAML)
/// when nothing else fits.
pub fn detect_format(text: &str) -> ImportFormat {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if starts_like_curl(t) {
        return ImportFormat::Curl;
    }
    if starts_like_request(t) {
        return ImportFormat::Raw;
    }
    let Ok(doc) = serde_json::from_str::<Value>(t) else {
        return ImportFormat::OpenApi;
    };
    if doc.pointer("/log/entries").is_some() {
        ImportFormat::Har
    } else if doc.get("resources").is_some() && doc.get("__export_format").is_some() {
        ImportFormat::Insomnia
    } else if doc.get("info").is_some() && doc.get("item").is_some() {
        ImportFormat::Postman
    } else if doc.get("items").is_some_and(Value::is_array) && doc.get("name").is_some() {
        ImportFormat::Bruno
    } else {
        ImportFormat::OpenApi
    }
}

/// `text` as a collection, read as `format`.
pub fn import_collection(text: &str, format: ImportFormat) -> Result<Collection, ApiClientError> {
    match format {
        ImportFormat::Postman => import_postman(text),
        ImportFormat::OpenApi => import_openapi(text),
        ImportFormat::Har => har(text),
        ImportFormat::Insomnia => insomnia(text),
        ImportFormat::Bruno => bruno(text),
        ImportFormat::Curl => curl(text),
        ImportFormat::Raw => {
            let request = from_raw_http(text, None)?;
            Ok(Collection {
                name: "Pasted request".into(),
                items: vec![Item::Request(Box::new(request))],
                ..Collection::default()
            })
        }
    }
}

fn json_doc(text: &str, format: &'static str) -> Result<Value, ApiClientError> {
    serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| bad(format, e.to_string()))
}

fn field(v: &Value, key: &str) -> String {
    v.get(key).map(scalar).unwrap_or_default()
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> + use<'a> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

/// Whether a row is in use: `enabled` and `disabled` are both written.
fn in_use(v: &Value) -> bool {
    v.get("enabled").and_then(Value::as_bool) != Some(false)
        && v.get("disabled").and_then(Value::as_bool) != Some(true)
}

/// `{name, value}` rows, the usual shape of all these formats.
fn rows(v: &Value, key: &str) -> Vec<Param> {
    list(v, key)
        .map(|row| Param {
            name: field(row, "name"),
            value: field(row, "value"),
            enabled: in_use(row),
            description: field(row, "description"),
            no_value: false,
        })
        .collect()
}

// ----------------------------------------------------------------- curl

/// Curl command lines, read by the importer the API scan uses
/// (`api_defs`): `-X`, `-H`, the `-d` and `-F` forms, `-u`, `-b`, `-A`,
/// `-e`, `-G`, `-I` and the rest. A file a command names is not read.
fn curl(text: &str) -> Result<Collection, ApiClientError> {
    if !starts_like_curl(text.trim_start_matches('\u{feff}').trim_start()) {
        return Err(bad("curl", "it does not start with curl"));
    }
    let requests = crate::api_defs::requests(text, None).map_err(|e| bad("curl", e.to_string()))?;
    let items = requests
        .into_iter()
        .map(|r| {
            let parts = util::parse_http(&r.raw);
            let authority = util::get_header(&parts.headers, "host").unwrap_or_default();
            let authority = authority
                .rsplit_once('@')
                .map_or(authority.as_str(), |a| a.1);
            let (host, port) = crate::net::split_h_p(authority, if r.https { 443 } else { 80 });
            let mut saved = SavedRequest::from_raw(&r.raw, r.https, &host, port);
            saved.name = r.name;
            saved.description = r.notes.join("\n");
            Item::Request(Box::new(saved))
        })
        .collect();
    Ok(Collection {
        name: "Imported from curl".into(),
        items,
        ..Collection::default()
    })
}

// ------------------------------------------------------------- raw HTTP

/// A request as pasted: bare line feeds in the head are fine. The server is
/// the `Host` header's (or an absolute target's), over TLS unless `https`
/// says otherwise or the port is 80.
pub fn from_raw_http(text: &str, https: Option<bool>) -> Result<SavedRequest, ApiClientError> {
    let text = text.trim_start_matches(['\u{feff}', '\r', '\n', ' ']);
    if !starts_like_request(text) {
        return Err(bad(
            "raw HTTP",
            "the first line is not METHOD target HTTP/x",
        ));
    }
    let mut bytes = crlf_head(text).into_bytes();
    if util::find_sub(&bytes, b"\r\n\r\n").is_none() {
        while bytes.ends_with(b"\r") || bytes.ends_with(b"\n") {
            bytes.pop();
        }
        bytes.extend_from_slice(b"\r\n\r\n");
    }
    let parts = util::parse_http(&bytes);
    let target = parts.first.split(' ').nth(1).unwrap_or("");
    let (scheme, named, _) = url_parts(target);
    let authority = match scheme {
        Some(_) => named.to_string(),
        None => util::get_header(&parts.headers, "host")
            .ok_or_else(|| bad("raw HTTP", "there is no Host header"))?,
    };
    let tls = https.unwrap_or_else(|| match scheme {
        Some(s) => s.eq_ignore_ascii_case("https"),
        None => !authority.ends_with(":80"),
    });
    let (host, port) = crate::net::split_h_p(&authority, if tls { 443 } else { 80 });
    // Pasted text rarely has the right length.
    let body = bytes.len().saturating_sub(parts.head_len);
    if wrong_length(&bytes)
        || (body > 0
            && util::get_header(&parts.headers, "content-length").is_none()
            && util::get_header(&parts.headers, "transfer-encoding").is_none())
    {
        bytes = util::replace_or_add_header(&bytes, "Content-Length", &body.to_string());
    }
    let mut saved = SavedRequest::from_raw(&bytes, tls, &host, port);
    if saved.name.is_empty() {
        saved.name = "Pasted request".into();
    }
    Ok(saved)
}

// ------------------------------------------------------------------ HAR

/// The requests of a HAR, in a folder per host.
fn har(text: &str) -> Result<Collection, ApiClientError> {
    let doc = json_doc(text, "HAR")?;
    let entries = doc
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("HAR", "there is no log.entries list"))?;
    let mut folders: Vec<Folder> = Vec::new();
    for entry in entries {
        let Some(request) = entry.get("request") else {
            continue;
        };
        let full = field(request, "url");
        let (scheme, authority, rest) = url_parts(&full);
        if scheme.is_none() || authority.is_empty() {
            continue;
        }
        let authority = authority.to_string();
        let path = rest.split(['?', '#']).next().unwrap_or("");
        let (url, params) = split_query(&full);
        let headers: Vec<Param> = rows(request, "headers")
            .into_iter()
            .filter(|h| {
                !h.name.starts_with(':')
                    && !h.name.eq_ignore_ascii_case("content-length")
                    && !(h.name.eq_ignore_ascii_case("host")
                        && h.value.eq_ignore_ascii_case(&authority))
            })
            .collect();
        let body = match request.get("postData") {
            Some(data) => {
                let text = field(data, "text");
                let pairs = rows(data, "params");
                if !text.is_empty() {
                    Body::Raw {
                        text,
                        content_type: field(data, "mimeType"),
                    }
                } else if !pairs.is_empty() {
                    Body::Form { pairs }
                } else {
                    Body::None
                }
            }
            None => Body::None,
        };
        let method = field(request, "method");
        let saved = SavedRequest {
            name: format!("{method} {}", if path.is_empty() { "/" } else { path }),
            method,
            url,
            params,
            headers,
            body,
            // The headers carry whatever credentials were sent.
            auth: Auth::None,
            ..SavedRequest::default()
        };
        let at = match folders.iter().position(|f| f.name == authority) {
            Some(at) => at,
            None => {
                folders.push(Folder {
                    name: authority,
                    ..Folder::default()
                });
                folders.len() - 1
            }
        };
        folders[at].items.push(Item::Request(Box::new(saved)));
    }
    if folders.is_empty() {
        return Err(bad("HAR", "it holds no request with an absolute URL"));
    }
    Ok(Collection {
        name: "Imported from HAR".into(),
        items: folders.into_iter().map(Item::Folder).collect(),
        ..Collection::default()
    })
}

// ------------------------------------------------------------- Insomnia

/// Insomnia's `{{ _.name }}` as `{{name}}`.
fn insomnia_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i + 2]);
        rest = &rest[i + 2..];
        let Some(j) = rest.find("}}") else { break };
        let name = rest[..j].trim();
        out.push_str(name.strip_prefix("_.").unwrap_or(name));
        rest = &rest[j..];
    }
    out.push_str(rest);
    out
}

fn insomnia_grant(name: &str) -> Grant {
    match name {
        "password" => Grant::Password,
        "authorization_code" => Grant::AuthorizationCode,
        "refresh_token" => Grant::RefreshToken,
        _ => Grant::ClientCredentials,
    }
}

fn insomnia_auth(r: &Value) -> Auth {
    let Some(a) = r.get("authentication") else {
        return Auth::Inherit;
    };
    if a.get("disabled").and_then(Value::as_bool) == Some(true) {
        return Auth::None;
    }
    let get = |k: &str| field(a, k);
    match get("type").as_str() {
        "bearer" => Auth::Bearer {
            token: get("token"),
        },
        "basic" => Auth::Basic {
            username: get("username"),
            password: get("password"),
        },
        "digest" => Auth::Digest {
            username: get("username"),
            password: get("password"),
        },
        "apikey" => Auth::ApiKey {
            name: get("key"),
            value: get("value"),
            in_query: get("addTo") == "queryParams",
        },
        "iam" => Auth::AwsSigV4(Box::new(AwsSigV4 {
            access_key: get("accessKeyId"),
            secret_key: get("secretAccessKey"),
            session_token: get("sessionToken"),
            region: get("region"),
            service: get("service"),
        })),
        "oauth2" => Auth::OAuth2(Box::new(OAuth2 {
            grant: insomnia_grant(&get("grantType")),
            token_url: get("accessTokenUrl"),
            auth_url: get("authorizationUrl"),
            client_id: get("clientId"),
            client_secret: get("clientSecret"),
            username: get("username"),
            password: get("password"),
            scope: get("scope"),
            refresh_token: get("refreshToken"),
            client_in_body: a.get("credentialsInBody").and_then(Value::as_bool) == Some(true),
        })),
        _ => Auth::Inherit,
    }
}

fn graphql_body(text: &str) -> Body {
    let doc: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    let variables = match doc.get("variables") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(v) => v.to_string(),
    };
    Body::GraphQl {
        query: field(&doc, "query"),
        variables,
        operation_name: field(&doc, "operationName"),
    }
}

fn insomnia_body(r: &Value) -> Body {
    let Some(body) = r.get("body") else {
        return Body::None;
    };
    let mime = field(body, "mimeType");
    let text = field(body, "text");
    match mime.as_str() {
        "application/x-www-form-urlencoded" => Body::Form {
            pairs: rows(body, "params"),
        },
        "multipart/form-data" => Body::Multipart {
            parts: list(body, "params")
                .map(|p| Part {
                    name: field(p, "name"),
                    value: if field(p, "type") == "file" {
                        PartValue::File(field(p, "fileName"))
                    } else {
                        PartValue::Text(field(p, "value"))
                    },
                    content_type: String::new(),
                    enabled: in_use(p),
                    description: field(p, "description"),
                })
                .collect(),
        },
        "application/graphql" => graphql_body(&text),
        _ if !text.is_empty() => Body::Raw {
            text,
            content_type: mime,
        },
        _ => match field(body, "fileName") {
            path if !path.is_empty() => Body::BinaryFile { path },
            _ => Body::None,
        },
    }
}

/// The children of `parent`, in Insomnia's order. `depth` stops a document
/// whose parents form a loop.
fn insomnia_items(resources: &[Value], parent: &str, depth: usize) -> Vec<Item> {
    if depth > 32 {
        return Vec::new();
    }
    let mut children: Vec<&Value> = resources
        .iter()
        .filter(|r| field(r, "parentId") == parent)
        .collect();
    children.sort_by(|a, b| {
        let key = |v: &Value| v.get("metaSortKey").and_then(Value::as_f64).unwrap_or(0.0);
        key(a).total_cmp(&key(b))
    });
    children
        .into_iter()
        .filter_map(|r| match field(r, "_type").as_str() {
            "request_group" => Some(Item::Folder(Folder {
                name: field(r, "name"),
                description: field(r, "description"),
                auth: insomnia_auth(r),
                items: insomnia_items(resources, &field(r, "_id"), depth + 1),
                ..Folder::default()
            })),
            "request" => {
                let (url, mut params) = split_query(&field(r, "url"));
                params.extend(rows(r, "parameters"));
                let method = field(r, "method");
                Some(Item::Request(Box::new(SavedRequest {
                    name: field(r, "name"),
                    description: field(r, "description"),
                    method: if method.is_empty() {
                        "GET".into()
                    } else {
                        method
                    },
                    url,
                    params,
                    headers: rows(r, "headers")
                        .into_iter()
                        .filter(|h| !h.name.is_empty())
                        .collect(),
                    body: insomnia_body(r),
                    auth: insomnia_auth(r),
                    ..SavedRequest::default()
                })))
            }
            _ => None,
        })
        .collect()
}

/// An Insomnia v4 export: its workspaces' folders and requests, and the
/// base environment as the collection's variables.
fn insomnia(text: &str) -> Result<Collection, ApiClientError> {
    // Templates are rewritten in the text, where every field is at once.
    let doc = json_doc(&insomnia_text(text), "Insomnia export")?;
    let resources = doc
        .get("resources")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("Insomnia export", "there is no resources list"))?;
    let of_type = |kind: &'static str| resources.iter().filter(move |r| field(r, "_type") == kind);
    let workspaces: Vec<&Value> = of_type("workspace").collect();
    let mut items = Vec::new();
    let mut variables = Vec::new();
    for w in &workspaces {
        let id = field(w, "_id");
        let inner = insomnia_items(resources, &id, 0);
        if workspaces.len() > 1 {
            items.push(Item::Folder(Folder {
                name: field(w, "name"),
                items: inner,
                ..Folder::default()
            }));
        } else {
            items.extend(inner);
        }
        for env in of_type("environment").filter(|e| field(e, "parentId") == id) {
            if let Some(data) = env.get("data").and_then(Value::as_object) {
                variables.extend(data.iter().map(|(k, v)| Param::new(k.clone(), scalar(v))));
            }
        }
    }
    if items.is_empty() {
        return Err(bad("Insomnia export", "it holds no request"));
    }
    Ok(Collection {
        name: workspaces
            .first()
            .map_or_else(|| "Insomnia".into(), |w| field(w, "name")),
        variables,
        items,
        ..Collection::default()
    })
}

// ---------------------------------------------------------------- Bruno

fn bruno_auth(request: &Value) -> Auth {
    let Some(a) = request.get("auth") else {
        return Auth::Inherit;
    };
    let mode = field(a, "mode");
    let detail = a.get(mode.as_str()).unwrap_or(&Value::Null);
    let get = |k: &str| field(detail, k);
    match mode.as_str() {
        "none" => Auth::None,
        "bearer" => Auth::Bearer {
            token: get("token"),
        },
        "basic" => Auth::Basic {
            username: get("username"),
            password: get("password"),
        },
        "digest" => Auth::Digest {
            username: get("username"),
            password: get("password"),
        },
        "apikey" => Auth::ApiKey {
            name: get("key"),
            value: get("value"),
            in_query: get("placement") == "queryparams",
        },
        "awsv4" => Auth::AwsSigV4(Box::new(AwsSigV4 {
            access_key: get("accessKeyId"),
            secret_key: get("secretAccessKey"),
            session_token: get("sessionToken"),
            region: get("region"),
            service: get("service"),
        })),
        "oauth2" => Auth::OAuth2(Box::new(OAuth2 {
            grant: insomnia_grant(&get("grantType")),
            token_url: get("accessTokenUrl"),
            auth_url: get("authorizationUrl"),
            client_id: get("clientId"),
            client_secret: get("clientSecret"),
            username: get("username"),
            password: get("password"),
            scope: get("scope"),
            refresh_token: String::new(),
            client_in_body: get("credentialsPlacement") == "body",
        })),
        _ => Auth::Inherit,
    }
}

fn bruno_body(request: &Value) -> Body {
    let Some(body) = request.get("body") else {
        return Body::None;
    };
    let raw = |key: &str, content_type: &str| Body::Raw {
        text: field(body, key),
        content_type: content_type.into(),
    };
    match field(body, "mode").as_str() {
        "json" => raw("json", "application/json"),
        "text" => raw("text", "text/plain"),
        "xml" => raw("xml", "application/xml"),
        "formUrlEncoded" => Body::Form {
            pairs: rows(body, "formUrlEncoded"),
        },
        "multipartForm" => Body::Multipart {
            parts: list(body, "multipartForm")
                .map(|p| Part {
                    name: field(p, "name"),
                    value: if field(p, "type") == "file" {
                        let path = match p.get("value") {
                            Some(Value::Array(files)) => {
                                files.first().map(scalar).unwrap_or_default()
                            }
                            other => other.map(scalar).unwrap_or_default(),
                        };
                        PartValue::File(path)
                    } else {
                        PartValue::Text(field(p, "value"))
                    },
                    content_type: field(p, "contentType"),
                    enabled: in_use(p),
                    description: String::new(),
                })
                .collect(),
        },
        "graphql" => {
            let g = body.get("graphql").unwrap_or(&Value::Null);
            Body::GraphQl {
                query: field(g, "query"),
                variables: field(g, "variables"),
                operation_name: String::new(),
            }
        }
        _ => Body::None,
    }
}

fn bruno_items(holder: &Value, depth: usize) -> Vec<Item> {
    if depth > 32 {
        return Vec::new();
    }
    list(holder, "items")
        .filter_map(|item| {
            let name = field(item, "name");
            if field(item, "type") == "folder" {
                return Some(Item::Folder(Folder {
                    name,
                    items: bruno_items(item, depth + 1),
                    ..Folder::default()
                }));
            }
            let request = item.get("request")?;
            let (url, mut params) = split_query(&field(request, "url"));
            let listed = rows(request, "params");
            let is_path = |name: &str| {
                list(request, "params")
                    .any(|p| field(p, "type") == "path" && field(p, "name") == name)
            };
            let (path_variables, query): (Vec<Param>, Vec<Param>) =
                listed.into_iter().partition(|p| is_path(&p.name));
            // The list also holds the disabled ones, which the URL does not.
            if !query.is_empty() {
                params = query;
            }
            let method = field(request, "method");
            Some(Item::Request(Box::new(SavedRequest {
                name,
                description: field(request, "docs"),
                method: if method.is_empty() {
                    "GET".into()
                } else {
                    method
                },
                url,
                params,
                path_variables,
                headers: rows(request, "headers"),
                body: bruno_body(request),
                auth: bruno_auth(request),
                ..SavedRequest::default()
            })))
        })
        .collect()
}

/// A Bruno collection exported as one JSON file (its folder of `.bru` files
/// is not read).
fn bruno(text: &str) -> Result<Collection, ApiClientError> {
    let doc = json_doc(text, "Bruno collection")?;
    if !doc.get("items").is_some_and(Value::is_array) {
        return Err(bad("Bruno collection", "there is no items list"));
    }
    Ok(Collection {
        name: field(&doc, "name"),
        items: bruno_items(&doc, 0),
        ..Collection::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_client::all_requests;

    fn sent(r: &SavedRequest) -> String {
        String::from_utf8(r.to_raw(&Default::default()).unwrap()).unwrap()
    }

    #[test]
    fn a_har_becomes_requests_in_a_folder_per_host() {
        let doc = serde_json::json!({"log": {"entries": [
            {"request": {"method": "POST", "url": "https://api.test/v1/a?x=1",
                "headers": [{"name": ":authority", "value": "api.test"},
                    {"name": "Host", "value": "api.test"},
                    {"name": "X-A", "value": "1"},
                    {"name": "Content-Length", "value": "99"}],
                "postData": {"mimeType": "application/json", "text": "{\"n\":1}"}}},
            {"request": {"method": "GET", "url": "http://h.test:8080/b", "headers": []}},
        ]}})
        .to_string();
        assert_eq!(detect_format(&doc), ImportFormat::Har);
        let c = import_collection(&doc, ImportFormat::Har).unwrap();
        let all = all_requests(&c);
        assert_eq!(all[0].name, "api.test / POST /v1/a");
        assert_eq!(all[1].name, "h.test:8080 / GET /b");
        let text = sent(all[0].request);
        assert!(
            text.starts_with("POST /v1/a?x=1 HTTP/1.1\r\nHost: api.test\r\nX-A: 1\r\n"),
            "{text}"
        );
        assert!(
            text.ends_with("Content-Length: 7\r\n\r\n{\"n\":1}"),
            "{text}"
        );
    }

    #[test]
    fn an_insomnia_export_keeps_folders_variables_and_auth() {
        let doc = serde_json::json!({"_type": "export", "__export_format": 4, "resources": [
            {"_id": "w", "_type": "workspace", "name": "Shop"},
            {"_id": "g", "_type": "request_group", "parentId": "w", "name": "Users"},
            {"_id": "r", "_type": "request", "parentId": "g", "name": "me", "method": "GET",
                "url": "{{ _.base }}/me", "headers": [{"name": "X-A", "value": "{{_.a}}"}],
                "authentication": {"type": "bearer", "token": "{{ _.token }}"}},
            {"_id": "e", "_type": "environment", "parentId": "w", "data": {"base": "https://api.test"}},
        ]})
        .to_string();
        assert_eq!(detect_format(&doc), ImportFormat::Insomnia);
        let c = import_collection(&doc, ImportFormat::Insomnia).unwrap();
        assert_eq!(c.name, "Shop");
        assert_eq!(c.variables[0].value, "https://api.test");
        let all = all_requests(&c);
        assert_eq!(all[0].name, "Users / me");
        assert_eq!(all[0].request.url, "{{base}}/me");
        assert_eq!(all[0].request.headers[0].value, "{{a}}");
        assert_eq!(
            all[0].request.auth,
            Auth::Bearer {
                token: "{{token}}".into()
            }
        );
    }

    #[test]
    fn a_bruno_export_keeps_path_variables_and_the_body() {
        let doc = serde_json::json!({"name": "B", "version": "1", "items": [
            {"type": "folder", "name": "f", "items": [
                {"type": "http-request", "name": "one", "request": {
                    "method": "POST", "url": "https://api.test/u/:id?q=1",
                    "params": [{"name": "q", "value": "1", "type": "query", "enabled": true},
                        {"name": "id", "value": "7", "type": "path", "enabled": true}],
                    "headers": [],
                    "body": {"mode": "json", "json": "{}"},
                    "auth": {"mode": "none"}}}]}]})
        .to_string();
        assert_eq!(detect_format(&doc), ImportFormat::Bruno);
        let c = import_collection(&doc, ImportFormat::Bruno).unwrap();
        let text = sent(all_requests(&c)[0].request);
        assert!(text.starts_with("POST /u/7?q=1 HTTP/1.1\r\n"), "{text}");
        assert!(
            text.contains("Content-Type: application/json\r\n"),
            "{text}"
        );
    }

    #[test]
    fn curl_commands_are_read_with_their_common_flags() {
        let text = "curl -X PUT 'http://h.test:8080/a' -H 'X-A: 1' -d 'k=v' -A agent\ncurl https://api.test/b";
        assert_eq!(detect_format(text), ImportFormat::Curl);
        let c = import_collection(text, ImportFormat::Curl).unwrap();
        let all = all_requests(&c);
        assert_eq!(all.len(), 2);
        let first = sent(all[0].request);
        assert!(
            first.starts_with("PUT /a HTTP/1.1\r\nHost: h.test:8080\r\n"),
            "{first}"
        );
        assert!(
            first.contains("X-A: 1\r\n") && first.ends_with("k=v"),
            "{first}"
        );
        assert_eq!(all[1].request.url, "https://api.test/b");
    }

    #[test]
    fn a_pasted_request_gets_crlf_a_length_and_a_server() {
        let text = "POST /login HTTP/1.1\nHost: api.test\nContent-Length: 999\n\nuser=a";
        assert_eq!(detect_format(text), ImportFormat::Raw);
        let r = from_raw_http(text, None).unwrap();
        assert_eq!(r.url, "https://api.test/login");
        assert!(
            sent(&r).ends_with("Content-Length: 6\r\n\r\nuser=a"),
            "{}",
            sent(&r)
        );
        let plain = from_raw_http("GET /x HTTP/1.1\nHost: h.test:80", None).unwrap();
        assert!(plain.url.starts_with("http://h.test"), "{}", plain.url);
        assert!(from_raw_http("hello", None).is_err());
        assert!(from_raw_http("GET /x HTTP/1.1\n\n", None).is_err());
    }
}
