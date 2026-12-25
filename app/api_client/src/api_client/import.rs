//! Importers beside Postman and OpenAPI: HAR, an Insomnia export, a Bruno
//! collection export, curl command lines and a raw HTTP request. Each makes
//! a [`Collection`]; no file the document names is read.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use webprobe_support::util;

use super::edit::{crlf_head, wrong_length};
use super::raw::{split_query, url_parts};
use super::{
    ApiClientError, Auth, AwsSigV4, Body, Collection, Folder, Grant, Item, OAuth2, Param, Part,
    PartValue, SavedRequest, counts, import_openapi, import_postman, insomnia_v5,
};
use crate::api_defs::{scalar, yaml_document};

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
        return if insomnia_v5::is_v5_text(t) {
            ImportFormat::Insomnia
        } else {
            ImportFormat::OpenApi
        };
    };
    if doc.pointer("/log/entries").is_some() {
        ImportFormat::Har
    } else if insomnia_v5::is_v5(&doc)
        || (doc.get("resources").is_some() && doc.get("__export_format").is_some())
    {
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

/// How many items a note names.
const NAMED: usize = 5;
/// Folders inside folders at most.
const MAX_DEPTH: usize = 32;

/// What an import leaves out, with the names of what it is about: one line
/// for each kind, however many items have it.
#[derive(Default)]
struct Notes(Vec<(String, Vec<String>)>);

impl Notes {
    fn add(&mut self, what: impl Into<String>, of: &str) {
        let what = what.into();
        let of = if of.is_empty() { "(no name)" } else { of };
        match self.0.iter_mut().find(|(known, _)| *known == what) {
            Some((_, names)) => names.push(of.to_string()),
            None => self.0.push((what, vec![of.to_string()])),
        }
    }

    fn lines(self) -> Vec<String> {
        self.0
            .into_iter()
            .map(|(what, names)| {
                let shown = names[..names.len().min(NAMED)].join(", ");
                match names.len().saturating_sub(NAMED) {
                    0 => format!("{what}: {shown}"),
                    more => format!("{what}: {shown} and {more} more"),
                }
            })
            .collect()
    }
}

/// Give every request under `items` the headers of the folder or collection
/// they are in, but for those the request sets itself: this model keeps
/// headers on requests only.
fn push_headers(items: &mut [Item], headers: &[Param]) {
    for item in items {
        match item {
            Item::Folder(f) => push_headers(&mut f.items, headers),
            Item::Request(r) => {
                let missing: Vec<Param> = headers
                    .iter()
                    .filter(|h| {
                        !r.headers
                            .iter()
                            .any(|own| own.enabled && own.name.eq_ignore_ascii_case(&h.name))
                    })
                    .cloned()
                    .collect();
                r.headers.extend(missing);
            }
        }
    }
}

/// An auth of a kind there is nothing for. Sending what is above it instead
/// would be another request than the document's, so none is sent.
fn unknown_auth(kind: &str, of: &str, notes: &mut Notes) -> Auth {
    notes.add(
        format!("{kind} auth is not supported, so no credential is sent"),
        of,
    );
    Auth::None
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
                !(h.name.starts_with(':')
                    || h.name.eq_ignore_ascii_case("content-length")
                    || h.name.eq_ignore_ascii_case("host")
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

/// The variable that Insomnia calls `name`: `_.a.b` and `_['a'].b` are both
/// `a.b`, as [`insomnia_variables`] names it.
fn insomnia_name(name: &str) -> String {
    match name.strip_prefix('_') {
        Some(path) if path.starts_with(['.', '[']) => {
            let mut path = path.to_string();
            for quote in ["'", "\""] {
                path = path
                    .replace(&format!("[{quote}"), ".")
                    .replace(&format!("{quote}]"), "");
            }
            path.trim_start_matches('.').to_string()
        }
        _ => name.to_string(),
    }
}

/// The values of an environment, each under its path: Insomnia's templates
/// reach into objects and lists.
fn insomnia_variables(path: &str, value: &Value, out: &mut Vec<Param>) {
    match value {
        Value::Object(o) => {
            for (key, inner) in o {
                let path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                insomnia_variables(&path, inner, out);
            }
        }
        Value::Array(items) => {
            for (i, inner) in items.iter().enumerate() {
                insomnia_variables(&format!("{path}[{i}]"), inner, out);
            }
        }
        value => out.push(Param::new(path, scalar(value))),
    }
}

/// Rewrite the templates in every text of `v`.
fn insomnia_templates(v: &mut Value) {
    match v {
        Value::String(s) if s.contains("{{") => *s = insomnia_text(s),
        Value::Array(items) => items.iter_mut().for_each(insomnia_templates),
        Value::Object(o) => o.values_mut().for_each(insomnia_templates),
        _ => {}
    }
}

/// Insomnia's `{{ _.name }}` as `{{name}}`.
fn insomnia_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i + 2]);
        rest = &rest[i + 2..];
        let Some(j) = rest.find("}}") else { break };
        out.push_str(&insomnia_name(rest[..j].trim()));
        rest = &rest[j..];
    }
    out.push_str(rest);
    out
}

/// The grant both Insomnia and Bruno call `name`.
fn grant(name: &str, of: &str, notes: &mut Notes) -> Grant {
    if !matches!(
        name,
        "" | "client_credentials" | "password" | "authorization_code" | "refresh_token"
    ) {
        notes.add(
            format!("the OAuth 2.0 grant {name} is not supported and became client credentials"),
            of,
        );
    }
    match name {
        "password" => Grant::Password,
        "authorization_code" => Grant::AuthorizationCode,
        "refresh_token" => Grant::RefreshToken,
        _ => Grant::ClientCredentials,
    }
}

fn insomnia_auth(r: &Value, of: &str, notes: &mut Notes) -> Auth {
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
        // #2025: the signature schemes Insomnia has.
        "oauth1" => {
            let method = get("signatureMethod");
            Auth::OAuth1(Box::new(crate::signing::OAuth1 {
                consumer_key: get("consumerKey"),
                consumer_secret: get("consumerSecret"),
                token: get("tokenKey"),
                token_secret: get("tokenSecret"),
                signature_method: if method.is_empty() {
                    "HMAC-SHA1".into()
                } else {
                    method
                },
                private_key: get("privateKey"),
                realm: get("realm"),
                version: true,
                body_hash: a.get("includeBodyHash").and_then(Value::as_bool) == Some(true),
                in_query: false,
                callback: get("callback"),
                verifier: get("verifier"),
            }))
        }
        "hawk" => {
            let algorithm = get("algorithm");
            Auth::Hawk(Box::new(crate::signing::Hawk {
                id: get("id"),
                key: get("key"),
                algorithm: if algorithm.is_empty() {
                    "sha256".into()
                } else {
                    algorithm
                },
                payload_hash: a.get("validatePayload").and_then(Value::as_bool) == Some(true),
                ext: get("ext"),
                ..crate::signing::Hawk::default()
            }))
        }
        "oauth2" => Auth::OAuth2(Box::new(OAuth2 {
            grant: grant(&get("grantType"), of, notes),
            token_url: get("accessTokenUrl"),
            auth_url: get("authorizationUrl"),
            client_id: get("clientId"),
            client_secret: get("clientSecret"),
            username: get("username"),
            password: get("password"),
            scope: get("scope"),
            refresh_token: get("refreshToken"),
            client_in_body: a.get("credentialsInBody").and_then(Value::as_bool) == Some(true),
            ..OAuth2::default()
        })),
        "" => Auth::Inherit,
        "none" => Auth::None,
        kind => unknown_auth(kind, of, notes),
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

/// An Insomnia export being read.
struct Insomnia<'a> {
    /// The resources by the id of what they are in.
    inside: BTreeMap<String, Vec<&'a Value>>,
    /// The ids whose content has been taken. Each is taken once: in a broken
    /// file, folders that share an id or are inside themselves would
    /// otherwise be read again and again.
    taken: BTreeSet<String>,
    notes: Notes,
}

impl<'a> Insomnia<'a> {
    fn new(resources: &'a [Value]) -> Insomnia<'a> {
        let mut inside: BTreeMap<String, Vec<&'a Value>> = BTreeMap::new();
        for r in resources {
            inside.entry(field(r, "parentId")).or_default().push(r);
        }
        Insomnia {
            inside,
            taken: BTreeSet::new(),
            notes: Notes::default(),
        }
    }

    /// What is in the folder or workspace `id`, which is called `name`, in
    /// Insomnia's order.
    fn items(&mut self, id: &str, name: &str, depth: usize) -> Vec<Item> {
        let Some(children) = self.inside.get(id) else {
            return Vec::new();
        };
        if depth > MAX_DEPTH {
            self.notes.add(
                format!("folders more than {MAX_DEPTH} deep were left empty"),
                name,
            );
            return Vec::new();
        }
        if !self.taken.insert(id.to_string()) {
            self.notes.add(
                "folders with an id that another one has were left empty",
                name,
            );
            return Vec::new();
        }
        let mut children = children.clone();
        children.sort_by(|a, b| {
            let key = |v: &Value| v.get("metaSortKey").and_then(Value::as_f64).unwrap_or(0.0);
            key(a).total_cmp(&key(b))
        });
        children
            .into_iter()
            .filter_map(|r| self.item(r, depth))
            .collect()
    }

    /// The auth and the headers of `r`, a request or what requests are in.
    fn shared(&mut self, r: &Value, name: &str) -> (Auth, Vec<Param>) {
        let written = |key: &str| !field(r, key).trim().is_empty();
        if written("preRequestScript") || written("afterResponseScript") {
            self.notes.add(
                "scripts are written for Insomnia and were not carried over",
                name,
            );
        }
        let mut headers = rows(r, "headers");
        headers.retain(|h| !h.name.is_empty());
        (insomnia_auth(r, name, &mut self.notes), headers)
    }

    fn item(&mut self, r: &Value, depth: usize) -> Option<Item> {
        let name = field(r, "name");
        let kind = field(r, "_type");
        if !matches!(kind.as_str(), "request_group" | "request") {
            if kind.ends_with("_request") {
                self.notes.add(
                    format!("requests of the type {kind} are not supported and were left out"),
                    &name,
                );
            }
            return None;
        }
        let (auth, headers) = self.shared(r, &name);
        if kind == "request_group" {
            let environment = r.get("environment").and_then(Value::as_object);
            if environment.is_some_and(|e| !e.is_empty()) {
                self.notes
                    .add("the environment of a folder was not carried over", &name);
            }
            let mut items = self.items(&field(r, "_id"), &name, depth + 1);
            push_headers(&mut items, &headers);
            return Some(Item::Folder(Folder {
                name,
                description: field(r, "description"),
                auth,
                items,
                ..Folder::default()
            }));
        }
        let (url, mut params) = split_query(&field(r, "url"));
        params.extend(rows(r, "parameters"));
        let method = field(r, "method");
        Some(Item::Request(Box::new(SavedRequest {
            name,
            description: field(r, "description"),
            method: if method.is_empty() {
                "GET".into()
            } else {
                method
            },
            url,
            params,
            path_variables: rows(r, "pathParameters"),
            headers,
            body: insomnia_body(r),
            auth,
            ..SavedRequest::default()
        })))
    }
}

/// An Insomnia export, v4 or v5: its workspaces' folders and requests, and
/// the base environment as the collection's variables.
fn insomnia(text: &str) -> Result<Collection, ApiClientError> {
    let text = text.trim_start_matches('\u{feff}');
    let mut doc = if insomnia_v5::is_v5_text(text) {
        yaml_document(text).map_err(|e| bad("Insomnia export", e.to_string()))?
    } else {
        json_doc(text, "Insomnia export")?
    };
    if insomnia_v5::is_v5(&doc) {
        if let Some(api) = insomnia_v5::only_document(&doc) {
            return import_openapi(&api.to_string());
        }
        doc = insomnia_v5::as_v4(doc);
    }
    insomnia_templates(&mut doc);
    let resources = doc
        .get("resources")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("Insomnia export", "there is no resources list"))?;
    let of_type = |kind: &'static str| resources.iter().filter(move |r| field(r, "_type") == kind);
    let workspaces: Vec<&Value> = of_type("workspace").collect();
    let mut export = Insomnia::new(resources);
    let mut collection = Collection::default();
    for w in &workspaces {
        let (id, name) = (field(w, "_id"), field(w, "name"));
        let mut items = export.items(&id, &name, 0);
        let (auth, headers) = export.shared(w, &name);
        push_headers(&mut items, &headers);
        if collection.name.is_empty() {
            collection.name.clone_from(&name);
        }
        let description = field(w, "description");
        if workspaces.len() > 1 {
            collection.items.push(Item::Folder(Folder {
                name,
                description,
                auth,
                items,
                ..Folder::default()
            }));
        } else {
            collection.description = description;
            collection.auth = auth;
            collection.items = items;
        }
        for env in of_type("environment").filter(|e| field(e, "parentId") == id) {
            if let Some(data) = env.get("data").filter(|d| d.is_object()) {
                insomnia_variables("", data, &mut collection.variables);
            }
        }
    }
    if collection.items.is_empty() {
        return Err(bad("Insomnia export", "it holds no request"));
    }
    if collection.name.is_empty() {
        collection.name = "Insomnia".into();
    }
    let mut notes = export.notes;
    for jar in of_type("cookie_jar").filter(|j| list(j, "cookies").next().is_some()) {
        notes.add("cookies were not carried over", &field(jar, "name"));
    }
    let base: BTreeSet<String> = workspaces.iter().map(|w| field(w, "_id")).collect();
    for env in of_type("environment").filter(|e| !base.contains(&field(e, "parentId"))) {
        notes.add(
            "environments beside the base one were not carried over: add them under Environments",
            &field(env, "name"),
        );
    }
    let lost = of_type("request")
        .count()
        .saturating_sub(counts(&collection.items).1);
    if lost > 0 {
        notes.add(
            "requests whose folder is missing or could not be read were left out",
            &lost.to_string(),
        );
    }
    collection.import_notes = notes.lines();
    Ok(collection)
}

// ---------------------------------------------------------------- Bruno

fn bruno_auth(request: &Value, of: &str, notes: &mut Notes) -> Auth {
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
            grant: grant(&get("grantType"), of, notes),
            token_url: get("accessTokenUrl"),
            auth_url: get("authorizationUrl"),
            client_id: get("clientId"),
            client_secret: get("clientSecret"),
            username: get("username"),
            password: get("password"),
            scope: get("scope"),
            refresh_token: String::new(),
            client_in_body: get("credentialsPlacement") == "body",
            ..OAuth2::default()
        })),
        "" | "inherit" => Auth::Inherit,
        kind => unknown_auth(kind, of, notes),
    }
}

/// The kinds of body [`bruno_body`] reads.
const BRUNO_BODIES: [&str; 8] = [
    "",
    "none",
    "json",
    "text",
    "xml",
    "formUrlEncoded",
    "multipartForm",
    "graphql",
];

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

/// What a Bruno collection or folder sets for the requests in it.
fn bruno_root(holder: &Value) -> &Value {
    let root = holder.get("root").unwrap_or(&Value::Null);
    root.get("request").unwrap_or(root)
}

fn bruno_headers(root: &Value) -> Vec<Param> {
    rows(root, "headers")
        .into_iter()
        .filter(|h| !h.name.is_empty())
        .collect()
}

/// Note what `r` (a request, or what a folder or the collection sets) has
/// that no field here holds. `variables` says whether its own variables are
/// among that.
fn bruno_left_out(r: &Value, of: &str, variables: bool, notes: &mut Notes) {
    let written = |path: &str| {
        r.pointer(path)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    };
    let any = |path: &str| {
        r.pointer(path)
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty())
    };
    if written("/script/req") || written("/script/res") || written("/tests") || any("/assertions") {
        notes.add(
            "scripts, tests and assertions are written for Bruno and were not carried over",
            of,
        );
    }
    if variables && any("/vars/req") {
        notes.add(
            "variables of a folder or a request were not carried over",
            of,
        );
    }
    if any("/vars/res") {
        notes.add("variables set from a response were not carried over", of);
    }
}

fn bruno_folder(item: &Value, name: String, depth: usize, notes: &mut Notes) -> Folder {
    let root = bruno_root(item);
    bruno_left_out(root, &name, true, notes);
    let auth = bruno_auth(root, &name, notes);
    // Bruno does not agree with itself on a folder whose mode is "none".
    // Folder auth came with v2.0.0, and up to v3.5.3 such a folder was passed
    // over, so its requests took the credential above it. Since v4.0.0 the
    // desktop app sends them with none (`mergeAuth` in
    // packages/bruno-electron/src/utils/collection.js, changed by
    // github.com/usebruno/bruno/pull/8027), while its command line still
    // passes the folder over in v4.4.0 (packages/bruno-cli/src/utils/
    // collection.js). An export does not say which was meant, so "none" is
    // taken at its word: no request gets a credential its author may have
    // switched off.
    if root.pointer("/auth/mode").and_then(Value::as_str) == Some("none") {
        notes.add(
            "a folder's auth is none, so its requests that inherit were imported without the \
             collection's credential (Bruno before 4.0 used it; set the folder to inherit for that)",
            &name,
        );
    }
    let mut items = bruno_items(item, &name, depth + 1, notes);
    push_headers(&mut items, &bruno_headers(root));
    Folder {
        name,
        description: item.pointer("/root/docs").map(scalar).unwrap_or_default(),
        auth,
        items,
        ..Folder::default()
    }
}

/// The items of `holder`, which is called `of`.
fn bruno_items(holder: &Value, of: &str, depth: usize, notes: &mut Notes) -> Vec<Item> {
    if depth > MAX_DEPTH {
        if list(holder, "items").next().is_some() {
            notes.add(
                format!("folders more than {MAX_DEPTH} deep were left empty"),
                of,
            );
        }
        return Vec::new();
    }
    list(holder, "items")
        .filter_map(|item| {
            let name = field(item, "name");
            let kind = field(item, "type");
            if kind == "folder" {
                return Some(Item::Folder(bruno_folder(item, name, depth, notes)));
            }
            let Some(request) = item.get("request") else {
                notes.add(
                    format!("items of the type {kind} hold no request and were left out"),
                    &name,
                );
                return None;
            };
            bruno_left_out(request, &name, true, notes);
            let body = request.pointer("/body/mode").map(scalar);
            let body = body.unwrap_or_default();
            if !BRUNO_BODIES.contains(&body.as_str()) {
                notes.add(
                    format!("a body of the kind {body} is not supported and was left out"),
                    &name,
                );
            }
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
            let auth = bruno_auth(request, &name, notes);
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
                auth,
                ..SavedRequest::default()
            })))
        })
        .collect()
}

/// A Bruno collection exported as one JSON file (its folder of `.bru` files
/// is not read), with the auth, headers and variables its root sets.
fn bruno(text: &str) -> Result<Collection, ApiClientError> {
    let doc = json_doc(text, "Bruno collection")?;
    if !doc.get("items").is_some_and(Value::is_array) {
        return Err(bad("Bruno collection", "there is no items list"));
    }
    let name = field(&doc, "name");
    let mut notes = Notes::default();
    let root = bruno_root(&doc);
    let auth = bruno_auth(root, &name, &mut notes);
    bruno_left_out(root, &name, false, &mut notes);
    let mut items = bruno_items(&doc, &name, 0, &mut notes);
    push_headers(&mut items, &bruno_headers(root));
    for environment in list(&doc, "environments") {
        notes.add(
            "environments were not carried over: add them under Environments",
            &field(environment, "name"),
        );
    }
    Ok(Collection {
        description: doc.pointer("/root/docs").map(scalar).unwrap_or_default(),
        variables: rows(root.get("vars").unwrap_or(&Value::Null), "req"),
        auth,
        items,
        import_notes: notes.lines(),
        name,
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
    fn an_insomnia_import_says_what_it_leaves_out() {
        let request = |id: &str, parent: &str, auth: &str| {
            serde_json::json!({"_id": id, "_type": "request", "parentId": parent, "name": id,
                "method": "GET", "url": "https://api.test/a", "authentication": {"type": auth}})
        };
        let doc = serde_json::json!({"_type": "export", "__export_format": 4, "resources": [
            {"_id": "w", "_type": "workspace", "name": "Shop"},
            {"_id": "g", "_type": "request_group", "parentId": "w", "name": "Users",
                "environment": {"a": 1}, "headers": [{"name": "X-A", "value": "1"}],
                "authentication": {"type": "bearer", "token": "{{ _.grant }}"}},
            request("signed", "g", "asap"),
            request("open", "g", "none"),
            request("plain", "g", ""),
            request("orphan", "gone", ""),
            {"_id": "e", "_type": "environment", "parentId": "w", "data": {"b": "2"}},
            {"_id": "s", "_type": "environment", "parentId": "e", "name": "Staging", "data": {"b": "3"}},
        ]})
        .to_string();
        let c = import_collection(&doc, ImportFormat::Insomnia).unwrap();
        let all = all_requests(&c);
        assert_eq!(all[0].request.auth, Auth::None);
        assert_eq!(all[1].request.auth, Auth::None);
        assert_eq!(all[2].request.auth, Auth::Inherit);
        assert_eq!(all[2].request.headers, [Param::new("X-A", "1")]);
        assert_eq!(c.variables, [Param::new("b", "2")]);
        let notes = c.import_notes.join("\n");
        for said in [
            "asap auth is not supported, so no credential is sent: signed",
            "the environment of a folder was not carried over: Users",
            "Environments: Staging",
            "were left out: 1",
        ] {
            assert!(notes.contains(said), "{said} in {notes}");
        }
    }

    /// #2025: Insomnia's Hawk and OAuth 1 auths are kept, not dropped.
    #[test]
    fn an_insomnia_import_keeps_hawk_and_oauth_1() {
        let doc = serde_json::json!({"_type": "export", "__export_format": 4, "resources": [
            {"_id": "w", "_type": "workspace", "name": "Shop"},
            {"_id": "h", "_type": "request", "parentId": "w", "name": "h", "method": "GET",
                "url": "https://api.test/a", "authentication": {"type": "hawk", "id": "dh37",
                "key": "{{ _.hawk }}", "algorithm": "sha256", "ext": "x", "validatePayload": true}},
            {"_id": "o", "_type": "request", "parentId": "w", "name": "o", "method": "GET",
                "url": "https://api.test/a", "authentication": {"type": "oauth1",
                "consumerKey": "ck", "consumerSecret": "cs", "tokenKey": "tk",
                "tokenSecret": "ts", "signatureMethod": "HMAC-SHA256", "realm": "r"}},
        ]})
        .to_string();
        let c = import_collection(&doc, ImportFormat::Insomnia).unwrap();
        let all = all_requests(&c);
        let Auth::Hawk(hawk) = &all[0].request.auth else {
            panic!("{:?}", all[0].request.auth)
        };
        assert_eq!((hawk.id.as_str(), hawk.ext.as_str()), ("dh37", "x"));
        assert!(hawk.payload_hash && hawk.key.contains("hawk"), "{hawk:?}");
        let Auth::OAuth1(oauth) = &all[1].request.auth else {
            panic!("{:?}", all[1].request.auth)
        };
        assert_eq!(
            (oauth.consumer_key.as_str(), oauth.token.as_str()),
            ("ck", "tk")
        );
        assert_eq!(oauth.signature_method, "HMAC-SHA256");
        assert_eq!(
            (oauth.token_secret.as_str(), oauth.realm.as_str()),
            ("ts", "r")
        );
        assert!(!c.import_notes.join("\n").contains("not supported"));
    }

    /// Folders that share an id and are inside themselves: read again at
    /// each level, 4 of them would be 4^32 items.
    #[test]
    fn a_broken_insomnia_file_does_not_hang_the_import() {
        let folder = |parent: &str| serde_json::json!({"_id": "g", "_type": "request_group", "parentId": parent, "name": "f"});
        let mut resources = vec![
            serde_json::json!({"_id": "w", "_type": "workspace", "name": "Shop"}),
            folder("w"),
            serde_json::json!({"_id": "r", "_type": "request", "parentId": "g", "name": "a",
                "url": "https://api.test/a"}),
        ];
        resources.extend((0..4).map(|_| folder("g")));
        let doc = serde_json::json!({"__export_format": 4, "resources": resources}).to_string();
        let c = import_collection(&doc, ImportFormat::Insomnia).unwrap();
        assert_eq!(all_requests(&c).len(), 1, "nothing is read twice");
        assert!(
            c.import_notes[0].contains("left empty: f, f, f, f"),
            "{:?}",
            c.import_notes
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
    fn a_bruno_export_keeps_what_its_root_and_folders_set() {
        let request = |name: &str, auth: &str, headers: serde_json::Value| {
            serde_json::json!({"type": "http", "name": name, "request": {
                "method": "GET", "url": "{{base}}/a", "headers": headers,
                "auth": {"mode": auth}}})
        };
        let doc = serde_json::json!({"name": "B", "version": "1",
        "root": {
            "docs": "About B",
            "request": {
                "auth": {"mode": "bearer", "bearer": {"token": "{{grant}}"}},
                "headers": [{"name": "X-Team", "value": "red", "enabled": true},
                    {"name": "X-Where", "value": "root", "enabled": true}],
                "vars": {"req": [{"name": "base", "value": "https://api.test", "enabled": true}]},
                "script": {"req": "bru.setVar('a', 1)"}}},
        "environments": [{"name": "Lab", "variables": []}],
        "items": [
            request("one", "inherit", serde_json::json!([
                {"name": "x-team", "value": "blue", "enabled": true}])),
            {"type": "folder", "name": "f",
                "root": {"request": {
                    "auth": {"mode": "none"},
                    "headers": [{"name": "X-Where", "value": "folder", "enabled": true}],
                    "vars": {"req": [{"name": "v", "value": "1", "enabled": true}]}}},
                "items": [
                    request("two", "inherit", serde_json::json!([])),
                    request("three", "ntlm", serde_json::json!([]))]},
        ]})
        .to_string();
        let c = import_collection(&doc, ImportFormat::Bruno).unwrap();
        assert_eq!(c.description, "About B");
        assert_eq!(c.variables, [Param::new("base", "https://api.test")]);
        let all = all_requests(&c);
        let bearer = Auth::Bearer {
            token: "{{grant}}".into(),
        };
        assert_eq!(all[0].auth(&c), bearer);
        assert_eq!(all[1].auth(&c), Auth::None);
        assert_eq!(all[2].auth(&c), Auth::None);
        let headers = |at: usize| -> Vec<(&str, &str)> {
            all[at]
                .request
                .headers
                .iter()
                .map(|h| (h.name.as_str(), h.value.as_str()))
                .collect()
        };
        assert_eq!(headers(0), [("x-team", "blue"), ("X-Where", "root")]);
        assert_eq!(headers(1), [("X-Where", "folder"), ("X-Team", "red")]);
        let notes = c.import_notes.join("\n");
        for said in [
            "carried over: B",
            "a request were not carried over: f",
            "ntlm auth is not supported, so no credential is sent: three",
            "Environments: Lab",
        ] {
            assert!(notes.contains(said), "{said} in {notes}");
        }
    }

    /// The document of a collection with a bearer token and one folder of
    /// this auth mode, whose request inherits.
    fn bruno_folder_of_mode(mode: &str) -> Collection {
        let doc = serde_json::json!({"name": "B", "version": "1",
            "root": {"request": {"auth": {"mode": "bearer", "bearer": {"token": "{{grant}}"}}}},
            "items": [{"type": "folder", "name": "open",
                "root": {"request": {"auth": {"mode": mode}}},
                "items": [{"type": "http", "name": "a", "request": {
                    "method": "GET", "url": "https://api.test/a", "auth": {"mode": "inherit"}}}]}]})
        .to_string();
        import_collection(&doc, ImportFormat::Bruno).unwrap()
    }

    #[test]
    fn a_bruno_folder_of_mode_none_keeps_the_collections_credential_out() {
        let c = bruno_folder_of_mode("none");
        assert_eq!(all_requests(&c)[0].auth(&c), Auth::None);
        let notes = c.import_notes.join("\n");
        assert!(
            notes.contains("without the collection's credential") && notes.ends_with(": open"),
            "{notes}"
        );
    }

    #[test]
    fn a_bruno_folder_of_mode_inherit_takes_the_collections_credential() {
        let c = bruno_folder_of_mode("inherit");
        let bearer = Auth::Bearer {
            token: "{{grant}}".into(),
        };
        assert_eq!(all_requests(&c)[0].auth(&c), bearer);
        assert!(c.import_notes.is_empty(), "{:?}", c.import_notes);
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
