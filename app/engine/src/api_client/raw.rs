//! A saved request as an HTTP/1.1 message, and back.

use super::auth::hmac_sign;
use super::{ApiClientError, Auth, Body, Param, Part, PartValue, SavedRequest};
use crate::api_workbench::{Vars, apply_auth_noted, resolve};
use serde_json::{Map, Value};
use webprobe_support::util;

/// Reads the file a multipart part or a binary body names.
pub type ReadFile<'a> = &'a dyn Fn(&str) -> std::io::Result<Vec<u8>>;

/// The default: a collection from someone else may name any path, so no
/// file is read unless the caller says how.
fn no_files(_: &str) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
}

/// The scheme (if written), authority and the rest (path, query, fragment)
/// of a URL.
pub(super) fn url_parts(url: &str) -> (Option<&str>, &str, &str) {
    // A "://" inside a query (`?next=https://x`) is not the scheme's.
    let head = url.split(['/', '?', '#']).next().unwrap_or(url);
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) if head.strip_suffix(':') == Some(s) => (Some(s), r),
        _ => (None, url),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    (scheme, &rest[..end], &rest[end..])
}

/// A URL split at its query: the URL without it (a fragment stays) and the
/// parameters as written.
pub(super) fn split_query(url: &str) -> (String, Vec<Param>) {
    let (main, fragment) = match url.find('#') {
        Some(i) => url.split_at(i),
        None => (url, ""),
    };
    let Some((base, query)) = main.split_once('?') else {
        return (url.to_string(), Vec::new());
    };
    let params = if query.is_empty() {
        Vec::new()
    } else {
        query
            .split('&')
            .map(|p| match p.split_once('=') {
                Some((k, v)) => Param::new(k, v),
                None => Param {
                    no_value: true,
                    ..Param::new(p, "")
                },
            })
            .collect()
    };
    (format!("{base}{fragment}"), params)
}

/// Percent-encode only what would break the request line or change where a
/// parameter ends: a payload is otherwise sent as typed.
fn wire_encode(s: &str, also: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b > 0x20 && b < 0x7f && !also.contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `url` with each `:name` path segment that has a value replaced.
fn fill_path(url: &str, variables: &[Param]) -> String {
    let (_, _, rest) = url_parts(url);
    let (head, path) = url.split_at(url.len() - rest.len());
    let end = path.find(['?', '#']).unwrap_or(path.len());
    let (path, tail) = path.split_at(end);
    let filled: Vec<&str> = path
        .split('/')
        .map(|segment| {
            segment
                .strip_prefix(':')
                .and_then(|name| {
                    variables
                        .iter()
                        .find(|v| v.enabled && v.name == name && !v.value.is_empty())
                })
                .map_or(segment, |v| v.value.as_str())
        })
        .collect();
    format!("{head}{}{tail}", filled.join("/"))
}

/// Where a URL points: TLS, the authority as written (without user info)
/// and the path and query.
fn target_of(url: &str) -> Result<(bool, &str, &str), ApiClientError> {
    let bad = || ApiClientError::BadUrl(url.to_string());
    let (scheme, authority, rest) = url_parts(url);
    let https = match scheme {
        Some(s) if s.eq_ignore_ascii_case("https") || s.eq_ignore_ascii_case("wss") => true,
        Some(s) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("ws") => false,
        Some(_) => return Err(bad()),
        // As Postman does with a URL that names no scheme.
        None => false,
    };
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if authority.is_empty() || authority.contains(['{', ' ']) {
        return Err(bad());
    }
    Ok((https, authority, rest))
}

fn host_and_port(authority: &str, https: bool) -> Option<(String, u16)> {
    let default = if https { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        // An IPv6 address without a port ends in "]".
        Some((h, p)) if !p.ends_with(']') => (h, p.parse().ok()?),
        _ => (authority, default),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Some((host.to_string(), port))
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A urlencoded body as pairs; None when decoding would lose bytes.
fn form_pairs(text: &str) -> Option<Vec<Param>> {
    let decode = |s: &str| {
        let out = util::url_decode(&s.replace('+', " "));
        (!out.contains('\u{fffd}')).then_some(out)
    };
    text.split('&')
        .map(|p| match p.split_once('=') {
            Some((k, v)) => Some(Param::new(decode(k)?, decode(v)?)),
            None => Some(Param {
                no_value: true,
                ..Param::new(decode(p)?, "")
            }),
        })
        .collect()
}

/// The structured form of a request, or None for one whose structure would
/// not say what the bytes say (bare line feeds, a malformed header, chunked
/// or doubled lengths, a binary body): those are tests in themselves and
/// stay raw.
fn parse(bytes: &[u8], https: bool, authority: &str) -> Option<SavedRequest> {
    let head_end = util::find_sub(bytes, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&bytes[..head_end]).ok()?;
    let body = &bytes[head_end + 4..];
    let mut lines = head.split("\r\n");
    if head.split("\r\n").any(|l| l.contains(['\r', '\n', '\0'])) {
        return None;
    }
    let mut first = lines.next()?.split(' ');
    let (method, target, version) = (first.next()?, first.next()?, first.next()?);
    if first.next().is_some()
        || !is_token(method)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0" | "HTTP/2")
    {
        return None;
    }
    let url = if target.starts_with('/') {
        let scheme = if https { "https" } else { "http" };
        format!("{scheme}://{authority}{target}")
    } else if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else {
        return None;
    };
    let mut headers = Vec::new();
    let mut lengths = 0;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if !is_token(name) || name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            lengths += 1;
            continue;
        }
        headers.push(Param::new(name, value.trim_matches([' ', '\t'])));
    }
    if lengths > 1 {
        return None;
    }
    // The one Host header that only repeats the URL is left to the URL, so
    // that editing the URL moves the request.
    let named = url_parts(&url).1.to_string();
    let is_host = |h: &Param| h.name.eq_ignore_ascii_case("host");
    if headers.iter().filter(|h| is_host(h)).count() == 1 {
        headers.retain(|h| !(is_host(h) && h.value.eq_ignore_ascii_case(&named)));
    }
    let body = if body.is_empty() {
        Body::None
    } else {
        let text = std::str::from_utf8(body).ok()?;
        let content_type = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map_or("", |h| h.value.as_str());
        let media = content_type.split(';').next().unwrap_or("").trim();
        let form = media
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            .then(|| form_pairs(text))
            .flatten();
        match form {
            Some(pairs) => Body::Form { pairs },
            None => Body::Raw {
                text: text.to_string(),
                content_type: content_type.to_string(),
            },
        }
    };
    let (url, params) = split_query(&url);
    let path = url_parts(&url).2;
    Some(SavedRequest {
        name: format!("{method} {}", if path.is_empty() { "/" } else { path }),
        method: method.to_string(),
        url,
        params,
        headers,
        body,
        // An imported request carries its credentials in its headers; a
        // folder's auth must not replace them.
        auth: Auth::None,
        ..SavedRequest::default()
    })
}

struct Built {
    bytes: Vec<u8>,
    content_type: String,
}

fn read(path: &str, read_file: ReadFile<'_>) -> Result<Vec<u8>, ApiClientError> {
    read_file(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => ApiClientError::FileNotAllowed(path.to_string()),
        _ => ApiClientError::File {
            path: path.to_string(),
            why: e.to_string(),
        },
    })
}

/// A name inside a quoted `Content-Disposition` value, as browsers write it.
fn quoted(s: &str) -> String {
    s.replace('"', "%22")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// The boundary a `Content-Type` value names.
fn boundary_of(content_type: &str) -> Option<String> {
    content_type.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        let v = v.trim_matches('"');
        (k.eq_ignore_ascii_case("boundary") && !v.is_empty()).then(|| v.to_string())
    })
}

fn multipart(
    parts: &[Part],
    boundary: Option<String>,
    vars: &Vars,
    read_file: ReadFile<'_>,
) -> Result<Built, ApiClientError> {
    let mut pieces = Vec::new();
    for part in parts.iter().filter(|p| p.enabled) {
        let mut disposition = format!(
            "Content-Disposition: form-data; name=\"{}\"",
            quoted(&resolve(&part.name, vars))
        );
        let mut content_type = resolve(&part.content_type, vars);
        let data = match &part.value {
            PartValue::Text(text) => resolve(text, vars).into_bytes(),
            PartValue::File(path) => {
                let path = resolve(path, vars);
                let file = std::path::Path::new(&path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                disposition.push_str(&format!("; filename=\"{}\"", quoted(&file)));
                if content_type.is_empty() {
                    content_type = "application/octet-stream".into();
                }
                read(&path, read_file)?
            }
        };
        let mut head = format!("{disposition}\r\n");
        if !content_type.is_empty() {
            head.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        head.push_str("\r\n");
        pieces.push((head, data));
    }
    let boundary = boundary.unwrap_or_else(|| {
        // Fixed, so the same request is the same bytes each time; lengthened
        // in the unlikely case that a part contains it.
        let mut b = String::from("----WebProbeFormBoundary7MA4YWxk");
        while pieces
            .iter()
            .any(|(_, data)| util::find_sub(data, b.as_bytes()).is_some())
        {
            b.push('x');
        }
        b
    });
    let mut bytes = Vec::new();
    for (head, data) in &pieces {
        bytes.extend_from_slice(format!("--{boundary}\r\n{head}").as_bytes());
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok(Built {
        bytes,
        content_type: format!("multipart/form-data; boundary={boundary}"),
    })
}

fn build_body(
    body: &Body,
    header_type: Option<&str>,
    vars: &Vars,
    read_file: ReadFile<'_>,
) -> Result<Option<Built>, ApiClientError> {
    let built = |bytes: Vec<u8>, content_type: &str| {
        Some(Built {
            bytes,
            content_type: content_type.to_string(),
        })
    };
    Ok(match body {
        Body::None => None,
        Body::Raw { text, content_type } => {
            let content_type = if content_type.is_empty() {
                "text/plain"
            } else {
                content_type
            };
            built(resolve(text, vars).into_bytes(), content_type)
        }
        Body::Form { pairs } => {
            let encoded: Vec<String> = pairs
                .iter()
                .filter(|p| p.enabled)
                .map(|p| {
                    let name = util::encode_url_param(&resolve(&p.name, vars));
                    if p.no_value {
                        name
                    } else {
                        let value = util::encode_url_param(&resolve(&p.value, vars));
                        format!("{name}={value}")
                    }
                })
                .collect();
            built(
                encoded.join("&").into_bytes(),
                "application/x-www-form-urlencoded",
            )
        }
        Body::Multipart { parts } => Some(multipart(
            parts,
            header_type.and_then(boundary_of),
            vars,
            read_file,
        )?),
        Body::GraphQl {
            query,
            variables,
            operation_name,
        } => {
            let mut doc = Map::new();
            doc.insert("query".into(), Value::String(resolve(query, vars)));
            let variables = resolve(variables, vars);
            if !variables.trim().is_empty() {
                let v = serde_json::from_str(&variables)
                    .map_err(|e| ApiClientError::GraphQlVariables(e.to_string()))?;
                doc.insert("variables".into(), v);
            }
            let operation_name = resolve(operation_name, vars);
            if !operation_name.is_empty() {
                doc.insert("operationName".into(), Value::String(operation_name));
            }
            built(
                Value::Object(doc).to_string().into_bytes(),
                "application/json",
            )
        }
        Body::BinaryFile { path } => built(
            read(&resolve(path, vars), read_file)?,
            "application/octet-stream",
        ),
    })
}

impl SavedRequest {
    /// The structured form of a message captured or typed for
    /// `host`:`port`, with the bytes kept. One that cannot be structured
    /// keeps only its target and its bytes.
    pub fn from_raw(bytes: &[u8], https: bool, host: &str, port: u16) -> SavedRequest {
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let default_port: u16 = if https { 443 } else { 80 };
        let authority = if port == default_port {
            host
        } else {
            format!("{host}:{port}")
        };
        let mut out = parse(bytes, https, &authority).unwrap_or_else(|| {
            let scheme = if https { "https" } else { "http" };
            SavedRequest {
                url: format!("{scheme}://{authority}"),
                auth: Auth::None,
                ..SavedRequest::default()
            }
        });
        out.raw = Some(bytes.to_vec());
        out
    }

    /// Whether the kept bytes still say what the structured fields say.
    /// Comparing, rather than a flag that every edit must remember to set,
    /// means no edit can be silently left out of what is sent.
    fn raw_is_current(&self, raw: &[u8]) -> bool {
        if self.method.is_empty() {
            return true;
        }
        let Ok((https, authority, _)) = target_of(&self.url) else {
            return false;
        };
        parse(raw, https, authority).is_some_and(|p| {
            p.method == self.method
                && p.url == self.url
                && p.params == self.params
                && p.headers == self.headers
                && p.body == self.body
                && p.auth == self.auth
                && self.path_variables.is_empty()
        })
    }

    /// TLS, host and port to send this request to.
    pub fn destination(&self, vars: &Vars) -> Result<(bool, String, u16), ApiClientError> {
        let url = resolve(&fill_path(&self.url, &self.path_variables), vars);
        let (https, authority, _) = target_of(&url)?;
        let (host, port) =
            host_and_port(authority, https).ok_or_else(|| ApiClientError::BadUrl(url.clone()))?;
        Ok((https, host, port))
    }

    /// The HTTP/1.1 request to send. Kept bytes are returned untouched
    /// (`{{` can be part of a payload); otherwise variables are resolved
    /// and the request's own auth is applied. No file is read: see
    /// [`SavedRequest::to_raw_with`].
    pub fn to_raw(&self, vars: &Vars) -> Result<Vec<u8>, ApiClientError> {
        self.to_raw_with(vars, &Auth::None, &no_files)
    }

    /// [`SavedRequest::to_raw`], with the auth of the folder or collection
    /// above (for a request that inherits) and a way to read the files the
    /// body names.
    pub fn to_raw_with(
        &self,
        vars: &Vars,
        inherited: &Auth,
        read_file: ReadFile<'_>,
    ) -> Result<Vec<u8>, ApiClientError> {
        if let Some(raw) = &self.raw
            && self.raw_is_current(raw)
        {
            return Ok(raw.clone());
        }
        let method = if self.method.is_empty() {
            "GET".to_string()
        } else {
            resolve(&self.method, vars)
        };
        let url = resolve(&fill_path(&self.url, &self.path_variables), vars);
        let (_, authority, rest) = target_of(&url)?;
        let rest = rest.split('#').next().unwrap_or("");
        let mut target = wire_encode(rest, &[]);
        if !target.starts_with('/') {
            target.insert(0, '/');
        }
        let query: Vec<String> = self
            .params
            .iter()
            .filter(|p| p.enabled)
            .map(|p| {
                let name = wire_encode(&resolve(&p.name, vars), b"&=#");
                if p.no_value {
                    name
                } else {
                    format!("{name}={}", wire_encode(&resolve(&p.value, vars), b"&#"))
                }
            })
            .collect();
        if !query.is_empty() {
            target.push(if target.contains('?') { '&' } else { '?' });
            target.push_str(&query.join("&"));
        }
        let mut headers: Vec<(String, String)> = self
            .headers
            .iter()
            .filter(|h| h.enabled && !h.name.is_empty())
            .filter(|h| !h.name.eq_ignore_ascii_case("content-length"))
            .map(|h| (resolve(&h.name, vars), resolve(&h.value, vars)))
            .collect();
        let header_type = util::get_header(&headers, "content-type");
        let body = build_body(&self.body, header_type.as_deref(), vars, read_file)?;
        if let Some(b) = &body {
            // A written Content-Type wins, except a multipart one without a
            // boundary, which no server could read.
            let replace = matches!(self.body, Body::Multipart { .. })
                && header_type.as_deref().and_then(boundary_of).is_none();
            if replace {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
            }
            if replace || header_type.is_none() {
                headers.push(("Content-Type".into(), b.content_type.clone()));
            }
        }
        let mut head = format!("{method} {target} HTTP/1.1\r\n");
        if util::get_header(&headers, "host").is_none() {
            head.push_str(&format!("Host: {authority}\r\n"));
        }
        for (k, v) in &headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        match &body {
            Some(b) => head.push_str(&format!("Content-Length: {}\r\n", b.bytes.len())),
            None if matches!(method.as_str(), "POST" | "PUT" | "PATCH") => {
                head.push_str("Content-Length: 0\r\n");
            }
            None => {}
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        if let Some(b) = body {
            out.extend_from_slice(&b.bytes);
        }
        let auth = match &self.auth {
            Auth::Inherit => inherited,
            own => own,
        }
        .structured();
        match auth.as_ref() {
            Auth::Hmac(c) => out = hmac_sign(&out, &c.resolved(vars), util::now_secs()),
            // #2025: the signature schemes, each with a time and a nonce of
            // this request's own.
            signed if signed.signing().is_some() => {
                let (https, host, port) = self.destination(vars)?;
                let to = crate::signing::Target {
                    host: &host,
                    port,
                    https,
                };
                if let Some(signing) = signed.signing() {
                    out = signing
                        .resolved(&|text| resolve(text, vars))
                        .sign(&out, to, &crate::signing::Fresh::new())
                        .map_err(|e| ApiClientError::Auth(e.0))?;
                }
            }
            other => {
                if let Some(auth) = other.to_api_auth() {
                    let mut notes = Vec::new();
                    out = apply_auth_noted(&out, &auth, vars, &mut notes);
                    if !notes.is_empty() {
                        return Err(ApiClientError::Auth(notes.join("; ")));
                    }
                }
            }
        }
        Ok(out)
    }
}
