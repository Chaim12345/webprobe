//! The GraphQL one request carries, and writing an edit of it back into the
//! same place: a JSON body, the URL query or a form body. Everything that
//! was not edited keeps its bytes.
//!
//! A JSON body may be a batch: an array of operations, each an object with
//! its own query, variables and operation name. Each is read and edited in
//! its place, and operations can be added to and taken out of the array.

use serde_json::Value;
use webprobe_support::util;

use super::GraphqlError;
use super::format::compact_json;
use crate::scan::checks::{GqlStyle, graphql_query_parsed};

/// Where a request holds its GraphQL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Json,
    Url,
    Form,
}

impl Carrier {
    pub fn label(self) -> &'static str {
        match self {
            Carrier::Json => "JSON body",
            Carrier::Url => "URL query",
            Carrier::Form => "form body",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphqlMessage {
    pub carrier: Carrier,
    pub query: String,
    /// JSON text as carried; empty when there are none.
    pub variables: String,
    pub operation_name: String,
    /// In a batch: which operation this is, from 0, and how many there are.
    pub batch: Option<(usize, usize)>,
}

/// The fields to change; `None` leaves one as it is.
#[derive(Clone, Copy, Debug, Default)]
pub struct Edit<'a> {
    pub query: Option<&'a str>,
    pub variables: Option<&'a str>,
    pub operation_name: Option<&'a str>,
    /// In a batch: the operation to change, from 0.
    pub at: usize,
}

/// The most operations of one batch that are read: a batching attack may
/// hold thousands.
pub const MAX_BATCH_READ: usize = 200;

/// Whether `q` reads as a GraphQL document, so that `?query=shoes` on a search
/// page is not taken for one.
fn looks_like_document(q: &str) -> bool {
    fn skip(mut s: &str) -> &str {
        loop {
            s = s.trim_start_matches([' ', '\t', '\r', '\n', ',', '\u{feff}']);
            match s.strip_prefix('#') {
                Some(rest) => s = rest.find('\n').map_or("", |i| &rest[i..]),
                None => return s,
            }
        }
    }
    let q = skip(q);
    if let Some(inside) = q.strip_prefix('{') {
        let inside = skip(inside);
        return inside.starts_with("...")
            || inside.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    }
    ["query", "mutation", "subscription", "fragment"]
        .iter()
        .any(|k| {
            q.strip_prefix(k).is_some_and(|rest| {
                !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                    && rest.contains('{')
            })
        })
}

fn decode(value: &str) -> String {
    util::url_decode(&value.replace('+', " "))
}

/// The byte range of the URL query within the request line.
fn url_query_range(req: &[u8]) -> Option<(usize, usize)> {
    let line_end = req
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(req.len());
    let line = &req[..line_end];
    let start = line.iter().position(|&b| b == b' ')? + 1;
    let end = line[start..]
        .iter()
        .position(|&b| b == b' ')
        .map_or(line.len(), |i| start + i);
    let question = line[start..end].iter().position(|&b| b == b'?')?;
    Some((start + question + 1, end))
}

/// The first value of `name` in `a=1&b=2`, decoded.
fn param(params: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(params);
    let text = text.trim_end_matches(['\r', '\n']);
    text.split('&').find_map(|kv| {
        kv.split_once('=')
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| decode(v))
    })
}

/// A member of a JSON object as the tab shows it: a string's text, another
/// value as it is written, nothing for null or a missing member.
fn member_text(object: &[u8], members: &[Member], key: &str) -> Option<String> {
    let (_, a, b) = member(members, key)?;
    let raw = std::str::from_utf8(&object[*a..*b]).ok()?;
    match serde_json::from_str::<Value>(raw).ok()? {
        Value::Null => None,
        Value::String(s) => Some(s),
        _ => Some(raw.to_string()),
    }
}

/// Where the elements of a body that is one JSON array are.
fn elements(body: &[u8]) -> Option<Vec<(usize, usize)>> {
    if !matches!(serde_json::from_slice::<Value>(body), Ok(Value::Array(_))) {
        return None;
    }
    let mut out = Vec::new();
    let mut i = space(body, 0) + 1;
    loop {
        i = space(body, i);
        if *body.get(i)? == b']' {
            return Some(out);
        }
        let end = value_end(body, i)?;
        out.push((i, end));
        i = space(body, end);
        if *body.get(i)? == b',' {
            i += 1;
        }
    }
}

/// The operations of a batch: the elements of a JSON array body, when every
/// one of them is an object whose `query` reads as a document.
fn batch_ranges(req: &[u8]) -> Option<(usize, Vec<(usize, usize)>)> {
    if req.starts_with(b"HTTP/") {
        return None;
    }
    let head_len = util::parse_http(req).head_len.min(req.len());
    let body = &req[head_len..];
    if body.get(space(body, 0)) != Some(&b'[') {
        return None;
    }
    let ranges = elements(body)?;
    let is_operation = |&(a, b): &(usize, usize)| {
        let object = &body[a..b];
        members(object)
            .and_then(|m| member_text(object, &m, "query"))
            .is_some_and(|q| looks_like_document(&q))
    };
    (!ranges.is_empty() && ranges.iter().all(is_operation)).then_some((head_len, ranges))
}

/// The operations of `req` when it carries a batch, the first
/// [`MAX_BATCH_READ`] of them; `None` when it does not.
pub fn detect_batch(req: &[u8]) -> Option<Vec<GraphqlMessage>> {
    let (head_len, ranges) = batch_ranges(req)?;
    let body = &req[head_len..];
    let count = ranges.len();
    ranges
        .iter()
        .take(MAX_BATCH_READ)
        .enumerate()
        .map(|(at, &(a, b))| {
            let object = &body[a..b];
            let members = members(object)?;
            let text = |key: &str| member_text(object, &members, key).unwrap_or_default();
            Some(GraphqlMessage {
                carrier: Carrier::Json,
                query: text("query"),
                variables: text("variables"),
                operation_name: text("operationName"),
                batch: Some((at, count)),
            })
        })
        .collect()
}

/// The GraphQL of `req`, when it is a request that carries some. Of a batch
/// it is the first operation.
pub fn detect(req: &[u8]) -> Option<GraphqlMessage> {
    if req.starts_with(b"HTTP/") {
        return None;
    }
    if let Some(mut batch) = detect_batch(req) {
        return (!batch.is_empty()).then(|| batch.swap_remove(0));
    }
    let parts = util::parse_http(req);
    let (query, style) = graphql_query_parsed(req, &parts)?;
    if !looks_like_document(&query) {
        return None;
    }
    let body = &req[parts.head_len.min(req.len())..];
    let (carrier, variables, operation_name) = match style {
        GqlStyle::Json => {
            let members = members(body)?;
            let text = |key: &str| member_text(body, &members, key);
            (
                Carrier::Json,
                text("variables").unwrap_or_default(),
                text("operationName").unwrap_or_default(),
            )
        }
        GqlStyle::Get => {
            let (a, b) = url_query_range(req)?;
            (
                Carrier::Url,
                param(&req[a..b], "variables").unwrap_or_default(),
                param(&req[a..b], "operationName").unwrap_or_default(),
            )
        }
        GqlStyle::Form => (
            Carrier::Form,
            param(body, "variables").unwrap_or_default(),
            param(body, "operationName").unwrap_or_default(),
        ),
    };
    Some(GraphqlMessage {
        carrier,
        query,
        variables,
        operation_name,
        batch: None,
    })
}

/// A member of the top-level object: its name and where its value is.
type Member = (String, usize, usize);

fn space(b: &[u8], mut i: usize) -> usize {
    while b.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// The end of the string starting at `i`.
fn string_end(b: &[u8], mut i: usize) -> Option<usize> {
    i += 1;
    loop {
        match b.get(i)? {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
}

/// The end of the value starting at `i`, in JSON already known to be valid.
fn value_end(b: &[u8], mut i: usize) -> Option<usize> {
    match b.get(i)? {
        b'"' => string_end(b, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            loop {
                match b.get(i)? {
                    b'"' => i = string_end(b, i)?,
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth -= 1;
                        i += 1;
                        if depth == 0 {
                            return Some(i);
                        }
                    }
                    _ => i += 1,
                }
            }
        }
        _ => {
            while b
                .get(i)
                .is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b',' | b'}' | b']'))
            {
                i += 1;
            }
            Some(i)
        }
    }
}

/// The members of a body that is one JSON object.
fn members(body: &[u8]) -> Option<Vec<Member>> {
    if !matches!(serde_json::from_slice::<Value>(body), Ok(Value::Object(_))) {
        return None;
    }
    let mut out = Vec::new();
    let mut i = space(body, 0) + 1;
    loop {
        i = space(body, i);
        if *body.get(i)? == b'}' {
            return Some(out);
        }
        let key_end = string_end(body, i)?;
        let key: String = serde_json::from_slice(&body[i..key_end]).ok()?;
        i = space(body, key_end) + 1;
        let start = space(body, i);
        let end = value_end(body, start)?;
        out.push((key, start, end));
        i = space(body, end);
        if *body.get(i)? == b',' {
            i += 1;
        }
    }
}

fn json_string(s: &str) -> String {
    Value::from(s).to_string()
}

/// The member a JSON reader takes for `key`: the last one.
fn member<'a>(members: &'a [Member], key: &str) -> Option<&'a Member> {
    members.iter().rev().find(|m| m.0 == key)
}

fn rewrite_json(body: &[u8], edit: Edit<'_>) -> Result<Vec<u8>, GraphqlError> {
    let members = members(body).ok_or(GraphqlError::NoCarrier)?;
    let mut replace: Vec<(usize, usize, String)> = Vec::new();
    let mut added = String::new();
    let mut set = |key: &str, value: Option<String>| match (member(&members, key), value) {
        (Some((_, a, b)), value) => {
            replace.push((*a, *b, value.unwrap_or_else(|| "null".into())));
        }
        (None, Some(value)) => added.push_str(&format!(",{}:{value}", json_string(key))),
        (None, None) => {}
    };
    if let Some(q) = edit.query {
        set("query", Some(json_string(q)));
    }
    if let Some(v) = edit.variables {
        // Variables sent as a string of JSON stay one.
        let as_string = member(&members, "variables").is_some_and(|m| body.get(m.1) == Some(&b'"'));
        let value = if v.trim().is_empty() {
            None
        } else if as_string {
            Some(json_string(v))
        } else {
            serde_json::from_str::<serde::de::IgnoredAny>(v)
                .map_err(|e| GraphqlError::VariablesNotJson(e.to_string()))?;
            Some(compact_json(v))
        };
        set("variables", value);
    }
    if let Some(n) = edit.operation_name {
        set("operationName", (!n.is_empty()).then(|| json_string(n)));
    }
    if !added.is_empty() {
        // Before the object's closing brace; `query` is there already, so a
        // comma is always right.
        let brace = body
            .iter()
            .rposition(|&b| b == b'}')
            .ok_or(GraphqlError::NoCarrier)?;
        replace.push((brace, brace, added));
    }
    replace.sort_by_key(|r| r.0);
    let mut out = body.to_vec();
    for (a, b, value) in replace.into_iter().rev() {
        out.splice(a..b, value.into_bytes());
    }
    Ok(out)
}

/// `a=1&b=2` with the edited parameters replaced, added or (when emptied)
/// removed.
fn rewrite_params(params: &[u8], edit: Edit<'_>) -> Vec<u8> {
    // A line break after a form body is not part of its last value.
    let mut end = params.len();
    while end > 0 && matches!(params[end - 1], b'\r' | b'\n') {
        end -= 1;
    }
    let (params, tail) = params.split_at(end);
    let mut pairs: Vec<Vec<u8>> = params.split(|&b| b == b'&').map(<[u8]>::to_vec).collect();
    let mut set = |name: &str, value: Option<&str>, keep_empty: bool| {
        let Some(value) = value else {
            return;
        };
        let prefix = format!("{name}=");
        let at = pairs.iter().position(|p| p.starts_with(prefix.as_bytes()));
        let pair = format!("{prefix}{}", util::encode_url_param(value)).into_bytes();
        match at {
            Some(i) if value.is_empty() && !keep_empty => {
                pairs.remove(i);
            }
            Some(i) => pairs[i] = pair,
            None if value.is_empty() => {}
            None => pairs.push(pair),
        }
    };
    set("query", edit.query, true);
    let variables = edit.variables.map(|v| {
        if serde_json::from_str::<serde::de::IgnoredAny>(v).is_ok() {
            compact_json(v)
        } else {
            v.to_string()
        }
    });
    set("variables", variables.as_deref(), false);
    set("operationName", edit.operation_name, false);
    let mut out = pairs.join(&b'&');
    out.extend_from_slice(tail);
    out
}

/// Set an existing `Content-Length` to `len`, leaving every other byte.
fn set_content_length(head: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 8);
    for line in head.split_inclusive(|&b| b == b'\n') {
        let name = b"content-length:";
        if line.len() > name.len() && line[..name.len()].eq_ignore_ascii_case(name) {
            let text_end = line
                .iter()
                .position(|&b| b == b'\r' || b == b'\n')
                .unwrap_or(line.len());
            out.extend_from_slice(&line[..name.len()]);
            out.extend_from_slice(format!(" {len}").as_bytes());
            out.extend_from_slice(&line[text_end..]);
        } else {
            out.extend_from_slice(line);
        }
    }
    out
}

/// `req` with `edit` written into `carrier`. With nothing to change the
/// result is `req`, byte for byte.
pub fn rewrite(req: &[u8], carrier: Carrier, edit: Edit<'_>) -> Result<Vec<u8>, GraphqlError> {
    if edit.query.is_none() && edit.variables.is_none() && edit.operation_name.is_none() {
        return Ok(req.to_vec());
    }
    let head_len = util::parse_http(req).head_len.min(req.len());
    if carrier == Carrier::Url {
        let (a, b) = url_query_range(req).ok_or(GraphqlError::NoCarrier)?;
        let query = rewrite_params(&req[a..b], edit);
        return Ok([&req[..a], query.as_slice(), &req[b..]].concat());
    }
    let (head, body) = req.split_at(head_len);
    let new_body = match (carrier, batch_ranges(req)) {
        (Carrier::Json, Some((_, ranges))) => {
            let &(a, b) = ranges.get(edit.at).ok_or(GraphqlError::NoCarrier)?;
            let operation = rewrite_json(&body[a..b], edit)?;
            [&body[..a], operation.as_slice(), &body[b..]].concat()
        }
        (Carrier::Json, None) => rewrite_json(body, edit)?,
        _ => rewrite_params(body, edit),
    };
    Ok(with_body(req, head, body, new_body))
}

/// `req` with `new_body` in place of `body`, its `Content-Length` set.
fn with_body(req: &[u8], head: &[u8], body: &[u8], new_body: Vec<u8>) -> Vec<u8> {
    if new_body == body {
        return req.to_vec();
    }
    let mut out = set_content_length(head, new_body.len());
    out.extend_from_slice(&new_body);
    out
}

/// `req` with operation `at` sent once more, right after itself. A request
/// that carries one operation in a JSON object becomes a batch of two.
pub fn batch_copy(req: &[u8], at: usize) -> Result<Vec<u8>, GraphqlError> {
    let head_len = util::parse_http(req).head_len.min(req.len());
    let (head, body) = req.split_at(head_len);
    let new_body = match batch_ranges(req) {
        Some((_, ranges)) => {
            let &(a, b) = ranges.get(at).ok_or(GraphqlError::NoCarrier)?;
            [&body[..b], b",", &body[a..b], &body[b..]].concat()
        }
        None => {
            // One object: the text around it (a line break after it) stays
            // outside the brackets.
            members(body).ok_or(GraphqlError::NoCarrier)?;
            let a = space(body, 0);
            let b = value_end(body, a).ok_or(GraphqlError::NoCarrier)?;
            let object = &body[a..b];
            [&body[..a], b"[", object, b",", object, b"]", &body[b..]].concat()
        }
    };
    Ok(with_body(req, head, body, new_body))
}

/// `req` without operation `at` of its batch. The last one stays: a request
/// with no operation is not GraphQL.
pub fn batch_remove(req: &[u8], at: usize) -> Result<Vec<u8>, GraphqlError> {
    let (head_len, ranges) = batch_ranges(req).ok_or(GraphqlError::NoCarrier)?;
    let (head, body) = req.split_at(head_len);
    if ranges.len() < 2 {
        return Err(GraphqlError::LastOperation);
    }
    let &(a, b) = ranges.get(at).ok_or(GraphqlError::NoCarrier)?;
    // With its comma: the one after it, or for the last the one before.
    let (from, to) = match ranges.get(at + 1) {
        Some(&(next, _)) => (a, next),
        None => (ranges[at - 1].1, b),
    };
    Ok(with_body(
        req,
        head,
        body,
        [&body[..from], &body[to..]].concat(),
    ))
}
