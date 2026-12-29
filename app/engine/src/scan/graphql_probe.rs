// What a request says about GraphQL and JWK Sets, read by the active and the
// passive checks and by the GraphQL tools.

use super::*;

/// How a GraphQL request carries its query (burp.Zcsb styles).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GqlStyle {
    /// POST, `{"query": ...}`, `application/json; charset=utf-8`.
    Json,
    /// GET with a `query` URL parameter, no Content-Type.
    Get,
    /// POST, `query=...` as `application/x-www-form-urlencoded`.
    Form,
}

/// The GraphQL query of a request (burp.Zeuo.ZH): a JSON body's "query"
/// string, else a `query` URL or form parameter; with its style.
pub fn graphql_query(req: &[u8]) -> Option<(String, GqlStyle)> {
    graphql_query_parsed(req, &util::parse_http(req))
}

/// [`graphql_query`] for a request already parsed (`p` is
/// `util::parse_http(req)`; #1695).
pub fn graphql_query_parsed(req: &[u8], p: &util::HttpParts) -> Option<(String, GqlStyle)> {
    graphql_query_in(&p.path, &req[p.head_len.min(req.len())..])
}

/// [`graphql_query`] of a request to `target` with `body`.
fn graphql_query_in(target: &str, body: &[u8]) -> Option<(String, GqlStyle)> {
    if let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(q) = m.get("query").and_then(|q| q.as_str())
    {
        return Some((q.to_string(), GqlStyle::Json));
    }
    let param = |text: &str| {
        text.split('&').find_map(|kv| {
            kv.split_once('=')
                .filter(|(k, _)| *k == "query")
                .map(|(_, v)| util::url_decode(&v.replace('+', " ")))
        })
    };
    if let Some(q) = target.split_once('?').and_then(|(_, q)| param(q)) {
        return Some((q, GqlStyle::Get));
    }
    param(&String::from_utf8_lossy(body)).map(|q| (q, GqlStyle::Form))
}

/// [`graphql_response`] over the response's body alone (#1695: for a
/// response already parsed).
pub fn graphql_response_body(body: &[u8]) -> Option<serde_json::Map<String, serde_json::Value>> {
    match serde_json::from_slice::<serde_json::Value>(body).ok()? {
        serde_json::Value::Object(m) if m.contains_key("data") || m.contains_key("errors") => {
            Some(m)
        }
        _ => None,
    }
}

/// The paths Burp probes for a GraphQL endpoint (burp.Zeuo.Zc, decoded).
pub const GRAPHQL_PATHS: [&str; 13] = [
    "/graphql",
    "/api",
    "/api/graphql",
    "/graphql/api",
    "/graphql/graphql",
    "/v1/api",
    "/v1/api/graphql",
    "/api/v1",
    "/api/graphql/v1",
    "/v1/graphql/api",
    "/graphql/api/v1",
    "/v1/graphql",
    "/graphql/v1",
];

/// Take the rest of the string that starts at `at` from `chars`.
fn skip_string(doc: &str, at: usize, chars: &mut std::iter::Peekable<std::str::CharIndices>) {
    if doc[at..].starts_with("\"\"\"") {
        let end = doc[at + 3..]
            .find("\"\"\"")
            .map_or(doc.len(), |i| at + i + 6);
        while chars.next_if(|(i, _)| *i < end).is_some() {}
        return;
    }
    while let Some((_, c)) = chars.next() {
        match c {
            '\\' => drop(chars.next()),
            '"' => break,
            _ => {}
        }
    }
}

/// Whether one of the operations of a GraphQL document is a mutation.
fn has_mutation(doc: &str) -> bool {
    let mut chars = doc.char_indices().peekable();
    let mut open = 0usize;
    // Where an operation or a fragment may start.
    let mut starts = true;
    while let Some((at, c)) = chars.next() {
        match c {
            '#' => while chars.next_if(|(_, c)| *c != '\n').is_some() {},
            '"' => skip_string(doc, at, &mut chars),
            '{' | '(' | '[' => open += 1,
            '}' | ')' | ']' => {
                open = open.saturating_sub(1);
                starts = c == '}' && open == 0;
            }
            _ if c.is_whitespace() || matches!(c, ',' | '\u{feff}') => {}
            _ if starts && open == 0 => {
                if let Some(rest) = doc[at..].strip_prefix("mutation")
                    && rest.starts_with(|c: char| c.is_whitespace() || "{(@#,".contains(c))
                    && rest.contains('{')
                {
                    return true;
                }
                starts = false;
            }
            _ => {}
        }
    }
    false
}

/// Whether a request is a GraphQL call that writes: a mutation, alone or in a
/// batch, or a persisted query sent in the body, by a name that does not say
/// what it is.
pub fn graphql_writes(req: &[u8]) -> bool {
    fn json_writes(sent: &serde_json::Value) -> bool {
        if let Some(batch) = sent.as_array() {
            return batch.iter().any(json_writes);
        }
        match sent.get("query").and_then(|q| q.as_str()) {
            Some(doc) => has_mutation(doc),
            None => sent.pointer("/extensions/persistedQuery").is_some(),
        }
    }
    let p = util::parse_http(req);
    let body = &req[p.head_len.min(req.len())..];
    // A document may be the whole body too (application/graphql).
    graphql_query_in(&p.path, body).is_some_and(|(doc, _)| has_mutation(&doc))
        || serde_json::from_slice(body).is_ok_and(|sent| json_writes(&sent))
        || has_mutation(&String::from_utf8_lossy(body))
}

/// What a GraphQL document asks for: its kind and the fields at its top,
/// "mutation createPaste", without aliases, arguments or values. `None` for
/// text that is no GraphQL operation.
pub fn graphql_operation(doc: &str) -> Option<String> {
    let mut chars = doc.char_indices().peekable();
    let mut kind = None;
    let mut fields: Vec<&str> = Vec::new();
    // Open brackets: `{` of selection sets, and `(` or `[` or a `{` inside.
    let (mut sets, mut arguments) = (0usize, 0usize);
    let mut spread = false;
    while let Some((at, c)) = chars.next() {
        match c {
            '#' => while chars.next_if(|(_, c)| *c != '\n').is_some() {},
            '"' => skip_string(doc, at, &mut chars),
            '(' | '[' => arguments += 1,
            ')' | ']' => arguments = arguments.saturating_sub(1),
            '{' | '}' if arguments > 0 => {}
            '{' => {
                kind.get_or_insert("query");
                sets += 1;
            }
            '}' if sets <= 1 => break,
            '}' => sets -= 1,
            '.' => spread = true,
            '@' | '$' => {
                while chars
                    .next_if(|(_, c)| c.is_ascii_alphanumeric() || *c == '_')
                    .is_some()
                {}
            }
            _ if c.is_ascii_alphabetic() || c == '_' => {
                let mut end = at + 1;
                while let Some((i, _)) =
                    chars.next_if(|(_, c)| c.is_ascii_alphanumeric() || *c == '_')
                {
                    end = i + 1;
                }
                let name = &doc[at..end];
                if arguments > 0 {
                    continue;
                }
                if sets == 0 {
                    match (kind, name) {
                        (None, "query" | "mutation" | "subscription") => kind = Some(name),
                        (None, _) => return None,
                        _ => {}
                    }
                } else if sets == 1 {
                    while chars.next_if(|(_, c)| c.is_whitespace()).is_some() {}
                    if chars.next_if(|(_, c)| *c == ':').is_some() {
                        continue;
                    }
                    if !(std::mem::take(&mut spread) && name == "on") {
                        fields.push(name);
                    }
                }
            }
            _ if c.is_whitespace() || matches!(c, ',' | '!' | ':' | '=') => {}
            _ if arguments > 0 || sets > 1 => {}
            _ => return None,
        }
    }
    let kind = kind.filter(|_| !fields.is_empty())?;
    fields.sort_unstable();
    fields.dedup();
    Some(format!("{kind} {}", fields.join(" ")))
}

/// The GraphQL operation a request to `target` with `body` sends. A client
/// of persisted queries sends its name only.
pub fn graphql_operation_sent(target: &str, body: &[u8]) -> Option<String> {
    if let Some((query, _)) = graphql_query_in(target, body) {
        return graphql_operation(&query);
    }
    let sent: serde_json::Value = serde_json::from_slice(body).ok()?;
    sent.pointer("/extensions/persistedQuery")?;
    Some(sent.get("operationName")?.as_str()?.to_string())
}

/// The [`crate::crawl::location_id`] of an item. The operations of a GraphQL
/// API share one address, so each of them is a location of its own.
pub(super) fn item_location(e: &crate::net::HistEntry) -> String {
    let id = crate::crawl::location_id(&e.method, e.https, &e.host, e.port, &e.path);
    let head_len = util::parse_http(&e.req_raw).head_len;
    let body = e.req_raw.get(head_len..).unwrap_or_default();
    match graphql_operation_sent(&e.path, body) {
        Some(operation) => format!("{id} {operation}"),
        None => id,
    }
}

/// The standard GraphQL introspection query (Burp sends the same one).
pub const INTROSPECTION_QUERY: &str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { ...FullType } directives { name description locations args { ...InputValue } } } } fragment FullType on __Type { kind name description fields(includeDeprecated: true) { name description args { ...InputValue } type { ...TypeRef } isDeprecated deprecationReason } inputFields { ...InputValue } interfaces { ...TypeRef } enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason } possibleTypes { ...TypeRef } } fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue } fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";

/// burp.Zwws.Zp and burp.Zw8f.ZO: whether `body` is a JWK Set (a JSON
/// object whose `keys` array holds at least one object with a string
/// `kty`) and, if so, the private key material in it: the string members
/// `d p q dp dq qi` and the strings of the `oth` array for RSA, `k` for
/// oct, `d` for EC and OKP. An element of `keys` that is not an object
/// ends the reading, as it does in Burp. `None`: not a JWK Set.
pub fn jwk_set_private_material(body: &[u8]) -> Option<Vec<String>> {
    let doc: serde_json::Value = serde_json::from_slice(body).ok()?;
    let mut keys = Vec::new();
    for item in doc.as_object()?.get("keys")?.as_array()? {
        let Some(key) = item.as_object() else { break };
        if key.get("kty").is_some_and(serde_json::Value::is_string) {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        return None;
    }
    let mut private = Vec::new();
    for key in keys {
        let kty = key["kty"].as_str().unwrap_or_default();
        let members: &[&str] = match kty {
            "RSA" => &["d", "p", "q", "dp", "dq", "qi"],
            "oct" => &["k"],
            "EC" | "OKP" => &["d"],
            _ => &[],
        };
        private.extend(
            members
                .iter()
                .filter_map(|m| key.get(*m)?.as_str())
                .map(str::to_string),
        );
        if kty == "RSA"
            && let Some(other) = key.get("oth").and_then(serde_json::Value::as_array)
        {
            private.extend(other.iter().filter_map(|v| v.as_str()).map(str::to_string));
        }
    }
    Some(private)
}

pub fn react2shell_hit(status: &str, body: &str) -> bool {
    status == "500" && body.contains("E{\"digest\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_operation_is_its_kind_and_its_top_fields() {
        let is = |doc: &str, want: &str| {
            assert_eq!(graphql_operation(doc).as_deref(), Some(want), "{doc}");
        };
        is("{ pastes(limit: 5) { id } }", "query pastes");
        is(
            "query A($id: ID! = \"}\") @live { me { name(x: {y: 1}) } mine: item(id: $id) { id } }",
            "query item me",
        );
        is(
            "mutation{createPaste(title:\"{ a }\"){id}}",
            "mutation createPaste",
        );
        is(
            "query { ...Rest } fragment Rest on Query { users { id } }",
            "query Rest",
        );
        is("# a { comment }\nquery { a }", "query a");
        is("query { a(text: \"\"\"a \" } \"\"\") b }", "query a b");
        for text in ["shoes", "red {shoes}", "", "query", "{}", "query {"] {
            assert_eq!(graphql_operation(text), None, "{text}");
        }
    }

    #[test]
    fn a_call_that_writes_is_told_from_one_that_reads() {
        let writes = |target: &str, body: &str| {
            let req = format!("POST {target} HTTP/1.1\r\nHost: h\r\n\r\n{body}");
            graphql_writes(req.as_bytes())
        };
        for body in [
            r#"{"query":"mutation{a(x:1){id}}"}"#,
            r##"{"query":"# note\nmutation Add($x: Int) { a(x: $x) { id } }"}"##,
            r#"{"query":"query A { a } mutation B { b }","operationName":"B"}"#,
            r#"[{"query":"{a}"},{"query":"mutation { b }"}]"#,
            r#"{"operationName":"Add","extensions":{"persistedQuery":{"version":1}}}"#,
            "query=mutation+%7Ba%7D",
            "mutation { a }",
        ] {
            assert!(writes("/graphql", body), "{body}");
        }
        assert!(writes("/graphql?query=mutation%7Ba%7D", ""));
        for body in [
            r#"{"query":"{ mutation { id } }"}"#,
            r#"{"query":"query mutation { a(x: \"} mutation { b }\") }"}"#,
            r#"{"query":"mutation rate"}"#,
            r#"[{"query":"{a}"}]"#,
            r#"{"id":1}"#,
            "mutation=1&x=%7B",
            "",
        ] {
            assert!(!writes("/graphql", body), "{body}");
        }
    }

    #[test]
    fn a_persisted_query_is_told_by_its_name() {
        let sent = |body: &str| graphql_operation_sent("/graphql", body.as_bytes());
        assert_eq!(
            sent(r#"{"operationName":"Me","extensions":{"persistedQuery":{"version":1}}}"#)
                .as_deref(),
            Some("Me")
        );
        assert_eq!(sent(r#"{"operationName":"Me"}"#), None);
        assert_eq!(sent(r#"{"query":"{me{id}}"}"#).as_deref(), Some("query me"));
        assert_eq!(
            graphql_operation_sent("/graphql?query=%7Bme%7Bid%7D%7D", b"").as_deref(),
            Some("query me")
        );
        assert_eq!(graphql_operation_sent("/search?query=shoes", b""), None);
    }
}
