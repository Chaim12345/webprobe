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
    let body = &req[p.head_len.min(req.len())..];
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
    if let Some(q) = p.path.split_once('?').and_then(|(_, q)| param(q)) {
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
