//! GraphQL hardening checks with no Burp issue type (WebProbe's own; they
//! run only with WebProbe extra checks on): query batching, query depth and
//! debug information in errors. Each runs on an existing GraphQL exchange.

use super::*;

pub const GQL_BATCHING_ISSUE: &str = "GraphQL query batching enabled";
pub const GQL_DEPTH_ISSUE: &str = "GraphQL query depth not limited";
pub const GQL_DEBUG_ISSUE: &str = "GraphQL debug information disclosed";

/// The depth the depth check asks for (a common limit is 5 to 10).
pub const DEPTH: usize = 12;

/// The common gate: extra checks on, the issue enabled, and a GraphQL
/// exchange to start from.
fn gql_start(cx: &ScanCtx, issue: &str) -> Option<GqlStyle> {
    if cx.stopped() || !cx.runs(issue) || !crate::scan_config::run_extra_checks(&cx.shared) {
        return None;
    }
    graphql_exchange(cx)
}

/// GraphQL query batching enabled: a JSON array of two operations
/// answered with an array of two GraphQL results (each with
/// `data.__typename`). Batching multiplies what one request can do (brute
/// force, rate limits counted per request).
pub struct GraphqlBatching;

impl RequestCheck for GraphqlBatching {
    fn id(&self) -> &'static str {
        "active.graphql-batching"
    }
    fn issue(&self) -> &'static str {
        GQL_BATCHING_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if gql_start(cx, self.issue()) != Some(GqlStyle::Json) {
            return;
        }
        let path = cx.entry.path.split('?').next().unwrap_or("/").to_string();
        let (a, b) = (
            format!("wp{}", rnd_letters(6)),
            format!("wp{}", rnd_letters(6)),
        );
        let body = serde_json::json!([
            { "query": format!("query {a} {{__typename}}") },
            { "query": format!("query {b} {{__typename}}") },
        ])
        .to_string();
        let req = host_request(
            cx,
            "POST",
            &path,
            &[("Content-Type", "application/json; charset=utf-8")],
            body.as_bytes(),
        );
        let Some(resp) = burp_send(cx, &req) else {
            return;
        };
        if batch_answered(status_body(&resp).1, 2) {
            cx.report(vec![graphql_issue(
                cx,
                self.issue(),
                "The GraphQL endpoint executes a JSON array of operations in one request: two operations were sent as an array and two results came back. Batching lets one request carry many operations, which defeats rate limits and lockouts counted per request.".into(),
                vec![ScanEvidence::new(&req, Some(&resp))],
            )]);
        }
    }
}

/// A body that is an array of `n` GraphQL results, each with
/// `data.__typename`.
pub fn batch_answered(body: &[u8], n: usize) -> bool {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Array(items)) => {
            items.len() == n
                && items.iter().all(|i| {
                    i.get("data")
                        .and_then(|d| d.get("__typename"))
                        .is_some_and(|t| t.is_string())
                })
        }
        _ => false,
    }
}

/// GraphQL query depth not limited: from the introspected schema, a field
/// reachable from the query root (no required arguments) whose type has a
/// field of its own type; that field nested [`DEPTH`] times is answered
/// with data and no error.
pub struct GraphqlDepth;

impl RequestCheck for GraphqlDepth {
    fn id(&self) -> &'static str {
        "active.graphql-depth"
    }
    fn issue(&self) -> &'static str {
        GQL_DEPTH_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        let Some(style) = gql_start(cx, self.issue()) else {
            return;
        };
        let req = graphql_request(cx, INTROSPECTION_QUERY, style);
        let Some(resp) = burp_send(cx, &req) else {
            return;
        };
        let Some(path) = graphql_response(&resp)
            .as_ref()
            .and_then(|m| m.get("data"))
            .and_then(|d| d.get("__schema"))
            .and_then(recursive_path)
        else {
            return;
        };
        let query = deep_query(&path, DEPTH);
        let req = graphql_request(cx, &query, style);
        let Some(resp) = burp_send(cx, &req) else {
            return;
        };
        let answered = graphql_response(&resp).is_some_and(|m| {
            m.get("errors")
                .is_none_or(|e| e.as_array().is_some_and(|a| a.is_empty()))
                && m.get("data").is_some_and(|d| d.get(&path.0).is_some())
        });
        if answered {
            cx.report(vec![graphql_issue(
                cx,
                self.issue(),
                format!(
                    "The GraphQL endpoint answered a query nested {DEPTH} levels deep through the self-referential field <b>{}.{}</b> without an error. Without a depth limit, one small query can make the server resolve an exponential number of objects.",
                    util::html_encode(&path.1),
                    util::html_encode(&path.2)
                ),
                vec![ScanEvidence::new(&req, Some(&resp))],
            )]);
        }
    }
}

/// The named type a type reference ends at (through NON_NULL and LIST).
fn type_name(t: &serde_json::Value) -> Option<&str> {
    let mut cur = t;
    for _ in 0..8 {
        if let Some(n) = cur.get("name").and_then(|n| n.as_str()) {
            return Some(n);
        }
        cur = cur.get("ofType")?;
    }
    None
}

/// A field with no required (NON_NULL without default) argument.
fn callable(field: &serde_json::Value) -> bool {
    field
        .get("args")
        .and_then(|a| a.as_array())
        .is_none_or(|args| {
            args.iter().all(|a| {
                a.get("type")
                    .and_then(|t| t.get("kind"))
                    .and_then(|k| k.as_str())
                    != Some("NON_NULL")
                    || a.get("defaultValue").is_some_and(|d| !d.is_null())
            })
        })
}

/// From an introspection `__schema`: (root field, its type, the
/// self-referential field) for the first root field (no required
/// arguments) whose object type has a field of the same type.
pub fn recursive_path(schema: &serde_json::Value) -> Option<(String, String, String)> {
    let root = schema
        .get("queryType")
        .and_then(|q| q.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("Query");
    let types = schema.get("types")?.as_array()?;
    let fields_of = |name: &str| {
        types
            .iter()
            .find(|t| t.get("name").and_then(|n| n.as_str()) == Some(name))
            .and_then(|t| t.get("fields"))
            .and_then(|f| f.as_array())
    };
    for f in fields_of(root)?.iter().filter(|f| callable(f)) {
        let (Some(fname), Some(tname)) = (
            f.get("name").and_then(|n| n.as_str()),
            f.get("type").and_then(type_name),
        ) else {
            continue;
        };
        let Some(inner) = fields_of(tname) else {
            continue;
        };
        if let Some(g) = inner
            .iter()
            .filter(|g| callable(g))
            .find(|g| g.get("type").and_then(type_name) == Some(tname))
            && let Some(gname) = g.get("name").and_then(|n| n.as_str())
        {
            return Some((fname.to_string(), tname.to_string(), gname.to_string()));
        }
    }
    None
}

/// `query{root{rec{rec{...{__typename}}}}}` with `depth` levels in all.
pub fn deep_query(path: &(String, String, String), depth: usize) -> String {
    let mut q = String::from("query{");
    q.push_str(&path.0);
    for _ in 1..depth {
        q.push('{');
        q.push_str(&path.2);
    }
    q.push_str("{__typename}");
    q.push_str(&"}".repeat(depth));
    q
}

/// GraphQL debug information disclosed: a malformed query whose error
/// carries a stack trace or exception detail in `extensions`, twice.
pub struct GraphqlDebug;

impl RequestCheck for GraphqlDebug {
    fn id(&self) -> &'static str {
        "active.graphql-debug"
    }
    fn issue(&self) -> &'static str {
        GQL_DEBUG_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        let Some(style) = gql_start(cx, self.issue()) else {
            return;
        };
        let req = graphql_request(cx, &format!("query{{wp{}", rnd_letters(6)), style);
        let Some(resp) = burp_send(cx, &req) else {
            return;
        };
        let Some(trace) = graphql_response(&resp).and_then(|m| debug_detail(&m)) else {
            return;
        };
        cx.report(vec![graphql_issue(
            cx,
            self.issue(),
            format!(
                "A malformed GraphQL query was answered with an error that carries server debug information in its <b>extensions</b>:<br><pre>{}</pre>Stack traces disclose file paths, library versions and code structure.",
                util::html_encode(&trace)
            ),
            vec![ScanEvidence::new(&req, Some(&resp))],
        )]);
    }
}

/// The first debug detail in a GraphQL response's errors: an
/// `extensions` value under a stack-trace or exception key (the first
/// lines, up to 400 characters).
pub fn debug_detail(m: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    fn find(v: &serde_json::Value, depth: usize) -> Option<String> {
        if depth > 4 {
            return None;
        }
        let obj = v.as_object()?;
        for (k, val) in obj {
            let key = k.to_ascii_lowercase();
            if key.contains("stacktrace") || key == "stack" || key == "trace" {
                let text = match val {
                    serde_json::Value::Array(a) => a
                        .iter()
                        .filter_map(|l| l.as_str())
                        .collect::<Vec<_>>()
                        .join("\n"),
                    serde_json::Value::String(s) => s.clone(),
                    _ => continue,
                };
                if text.contains(" at ")
                    || text.contains("\tat ")
                    || text.contains(".js:")
                    || text.contains(".py")
                    || text.contains(".java:")
                {
                    return Some(text.chars().take(400).collect());
                }
            }
            if let Some(t) = find(val, depth + 1) {
                return Some(t);
            }
        }
        None
    }
    m.get("errors")?
        .as_array()?
        .iter()
        .filter_map(|e| e.get("extensions"))
        .find_map(|x| find(x, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_answers() {
        assert!(batch_answered(
            br#"[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]"#,
            2
        ));
        assert!(!batch_answered(
            br#"{"errors":[{"message":"batched operations are not accepted"}]}"#,
            2
        ));
        assert!(!batch_answered(br#"[{"data":{"__typename":"Query"}}]"#, 2));
    }

    #[test]
    fn recursive_path_and_query() {
        let schema = serde_json::json!({
            "queryType": {"name": "Query"},
            "types": [
                {"name": "Query", "fields": [
                    {"name": "book", "args": [{"name": "title", "type": {"kind": "NON_NULL", "ofType": {"name": "String"}}, "defaultValue": null}], "type": {"name": "Book"}},
                    {"name": "category", "args": [], "type": {"kind": "OBJECT", "name": "Category"}}
                ]},
                {"name": "Book", "fields": [{"name": "category", "args": [], "type": {"name": "Category"}}]},
                {"name": "Category", "fields": [
                    {"name": "name", "args": [], "type": {"name": "String"}},
                    {"name": "parent", "args": [], "type": {"kind": "OBJECT", "name": "Category"}}
                ]}
            ]
        });
        let p = recursive_path(&schema).expect("Category.parent");
        assert_eq!(p, ("category".into(), "Category".into(), "parent".into()));
        assert_eq!(
            deep_query(&p, 3),
            "query{category{parent{parent{__typename}}}}"
        );
        let flat = serde_json::json!({"types": [{"name": "Query", "fields": [{"name": "a", "args": [], "type": {"name": "String"}}]}]});
        assert!(recursive_path(&flat).is_none());
    }

    #[test]
    fn debug_details() {
        let m = |s: &str| match serde_json::from_str::<serde_json::Value>(s).unwrap() {
            serde_json::Value::Object(m) => m,
            _ => unreachable!(),
        };
        let leak = m(
            r#"{"data":null,"errors":[{"extensions":{"code":"INTERNAL_SERVER_ERROR","exception":{"stacktrace":["GraphQLError: request failed","    at syntaxError (/srv/catalog/node_modules/graphql/error/syntaxError.js:15:10)"]}}}]}"#,
        );
        assert!(debug_detail(&leak).unwrap().contains("syntaxError.js"));
        let masked = m(
            r#"{"data":null,"errors":[{"message":"Syntax Error: Expected Name, found <EOF>."}]}"#,
        );
        assert!(debug_detail(&masked).is_none());
        let code_only = m(r#"{"errors":[{"extensions":{"code":"GRAPHQL_PARSE_FAILED"}}]}"#);
        assert!(debug_detail(&code_only).is_none());
    }
}
