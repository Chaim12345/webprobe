//! NoSQL injection (WebProbe extra: Burp has no such issue type, so this
//! runs and reports only with "WebProbe extra checks" on).
//!
//! Each technique pairs a probe with a control that differs only where the
//! database would treat it differently, so an echo, a string cast, an
//! operator allowlist or a validator that names the database does not
//! count:
//!
//! 1. Unknown operator: `name[$wpXXXX]=1` draws a MongoDB error that
//!    `name[$eq]=1` does not (only the operator reached the database).
//! 2. Operator differential: `name[$ne]=R` and `name[$eq]=R` answer
//!    differently (twice), once the operator names are taken out.
//! 3. `$where` syntax: `value'` draws a MongoDB error, `value\'` does not.
//! 4. JSON operator object: a top-level JSON string field set to
//!    `{"$ne": R}` and `{"$eq": R}` answers differently (twice).
//!
//! In 2 and 4 the `$eq` probe is sent again after the `$ne` one, so an answer
//! that changes by itself (a request id, a rate limit that starts refusing)
//! is not taken for the operator's doing.
//!
//! Requests whose path looks like a write (update, delete, ...) are not
//! probed: an injectable filter there could change data.

use super::*;

pub const NOSQL_ISSUE: &str = "NoSQL injection";

const SIGNATURES: [&str; 6] = [
    "MongoServerError",
    "MongoError",
    "unknown operator: $",
    "MongoDB.Driver",
    "com.mongodb",
    "$where",
];

/// Whether `text` carries a MongoDB error.
pub fn mongo_error(text: &str) -> bool {
    SIGNATURES.iter().any(|s| text.contains(s))
}

/// A path that writes, which must not be sent operator probes.
pub fn write_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    [
        "update", "delete", "remove", "edit", "save", "create", "write", "reset", "transfer",
        "pay", "destroy", "insert",
    ]
    .iter()
    .any(|w| p.contains(w))
}

/// `raw` with the first `name=value` pair of the query (`query` true) or of
/// a form body replaced by `new_pair`. `None` when the pair is not there.
fn replace_pair(raw: &str, query: bool, old_pair: &str, new_pair: &str) -> Option<String> {
    let (head, body) = raw.split_once("\r\n\r\n")?;
    if query {
        let (line, rest) = head.split_once("\r\n").unwrap_or((head, ""));
        let (method, after) = line.split_once(' ')?;
        let (target, version) = after.rsplit_once(' ')?;
        let (path, q) = target.split_once('?')?;
        let parts: Vec<&str> = q.split('&').collect();
        let i = parts.iter().position(|p| *p == old_pair)?;
        let mut parts: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
        parts[i] = new_pair.to_string();
        let sep = if rest.is_empty() { "" } else { "\r\n" };
        Some(format!(
            "{method} {path}?{} {version}{sep}{rest}\r\n\r\n{body}",
            parts.join("&")
        ))
    } else {
        let parts: Vec<&str> = body.split('&').collect();
        let i = parts.iter().position(|p| *p == old_pair)?;
        let mut parts: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
        parts[i] = new_pair.to_string();
        let out = format!("{head}\r\n\r\n{}", parts.join("&"));
        Some(String::from_utf8_lossy(&util::update_content_length(out.as_bytes())).into_owned())
    }
}

/// The request with top-level JSON field `name` set to `value`.
fn with_json_field(raw: &str, name: &str, value: serde_json::Value) -> Option<String> {
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let mut doc: serde_json::Value = serde_json::from_str(body).ok()?;
    let obj = doc.as_object_mut()?;
    if !obj.get(name)?.is_string() {
        return None;
    }
    obj.insert(name.to_string(), value);
    let out = format!("{head}\r\n\r\n{doc}");
    Some(String::from_utf8_lossy(&util::update_content_length(out.as_bytes())).into_owned())
}

/// Whether two operator probes answered differently in what they return,
/// once the operator names are out. `$ne` refused with an error status
/// while `$eq` is answered is an operator allowlist, not a difference;
/// `$ne` answered while `$eq` is refused (a login it bypassed) is one.
fn operator_difference(ne: &[u8], eq: &[u8], strip: &[&str]) -> bool {
    let refused = status_code(ne) >= 400 && status_code(eq) < 400;
    !refused && body_without(ne, strip) != body_without(eq, strip)
}

/// Whether `$ne` made a difference, given the answers to `$eq` before and
/// after it. When those two differ, the body changes by itself and only the
/// status can tell, if that one is the same both times.
fn operator_effect(eq: &[u8], ne: &[u8], again: &[u8], strip: &[&str]) -> bool {
    let steady = body_without(eq, strip) == body_without(again, strip);
    let status_tells = status_code(eq) == status_code(again) && status_code(ne) != status_code(eq);
    (steady || status_tells) && operator_difference(ne, eq, strip)
}

fn status_code(resp: &[u8]) -> u16 {
    util::parse_http(resp)
        .status
        .split_whitespace()
        .next()
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// The body of a response with the given words taken out, for comparing
/// two operator probes that echo their operator.
fn body_without(resp: &[u8], words: &[&str]) -> String {
    let parts = util::parse_http(resp);
    let mut body = String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]).into_owned();
    for w in words {
        body = body.replace(w, "");
    }
    format!("{} {body}", parts.status)
}

pub struct NoSqlInjection;

impl PointCheck for NoSqlInjection {
    fn id(&self) -> &'static str {
        "active.nosql-injection"
    }
    fn issue(&self) -> &'static str {
        NOSQL_ISSUE
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query | IpKind::Body | IpKind::Json(_) | IpKind::GraphqlArg { .. } => {
                ip.parent.is_none()
            }
            IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. } => false,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        if cx.stopped() || !cx.runs(self.issue()) || write_path(&cx.entry.path) {
            return;
        }
        let rec = Recorder::default();
        let send = |key: &str, req: Option<String>| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            rec.send(cx, key, req?.as_bytes())
        };
        let text = |r: &Option<Vec<u8>>| {
            r.as_deref()
                .map(String::from_utf8_lossy)
                .map(|s| s.into_owned())
        };
        let report = |how: String, keys: &[&str]| {
            cx.report(vec![
                mk_point(NOSQL_ISSUE, "high", "Firm", &cx.entry, ip, how)
                    .with_evidence(evidence(keys.iter().map(|k| rec.last(k)))),
            ]);
        };
        let r = util::rnd_id(8);
        match &ip.kind {
            IpKind::Query | IpKind::Body => {
                let query = matches!(ip.kind, IpKind::Query);
                let name = util::encode_url_param(&ip.name);
                let pair = format!("{name}={}", ip.value);
                let op = |o: &str, v: &str| format!("{name}%5B%24{o}%5D={v}");
                let probe = |key: &str, o: &str, v: &str| {
                    send(key, replace_pair(&cx.req, query, &pair, &op(o, v)))
                };
                // 1. Unknown operator.
                let unknown = format!("wp{r}");
                let u = text(&probe("unknown", &unknown, "1"));
                let e = text(&probe("eq1", "eq", "1"));
                if let (Some(u), Some(e)) = (&u, &e)
                    && mongo_error(u)
                    && !mongo_error(e)
                {
                    return report(
                        format!(
                            "the operator <b>${unknown}</b> in <b>{}[${unknown}]</b> drew a MongoDB error that <b>[$eq]</b> did not: query operators sent in the parameter reach the database.",
                            util::html_encode(&ip.name)
                        ),
                        &["unknown", "eq1"],
                    );
                }
                // 2. Operator differential, confirmed once.
                let differs = |tag: &str| {
                    let marks = ["$ne", "$eq", "%24ne", "%24eq"];
                    let eq = probe(&format!("eq{tag}"), "eq", &r)?;
                    let ne = probe(&format!("ne{tag}"), "ne", &r)?;
                    let again = probe(&format!("eq{tag}2"), "eq", &r)?;
                    Some(operator_effect(&eq, &ne, &again, &marks))
                };
                if differs("a") == Some(true) && differs("b") == Some(true) {
                    return report(
                        format!(
                            "<b>{n}[$ne]={r}</b> and <b>{n}[$eq]={r}</b> gave consistently different responses: the parameter is parsed into a query operator object.",
                            n = util::html_encode(&ip.name)
                        ),
                        &["nea", "eqa"],
                    );
                }
                // 3. $where syntax.
                let quote = |key: &str, suffix: &str| {
                    let v =
                        util::encode_url_param(&format!("{}{suffix}", util::url_decode(&ip.value)));
                    send(
                        key,
                        replace_pair(&cx.req, query, &pair, &format!("{name}={v}")),
                    )
                };
                let broken = text(&quote("quote", "'"));
                let fixed = text(&quote("escaped", "\\'"));
                if let (Some(b), Some(f)) = (&broken, &fixed)
                    && mongo_error(b)
                    && !mongo_error(f)
                {
                    report(
                        "a single quote drew a MongoDB error and an escaped quote did not: the value is built into server-side JavaScript (a <b>$where</b> clause).".to_string(),
                        &["quote", "escaped"],
                    );
                }
            }
            IpKind::Json(_) | IpKind::GraphqlArg { .. } => {
                let obj = |o: &str| serde_json::json!({ format!("${o}"): r });
                let probe =
                    |key: &str, o: &str| send(key, with_json_field(&cx.req, &ip.name, obj(o)));
                let differs = |tag: &str| {
                    let eq = probe(&format!("eq{tag}"), "eq")?;
                    let ne = probe(&format!("ne{tag}"), "ne")?;
                    let again = probe(&format!("eq{tag}2"), "eq")?;
                    Some(operator_effect(&eq, &ne, &again, &["$ne", "$eq"]))
                };
                if differs("a") == Some(true) && differs("b") == Some(true) {
                    report(
                        format!(
                            "the JSON field <b>{}</b> set to <b>{{\"$ne\": \"{r}\"}}</b> and to <b>{{\"$eq\": \"{r}\"}}</b> gave consistently different responses: the object is used as a query operator.",
                            util::html_encode(&ip.name)
                        ),
                        &["nea", "eqa"],
                    );
                }
            }
            _ => {}
        }
        cx.progress();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_and_json_fields_are_rewritten() {
        let get = "GET /s?a=1&category=books HTTP/1.1\r\nHost: t\r\n\r\n";
        assert_eq!(
            replace_pair(get, true, "category=books", "category%5B%24ne%5D=x").as_deref(),
            Some("GET /s?a=1&category%5B%24ne%5D=x HTTP/1.1\r\nHost: t\r\n\r\n")
        );
        let post = "POST /l HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 34\r\n\r\n{\"username\":\"alice\",\"password\":\"x\"}";
        let out = with_json_field(post, "password", serde_json::json!({"$ne": "r"})).expect("json");
        assert!(
            out.ends_with(r#"{"password":{"$ne":"r"},"username":"alice"}"#)
                || out.contains(r#""password":{"$ne":"r"}"#)
        );
        assert!(out.contains(&format!(
            "Content-Length: {}",
            out.split("\r\n\r\n").nth(1).unwrap().len()
        )));
        assert!(write_path("/nosql/safe/profile/update") && !write_path("/nosql/login"));
        assert!(
            mongo_error("MongoServerError: unknown operator: $wpx")
                && !mongo_error("operator not allowed")
        );
    }

    #[test]
    fn an_operator_refused_by_an_allowlist_is_not_a_difference() {
        let r = |st: &str, b: &str| {
            format!("HTTP/1.1 {st}\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes()
        };
        assert!(!operator_difference(
            &r("400 Bad Request", r#"{"error":"operator not allowed"}"#),
            &r("200 OK", r#"{"count":0,"products":[]}"#),
            &["$ne", "$eq"]
        ));
        assert!(operator_difference(
            &r("200 OK", r#"{"profile":"alice"}"#),
            &r("401 Unauthorized", r#"{"error":"Invalid credentials"}"#),
            &["$ne", "$eq"]
        ));
        assert!(operator_difference(
            &r("200 OK", r#"{"count":5,"products":["Atlas"]}"#),
            &r("200 OK", r#"{"count":0,"products":[]}"#),
            &["$ne", "$eq"]
        ));
    }

    /// An answer that changes by itself says nothing by its body; its status
    /// still does (#1834).
    #[test]
    fn an_answer_that_changes_by_itself_is_not_the_operators_doing() {
        let r = |status: &str, body: &str| format!("HTTP/1.1 {status}\r\n\r\n{body}").into_bytes();
        let effect = |eq: &[u8], ne: &[u8], again: &[u8]| operator_effect(eq, ne, again, &[]);
        let (no1, no2) = (r("401 No", "id=1"), r("401 No", "id=3"));
        assert!(!effect(&no1, &r("401 No", "id=2"), &no2));
        assert!(effect(&no1, &r("200 OK", "id=2"), &no2));
        assert!(effect(&no1, &r("200 OK", "welcome"), &no1));
        // A rate limit that starts, or an error that comes and goes.
        assert!(!effect(
            &r("200 OK", "a"),
            &r("429 Slow", "b"),
            &r("429 Slow", "b")
        ));
        assert!(!effect(
            &r("500 Oops", "a"),
            &r("200 OK", "b"),
            &r("200 OK", "b")
        ));
    }

    #[test]
    fn an_echoed_operator_is_not_a_difference() {
        let page = |b: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes()
        };
        let strip = ["$ne", "$eq"];
        assert_eq!(
            body_without(
                &page(r#"{"products":["Desk lamp"],"you_searched_for":{"$ne":"zzq"}}"#),
                &strip
            ),
            body_without(
                &page(r#"{"products":["Desk lamp"],"you_searched_for":{"$eq":"zzq"}}"#),
                &strip
            )
        );
    }
}
