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
//!    `{"$ne": R}` and `{"$eq": R}` answers differently (twice), leaving out
//!    what changes between answers to `$eq` alone (a request id).
//! 5. The same for a login form: a urlencoded body with one password field
//!    is sent as a JSON object, which many servers take as well.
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

/// A urlencoded login as a JSON object of the same fields. None for any other
/// request: no password field, or two (a sign-up, a change of password), a
/// repeated field, or a sign-up path.
fn login_form_as_json(raw: &str) -> Option<String> {
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let mut lines: Vec<&str> = head.split("\r\n").collect();
    let path = lines.first()?.split(' ').nth(1)?.to_ascii_lowercase();
    if ["signup", "sign-up", "sign_up", "register"]
        .iter()
        .any(|w| path.contains(w))
    {
        return None;
    }
    let content_type = lines.iter().position(|line| {
        let low = line.to_ascii_lowercase();
        low.starts_with("content-type:") && low.contains("x-www-form-urlencoded")
    })?;
    lines[content_type] = "Content-Type: application/json";
    let decode = |s: &str| util::url_decode(&s.replace('+', " "));
    let mut fields = serde_json::Map::new();
    let mut passwords = 0;
    for pair in body.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decode(name);
        let low = name.to_ascii_lowercase();
        passwords += usize::from(low.contains("pass") || low.contains("pwd"));
        if fields.insert(name, decode(value).into()).is_some() {
            return None;
        }
    }
    if passwords != 1 {
        return None;
    }
    let out = format!(
        "{}\r\n\r\n{}",
        lines.join("\r\n"),
        serde_json::Value::Object(fields)
    );
    Some(String::from_utf8_lossy(&util::update_content_length(out.as_bytes())).into_owned())
}

/// Sends a probe under the name its answer is later shown by.
type Probe<'a> = &'a dyn Fn(&str, Option<String>) -> Option<Vec<u8>>;

/// Whether the JSON field `name` of `base` set to `{"$ne": r}` and to
/// `{"$eq": r}` is answered differently, confirmed once. `$eq`, `$ne`, `$eq`
/// again, twice over: each `$ne` answer must differ from all the `$eq` answers
/// so far, so one that changes by itself is not taken for an operator.
fn operator_object_differs(base: &str, name: &str, r: &str, send: Probe<'_>) -> bool {
    let mut eqs = Vec::new();
    let mut differs = |tag: &str| {
        let probe = |key: String, o: &str| {
            let object = serde_json::json!({ format!("${o}"): r });
            send(&key, with_json_field(base, name, object))
        };
        eqs.push(probe(format!("eq{tag}"), "eq")?);
        let ne = probe(format!("ne{tag}"), "ne")?;
        if !operator_difference(&ne, &eqs, &["$ne", "$eq"]) {
            return Some(false);
        }
        eqs.push(probe(format!("eq{tag}2"), "eq")?);
        Some(operator_difference(&ne, &eqs, &["$ne", "$eq"]))
    };
    differs("a") == Some(true) && differs("b") == Some(true)
}

/// Whether `$ne` answered differently from `$eq` in what they return, once
/// the operator names are out. `eqs` are one or more answers to the same
/// `$eq` probe: they must agree on their status, and what else changes among
/// them does not count. `$ne` refused with an error status while `$eq` is
/// answered is an operator allowlist, not a difference; `$ne` answered while
/// `$eq` is refused (a login it bypassed) is one.
fn operator_difference(ne: &[u8], eqs: &[impl AsRef<[u8]>], strip: &[&str]) -> bool {
    let (status, body) = answer_without(ne, strip);
    let eqs: Vec<_> = eqs
        .iter()
        .map(|eq| answer_without(eq.as_ref(), strip))
        .collect();
    let Some((eq_status, _)) = eqs.first() else {
        return false;
    };
    let code = |status: &str| status.parse::<u16>().unwrap_or(0);
    if code(&status) >= 400 && code(eq_status) < 400 || eqs.iter().any(|(s, _)| s != eq_status) {
        return false;
    }
    let same: Vec<&str> = eqs.iter().map(|(_, body)| body.as_str()).collect();
    status != *eq_status || noise::differs_beyond_noise(&same, &body)
}

/// The status of a response, and its body with the given words taken out,
/// for comparing two operator probes that echo their operator.
fn answer_without(resp: &[u8], words: &[&str]) -> (String, String) {
    let parts = util::parse_http(resp);
    let mut body = String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]).into_owned();
    for w in words {
        body = body.replace(w, "");
    }
    (parts.status, body)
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
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => false,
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
                let pair = format!("{name}={}", ip.raw_value());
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
                // $eq, $ne, $eq again, twice over, as for JSON below.
                let marks = ["$ne", "$eq", "%24ne", "%24eq"];
                let mut eqs = Vec::new();
                let mut differs = |tag: &str| {
                    eqs.push(probe(&format!("eq{tag}"), "eq", &r)?);
                    let ne = probe(&format!("ne{tag}"), "ne", &r)?;
                    if !operator_difference(&ne, &eqs, &marks) {
                        return Some(false);
                    }
                    eqs.push(probe(&format!("eq{tag}2"), "eq", &r)?);
                    Some(operator_difference(&ne, &eqs, &marks))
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
                // 5. A login form, sent as JSON.
                if !query
                    && let Some(json) = login_form_as_json(&cx.req)
                    && operator_object_differs(&json, &ip.name, &r, &send)
                {
                    return report(
                        format!(
                            "the login was sent as a JSON object, and its field <b>{}</b> set to <b>{{\"$ne\": \"{r}\"}}</b> and to <b>{{\"$eq\": \"{r}\"}}</b> gave consistently different responses: the object is used as a query operator.",
                            util::html_encode(&ip.name)
                        ),
                        &["nea", "eqa"],
                    );
                }
                // 3. $where syntax.
                let quote = |key: &str, suffix: &str| {
                    let v = util::encode_url_param(&format!(
                        "{}{suffix}",
                        util::url_decode(ip.raw_value())
                    ));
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
                let differs = operator_object_differs(&cx.req, &ip.name, &r, &send);
                if differs {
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
            &[r("200 OK", r#"{"count":0,"products":[]}"#)],
            &["$ne", "$eq"]
        ));
        assert!(operator_difference(
            &r("200 OK", r#"{"profile":"alice"}"#),
            &[r("401 Unauthorized", r#"{"error":"Invalid credentials"}"#)],
            &["$ne", "$eq"]
        ));
        assert!(operator_difference(
            &r("200 OK", r#"{"count":5,"products":["Atlas"]}"#),
            &[r("200 OK", r#"{"count":0,"products":[]}"#)],
            &["$ne", "$eq"]
        ));
    }

    #[test]
    fn a_page_that_changes_by_itself_is_told_by_its_status() {
        let r = |st: &str, b: &str| format!("HTTP/1.1 {st}\r\n\r\n{b}").into_bytes();
        let effect = |eq: &[u8], ne: &[u8], again: &[u8]| {
            operator_difference(ne, &[eq, again], &["$ne", "$eq"])
        };
        let refused = |id: &str| r("401 Unauthorized", &format!("denied, request {id}"));
        let page = |id: &str| r("200 OK", &format!("welcome, request {id}"));
        // A login that `$ne` bypassed, with a request id in every answer.
        assert!(effect(&refused("a1"), &page("b2"), &refused("c3")));
        // The same status every time: the id alone is no difference.
        assert!(!effect(&page("a1"), &page("b2"), &page("c3")));
        // A server that began to refuse, or stopped, in between.
        let limit = r("429 Too Many Requests", "slow down");
        assert!(!effect(&page("a1"), &limit, &limit));
        assert!(!effect(&refused("a1"), &page("b2"), &page("c3")));
        // JSON is compared without what changes by itself.
        let list = |id: &str, found: &str| {
            r(
                "200 OK",
                &format!(r#"{{"id":"{id}","products":[{found}]}}"#),
            )
        };
        assert!(effect(
            &list("a1", ""),
            &list("b2", r#""Atlas""#),
            &list("c3", "")
        ));
        assert!(!effect(&list("a1", ""), &list("b2", ""), &list("c3", "")));
        // A steady page is compared by its text.
        let rows = |n: u8| r("200 OK", &format!("{n} products"));
        assert!(effect(&rows(0), &rows(5), &rows(0)));
    }

    #[test]
    fn an_echoed_operator_is_not_a_difference() {
        let page = |b: &str| {
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes()
        };
        let strip = ["$ne", "$eq"];
        assert_eq!(
            answer_without(
                &page(r#"{"products":["Desk lamp"],"you_searched_for":{"$ne":"zzq"}}"#),
                &strip
            ),
            answer_without(
                &page(r#"{"products":["Desk lamp"],"you_searched_for":{"$eq":"zzq"}}"#),
                &strip
            )
        );
    }
}
