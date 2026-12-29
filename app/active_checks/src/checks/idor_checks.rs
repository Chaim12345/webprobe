//! Insecure direct object reference (WebProbe extra, run only with
//! "WebProbe extra checks" on).
//!
//! For each numeric id in the request (a query parameter, a path segment,
//! or a cookie whose name ends in `id`), the neighbouring ids are tried.
//! A neighbour is another user's object when its answer is a 2xx JSON
//! object with the same key shape as the session's own answer and, with
//! the ids taken out, different values. It is reported only when:
//!
//! - a made-up id is answered otherwise (no object is generated from any
//!   number),
//! - the same request without its cookies and Authorization header is
//!   answered, and not with the object (it is not public data), whatever
//!   other fields it has there,
//!
//! Objects that go by a name are looked for in `idor_by_name`.
//!
//! When the neighbour is refused, a client-held role cookie
//! (`role`, `is_admin`, ...) raised to admin is tried as well: an
//! application that takes the role from the cookie hands out other users'
//! objects to anyone who edits it.

use super::*;
use serde_json::Value;
use std::collections::BTreeSet;

pub const IDOR_ISSUE: &str = "Insecure direct object reference";

/// Where an id sits.
#[derive(Clone, Debug, PartialEq)]
pub enum IdSpot {
    Query(String),
    Path(usize),
    Cookie(String),
}

fn digits(v: &str) -> Option<u64> {
    (!v.is_empty() && v.len() <= 12 && v.chars().all(|c| c.is_ascii_digit()))
        .then(|| v.parse().ok())
        .flatten()
}

fn split_req(raw: &str) -> (String, String, String, String) {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let (first, rest) = head.split_once("\r\n").unwrap_or((head, ""));
    let mut it = first.splitn(3, ' ');
    let method = it.next().unwrap_or("GET").to_string();
    let target = it.next().unwrap_or("/").to_string();
    let version = it.next().unwrap_or("HTTP/1.1").to_string();
    (
        format!("{method} \u{0}{version}"),
        target,
        rest.to_string(),
        body.to_string(),
    )
}

fn join_req(first: &str, target: &str, headers: &str, body: &str) -> String {
    let first = first.replace('\u{0}', &format!("{target} "));
    if headers.is_empty() {
        format!("{first}\r\n\r\n{body}")
    } else {
        format!("{first}\r\n{headers}\r\n\r\n{body}")
    }
}

fn cookies(headers: &str) -> Vec<(String, String)> {
    headers
        .split("\r\n")
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| {
            v.split(';')
                .filter_map(|p| p.split_once('='))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The numeric ids in `raw`, with their values.
pub fn id_spots(raw: &str) -> Vec<(IdSpot, u64)> {
    let (_, target, headers, _) = split_req(raw);
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let mut out = Vec::new();
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && let Some(n) = digits(v)
        {
            out.push((IdSpot::Query(k.to_string()), n));
        }
    }
    for (i, seg) in path.split('/').enumerate() {
        if let Some(n) = digits(seg) {
            out.push((IdSpot::Path(i), n));
        }
    }
    for (k, v) in cookies(&headers) {
        let l = k.to_ascii_lowercase();
        if (l.ends_with("id") || l.ends_with("_id"))
            && l != "sid"
            && l != "sessionid"
            && let Some(n) = digits(&v)
        {
            out.push((IdSpot::Cookie(k), n));
        }
    }
    out
}

fn set_cookie(headers: &str, name: &str, value: &str) -> String {
    headers
        .split("\r\n")
        .map(|l| match l.split_once(':') {
            Some((k, v)) if k.trim().eq_ignore_ascii_case("cookie") => {
                let parts: Vec<String> = v
                    .split(';')
                    .map(|p| match p.split_once('=') {
                        Some((pk, _)) if pk.trim() == name => format!("{}={value}", pk.trim()),
                        _ => p.trim().to_string(),
                    })
                    .collect();
                format!("{k}: {}", parts.join("; "))
            }
            _ => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// `raw` with the id at `spot` set to `n`.
pub fn with_id(raw: &str, spot: &IdSpot, n: u64) -> String {
    let (first, target, headers, body) = split_req(raw);
    match spot {
        IdSpot::Query(name) => {
            let (path, query) = target.split_once('?').unwrap_or((&target, ""));
            let q: Vec<String> = query
                .split('&')
                .map(|kv| match kv.split_once('=') {
                    Some((k, _)) if k == name => format!("{k}={n}"),
                    _ => kv.to_string(),
                })
                .collect();
            join_req(&first, &format!("{path}?{}", q.join("&")), &headers, &body)
        }
        IdSpot::Path(i) => {
            let (path, query) = match target.split_once('?') {
                Some((p, q)) => (p.to_string(), format!("?{q}")),
                None => (target.clone(), String::new()),
            };
            let segs: Vec<String> = path
                .split('/')
                .enumerate()
                .map(|(j, s)| {
                    if j == *i {
                        n.to_string()
                    } else {
                        s.to_string()
                    }
                })
                .collect();
            join_req(
                &first,
                &format!("{}{query}", segs.join("/")),
                &headers,
                &body,
            )
        }
        IdSpot::Cookie(name) => join_req(
            &first,
            &target,
            &set_cookie(&headers, name, &n.to_string()),
            &body,
        ),
    }
}

/// `raw` without its Cookie and Authorization headers.
pub fn anonymous(raw: &str) -> String {
    let (first, target, headers, body) = split_req(raw);
    let kept: Vec<&str> = headers
        .split("\r\n")
        .filter(|l| {
            let k = l
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            k != "cookie" && k != "authorization"
        })
        .collect();
    join_req(&first, &target, &kept.join("\r\n"), &body)
}

/// A JSON answer: status class 2, and the body.
fn json_of(resp: &[u8]) -> Option<(bool, Value)> {
    let p = util::parse_http(resp);
    let v = serde_json::from_slice::<Value>(&resp[p.head_len.min(resp.len())..]).ok()?;
    Some((p.status.starts_with('2'), v))
}

/// The key paths of `v` (array items folded together).
pub fn key_shape(v: &Value) -> BTreeSet<String> {
    fn walk(v: &Value, at: String, out: &mut BTreeSet<String>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = format!("{at}.{k}");
                    out.insert(p.clone());
                    walk(x, p, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, format!("{at}[]"), out)),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(v, String::new(), &mut out);
    out
}

/// `v` with every value equal to one of `ids` (as a number or a string)
/// replaced by null.
pub fn without_ids(v: &Value, ids: &[u64]) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| (k.clone(), without_ids(x, ids)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|x| without_ids(x, ids)).collect()),
        Value::Number(n) if n.as_u64().is_some_and(|n| ids.contains(&n)) => Value::Null,
        Value::String(s) if digits(s).is_some_and(|n| ids.contains(&n)) => Value::Null,
        other => other.clone(),
    }
}

/// `other` is another object of the kind `own` is.
pub fn another_object(own: &Value, other: &(bool, Value), ids: &[u64]) -> bool {
    other.0
        && other.1.is_object()
        && key_shape(own) == key_shape(&other.1)
        && !key_shape(own).is_empty()
        && without_ids(own, ids) != without_ids(&other.1, ids)
}

/// Whether an answer to the request without a session says nothing about who
/// may see the object: there is none, or the server was busy or failed.
pub(super) fn undecided(answer: &[u8]) -> bool {
    answer.is_empty()
        || util::parse_http(answer).status.trim().starts_with('5')
        || super::extra_checks::throttle_answer(answer)
}

/// `answer` has every field an object of the kind of `own` has. It may have
/// more: an application can tell a visitor what it leaves out for a user, as
/// Juice Shop does with "liked" in its reviews.
fn served(own: &Value, answer: &(bool, Value)) -> bool {
    answer.0 && key_shape(own).is_subset(&key_shape(&answer.1))
}

const ROLE_COOKIES: &[&str] = &[
    "role",
    "user_role",
    "userrole",
    "is_admin",
    "isadmin",
    "admin",
    "access",
    "level",
];

pub struct InsecureDirectObjectReference;

impl RequestCheck for InsecureDirectObjectReference {
    fn id(&self) -> &'static str {
        "active.idor"
    }
    fn issue(&self) -> &'static str {
        IDOR_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) || !cx.entry.method.eq_ignore_ascii_case("GET") {
            return;
        }
        super::idor_by_name::run(cx);
        let Some(own) = cx.baseline.resp.as_deref().and_then(json_of) else {
            return;
        };
        if !own.0 || !own.1.is_object() {
            return;
        }
        let spots = id_spots(&cx.req);
        if spots.is_empty() {
            return;
        }
        let get = |raw: &str| {
            cx.send(raw.as_bytes())
                .and_then(|r| json_of(&r).map(|j| (r, j)))
        };
        let role = cookies(&split_req(&cx.req).2).into_iter().find(|(k, v)| {
            ROLE_COOKIES.contains(&k.to_ascii_lowercase().as_str())
                && !v.eq_ignore_ascii_case("admin")
        });
        for (spot, n) in spots {
            if cx.stopped() {
                return;
            }
            let made_up = 987_654_321u64 + n % 7;
            for m in [n + 1, n.wrapping_sub(1), n + 2] {
                if m == 0 || m == n || m > u64::MAX / 2 {
                    continue;
                }
                let swapped = with_id(&cx.req, &spot, m);
                let Some((resp, j)) = get(&swapped) else {
                    continue;
                };
                let (req, resp, via_role) = if another_object(&own.1, &j, &[n, m]) {
                    (swapped, resp, None)
                } else if let Some((rk, rv)) = &role {
                    let raised_val = if matches!(rv.as_str(), "0" | "false" | "False") {
                        if rv == "0" { "1" } else { "true" }
                    } else {
                        "admin"
                    };
                    let (f, t, h, b) = split_req(&swapped);
                    let raised = join_req(&f, &t, &set_cookie(&h, rk, raised_val), &b);
                    match get(&raised) {
                        Some((r2, j2)) if another_object(&own.1, &j2, &[n, m]) => {
                            (raised, r2, Some((rk.clone(), raised_val)))
                        }
                        _ => continue,
                    }
                } else {
                    continue;
                };
                // A made-up id must not give an object, and without the
                // session the object must not be served.
                let fake = with_id(&req, &spot, made_up);
                if get(&fake).is_some_and(|(_, jf)| another_object(&own.1, &jf, &[n, m, made_up])) {
                    break;
                }
                let open = cx.send(anonymous(&req).as_bytes());
                let Some(open) = open.filter(|answer| !undecided(answer)) else {
                    break;
                };
                if json_of(&open).is_some_and(|open| served(&own.1, &open)) {
                    break;
                }
                let place = match &spot {
                    IdSpot::Query(k) => format!("the <b>{}</b> parameter", util::html_encode(k)),
                    IdSpot::Path(_) => "the URL path".to_string(),
                    IdSpot::Cookie(k) => format!("the <b>{}</b> cookie", util::html_encode(k)),
                };
                let how = match &via_role {
                    None => String::new(),
                    Some((k, v)) => format!(
                        " once the client-held <b>{}</b> cookie was set to <b>{v}</b> (the application takes the role from it)",
                        util::html_encode(k)
                    ),
                };
                let mut i = mk(
                    "high",
                    IDOR_ISSUE,
                    &cx.entry,
                    format!(
                        "The id <b>{n}</b> in {place} was changed to <b>{m}</b>, and the session was given another object of the same kind{how}: different values, the same fields. A made-up id gave no such object, and without the session's credentials the object was not served, so it belongs to someone else and is reached only because nothing checks that the session may see it."
                    ),
                );
                i.confidence = "Firm".into();
                cx.report(vec![i.with_evidence(vec![ScanEvidence::new(
                    req.as_bytes(),
                    Some(&resp),
                )])]);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_found_and_swapped() {
        let raw = "GET /idor/orders/1001?id=1 HTTP/1.1\r\nHost: t\r\nCookie: sid=s-a; acct_id=7; role=user\r\nAuthorization: Bearer x\r\n\r\n";
        let spots = id_spots(raw);
        assert_eq!(
            spots,
            vec![
                (IdSpot::Query("id".into()), 1),
                (IdSpot::Path(3), 1001),
                (IdSpot::Cookie("acct_id".into()), 7)
            ]
        );
        assert!(
            with_id(raw, &IdSpot::Path(3), 1002)
                .starts_with("GET /idor/orders/1002?id=1 HTTP/1.1\r\n")
        );
        assert!(
            with_id(raw, &IdSpot::Query("id".into()), 2)
                .starts_with("GET /idor/orders/1001?id=2 HTTP/1.1\r\n")
        );
        assert!(
            with_id(raw, &IdSpot::Cookie("acct_id".into()), 8)
                .contains("Cookie: sid=s-a; acct_id=8; role=user\r\n")
        );
        let anon = anonymous(raw);
        assert!(
            !anon.contains("Cookie")
                && !anon.contains("Authorization")
                && anon.ends_with("Host: t\r\n\r\n")
        );
    }

    #[test]
    fn another_object_needs_new_values_in_the_same_shape() {
        let own: Value =
            serde_json::from_str(r#"{"id":1,"username":"alice","balance":1200}"#).unwrap();
        let bob: Value =
            serde_json::from_str(r#"{"id":2,"username":"bob","balance":5300}"#).unwrap();
        let echo_own: Value =
            serde_json::from_str(r#"{"id":2,"username":"alice","balance":1200}"#).unwrap();
        let refused: Value = serde_json::from_str(r#"{"ok":false,"message":"forbidden"}"#).unwrap();
        assert!(another_object(&own, &(true, bob.clone()), &[1, 2]));
        assert!(!another_object(&own, &(false, bob), &[1, 2]));
        assert!(!another_object(&own, &(true, echo_own), &[1, 2]));
        assert!(!another_object(&own, &(true, refused), &[1, 2]));
    }

    /// Whether the reviews of another product are reported, by what a visitor
    /// without a session gets for them.
    fn reported(signed_out: fn(u64) -> Option<(&'static str, String)>) -> bool {
        let shared = crate::net::Shared::in_memory();
        shared
            .scan_cfg
            .extra_checks
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let answer = |(status, body): (&str, String)| {
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let signed_in = |id: u64| match id {
            1 | 2 => ("200 OK", review(id, "")),
            _ => ("200 OK", r#"{"data":[]}"#.to_string()),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, path, raw| {
            let id = path.split('/').nth(2).and_then(|id| id.parse().ok());
            let id = id.unwrap_or(0);
            if raw.contains("Cookie: s=me") {
                return answer(signed_in(id));
            }
            signed_out(id).map_or_else(String::new, answer)
        });
        let own = answer(signed_in(1));
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        cx.entry.path = "/products/1/reviews".into();
        cx.req = format!(
            "GET /products/1/reviews HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: s=me\r\n\r\n"
        );
        cx.baseline = Arc::new(Baseline {
            resp: Some(own.clone().into_bytes()),
            raw: own.into_bytes(),
            body: String::new(),
            elapsed_ms: 0,
        });
        let _tool = crate::net::tool_scope("Scanner");
        InsecureDirectObjectReference.run(&cx);
        !shared.issues.lock().is_empty()
    }

    fn review(id: u64, more: &str) -> String {
        let author = if id == 1 { "ann" } else { "bob" };
        format!(r#"{{"data":[{{"product":{id},"author":"{author}"{more}}}]}}"#)
    }

    #[test]
    fn an_object_a_visitor_gets_with_more_fields_is_public() {
        assert!(!reported(|id| Some(("200 OK", review(id, "")))));
        assert!(!reported(|id| Some((
            "200 OK",
            review(id, r#","liked":true"#)
        ))));
    }

    #[test]
    fn an_object_a_visitor_is_refused_is_reported_but_no_answer_is_no_refusal() {
        assert!(reported(|_| Some((
            "401 Unauthorized",
            r#"{"error":"sign in"}"#.to_string()
        ))));
        assert!(!reported(|_| None));
    }

    #[test]
    fn a_busy_or_failing_server_has_not_refused_the_visitor() {
        for (status, body) in [
            ("429 Too Many Requests", "{}"),
            ("503 Service Unavailable", "{}"),
            ("500 Internal Server Error", "oops"),
            ("403 Forbidden", "Rate limit exceeded"),
        ] {
            let answer = format!("HTTP/1.1 {status}\r\n\r\n{body}");
            assert!(undecided(answer.as_bytes()), "{status}");
        }
        assert!(!undecided(b"HTTP/1.1 401 Unauthorized\r\n\r\nsign in"));
        assert!(!undecided(
            b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n"
        ));
        assert!(!reported(|_| Some(("429 Too Many Requests", "{}".into()))));
    }
}
