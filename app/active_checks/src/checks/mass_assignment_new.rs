//! Mass assignment where an object is created, such as a sign-up: part of
//! [`MassAssignment`].
//!
//! Here there is nothing to read back at the same URL. Instead a recorded
//! JSON page of the host is used that shows objects like the one created,
//! with a flag among their fields that the request does not send, such as
//! `"admin": false`. Two objects are created, one as the application expects
//! and one with the flag on. When the page then shows the flag on for the
//! second and off for the first, it was taken from the request.

use super::mass_assignment::PRIVILEGED;
use super::*;
use serde_json::{Map, Value};

type Object = Map<String, Value>;

/// Newest recorded answers of the host that are looked at, their size, and
/// how many flags are tried on one request.
const MAX_READ: usize = 1000;
const MAX_BODY: usize = 1024 * 1024;
const MAX_TRIED: usize = 2;
/// How often a step is tried again when a request of it does not go through:
/// another check may be changing what the application holds.
pub(super) const ATTEMPTS: usize = 4;
pub(super) const PAUSE_MS: u64 = 1500;
/// Fields that name an object.
const NAMES: &[&str] = &[
    "username",
    "user_name",
    "user",
    "login",
    "email",
    "mail",
    "name",
];

/// A page that shows the created objects.
#[derive(Clone, Debug, PartialEq)]
struct Shown {
    request: Vec<u8>,
    /// The field that names the object, in the request and on the page.
    name: String,
    flag: String,
}

pub(super) fn objects<'a>(v: &'a Value, out: &mut Vec<&'a Object>) {
    match v {
        Value::Array(a) => a.iter().for_each(|v| objects(v, out)),
        Value::Object(o) => {
            out.push(o);
            o.values().for_each(|v| objects(v, out));
        }
        _ => {}
    }
}

pub(super) fn json_body(resp: &[u8]) -> Option<Value> {
    let p = util::parse_http(resp);
    let body = &resp[p.head_len.min(resp.len())..];
    if !p.status.trim().starts_with('2') || body.len() > MAX_BODY {
        return None;
    }
    let start = body.iter().find(|b| !b.is_ascii_whitespace())?;
    matches!(start, b'{' | b'[').then(|| serde_json::from_slice(body).ok())?
}

/// The naming field and the flags that are off, of an object on a page like
/// the one `sent` creates.
fn flags(page: &Value, sent: &Object) -> Vec<(String, String)> {
    let mut all = Vec::new();
    objects(page, &mut all);
    let mut out: Vec<(String, String)> = Vec::new();
    for o in all {
        let Some(name) = NAMES.iter().find_map(|n| {
            let (k, v) = o.iter().find(|(k, _)| k.eq_ignore_ascii_case(n))?;
            (v.is_string() && sent.get(k).is_some_and(Value::is_string)).then(|| k.clone())
        }) else {
            continue;
        };
        for (k, v) in o {
            if v == &Value::Bool(false)
                && !sent.contains_key(k)
                && PRIVILEGED.contains(&k.to_ascii_lowercase().as_str())
                && !out.iter().any(|(_, f)| f == k)
            {
                out.push((name.clone(), k.clone()));
            }
        }
    }
    out
}

/// The flag of the object called `value`: `None` when it is not on the page.
fn flag_of(page: &Value, on: &Shown, value: &str) -> Option<bool> {
    let mut all = Vec::new();
    objects(page, &mut all);
    let named = |o: &&&Object| o.get(&on.name).and_then(Value::as_str) == Some(value);
    all.iter().find(named)?.get(&on.flag)?.as_bool()
}

/// The recorded GET answers of the host that show such a flag.
fn shown(cx: &ScanCtx, sent: &Object) -> Vec<Shown> {
    let mut out: Vec<Shown> = Vec::new();
    for store in [&cx.shared.crawl.items, &cx.shared.history] {
        let mut ids = super::point_checks::ids_after(
            store,
            &mut Default::default(),
            &cx.entry.host,
            cx.entry.port,
        );
        ids.reverse();
        for id in ids.into_iter().take(MAX_READ) {
            let Some(e) = store.entry(id) else { continue };
            if e.method != "GET" || e.https != cx.entry.https || e.resp_len > MAX_BODY {
                continue;
            }
            let Some(page) = e.resp_raw.as_ref().and_then(|r| json_body(r)) else {
                continue;
            };
            for (name, flag) in flags(&page, sent) {
                if !out.iter().any(|s| s.flag == flag) {
                    out.push(Shown {
                        request: e.req_raw.to_vec(),
                        name,
                        flag,
                    });
                }
            }
            if out.len() >= MAX_TRIED {
                out.truncate(MAX_TRIED);
                return out;
            }
        }
    }
    out
}

/// `sent` for an object of its own, and what it is called by `name`.
fn fresh(sent: &Object, name: &str) -> (Object, String) {
    let tag = format!("zq{}", rnd_letters(10));
    let mut o = sent.clone();
    for (k, v) in &mut o {
        let Value::String(s) = v else { continue };
        if let Some((_, domain)) = s.split_once('@') {
            *s = format!("{tag}@{domain}");
        } else if k == name || NAMES.contains(&k.to_ascii_lowercase().as_str()) {
            *s = tag.clone();
        }
    }
    let called = o[name].as_str().unwrap_or_default().to_string();
    (o, called)
}

/// Create an object, with the flag on or without it, and look it up: what it
/// is called and what the page shows. `None` when no attempt got that far.
fn shows(
    cx: &ScanCtx,
    sent: &Object,
    on: &Shown,
    raised: bool,
    rec: &Recorder,
) -> Option<(String, bool)> {
    let once = || {
        let (mut object, name) = fresh(sent, &on.name);
        if raised {
            object.insert(on.flag.clone(), Value::Bool(true));
        }
        let request = crate::scan::with_body(&cx.req, &Value::Object(object).to_string());
        let created = rec.send(
            cx,
            if raised { "raised" } else { "plain" },
            request.as_bytes(),
        )?;
        if !util::parse_http(&created).status.trim().starts_with('2') {
            return None;
        }
        let page = json_body(&rec.send(cx, "read", &on.request)?)?;
        Some((name.clone(), flag_of(&page, on, &name)?))
    };
    (0..ATTEMPTS).find_map(|attempt| {
        if attempt > 0 {
            cx.pace(PAUSE_MS);
        }
        (!cx.stopped()).then(once)?
    })
}

pub(super) fn run(cx: &ScanCtx, sent: &Object) {
    for on in shown(cx, sent) {
        let rec = Recorder::default();
        let Some((plain_name, false)) = shows(cx, sent, &on, false, &rec) else {
            continue;
        };
        let Some((raised_name, true)) = shows(cx, sent, &on, true, &rec) else {
            continue;
        };
        let path = util::parse_http(&on.request).path;
        let e = util::html_encode;
        let detail = format!(
            "The application appears to bind every field of the JSON object it is sent when it creates an object. The page <b>{}</b> shows the field <b>{}</b> of such objects, which the original request does not send. Two objects were created, <b>{}</b> without the field and <b>{}</b> with it set to <b>true</b>. The page showed <b>false</b> for the first and <b>true</b> for the second, so a caller can set a field the server is meant to manage (mass assignment).<br><br>The objects may still exist: remove them when the test is over.",
            e(&path),
            e(&on.flag),
            e(&plain_name),
            e(&raised_name),
        );
        let mut issue = mk("high", MassAssignment.issue(), &cx.entry, detail);
        issue.confidence = "Certain".into();
        cx.report(vec![
            issue.with_evidence(evidence([rec.last("raised"), rec.last("read")])),
        ]);
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use webprobe_support::sync::Mutex;

    /// A sign-up like VAmPI's, whose answer names nothing, and a page with all
    /// users. `takes` is whether the flag in the request counts.
    fn scan(takes: bool, extra: bool) -> (Vec<webprobe_support::issues::ScanIssue>, usize) {
        let shared = crate::net::Shared::in_memory();
        shared.scan_cfg.extra_checks.store(extra, Ordering::SeqCst);
        let users = Arc::new(Mutex::new(vec![
            serde_json::json!({"username": "name1", "email": "a@lab.test", "admin": false}),
        ]));
        let db = users.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |method, _, raw| {
            let mut db = db.lock();
            let (status, body) = if method == "POST" {
                let mut o: Value =
                    serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap();
                let known = db
                    .iter()
                    .any(|u| u["username"] == o["username"] || u["email"] == o["email"]);
                if known {
                    (400, "{\"status\":\"fail\"}".to_string())
                } else {
                    let admin = takes && o["admin"] == true;
                    o["admin"] = admin.into();
                    db.push(o);
                    (200, "{\"status\":\"success\"}".to_string())
                }
            } else {
                (200, serde_json::json!({"users": *db}).to_string())
            };
            format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let page = serde_json::json!({"users": *users.lock()}).to_string();
        shared.history.push(crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/users/_debug".into(),
            req_raw: format!("GET /users/_debug HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(format!("HTTP/1.1 200 OK\r\n\r\n{page}").into_bytes().into()),
            ..Default::default()
        });
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        let body = "{\"username\":\"name1\",\"email\":\"a@lab.test\",\"password\":\"p\"}";
        cx.req = format!(
            "POST /users/register HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        // The original object is there already.
        cx.baseline = Arc::new(Baseline {
            resp: None,
            raw: b"HTTP/1.1 400 X\r\n\r\n{\"status\":\"fail\"}".to_vec(),
            body: String::new(),
            elapsed_ms: 0,
        });
        let _tool = crate::net::tool_scope("Scanner");
        MassAssignment.run(&cx);
        let issues = shared.issues.lock().iter().cloned().collect();
        let created = users.lock().len() - 1;
        (issues, created)
    }

    #[test]
    fn a_sign_up_that_takes_the_admin_flag_is_reported() {
        let (issues, created) = scan(true, true);
        assert_eq!((issues.len(), created), (1, 2));
        assert_eq!(issues[0].sev, "high");
        assert!(issues[0].detail.contains("/users/_debug"));
    }

    #[test]
    fn a_sign_up_that_ignores_the_flag_is_not() {
        assert_eq!(scan(false, true).0.len(), 0);
        // Nothing is created without the extra checks.
        assert_eq!(scan(true, false).1, 0);
    }

    #[test]
    fn only_flags_that_are_off_and_not_sent_are_tried() {
        let page = serde_json::json!({"users": [
            {"username": "a", "admin": true, "verified": false, "active": false},
            {"title": "b", "admin": false},
        ]});
        let sent = serde_json::json!({"username": "a"});
        let sent = sent.as_object().unwrap();
        let one = ("username".to_string(), "verified".to_string());
        assert_eq!(flags(&page, sent), [one]);
    }
}
