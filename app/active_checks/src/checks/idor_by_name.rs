//! Insecure direct object reference where objects go by a name and not a
//! number: part of [`InsecureDirectObjectReference`].
//!
//! A JSON list names objects and their owners, as in
//! `[{"title": "a", "user": "u1"}, {"title": "b", "user": "u2"}]`. When
//! `<list>/a` and `<list>/b` both answer the session with the object and a
//! field such as `secret` that the list keeps to itself, one of the two at
//! least belongs to somebody else. The objects must not be served without
//! the session. A field that is only longer or more detailed does not count:
//! people read each other's posts.

use super::idor_checks::{IDOR_ISSUE, anonymous, undecided};
use super::*;
use serde_json::{Map, Value};

type Object = Map<String, Value>;

const OWNERS: &[&str] = &[
    "user",
    "username",
    "owner",
    "ownerid",
    "userid",
    "author",
    "createdby",
    "account",
];
/// Names, as [`norm`] gives them, for what only the owner is to see.
const PRIVATE: &[&str] = &[
    "secret",
    "privatenote",
    "privatenotes",
    "token",
    "accesstoken",
    "apikey",
    "pin",
    "iban",
    "bankaccount",
];
/// Fields of the list that are tried as the name in the URL.
const MAX_KEYS: usize = 3;

fn norm(k: &str) -> String {
    (k.chars().filter(|c| !matches!(c, '_' | '-')))
        .collect::<String>()
        .to_ascii_lowercase()
}

fn owner(o: &Object) -> Option<(&str, String)> {
    o.iter()
        .filter(|(k, _)| OWNERS.contains(&norm(k).as_str()))
        .find_map(|(k, v)| match v {
            Value::String(s) if !s.is_empty() => Some((k.as_str(), s.clone())),
            Value::Number(n) => Some((k.as_str(), n.to_string())),
            _ => None,
        })
}

/// A naming field and the values two objects with different owners have in it.
#[derive(Debug, PartialEq)]
struct Pair {
    key: String,
    names: [String; 2],
    owners: [String; 2],
}

/// The pairs of a list, one for each field.
fn pairs(list: &Value) -> Vec<Pair> {
    let mut all = Vec::new();
    mass_assignment_new::objects(list, &mut all);
    let owned: Vec<_> = (all.iter())
        .filter_map(|o| owner(o).map(|(k, name)| (*o, k, name)))
        .collect();
    let Some((first, owner_key, one)) = owned.first() else {
        return Vec::new();
    };
    let Some((second, _, two)) = owned.iter().find(|(_, _, name)| name != one) else {
        return Vec::new();
    };
    let short = |o: &Object, k: &str| {
        let s = o.get(k)?.as_str()?;
        (!s.is_empty() && s.len() <= 100 && !s.contains("://")).then(|| s.to_string())
    };
    (first.keys().filter(|k| k != owner_key))
        .filter_map(|k| {
            let names = [short(first, k)?, short(second, k)?];
            (names[0] != names[1]).then(|| Pair {
                key: k.clone(),
                names,
                owners: [one.clone(), two.clone()],
            })
        })
        .take(MAX_KEYS)
        .collect()
}

/// The private field, filled in, that `resp` shows for the object `name`.
fn private_field(resp: &[u8], pair: &Pair, name: &str) -> Option<String> {
    let v = mass_assignment_new::json_body(resp)?;
    let mut all = Vec::new();
    mass_assignment_new::objects(&v, &mut all);
    let o = (all.into_iter()).find(|o| o.get(&pair.key).and_then(Value::as_str) == Some(name))?;
    o.iter()
        .find(|(k, v)| {
            v.as_str().is_some_and(|s| !s.trim().is_empty()) && PRIVATE.contains(&norm(k).as_str())
        })
        .map(|(k, _)| k.clone())
}

/// What was found, or why not.
enum Look {
    Found(Box<ScanIssue>),
    /// The application answered, and as it should.
    Nothing,
    /// An object of the list was not there: the list may have changed.
    Gone,
}

pub(super) fn run(cx: &ScanCtx) {
    let list = |raw: &[u8]| mass_assignment_new::json_body(raw);
    let Some(base) = cx.baseline.resp.as_deref() else {
        return;
    };
    let mut now = list(base).unwrap_or_default();
    // An error, or an empty list, may be over by now.
    let failed = util::parse_http(base).status.trim().starts_with('5');
    let empty = now == Value::Array(Vec::new())
        || (now.as_object()).is_some_and(|o| o.values().any(|v| *v == Value::Array(Vec::new())));
    if (failed || empty) && !cx.stopped() {
        cx.pace(mass_assignment_new::PAUSE_MS);
        let again = cx.send(cx.req.as_bytes());
        now = again.as_deref().and_then(list).unwrap_or_default();
    }
    for attempt in 0..mass_assignment_new::ATTEMPTS {
        if attempt > 0 {
            cx.pace(mass_assignment_new::PAUSE_MS);
            let again = cx.send(cx.req.as_bytes());
            let Some(again) = again.as_deref().and_then(list) else {
                continue;
            };
            if again == now {
                return;
            }
            now = again;
        }
        let mut gone = false;
        for pair in pairs(&now) {
            if cx.stopped() {
                return;
            }
            match look(cx, &pair) {
                Look::Found(issue) => return cx.report(vec![*issue]),
                Look::Nothing => {}
                Look::Gone => gone = true,
            }
        }
        if !gone {
            return;
        }
    }
}

fn look(cx: &ScanCtx, pair: &Pair) -> Look {
    let path = cx.entry.path.split('?').next().unwrap_or("/");
    let path = path.trim_end_matches('/');
    let Some((_, head)) = cx.req.split_once("\r\n") else {
        return Look::Nothing;
    };
    let mut shown = Vec::new();
    for name in &pair.names {
        let target = format!("{path}/{}", util::encode_url_param(name));
        let req = format!("GET {target} HTTP/1.1\r\n{head}");
        let Some(resp) = cx.send(req.as_bytes()) else {
            return Look::Gone;
        };
        match private_field(&resp, pair, name) {
            Some(field) => shown.push((target, req, resp, field)),
            None if util::parse_http(&resp).status.trim().starts_with('2') => {
                return Look::Nothing;
            }
            None => return Look::Gone,
        }
    }
    let [_, (target, req, _, field)] = &shown[..] else {
        return Look::Nothing;
    };
    // As written: a session rule would sign it in again.
    let ctx = crate::net::SendContext::capture().for_session();
    let Some(open) = cx.exchange_with(anonymous(req).as_bytes(), &ctx).resp else {
        return Look::Nothing;
    };
    if undecided(&open) || private_field(&open, pair, &pair.names[1]).is_some() {
        return Look::Nothing;
    }
    let e = util::html_encode;
    let detail = format!(
        "The list at <b>{}</b> names objects of different users. The session was given both <b>{}</b>, which belongs to <b>{}</b>, and <b>{}</b>, which belongs to <b>{}</b>, each with its field <b>{}</b>, which the list does not show. Without the session's credentials the object was not served. So a user can read what belongs to another one, because nothing checks that the session may see the object.",
        e(path),
        e(&pair.names[0]),
        e(&pair.owners[0]),
        e(&pair.names[1]),
        e(&pair.owners[1]),
        e(field),
    );
    let mut entry = cx.entry.clone();
    entry.path = target.clone();
    let mut i = mk("high", IDOR_ISSUE, &entry, detail);
    i.confidence = "Firm".into();
    let evidence = (shown.iter())
        .map(|(_, req, resp, _)| ScanEvidence::new(req.as_bytes(), Some(resp)))
        .collect();
    Look::Found(Box::new(i.with_evidence(evidence)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const LIST: &str =
        r#"{"Books":[{"book_title":"a 1","user":"u1"},{"book_title":"b","user":"u2"}]}"#;

    /// Books behind a sign-in. `mine_only`: the application checks the owner;
    /// `field`: the one the book's own page adds; `open`: no sign-in needed.
    fn reported(mine_only: bool, field: &'static str, open: bool) -> Vec<(String, String)> {
        let shared = crate::net::Shared::in_memory();
        (shared.scan_cfg.extra_checks).store(true, std::sync::atomic::Ordering::SeqCst);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, path, raw| {
            let signed_in = open || raw.contains("Authorization: Bearer u1");
            let book = |title: &str, user: &str| {
                format!(r#"{{"book_title":"{title}","owner":"{user}","{field}":"for {title}"}}"#)
            };
            let (status, body) = match path {
                "/books" => (200, LIST.to_string()),
                _ if !signed_in => (401, "{}".into()),
                "/books/a%201" | "/books/a+1" => (200, book("a 1", "u1")),
                "/books/b" if !mine_only => (200, book("b", "u2")),
                _ => (404, "{}".into()),
            };
            format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        cx.entry.path = "/books".into();
        cx.req = format!(
            "GET /books HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer u1\r\n\r\n"
        );
        let raw = format!("HTTP/1.1 200 OK\r\n\r\n{LIST}").into_bytes();
        cx.baseline = Arc::new(Baseline {
            resp: Some(raw.clone()),
            raw,
            body: LIST.into(),
            elapsed_ms: 0,
        });
        let _tool = crate::net::tool_scope("Scanner");
        InsecureDirectObjectReference.run(&cx);
        let issues = shared.issues.lock();
        (issues.iter().map(|i| (i.name.clone(), i.path.clone()))).collect()
    }

    #[test]
    fn a_secret_of_another_user_is_reported() {
        assert_eq!(
            reported(false, "secret", false),
            [(IDOR_ISSUE.to_string(), "/books/b".to_string())]
        );
    }

    #[test]
    fn other_objects_are_not() {
        // The owner is checked; a text for everyone; no sign-in at all.
        assert!(reported(true, "secret", false).is_empty());
        assert!(reported(false, "text", false).is_empty());
        assert!(reported(false, "secret", true).is_empty());
    }

    #[test]
    fn a_pair_needs_two_owners() {
        let of = |s: &str| pairs(&serde_json::from_str(s).unwrap());
        assert_eq!(of(LIST).len(), 1);
        assert!(of(r#"[{"t":"a","user":"u1"},{"t":"b","user":"u1"}]"#).is_empty());
        assert!(of(r#"[{"t":"a"},{"t":"b"}]"#).is_empty());
    }
}
