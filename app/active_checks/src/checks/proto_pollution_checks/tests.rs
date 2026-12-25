//! Tests of the prototype pollution check against a model of an Express
//! process. The model follows what real Express did when the techniques
//! were tried on it by hand (versions 4.17.1 and 4.22, with and without
//! the cors package): which setting is read through the prototype, when
//! in a request it is read, and what a text in place of a number does.

use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// How the model's application copies request data.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Copies {
    /// Drops the members that lead to the prototype.
    Safely,
    /// Follows `__proto__` in a JSON body.
    JsonProto,
    /// Follows `constructor.prototype` in a JSON body.
    JsonConstructor,
    /// Follows one spelling of a query parameter's name (0 to 3).
    Query(usize),
    /// Follows one spelling of a form parameter's name (0 to 3).
    Form(usize),
}

/// One server process: what is on its `Object.prototype`.
struct Process {
    copies: Copies,
    /// Express before 4.17.4 reads "json spaces" through the prototype.
    old_express: bool,
    cors: bool,
    /// The copy skips values that are false, null, 0 or empty, as a merge
    /// written `if (source[key]) …` does: nothing can be set back.
    keeps_truthy_only: bool,
    proto: BTreeMap<String, Value>,
    requests: Vec<String>,
}

/// JavaScript's idea of a value that counts as true.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

impl Process {
    fn new(copies: Copies) -> Self {
        Process {
            copies,
            old_express: true,
            cors: true,
            keeps_truthy_only: false,
            proto: BTreeMap::new(),
            requests: Vec::new(),
        }
    }

    fn set(&mut self, key: &str, value: Value) {
        assert!(
            !value.is_object() && !value.is_array(),
            "only plain values may be put on the prototype: {key} = {value}"
        );
        if self.keeps_truthy_only && !truthy(Some(&value)) {
            return;
        }
        self.proto.insert(key.to_string(), value);
    }

    /// Nothing on the prototype has an effect any more.
    fn as_found(&self) -> bool {
        self.proto.values().all(|v| !truthy(Some(v)))
    }

    fn indent(&self) -> String {
        if !self.old_express {
            return String::new();
        }
        // JSON.stringify: a number or a text, ten characters at most.
        match self.proto.get("json spaces") {
            Some(Value::Number(n)) => " ".repeat(n.as_u64().unwrap_or(0).min(10) as usize),
            Some(Value::String(s)) => s.chars().take(10).collect(),
            _ => String::new(),
        }
    }

    fn answer(&mut self, req: &str) -> Vec<u8> {
        self.requests.push(req.to_string());
        let (head, body) = req.split_once("\r\n\r\n").unwrap();
        let line = head.lines().next().unwrap();
        let method = line.split(' ').next().unwrap();
        let target = line.split(' ').nth(1).unwrap();
        // The cors package runs first: it sees the prototype as the
        // request found it.
        let mut headers = String::new();
        if self.cors {
            headers.push_str("Access-Control-Allow-Origin: *\r\n");
            match self.proto.get("exposedHeaders") {
                Some(Value::String(s)) if !s.is_empty() => {
                    headers.push_str(&format!("Access-Control-Expose-Headers: {s}\r\n"));
                }
                _ => {}
            }
        }
        let reply = |status: u16, headers: &str, body: &str| {
            format!(
                "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        };
        if method == "OPTIONS" {
            if self.cors {
                return reply(204, &headers, "");
            }
            let allow = if truthy(self.proto.get("head")) {
                "GET"
            } else {
                "GET,HEAD"
            };
            return reply(200, &format!("Allow: {allow}\r\n"), allow);
        }
        let json = head
            .to_ascii_lowercase()
            .contains("content-type: application/json");
        let doc: Value = if json {
            serde_json::from_str(body).expect("only bodies that parse are sent")
        } else {
            Value::Null
        };
        let form = head
            .to_ascii_lowercase()
            .contains("content-type: application/x-www-form-urlencoded");
        let parameters = match self.copies {
            Copies::Query(spelling) => target.split_once('?').map(|(_, q)| (spelling, q)),
            Copies::Form(spelling) if form => Some((spelling, body)),
            _ => None,
        };
        if let Some((spelling, list)) = parameters {
            for pair in list.split('&') {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                let (name, value) = (util::url_decode(name), util::url_decode(value));
                let spellings = [
                    ("__proto__[", "]"),
                    ("__proto__.", ""),
                    ("constructor[prototype][", "]"),
                    ("constructor.prototype.", ""),
                ];
                if let Some(key) = name
                    .strip_prefix(spellings[spelling].0)
                    .and_then(|k| k.strip_suffix(spellings[spelling].1))
                {
                    self.set(key, Value::String(value));
                }
            }
        }
        let carried = match self.copies {
            Copies::JsonProto => doc.get("__proto__"),
            Copies::JsonConstructor => doc.get("constructor").and_then(|c| c.get("prototype")),
            _ => None,
        };
        if let Some(Value::Object(members)) = carried {
            for (k, v) in members {
                self.set(k, v.clone());
            }
        }
        let out = json!({"ok": true});
        let indent = self.indent();
        let text = if indent.is_empty() {
            out.to_string()
        } else {
            serde_json::to_string_pretty(&out)
                .unwrap()
                .replace("\n  ", &format!("\n{indent}"))
        };
        reply(
            200,
            &format!("{headers}Content-Type: application/json\r\n"),
            &text,
        )
    }
}

const POST: &str = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"name\":\"a\"}";
const GET: &str = "GET /search?q=1 HTTP/1.1\r\nHost: t\r\n\r\n";

fn all() -> Vec<Technique> {
    vec![
        Technique::Spaces(7),
        Technique::ExposedHeader("wpmark".into()),
        Technique::HeadMethod,
    ]
}

const VECTORS: [Vector; 3] = [Vector::JsonProto, Vector::JsonConstructor, Vector::Query];

fn run(
    p: &mut Process,
    req: &str,
    vectors: &[Vector],
    techniques: &[Technique],
) -> Option<PollutionHit> {
    probe_all(req, vectors, techniques, &mut |r, _| Ok(p.answer(r))).hit
}

#[test]
fn each_technique_is_found_through_each_vector_and_put_back() {
    let copies = [
        (Copies::JsonProto, Vector::JsonProto),
        (Copies::JsonConstructor, Vector::JsonConstructor),
        (Copies::Query(0), Vector::Query),
        (Copies::Query(1), Vector::Query),
        (Copies::Query(2), Vector::Query),
        (Copies::Query(3), Vector::Query),
    ];
    for (how, vector) in copies {
        for technique in all() {
            let mut p = Process::new(how);
            // HEAD in Allow shows only where cors does not answer OPTIONS.
            p.cors = technique != Technique::HeadMethod;
            let hit = run(&mut p, POST, &VECTORS, std::slice::from_ref(&technique))
                .unwrap_or_else(|| panic!("{how:?} {technique:?}"));
            assert_eq!(hit.vector, vector, "{how:?} {technique:?}");
            assert_eq!(hit.technique, technique);
            assert_eq!(hit.undone, Undone::Yes, "{how:?} {technique:?}");
            assert_eq!(hit.exchanges.len(), 4, "set, effect, set back, gone");
            assert!(p.as_found(), "{how:?} {technique:?}: {:?}", p.proto);
        }
    }
}

#[test]
fn an_application_that_copies_safely_is_not_reported_and_not_changed() {
    for cors in [true, false] {
        let mut p = Process::new(Copies::Safely);
        p.cors = cors;
        assert!(run(&mut p, POST, &VECTORS, &all()).is_none());
        assert!(p.proto.is_empty());
    }
}

#[test]
fn the_next_technique_is_tried_where_one_has_no_effect() {
    // Current Express does not read "json spaces" through the prototype,
    // which the one technique of before would have missed.
    let mut p = Process::new(Copies::JsonProto);
    p.old_express = false;
    p.cors = false;
    let hit = run(&mut p, POST, &VECTORS, &all()).unwrap();
    assert_eq!(hit.technique, Technique::HeadMethod);
    assert_eq!(hit.undone, Undone::Yes);
    assert!(p.as_found(), "{:?}", p.proto);
    // The first technique was tried and set back as well.
    assert_eq!(p.proto.get("json spaces"), Some(&Value::Null));
}

#[test]
fn a_get_request_is_probed_through_its_query_string() {
    let mut p = Process::new(Copies::Query(2));
    let hit = run(&mut p, GET, &[Vector::Query], &all()).unwrap();
    assert_eq!((hit.vector, hit.undone), (Vector::Query, Undone::Yes));
    assert!(p.as_found(), "{:?}", p.proto);
    let mut p = Process::new(Copies::Query(0));
    p.old_express = false;
    p.cors = false;
    let hit = run(&mut p, GET, &[Vector::Query], &all()).unwrap();
    assert_eq!(hit.technique, Technique::HeadMethod);
    assert_eq!(
        hit.exchanges[1].0,
        "OPTIONS /search?q=1 HTTP/1.1\r\nHost: t\r\n\r\n"
    );
    assert!(p.as_found(), "{:?}", p.proto);
}

#[test]
fn a_property_that_cannot_be_put_back_is_said_and_nothing_more_is_set() {
    let mut p = Process::new(Copies::JsonProto);
    p.keeps_truthy_only = true;
    let hit = run(&mut p, POST, &VECTORS, &all()).unwrap();
    assert_eq!(hit.technique, Technique::Spaces(7));
    assert_eq!(hit.undone, Undone::No);
    // One property was set, and only that one.
    assert_eq!(p.proto.keys().collect::<Vec<_>>(), ["json spaces"]);
}

#[test]
fn an_answer_that_never_comes_leaves_the_outcome_open() {
    // The answer after setting back is lost.
    let mut p = Process::new(Copies::JsonProto);
    let mut n = 0;
    let technique = Technique::Spaces(7);
    let hit = probe_all(
        POST,
        &VECTORS,
        std::slice::from_ref(&technique),
        &mut |r, _| {
            n += 1;
            let answer = p.answer(r);
            if n == 5 {
                Err(NoAnswer::Lost)
            } else {
                Ok(answer)
            }
        },
    )
    .hit
    .unwrap();
    assert_eq!(hit.undone, Undone::Unknown);
    assert!(p.as_found());
}

/// A scan stopped at any request still sets back what it set (#1837).
#[test]
fn a_stop_at_any_request_does_not_leave_a_property_behind() {
    for stop_at in 1..=24 {
        let mut p = Process::new(Copies::JsonConstructor);
        p.old_express = false;
        let mut n = 0;
        let _ = probe_all(POST, &VECTORS, &all(), &mut |r, why| {
            n += 1;
            // From the stop on only a request that puts back is sent.
            if n >= stop_at && why != For::Restore {
                return Err(NoAnswer::NotSent);
            }
            Ok(p.answer(r))
        });
        assert!(p.as_found(), "stopped at {stop_at}: {:?}", p.proto);
    }
}

#[test]
fn only_plain_values_are_sent_and_the_spaces_fit_express() {
    for _ in 0..200 {
        for t in techniques() {
            match &t {
                Technique::Spaces(n) => assert!((3..=9).contains(n) && ![4, 8].contains(n)),
                Technique::ExposedHeader(name) => {
                    assert!(
                        name.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    );
                }
                Technique::HeadMethod => {}
            }
            for text in [true, false] {
                for v in [t.set(text), t.unset(text)] {
                    assert!(!v.is_object() && !v.is_array(), "{t:?} {v}");
                    assert!(!text || v.is_string(), "{t:?} {v}");
                }
            }
        }
    }
}

#[test]
fn the_property_is_carried_in_the_body_or_the_query() {
    let v = json!(7);
    let r = Vector::JsonProto.carry(POST, "json spaces", &v).unwrap();
    let (head, body) = r.split_once("\r\n\r\n").unwrap();
    let doc: Value = serde_json::from_str(body).unwrap();
    assert_eq!(doc, json!({"name": "a", "__proto__": {"json spaces": 7}}));
    assert!(head.contains(&format!("Content-Length: {}", body.len())));
    let r = Vector::JsonConstructor
        .carry(POST, "head", &json!(true))
        .unwrap();
    let doc: Value = serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(doc["constructor"], json!({"prototype": {"head": true}}));
    // A body that is no JSON object carries nothing.
    assert!(Vector::JsonProto.carry(GET, "x", &v).is_none());
    assert!(
        Vector::JsonProto
            .carry(&POST.replace("{\"name\":\"a\"}", "[1,2,3,4,5]"), "x", &v)
            .is_none()
    );

    let spaces = json!("   ");
    let q = "__proto__[json%20spaces]=%20%20%20&__proto__.json%20spaces=%20%20%20&constructor[prototype][json%20spaces]=%20%20%20&constructor.prototype.json%20spaces=%20%20%20";
    for (target, expected) in [
        ("/a", format!("/a?{q}")),
        ("/a?", format!("/a?{q}")),
        ("/a?x=1", format!("/a?x=1&{q}")),
        ("/a?x=1#top", format!("/a?x=1&{q}#top")),
    ] {
        let req = format!("GET {target} HTTP/1.1\r\nHost: t\r\n\r\n");
        let r = Vector::Query.carry(&req, "json spaces", &spaces).unwrap();
        assert_eq!(r, format!("GET {expected} HTTP/1.1\r\nHost: t\r\n\r\n"));
    }
    // The body of a POST is kept as it is.
    let r = Vector::Query.carry(POST, "head", &json!("1")).unwrap();
    assert!(r.starts_with("POST /p?__proto__[head]=1&"));
    assert!(r.ends_with("\r\n\r\n{\"name\":\"a\"}"));
}

#[test]
fn effects_are_read_from_answers() {
    let resp = |head: &str, body: &str| format!("HTTP/1.1 {head}\r\n\r\n{body}").into_bytes();
    assert_eq!(indent_of(b"{\n       \"ok\": true\n}"), Some(7));
    assert_eq!(indent_of(b"{\"ok\":true}"), None);
    let t = Technique::Spaces(7);
    assert!(t.ready(&resp("200 OK", "{\"ok\":true}")));
    assert!(!t.ready(&resp("200 OK", "<html>")), "no JSON answer");
    assert!(
        !t.ready(&resp("200 OK", "{\n  \"ok\": true\n}")),
        "indented already"
    );
    let t = Technique::ExposedHeader("wpmark".into());
    assert!(!t.ready(&resp("200 OK", "")), "no CORS headers at all");
    assert!(t.ready(&resp("200 OK\r\nAccess-Control-Allow-Origin: *", "")));
    assert!(t.seen(&resp(
        "200 OK\r\naccess-control-expose-headers: X-A, wpmark",
        ""
    )));
    assert!(!t.seen(&resp(
        "200 OK\r\nAccess-Control-Expose-Headers: wpmarker",
        ""
    )));
    let t = Technique::HeadMethod;
    assert!(t.ready(&resp("200 OK\r\nAllow: GET,HEAD", "")));
    assert!(!t.ready(&resp("204 No Content", "")), "no Allow header");
    assert!(t.seen(&resp("200 OK\r\nAllow: GET", "")));
    assert!(!t.seen(&resp("200 OK\r\nAllow: GET, head", "")));
    // The OPTIONS trigger has no body and none of its headers.
    let o = t.trigger(POST).unwrap();
    assert_eq!(o, "OPTIONS /p HTTP/1.1\r\nHost: t\r\n\r\n");
}

/// The process behind a listener on 127.0.0.1. `stop` is a scan to stop
/// at the request of that number.
fn serve(process: &Arc<Mutex<Process>>, stop: Option<(Arc<crate::net::Shared>, usize)>) -> u16 {
    let target = process.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    super::super::tests::lab_serve(listener, move |_, _, raw| {
        let mut p = target.lock();
        let answer = String::from_utf8(p.answer(raw)).unwrap();
        if let Some((scan, _)) = stop.as_ref().filter(|(_, at)| p.requests.len() == *at) {
            scan.scan.run().stop.store(true, Ordering::SeqCst);
            // As `tasks::cancel` does: this very request is cut off.
            crate::net::abort_scanner_sends(scan);
        }
        answer.replace(
            "\r\nContent-Length",
            "\r\nConnection: close\r\nContent-Length",
        )
    })
}

fn own_checks() -> Arc<crate::net::Shared> {
    let shared = crate::net::Shared::in_memory();
    shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
    shared
}

/// A scan's context for the POST request, a scan of its own.
fn post_ctx(shared: &Arc<crate::net::Shared>, port: u16) -> ScanCtx {
    let mut cx = super::super::timing_gate_tests::ctx(shared, port);
    cx.entry.method = "POST".into();
    cx.req = POST.replace("Host: t", &format!("Host: 127.0.0.1:{port}"));
    cx.parts = util::parse_http(cx.req.as_bytes());
    cx
}

/// The whole check over the wire: the issue's text, and a scan stopped
/// while a property is set still puts it back (#1837).
#[test]
fn the_check_reports_what_it_did_and_a_stopped_scan_puts_back() {
    let _tool = crate::net::tool_scope("Scanner");
    // 0: never stopped. Otherwise the scan is stopped at that request.
    for stop_at in 0..=8 {
        let shared = own_checks();
        let mut process = Process::new(Copies::JsonProto);
        process.old_express = false;
        process.cors = false;
        let process = Arc::new(Mutex::new(process));
        let port = serve(&process, Some((shared.clone(), stop_at)));
        ServerSidePrototypePollution.run(&post_ctx(&shared, port));
        let p = process.lock();
        assert!(p.as_found(), "stopped at {stop_at}: {:?}", p.proto);
        if stop_at == 0 {
            let issues = shared.issues.lock();
            let i = issues
                .iter()
                .find(|i| i.name == "Server-side prototype pollution")
                .expect("reported");
            assert_eq!(
                (i.sev.as_str(), i.confidence.as_str()),
                ("high", "Tentative")
            );
            assert!(i.detail.contains("<b>head</b>"), "{}", i.detail);
            assert!(i.detail.contains("__proto__"), "{}", i.detail);
            assert!(i.detail.contains("the effect was gone"), "{}", i.detail);
            assert!(i.detail.contains("until the server process is restarted"));
            assert_eq!(i.evidence.len(), 4);
        }
    }
}

/// After a property could not be put back, no other request of the scan
/// sets one on that host. A later scan looks first.
#[test]
fn a_host_that_keeps_a_property_is_left_alone_until_it_is_restarted() {
    let _tool = crate::net::tool_scope("Scanner");
    let shared = own_checks();
    let mut process = Process::new(Copies::JsonProto);
    process.keeps_truthy_only = true;
    let process = Arc::new(Mutex::new(process));
    let port = serve(&process, None);
    let first = post_ctx(&shared, port);
    ServerSidePrototypePollution.run(&first);
    let set = |p: &Process| p.proto.keys().cloned().collect::<Vec<_>>();
    assert_eq!(set(&process.lock()), ["json spaces"]);
    assert_eq!(shared.issues.lock().len(), 1);
    assert!(
        shared.issues.lock()[0]
            .detail
            .contains("could not put it back")
    );

    // Another request of the same scan: nothing at all is sent.
    let sent = process.lock().requests.len();
    let mut same = post_ctx(&shared, port);
    same.host_scope = first.host_scope.clone();
    ServerSidePrototypePollution.run(&same);
    assert_eq!(process.lock().requests.len(), sent);

    // A later scan looks once, sees the effect and sets nothing.
    ServerSidePrototypePollution.run(&post_ctx(&shared, port));
    assert_eq!(process.lock().requests.len(), sent + 1);
    assert_eq!(set(&process.lock()), ["json spaces"]);

    // The server was restarted, and mends its ways: the check runs again.
    {
        let mut p = process.lock();
        p.proto.clear();
        p.keeps_truthy_only = false;
    }
    ServerSidePrototypePollution.run(&post_ctx(&shared, port));
    assert!(process.lock().requests.len() > sent + 3);
    assert!(process.lock().as_found());
}

/// Requests audited at the same time take turns on one host, so none sees
/// what another has set.
#[test]
fn requests_audited_together_take_turns_on_a_host() {
    let shared = own_checks();
    let process = Arc::new(Mutex::new(Process::new(Copies::JsonProto)));
    let port = serve(&process, None);
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                let _tool = crate::net::tool_scope("Scanner");
                ServerSidePrototypePollution.run(&post_ctx(&shared, port));
            });
        }
    });
    let p = process.lock();
    assert!(p.as_found(), "{:?}", p.proto);
    let issues = shared.issues.lock();
    assert!(!issues.is_empty());
    for i in issues.iter() {
        assert!(i.detail.contains("the effect was gone"), "{}", i.detail);
    }
    // Each run's requests lie together: set, look, set back, look.
    let sets: Vec<bool> = p
        .requests
        .iter()
        .filter_map(|r| {
            let body: Value = serde_json::from_str(r.split_once("\r\n\r\n")?.1).ok()?;
            Some(!body.get("__proto__")?.get("json spaces")?.is_null())
        })
        .collect();
    assert_eq!(sets, [true, false].repeat(6));
}

/// The request itself is sent once before anything is set, though two
/// techniques look at its answer.
#[test]
fn the_request_is_sent_once_where_nothing_can_be_tried() {
    let mut sent = Vec::new();
    let o = probe_all(GET, &[Vector::Query], &all(), &mut |r, _| {
        sent.push(r.to_string());
        Ok(b"HTTP/1.1 200 OK\r\n\r\n<html>".to_vec())
    });
    assert!(o.hit.is_none() && o.left.is_none());
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[0], GET);
    assert!(sent[1].starts_with("OPTIONS "));
}

/// A request that sets back and gets no answer counts as not put back.
#[test]
fn a_lost_undo_is_remembered_even_without_a_finding() {
    let mut p = Process::new(Copies::Safely);
    let o = probe_all(POST, &VECTORS, &all(), &mut |r, why| match why {
        For::Restore => Err(NoAnswer::Lost),
        For::Probe => Ok(p.answer(r)),
    });
    assert!(o.hit.is_none());
    assert_eq!(o.left.unwrap().0, Technique::Spaces(7));
}

const FORM: &str = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6\r\n\r\nname=a";

#[test]
fn a_form_body_carries_the_property_and_it_is_put_back() {
    for spelling in 0..4 {
        for technique in all() {
            let mut p = Process::new(Copies::Form(spelling));
            p.cors = technique != Technique::HeadMethod;
            let vectors = [Vector::Form, Vector::Query];
            let hit = run(&mut p, FORM, &vectors, std::slice::from_ref(&technique))
                .unwrap_or_else(|| panic!("{spelling} {technique:?}"));
            assert_eq!((hit.vector, hit.undone), (Vector::Form, Undone::Yes));
            assert!(p.as_found(), "{:?}", p.proto);
        }
    }
    let r = Vector::Form.carry(FORM, "head", &json!("1")).unwrap();
    let (head, body) = r.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        body,
        "name=a&__proto__[head]=1&__proto__.head=1&constructor[prototype][head]=1&constructor.prototype.head=1"
    );
    assert!(head.contains(&format!("Content-Length: {}", body.len())));
    let empty = FORM.replace("name=a", "").replace(": 6", ": 0");
    let r = Vector::Form.carry(&empty, "head", &json!("")).unwrap();
    assert!(r.contains("\r\n\r\n__proto__[head]=&"));
}

/// The check itself picks the form for a form request, over the wire.
#[test]
fn the_check_tries_the_form_of_a_form_request() {
    let _tool = crate::net::tool_scope("Scanner");
    let shared = own_checks();
    let process = Arc::new(Mutex::new(Process::new(Copies::Form(2))));
    let port = serve(&process, None);
    let mut cx = post_ctx(&shared, port);
    cx.req = FORM.replace("Host: t", &format!("Host: 127.0.0.1:{port}"));
    cx.parts = util::parse_http(cx.req.as_bytes());
    ServerSidePrototypePollution.run(&cx);
    assert!(process.lock().as_found());
    let issues = shared.issues.lock();
    assert_eq!(issues.len(), 1);
    assert!(
        issues[0].detail.contains("form body"),
        "{}",
        issues[0].detail
    );
    assert!(issues[0].detail.contains("the effect was gone"));
}

/// #2156: a scan of a chunked request sends JSON with the property, and finds
/// what it finds for the same request with its body in one piece. `Process`
/// panics at a body that is no JSON.
#[test]
fn a_chunked_request_is_checked_like_any_other() {
    let _tool = crate::net::tool_scope("Scanner");
    crate::test_checks();
    let shared = own_checks();
    let mut config = crate::scan_config::ScanConfig::default();
    for (id, ..) in crate::scan::check_catalogue() {
        if id != "active.server-side-prototype-pollution" {
            config.disabled_checks.insert(id.into());
        }
    }
    *crate::scan_config::shared_config(&shared).lock() = config;
    let process = Arc::new(Mutex::new(Process::new(Copies::JsonProto)));
    let port = serve(&process, None);
    let (head, body) = POST.split_once("\r\n\r\n").unwrap();
    let head = head
        .replace("Host: t", &format!("Host: 127.0.0.1:{port}"))
        .split("\r\n")
        .filter(|line| !line.starts_with("Content-Length"))
        .collect::<Vec<_>>()
        .join("\r\n");
    let (first, rest) = body.split_at(3);
    let chunked = format!(
        "{head}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{rest}\r\n0\r\n\r\n",
        first.len(),
        rest.len()
    );
    let entry = crate::net::HistEntry {
        method: "POST".into(),
        host: "127.0.0.1".into(),
        port,
        path: "/".into(),
        req_raw: chunked.into_bytes().into(),
        ..Default::default()
    };
    crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
    let began = std::time::Instant::now();
    while shared.scan.is_busy() {
        assert!(began.elapsed().as_secs() < 60, "the scan does not end");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let issues = shared.issues.lock();
    let names: Vec<&str> = issues.iter().map(|i| i.name.as_str()).collect();
    assert!(
        names.contains(&"Server-side prototype pollution"),
        "{names:?}"
    );
    assert!(process.lock().as_found());
}
