//! Tests of the prototype pollution check against a model of an Express
//! process. The model follows what real Express did when the techniques
//! were tried on it by hand (versions 4.17.1 and 4.22, with and without
//! the cors package): which setting is read through the prototype, when
//! in a request it is read, and what a text in place of a number does.

use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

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
            match serde_json::from_str(body) {
                Ok(doc) => doc,
                Err(_) => {
                    // http-errors: `err.status || 400`, and anything that
                    // is not a number from 400 to 599 becomes 500.
                    let status = match self.proto.get("status") {
                        Some(Value::Number(n)) if n.as_u64() != Some(0) => {
                            match n.as_u64().unwrap_or(0) {
                                s @ 400..=599 => s as u16,
                                _ => 500,
                            }
                        }
                        Some(Value::String(s)) if !s.is_empty() => 500,
                        _ => 400,
                    };
                    return reply(status, &headers, "SyntaxError");
                }
            }
        } else {
            Value::Null
        };
        if let Some((_, query)) = target.split_once('?') {
            for pair in query.split('&') {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                let (name, value) = (util::url_decode(name), util::url_decode(value));
                let spellings = [
                    ("__proto__[", "]"),
                    ("__proto__.", ""),
                    ("constructor[prototype][", "]"),
                    ("constructor.prototype.", ""),
                ];
                if let Copies::Query(form) = self.copies
                    && let Some(key) = name
                        .strip_prefix(spellings[form].0)
                        .and_then(|k| k.strip_suffix(spellings[form].1))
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
        Technique::Status(510),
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
    probe_all(req, vectors, techniques, &mut |r, _| Ok(p.answer(r)))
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
    assert_eq!(hit.technique, Technique::Status(510));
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
    // The trigger of the status technique is a POST of a broken body.
    let mut p = Process::new(Copies::Query(0));
    p.old_express = false;
    p.cors = false;
    let hit = run(&mut p, GET, &[Vector::Query], &all()).unwrap();
    assert_eq!(hit.technique, Technique::Status(510));
    assert!(
        hit.exchanges[1]
            .0
            .starts_with("POST /search?q=1 HTTP/1.1\r\n")
    );
    assert!(hit.exchanges[1].0.ends_with("\r\n\r\n{"));
    assert_eq!(
        status_body(&hit.exchanges[1].1).0,
        500,
        "a text is no status"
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
                Technique::Status(code) => assert!((500..600).contains(code)),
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
        .carry(POST, "status", &json!(510))
        .unwrap();
    let doc: Value = serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(doc["constructor"], json!({"prototype": {"status": 510}}));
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
    assert!(t.ready(false, &resp("200 OK", "{\"ok\":true}")));
    assert!(!t.ready(false, &resp("200 OK", "<html>")), "no JSON answer");
    assert!(
        !t.ready(false, &resp("200 OK", "{\n  \"ok\": true\n}")),
        "indented already"
    );
    let t = Technique::Status(510);
    assert!(t.ready(false, &resp("400 Bad Request", "")));
    assert!(!t.ready(false, &resp("404 Not Found", "")));
    assert!(t.seen(false, &resp("510 Not Extended", "")));
    assert!(!t.seen(false, &resp("500 Internal Server Error", "")));
    assert!(t.seen(true, &resp("500 Internal Server Error", "")));
    let t = Technique::ExposedHeader("wpmark".into());
    assert!(
        !t.ready(false, &resp("200 OK", "")),
        "no CORS headers at all"
    );
    assert!(t.ready(false, &resp("200 OK\r\nAccess-Control-Allow-Origin: *", "")));
    assert!(t.seen(
        false,
        &resp("200 OK\r\naccess-control-expose-headers: X-A, wpmark", "")
    ));
    assert!(!t.seen(
        false,
        &resp("200 OK\r\nAccess-Control-Expose-Headers: wpmarker", "")
    ));
    let t = Technique::HeadMethod;
    assert!(t.ready(false, &resp("200 OK\r\nAllow: GET,HEAD", "")));
    assert!(
        !t.ready(false, &resp("204 No Content", "")),
        "no Allow header"
    );
    assert!(t.seen(false, &resp("200 OK\r\nAllow: GET", "")));
    assert!(!t.seen(false, &resp("200 OK\r\nAllow: GET, head", "")));
    // The OPTIONS trigger has no body and none of its headers.
    let o = t.trigger(POST).unwrap();
    assert_eq!(o, "OPTIONS /p HTTP/1.1\r\nHost: t\r\n\r\n");
}

/// The whole check over the wire: the issue's text, and a scan stopped
/// while a property is set still puts it back (#1837).
#[test]
fn the_check_reports_what_it_did_and_a_stopped_scan_puts_back() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use webprobe_support::sync::Mutex;
    // 0: never stopped. Otherwise the scan is stopped at that request.
    for stop_at in 0..=8 {
        let shared = crate::net::Shared::in_memory();
        shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
        let mut process = Process::new(Copies::JsonProto);
        process.old_express = false;
        process.cors = false;
        let process = Arc::new(Mutex::new(process));
        let (scan, target) = (shared.clone(), process.clone());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, _, raw| {
            let mut p = target.lock();
            let answer = String::from_utf8(p.answer(raw)).unwrap();
            if p.requests.len() == stop_at {
                scan.scan.run().stop.store(true, Ordering::SeqCst);
                // As `tasks::cancel` does: this very request is cut off.
                crate::net::abort_scanner_sends(&scan);
            }
            answer.replace(
                "\r\nContent-Length",
                "\r\nConnection: close\r\nContent-Length",
            )
        });
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        cx.entry.method = "POST".into();
        cx.req = POST.replace("Host: t", &format!("Host: 127.0.0.1:{port}"));
        cx.parts = util::parse_http(cx.req.as_bytes());
        let _tool = crate::net::tool_scope("Scanner");
        ServerSidePrototypePollution.run(&cx);
        let p = process.lock();
        assert!(p.as_found(), "stopped at {stop_at}: {:?}", p.proto);
        if stop_at == 0 {
            let issues = shared.issues.lock();
            let i = issues
                .iter()
                .find(|i| i.name == "Server-side prototype pollution")
                .expect("reported");
            assert_eq!((i.sev.as_str(), i.confidence.as_str()), ("high", "Firm"));
            assert!(i.detail.contains("<b>status</b>"), "{}", i.detail);
            assert!(i.detail.contains("__proto__"), "{}", i.detail);
            assert!(i.detail.contains("the effect was gone"), "{}", i.detail);
            assert!(i.detail.contains("until the server process is restarted"));
            assert_eq!(i.evidence.len(), 4);
        }
    }
}
