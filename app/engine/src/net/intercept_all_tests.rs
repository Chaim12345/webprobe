// Split from net.rs (L5, issue #35): one of the file's cfg(test) suites.
// Every item in this file is test-only code gated by #[cfg(test)] in mod.rs.
use super::*;

/// Burp's default response rules: off until enabled; then text content
/// (the "not a 304" rule is off by default, as in Burp 2026.11.3); "was intercepted" / "was modified" Or in.
#[test]
fn response_rules_follow_burps_defaults() {
    use webprobe_support::intercept_rules::{InterceptRule, Kind, Operator};
    let shared = Shared::in_memory();
    let mut r = CompiledResponseInterceptRules::default();
    let url = "https://app.test/a/logo.png?v=1";
    let hold = |r: &CompiledResponseInterceptRules, ct: &str, status: &str, held: bool| {
        let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\n\r\nHello World");
        let st = ReqState {
            edited: false,
            held,
        };
        r.hold(&shared, resp.as_bytes(), "app.test", "GET", url, st)
    };
    assert!(!hold(&r, "text/html", "200", false), "off by default");
    r.update(|r| r.enabled = true);
    assert!(hold(&r, "text/html; charset=utf-8", "200", false));
    assert!(!hold(&r, "image/png", "200", false));
    assert!(hold(&r, "text/html", "304", false), "304 rule off");
    r.update(|r| r.rules[3].enabled = true);
    assert!(!hold(&r, "text/html", "304", false), "And not 304");
    r.update(|r| {
        r.rules[3].enabled = false;
        r.rules[2].enabled = true;
    });
    assert!(hold(&r, "image/png", "200", true), "Or was intercepted");
    r.update(|r| r.rules[4].enabled = true);
    assert!(!hold(&r, "text/html", "200", false), "And in scope");
    *shared.scope.lock() = crate::burp_config::scope_from_options(
        &serde_json::json!({"target": {"scope": {"advanced_mode": true, "include":
            [{"enabled": true, "protocol": "any", "host": "^app\\.test$"}]}}}),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(hold(&r, "text/html", "200", false));

    // Rows of the user's own look at the response and at what it answers.
    for (kind, yes, no) in [
        (Kind::DomainName, "^app", "^www"),
        (Kind::Url, "/a/", "/b/"),
        (Kind::FileExtension, "^png$", "^js$"),
        (Kind::HttpMethod, "get", "post"),
        (Kind::AnyHeader, "content-type: image", "hello"),
        (Kind::Body, "hello world", "content-type"),
        (Kind::StatusCode, "^2", "^4"),
    ] {
        for (condition, want) in [(yes, true), (no, false), ("(unclosed", false)] {
            r.update(|r| {
                r.rules = vec![InterceptRule {
                    enabled: true,
                    operator: Operator::And,
                    kind,
                    negate: false,
                    condition: condition.into(),
                }];
            });
            let got = hold(&r, "image/png", "200", false);
            assert_eq!(got, want, "{kind:?} {condition}");
        }
    }
}

/// A response the rules select is held in the Intercept queue; Forward
/// with an edit delivers the edited response to the client.
/// Review finding 10: with a scope rule, in-scope traffic is still
/// passively audited (the scope check used a URL without its scheme).
#[test]
fn passive_audit_runs_for_in_scope_traffic() {
    // The proxy reaches the scanner through the registered hooks (issue
    // #38); the app does this at startup, tests do it here (the OnceLock
    // makes repeat calls no-ops).
    crate::scan::register_scan_hooks();
    let shared = Shared::new();
    shared.scan_cfg.enabled.store(true, Ordering::SeqCst);
    shared.scope.lock().push(ScopeRule {
        enabled: true,
        include: true,
        pattern: "http://app.test".into(),
        is_regex: false,
    });
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n<html></html>".to_vec();
    record(
        &shared,
        b"GET http://app.test/login HTTP/1.1\r\nHost: app.test\r\n\r\n",
        Some(resp.clone()),
        None,
        80,
        false,
        8080,
        false,
        &Default::default(),
        Default::default(),
    );
    let n = shared.issues.lock().len();
    assert!(n > 0, "in-scope response audited");
    record(
        &shared,
        b"GET http://other.test/login HTTP/1.1\r\nHost: other.test\r\n\r\n",
        Some(resp),
        None,
        80,
        false,
        8080,
        false,
        &Default::default(),
        Default::default(),
    );
    assert!(
        shared
            .issues
            .lock()
            .iter()
            .all(|i| !i.host.contains("other.test")),
        "out-of-scope response not audited"
    );
}

/// Review finding 8: forwarding a held binary message unchanged sends
/// its exact bytes and does not mark it edited.
#[test]
fn unchanged_binary_messages_forward_exactly() {
    let original = b"POST /up HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff\x00\xfe\x01".to_vec();
    let shown = String::from_utf8_lossy(&original).into_owned();
    assert_eq!(
        forwarded(original.clone(), &shown, shown.clone()),
        (original.clone(), false)
    );
    // An edit to the body's text changes the bytes edited and no others.
    let edited = shown.replace("\u{fffd}\0", "ab");
    let (bytes, changed) = forwarded(original, &shown, edited);
    assert!(changed);
    assert_eq!(
        bytes,
        b"POST /up HTTP/1.1\r\nContent-Length: 4\r\n\r\nab\xfe\x01"
    );
}

/// The file name in a held upload is changed: the file stays as it was, and
/// so does a raw byte in the path.
#[test]
fn an_edit_in_a_held_upload_keeps_the_file() {
    let upload = |path: &[u8], name: &str| {
        let part = format!("--b\r\nfilename=\"{name}\"\r\n\r\n");
        let body = [part.as_bytes(), b"\x89PNG\xff\xd8\r\n--b--"].concat();
        let length = format!(" HTTP/1.1\r\nContent-Length: {}\r\n\r\n", body.len());
        [b"POST /".as_slice(), path, length.as_bytes(), &body].concat()
    };
    let original = upload(b"caf\xe9", "a.png");
    let shown = String::from_utf8_lossy(&original).into_owned();
    let (bytes, _) = forwarded(original, &shown, shown.replace("a.png", "shell.php"));
    assert_eq!(
        IncomingRequestEdits::default().edited_request(bytes),
        upload(b"caf\xe9", "shell.php")
    );
}

#[test]
fn matching_responses_are_held_and_forwarded_edited() {
    use std::io::{Read, Write};
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let oport = origin.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in origin.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody");
        }
    });
    let shared = Shared::new();
    let pport = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    shared.listen.proxy_port.store(pport, Ordering::SeqCst);
    shared.intercept.on.store(true, Ordering::SeqCst);
    shared
        .intercept
        .response_rules
        .lock()
        .update(|r| r.enabled = true);
    start_proxy(shared.clone());
    while !shared.listen.running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let client = std::thread::spawn(move || {
        let mut c = TcpStream::connect(("127.0.0.1", pport)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // A .css request: Burp's default request rules do not hold it.
        write!(c, "GET http://127.0.0.1:{oport}/site.css HTTP/1.1\r\nHost: 127.0.0.1:{oport}\r\nConnection: close\r\n\r\n").unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        out
    });
    let t0 = std::time::Instant::now();
    let held = loop {
        if let Some(i) = shared
            .intercept
            .queue
            .lock()
            .iter()
            .find(|i| matches!(i.kind, InterceptKind::Response { .. }))
            .map(|i| (i.id, i.edited.clone()))
        {
            break i;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "no response held");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(held.1.ends_with("\r\n\r\nbody"));
    let item = {
        let mut q = shared.intercept.queue.lock();
        let i = q.iter().position(|i| i.id == held.0).unwrap();
        q.remove(i)
    };
    item.tx
        .send(Some(held.1.replace("body", "EDITED BODY")))
        .unwrap();
    let out = String::from_utf8(client.join().unwrap()).unwrap();
    assert!(out.ends_with("EDITED BODY"), "{out}");
    // Burp's "Automatically update Content-Length header when the
    // response is edited", on by default.
    assert!(out.contains("Content-Length: 11\r\n"), "{out}");
}

/// burp.Zub8 / Zubj "Forward all" / "Drop all": every held message is
/// released, forwarded with its edited content or dropped.
#[test]
fn release_all_forwards_or_drops_every_held_message() {
    let sh = Shared::new();
    let mut rx = Vec::new();
    for i in 0..3 {
        let (tx, r) = mpsc::channel();
        sh.intercept.queue.lock().push(InterceptItem::new(
            i,
            "h",
            80,
            format!("req{i}"),
            tx,
            InterceptKind::Request { https: false },
        ));
        rx.push(r);
    }
    assert_eq!(intercept_release_all(&sh, false), 3);
    assert!(sh.intercept.queue.lock().is_empty());
    let got: Vec<_> = rx.iter().map(|r| r.recv().unwrap()).collect();
    assert_eq!(
        got,
        vec![
            Some("req0".into()),
            Some("req1".into()),
            Some("req2".into())
        ]
    );
    let (tx, r) = mpsc::channel();
    sh.intercept.queue.lock().push(InterceptItem::new(
        9,
        "h",
        80,
        "x".into(),
        tx,
        InterceptKind::Request { https: false },
    ));
    assert_eq!(intercept_release_all(&sh, true), 1);
    assert_eq!(r.recv().unwrap(), None);
}

/// The intercept table releases the selected row, not the queue head.
#[test]
fn release_by_id_forwards_the_selected_message_with_its_edit() {
    let sh = Shared::new();
    let mut rx = Vec::new();
    for i in 0..3 {
        let (tx, r) = mpsc::channel();
        sh.intercept.queue.lock().push(InterceptItem::new(
            i,
            "h",
            80,
            format!("req{i}"),
            tx,
            InterceptKind::Request { https: false },
        ));
        rx.push(r);
    }
    assert!(intercept_release(&sh, 1, false, Some("edited".into())));
    assert_eq!(rx[1].recv().unwrap(), Some("edited".into()));
    assert!(intercept_release(&sh, 2, true, None));
    assert_eq!(rx[2].recv().unwrap(), None);
    assert!(!intercept_release(&sh, 2, false, None), "already released");
    let left: Vec<u64> = sh.intercept.queue.lock().iter().map(|i| i.id).collect();
    assert_eq!(left, vec![0]);
}

/// A request through Burp's edits and interception, as with no extension on.
#[cfg(test)]
fn intercept_request(
    shared: &Shared,
    req: Vec<u8>,
    default_port: u16,
    https: bool,
) -> (Option<Vec<u8>>, ReqState) {
    let req = incoming_request(shared, req);
    let (host, port) = host_of(&util::parse_http(&req), default_port);
    let service = webprobe_support::ext::HttpService::new(&host, port, https);
    hold_request(shared, req, &service, None, &|| true)
}

/// #1827: HTTPS on another port than 443 is shown as what it is, with the
/// port of its tunnel when the Host header names none.
#[test]
fn a_held_https_request_on_another_port_keeps_its_scheme_and_port() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let req = b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| intercept_request(&shared, req, 8443, true).0);
        let t0 = std::time::Instant::now();
        let item = loop {
            if let Some(i) = shared.intercept.queue.lock().pop() {
                break i;
            }
            assert!(t0.elapsed() < Duration::from_secs(10), "no request held");
            std::thread::yield_now();
        };
        assert_eq!((item.host.as_str(), item.port), ("h.test", 8443));
        assert_eq!(item.kind, InterceptKind::Request { https: true });
        item.tx.send(Some(item.edited.clone())).unwrap();
        assert!(worker.join().unwrap().is_some());
    });
}

/// Hold `req` in interception on a worker thread, forward it as `edit`
/// makes it, and return what goes on to the server.
#[cfg(test)]
fn forward_edited(shared: &Shared, req: &[u8], edit: impl Fn(String) -> String) -> Vec<u8> {
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| intercept_request(shared, req.to_vec(), 80, false).0);
        let t0 = std::time::Instant::now();
        let item = loop {
            if let Some(i) = shared.intercept.queue.lock().pop() {
                break i;
            }
            assert!(t0.elapsed() < Duration::from_secs(10), "no request held");
            std::thread::yield_now();
        };
        item.tx.send(Some(edit(item.edited.clone()))).unwrap();
        worker.join().unwrap().expect("forwarded")
    })
}

/// Burp's "Automatically update Content-Length header when the request is
/// edited" (on by default): an edited body leaves with its real length.
/// Off, the request leaves as typed.
#[test]
fn an_edited_request_leaves_with_its_content_length_updated() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let req = b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\na=1";
    let out = forward_edited(&shared, req, |s| s.replace("a=1", "a=1&b=22"));
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 8\r\n\r\na=1&b=22"
    );
    // Forwarded unchanged, nothing is touched, even a wrong length.
    let odd = b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 9\r\n\r\na=1";
    assert_eq!(forward_edited(&shared, odd, |s| s), odd);
    let mut edits = incoming_request_edits(&shared);
    edits.update_request_length = false;
    set_incoming_request_edits(&shared, edits);
    let out = forward_edited(&shared, req, |s| s.replace("a=1", "a=1&b=22"));
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("Content-Length: 3\r\n"),
        "left as typed"
    );
}

/// `do_intercept` off for requests: none is held while interception is on.
#[test]
fn requests_are_not_held_when_request_interception_is_off() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let mut edits = incoming_request_edits(&shared);
    edits.intercept_requests = false;
    set_incoming_request_edits(&shared, edits);
    let req = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
    let (out, state) = intercept_request(&shared, req.clone(), 80, false);
    assert_eq!(out, Some(req));
    assert!(!state.held);
    assert!(shared.intercept.queue.lock().is_empty());
}

/// "Automatically fix missing or superfluous new lines at end of request".
#[test]
fn request_line_ends_are_fixed_only_where_no_body_is_declared() {
    use super::match_replace::fix_request_newlines as fix;
    assert_eq!(
        fix(b"GET / HTTP/1.1\r\nHost: h".to_vec()),
        b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"
    );
    assert_eq!(
        fix(b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec()),
        b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"
    );
    assert_eq!(
        fix(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n\r\n\n".to_vec()),
        b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"
    );
    // A stray line end after a head that names a length goes too, and
    // the length follows.
    let edits = IncomingRequestEdits {
        fix_request_newlines: true,
        ..Default::default()
    };
    assert_eq!(
        edits.edited_request(b"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n\r\n".to_vec()),
        b"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n"
    );
    // A head typed with bare line feeds and no blank line.
    assert_eq!(
        fix(b"GET / HTTP/1.1\nHost: h\n".to_vec()),
        b"GET / HTTP/1.1\nHost: h\r\n\r\n"
    );
    let text = b"POST / HTTP/1.1\r\nHost: h\r\n\r\nabc\r\n".to_vec();
    assert_eq!(fix(text.clone()), text);
    // With the switch on, an edited request is fixed, then measured.
    let edits = IncomingRequestEdits {
        fix_request_newlines: true,
        ..Default::default()
    };
    assert_eq!(
        edits.edited_request(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n\r\n".to_vec()),
        b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"
    );
    assert_eq!(
        edits.edited_response(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nabcd".to_vec()),
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd"
    );
}

/// Only the `Content-Length` value changes: every other byte of the head
/// the user typed is kept.
#[test]
fn restamping_the_length_keeps_the_rest_of_the_head_as_typed() {
    use super::match_replace::restamp_content_length as restamp;
    let odd = b"POST /a  HTTP/1.1\r\nFoo : bar\r\nno colon here\r\nX:a\r\ncontent-length:3\r\nZ: 1\r\n\r\nabcdef";
    assert_eq!(
        restamp(odd.to_vec()),
        b"POST /a  HTTP/1.1\r\nFoo : bar\r\nno colon here\r\nX:a\r\ncontent-length: 6\r\nZ: 1\r\n\r\nabcdef"
    );
    // Already right, chunked, or no blank line: untouched.
    for same in [
        &b"POST / HTTP/1.1\r\nContent-Length:  3 \r\n\r\nabc"[..],
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h",
    ] {
        assert_eq!(restamp(same.to_vec()), same);
    }
    // A body with no length named gets one.
    assert_eq!(
        restamp(b"POST / HTTP/1.1\r\nHost: h\r\n\r\nab".to_vec()),
        b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nab"
    );
    // A blank line typed with Enter (bare line feeds) ends the head, even
    // when the body holds a CRLF blank line of its own.
    assert_eq!(
        restamp(b"POST / HTTP/1.1\r\nContent-Length: 1\n\n--b\r\n\r\nx".to_vec()),
        b"POST / HTTP/1.1\r\nContent-Length: 8\r\n\r\n--b\r\n\r\nx"
    );
}

/// A header edit on a message with a binary body keeps the body's bytes.
#[test]
fn a_head_only_edit_keeps_a_binary_body() {
    let original = b"POST /up HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff\x00\xfe\x01".to_vec();
    let shown = String::from_utf8_lossy(&original).into_owned();
    let (bytes, changed) = forwarded(original, &shown, shown.replace("/up", "/up2"));
    assert!(changed);
    assert_eq!(
        bytes,
        b"POST /up2 HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff\x00\xfe\x01"
    );
    assert_eq!(
        IncomingRequestEdits::default().edited_request(bytes.clone()),
        bytes
    );
}

/// A project saved before the interception switches existed loads with
/// Burp's defaults for them.
#[test]
fn older_incoming_request_edits_load_with_the_new_defaults() {
    let old: IncomingRequestEdits =
        serde_json::from_str(r#"{"strip_proxy_headers": false, "unpack_requests": true}"#).unwrap();
    assert!(!old.strip_proxy_headers && old.unpack_requests);
    assert!(old.intercept_requests && old.update_request_length && old.update_response_length);
    assert!(!old.fix_request_newlines);
}
