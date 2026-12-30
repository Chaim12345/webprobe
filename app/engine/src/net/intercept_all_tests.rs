// Split from net.rs (L5, issue #35): one of the file's cfg(test) suites.
// Every item in this file is test-only code gated by #[cfg(test)] in mod.rs.
use super::*;

/// A GET for `url` of app.test over TLS, as what a response answers.
#[cfg(test)]
fn get_of(url: &str, state: ReqState) -> Asked<'_> {
    Asked {
        host: "app.test",
        port: 443,
        https: true,
        listener_port: 8080,
        method: "GET",
        url,
        request: b"",
        state,
    }
}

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
            held,
            ..Default::default()
        };
        r.hold(&shared, resp.as_bytes(), &get_of(url, st))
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

/// What a held `message` goes out as after its text was edited.
#[cfg(test)]
fn text_edited(message: &[u8], edit: impl FnOnce(&str) -> String) -> Vec<u8> {
    let (tx, _rx) = mpsc::channel();
    let kind = InterceptKind::Request { https: false };
    let mut item = InterceptItem::new(1, "h", 80, message, tx, kind);
    let text = edit(&item.edited);
    item.set_text(text);
    assert_eq!(item.edited, String::from_utf8_lossy(&item.bytes));
    item.bytes
}

/// Review finding 8: forwarding a held binary message unchanged sends
/// its exact bytes.
#[test]
fn unchanged_binary_messages_forward_exactly() {
    let original = b"POST /up HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff\x00\xfe\x01";
    assert_eq!(text_edited(original, str::to_string), original);
    // An edit to the body's text changes the bytes edited and no others.
    assert_eq!(
        text_edited(original, |s| s.replace("\u{fffd}\0", "ab")),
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
    let bytes = text_edited(&original, |s| s.replace("a.png", "shell.php"));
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
        .send(Some(held.1.replace("body", "EDITED BODY").into_bytes()))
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
            Some(b"req0".to_vec()),
            Some(b"req1".to_vec()),
            Some(b"req2".to_vec())
        ]
    );
    let (tx, r) = mpsc::channel();
    sh.intercept.queue.lock().push(InterceptItem::new(
        9,
        "h",
        80,
        "x",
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
    assert_eq!(rx[1].recv().unwrap(), Some(b"edited".to_vec()));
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
    let (req, state, _) = hold_request(shared, req, &service, 8080, None, &|| true);
    (req.ok(), state)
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
        item.tx.send(Some(item.bytes)).unwrap();
        assert!(worker.join().unwrap().is_some());
    });
}

/// Hold `req` in interception on a worker thread, forward it as `edit`
/// makes it, and return what goes on to the server.
#[cfg(test)]
fn forward_edited(shared: &Shared, req: &[u8], edit: impl Fn(String) -> String) -> Vec<u8> {
    forward_changed(shared, req, |item| {
        let text = edit(item.edited.clone());
        item.set_text(text);
    })
}

/// As [`forward_edited`], with the held message itself to change.
#[cfg(test)]
fn forward_changed(shared: &Shared, req: &[u8], change: impl Fn(&mut InterceptItem)) -> Vec<u8> {
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| intercept_request(shared, req.to_vec(), 80, false).0);
        let t0 = std::time::Instant::now();
        let mut item = loop {
            if let Some(i) = shared.intercept.queue.lock().pop() {
                break i;
            }
            assert!(t0.elapsed() < Duration::from_secs(10), "no request held");
            std::thread::yield_now();
        };
        change(&mut item);
        item.tx.send(Some(item.bytes)).unwrap();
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

/// #2047: a byte set in the Hex view leaves as that byte, and the bytes
/// around it that are not text stay. Setting one no text can hold and then
/// editing the text keeps both.
#[test]
fn a_byte_set_in_a_held_message_leaves_as_that_byte() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let head = "POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n";
    let req = [head.as_bytes(), b"\x89PNG\xfe"].concat();
    let out = forward_changed(&shared, &req, |item| {
        assert_eq!(item.bytes, req);
        let mut bytes = item.bytes.clone();
        bytes[head.len() + 1] = 0xff;
        item.set_bytes(bytes);
        let text = item.edited.replace("/up", "/on");
        item.set_text(text);
    });
    let want = [head.replace("/up", "/on").as_bytes(), b"\x89\xffNG\xfe"].concat();
    assert_eq!(out, want);
}

/// A header edit on a message with a binary body keeps the body's bytes.
#[test]
fn a_head_only_edit_keeps_a_binary_body() {
    let original = b"POST /up HTTP/1.1\r\nContent-Length: 4\r\n\r\n\xff\x00\xfe\x01";
    let bytes = text_edited(original, |s| s.replace("/up", "/up2"));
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

/// "Do intercept > Response to this request": the one response is held though
/// no response rule asks for it, and the next one is not.
#[test]
fn the_response_to_a_held_request_is_held_when_the_user_asked() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let req = b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec();
    let held = |ask: bool| {
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| intercept_request(&shared, req.clone(), 80, false).1);
            let t0 = std::time::Instant::now();
            let id = loop {
                if let Some(i) = shared.intercept.queue.lock().first() {
                    break i.id;
                }
                assert!(t0.elapsed() < Duration::from_secs(10), "no request held");
                std::thread::yield_now();
            };
            assert!(hold_response_to(&shared, id, true));
            assert!(hold_response_to(&shared, id, ask));
            assert!(!hold_response_to(&shared, id + 1, true), "not held");
            assert!(intercept_release(&shared, id, false, None));
            worker.join().unwrap()
        })
    };
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
    let answer = |st: ReqState| {
        let url = "http://h.test/a";
        let mut asked = false;
        let out = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let resp = resp.clone();
                let alive = || true;
                intercept_response(&shared, resp, &get_of(url, st), None, &alive)
            });
            while !worker.is_finished() {
                asked |= intercept_release_all(&shared, false) > 0;
                std::thread::yield_now();
            }
            worker.join().unwrap()
        });
        assert_eq!(out.as_ref(), Some(&resp));
        asked
    };
    assert!(answer(held(true)), "the user asked for it");
    assert!(!answer(held(false)), "asked for and taken back");
}

/// #2363: every kind of rule, for a request and for a response.
#[test]
fn interception_rules_look_at_all_burps_do() {
    use webprobe_support::intercept_rules::{InterceptRule, Kind, Operator};
    let shared = Shared::in_memory();
    let rule = |kind, condition: &str| InterceptRule {
        enabled: true,
        operator: Operator::And,
        kind,
        negate: false,
        condition: condition.into(),
    };
    let request = b"POST /a.php?item=7 HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: sid=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nrole=user";
    let to = webprobe_support::ext::HttpService::new("127.0.0.1", 8443, true);
    let selects = |rule: InterceptRule| {
        *shared.intercept.rules.lock() = vec![rule].into();
        intercept::rules_select(&shared, request, &to, 8081, false)
    };
    let both = [
        (Kind::IpAddress, "127.0.0.0/8", "10.0.0.0/8"),
        (Kind::ParamName, "^role$", "^sid$"),
        (Kind::ParamValue, "^7$", "^abc$"),
        (Kind::ListenerPort, "^8081$", "^8080$"),
    ];
    let of_request = [
        (Kind::CookieName, "^THEME$", "^role$"),
        (Kind::CookieValue, "^abc$", "^user$"),
    ];
    for (kind, yes, no) in both.into_iter().chain(of_request) {
        assert!(selects(rule(kind, yes)), "{kind:?} {yes}");
        assert!(!selects(rule(kind, no)), "{kind:?} {no}");
    }
    assert!(!selects(rule(Kind::Protocol, "")), "it is HTTPS");

    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: seen=yes; Path=/\r\n\r\n<title>Sign in</title>";
    let asked = Asked {
        host: "127.0.0.1",
        listener_port: 8081,
        request,
        ..get_of("https://127.0.0.1:8443/a.php?item=7", ReqState::default())
    };
    let holds = |rule: InterceptRule| {
        let rules = ResponseInterceptRules {
            enabled: true,
            rules: vec![rule],
        };
        CompiledResponseInterceptRules::new(rules).hold(&shared, response, &asked)
    };
    let of_response = [
        (Kind::CookieName, "^seen$", "^sid$"),
        (Kind::CookieValue, "^yes$", "^abc$"),
        (Kind::RequestCookieName, "^sid$", "^seen$"),
        (Kind::RequestCookieValue, "^dark$", "^yes$"),
        (Kind::RequestHeader, "cookie: sid", "set-cookie"),
        (Kind::RequestBody, "role=user", "title"),
        (Kind::PageTitle, "^sign in$", "^sign up$"),
    ];
    for (kind, yes, no) in both.into_iter().chain(of_response) {
        assert!(holds(rule(kind, yes)), "{kind:?} {yes}");
        assert!(!holds(rule(kind, no)), "{kind:?} {no}");
    }
    assert!(holds(rule(Kind::HasParameters, "")));
    assert!(holds(rule(Kind::MimeText, "")) && !holds(rule(Kind::MimeMedia, "")));
    assert!(!holds(rule(Kind::Protocol, "")));
}

/// "Don't intercept responses": like the held one, and no other.
#[test]
fn leaving_out_responses_like_a_held_one_adds_a_rule_that_does_it() {
    let shared = Shared::in_memory();
    let service = webprobe_support::ext::HttpService::new("app.test", 443, true);
    let response = |status: &str, kind: &str| {
        format!("HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\n\r\nx").into_bytes()
    };
    let shown = response("200", "text/html; charset=utf-8");
    let held = |like, resp: &[u8]| {
        let rules = ResponseInterceptRules {
            enabled: true,
            rules: vec![leave_out_rule(&service, &shown, like).unwrap()],
        };
        let asked = get_of("https://app.test/", ReqState::default());
        CompiledResponseInterceptRules::new(rules).hold(&shared, resp, &asked)
    };
    assert!(!held(LeaveOut::Host, &shown));
    assert!(!held(LeaveOut::StatusCode, &shown));
    assert!(held(LeaveOut::StatusCode, &response("404", "text/html")));
    assert!(!held(LeaveOut::ContentType, &response("404", "text/html")));
    assert!(held(LeaveOut::ContentType, &response("200", "text/html5")));
    let ip = "10.1.2.3".parse().unwrap();
    let rule = leave_out_rule(&service, &shown, LeaveOut::IpAddress(ip)).unwrap();
    assert!(rule.negate && rule.condition == "10.1.2.3" && rule.condition_is_valid());
    let bare = b"HTTP/1.1 204 X\r\n\r\n";
    assert_eq!(leave_out_rule(&service, bare, LeaveOut::ContentType), None);
}

/// "Don't intercept requests": each rule leaves out the requests like the
/// held one and no other.
#[test]
fn leaving_out_requests_like_a_held_one_adds_a_rule_that_does_it() {
    let service = webprobe_support::ext::HttpService::new("a.test", 8443, true);
    let request = |host: &str, path: &str| {
        format!("GET {path} HTTP/1.1\r\nHost: {host}:8443\r\n\r\n").into_bytes()
    };
    let shown = request("a.test", "/app/(x)/list.php?file=/etc/a.txt");
    let intercepted = |rule: &webprobe_support::intercept_rules::InterceptRule, host, path| {
        let shared = Shared::in_memory();
        shared.intercept.rules.lock().push(rule.clone());
        let to = webprobe_support::ext::HttpService::new(host, 8443, true);
        intercept::rules_select(&shared, &request(host, path), &to, 8080, false)
    };
    for (like, out, kept) in [
        (
            LeaveOut::Host,
            [("a.test", "/"), ("a.test", "/other")],
            [("aXtest", "/"), ("www.a.test", "/")],
        ),
        (
            LeaveOut::FileExtension,
            [("a.test", "/x.php"), ("b.test", "/y.PHP?a=1")],
            [("a.test", "/x.php5"), ("a.test", "/x?f=.php")],
        ),
        (
            LeaveOut::Directory,
            [
                ("a.test", "/app/(x)/list.php"),
                ("a.test", "/app/(x)/sub/a"),
            ],
            [("a.test", "/app/x/list"), ("b.test", "/app/(x)/list.php")],
        ),
    ] {
        let rule = leave_out_rule(&service, &shown, like).unwrap();
        for (host, path) in out {
            assert!(!intercepted(&rule, host, path), "{rule:?} {host}{path}");
        }
        for (host, path) in kept {
            assert!(intercepted(&rule, host, path), "{rule:?} {host}{path}");
        }
    }
    let plain = request("a.test", "/list");
    assert_eq!(
        leave_out_rule(&service, &plain, LeaveOut::FileExtension),
        None
    );
}
