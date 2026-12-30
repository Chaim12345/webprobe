// Coverage for history recording and its derived fields.
use super::*;
use webprobe_support::ext::Annotations;

fn entry(req: &str, resp: Option<&str>) -> HistEntry {
    HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port: 80,
        req_raw: req.as_bytes().to_vec().into(),
        resp_raw: resp.map(|r| r.as_bytes().to_vec().into()),
        ..Default::default()
    }
}

/// F-26 (#1317): capture assigns a fresh stable identity per item when the
/// team-server feature is built in (design D1).
#[cfg(feature = "f26")]
#[test]
fn f26_capture_assigns_a_fresh_item_uuid() {
    let shared = Shared::in_memory();
    let req = b"GET / HTTP/1.1
Host: a.test

";
    let first = record_entry_verbatim(
        &shared,
        req,
        None,
        None,
        80,
        false,
        0,
        false,
        &Annotations::default(),
        false,
        Originals::default(),
    );
    let second = record_entry_verbatim(
        &shared,
        req,
        None,
        None,
        80,
        false,
        0,
        false,
        &Annotations::default(),
        false,
        Originals::default(),
    );
    assert_ne!(first, second, "history ids are the per-session counter");
    let first = shared.history.get(first).unwrap();
    let second = shared.history.get(second).unwrap();
    let (a, b) = (first.item_uuid.unwrap(), second.item_uuid.unwrap());
    assert_eq!((a.len(), b.len()), (36, 36));
    assert_ne!(a, b, "each captured item gets its own identity");
}

#[test]
fn history_host_omits_default_ports() {
    let mut e = entry("GET / HTTP/1.1\r\n\r\n", None);
    e.host = "a.test".into();
    assert_eq!(history_host(&e), "http://a.test");
    e.port = 8080;
    assert_eq!(history_host(&e), "http://a.test:8080");
    e.https = true;
    assert_eq!(history_host(&e), "https://a.test:8080");
    e.port = 443;
    assert_eq!(history_host(&e), "https://a.test");
    e.port = 0;
    assert_eq!(
        history_host(&e),
        "https://a.test",
        "port 0 is shown as default"
    );
}

#[test]
fn history_host_is_agrees_with_history_host() {
    let mut rows = Vec::new();
    for host in ["a.test", "a.test.example", "b.test", "[::1]"] {
        for port in [0, 80, 443, 8080, 808] {
            for https in [false, true] {
                let mut e = entry("GET / HTTP/1.1\r\n\r\n", None);
                (e.host, e.port, e.https) = (host.into(), port, https);
                rows.push(e);
            }
        }
    }
    for e in &rows {
        for origin in rows
            .iter()
            .map(history_host)
            .chain(["".into(), "a.test".into()])
        {
            let same = history_host(e) == origin;
            assert_eq!(history_host_is(e, &origin), same, "{origin}");
        }
    }
}

#[test]
fn derived_fields_detect_params_extension_title_and_cookies() {
    let e = entry(
        "GET /static/app.JS?v=1 HTTP/1.1\r\nHost: h\r\n\r\n",
        Some(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; HttpOnly\r\n\r\n<html><title> Hello </title></html>",
        ),
    );
    let (params, ext, title, cookies) = derive_history_fields(&e);
    assert!(params, "query string counts as params");
    assert_eq!(ext, "js", "lowercased, query ignored");
    assert_eq!(title, "Hello");
    assert_eq!(cookies, "a=1; b=2");
}

#[test]
fn derived_fields_for_plain_requests() {
    let (params, ext, title, cookies) =
        derive_history_fields(&entry("GET /index HTTP/1.1\r\nHost: h\r\n\r\n", None));
    assert!(!params);
    assert_eq!(
        (ext.as_str(), title.as_str(), cookies.as_str()),
        ("", "", "")
    );
    // A body with parameters counts as params, a cookie alone does not.
    assert!(!derive_history_fields(&entry("GET / HTTP/1.1\r\nCookie: s=1\r\n\r\n", None)).0);
    assert!(derive_history_fields(&entry("GET /?a=1 HTTP/1.1\r\nCookie: s=1\r\n\r\n", None)).0);
    let form = "POST /f HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=b";
    assert!(derive_history_fields(&entry(form, None)).0);
    let with_body = |kind: &str, body: &str| {
        let request = format!("POST /f HTTP/1.1\r\nContent-Type: {kind}\r\n\r\n{body}");
        derive_history_fields(&entry(&request, None)).0
    };
    assert!(with_body("application/json", "{\"id\":1}"));
    assert!(with_body("application/vnd.api+json", "[{\"id\":1}]"));
    assert!(with_body("text/xml; charset=utf-8", "<id>1</id>"));
    assert!(with_body(
        "multipart/form-data; boundary=b",
        "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n"
    ));
    assert!(!with_body("application/json", " {} "));
    assert!(!with_body("text/plain", "a=b"));
    assert!(!with_body("application/octet-stream", "a=b"));
}

#[test]
fn extension_comes_from_the_path_not_the_host_of_an_absolute_uri() {
    let e = entry(
        "GET http://files.example.com/dir.d/readme.txt HTTP/1.1\r\n\r\n",
        None,
    );
    assert_eq!(derive_history_fields(&e).1, "txt");
    let bare = entry("GET http://files.example.com HTTP/1.1\r\n\r\n", None);
    assert_eq!(
        derive_history_fields(&bare).1,
        "",
        "host dots are not an extension"
    );
    let dir = entry("GET /a.b/c HTTP/1.1\r\n\r\n", None);
    assert_eq!(
        derive_history_fields(&dir).1,
        "",
        "only the last segment counts"
    );
}

#[test]
fn title_is_empty_for_non_html_or_unterminated_tags() {
    let non_html = entry(
        "GET / HTTP/1.1\r\n\r\n",
        Some("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n<title>x</title>"),
    );
    assert_eq!(derive_history_fields(&non_html).2, "");
    let open = entry(
        "GET / HTTP/1.1\r\n\r\n",
        Some("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>never closed"),
    );
    assert_eq!(derive_history_fields(&open).2, "");
    let attrs = entry(
        "GET / HTTP/1.1\r\n\r\n",
        Some(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title id=\"t\">With attrs</title>",
        ),
    );
    assert_eq!(derive_history_fields(&attrs).2, "With attrs");
}

#[test]
fn annotations_join_notes_and_set_highlight() {
    let mut e = entry("GET / HTTP/1.1\r\n\r\n", None);
    annotate(&mut e, &Annotations::default());
    assert_eq!(
        (e.note.clone(), e.highlight),
        (None, None),
        "empty annotations change nothing"
    );
    annotate(
        &mut e,
        &Annotations {
            notes: "first".into(),
            highlight: Some(2),
            ..Default::default()
        },
    );
    assert_eq!((e.note.as_deref(), e.highlight), (Some("first"), Some(2)));
    annotate(
        &mut e,
        &Annotations {
            notes: "second".into(),
            highlight: None,
            ..Default::default()
        },
    );
    assert_eq!(e.note.as_deref(), Some("first; second"));
    assert_eq!(e.highlight, Some(2), "no highlight keeps the old one");
    e.note = Some(String::new());
    annotate(
        &mut e,
        &Annotations {
            notes: "x".into(),
            highlight: None,
            ..Default::default()
        },
    );
    assert_eq!(
        e.note.as_deref(),
        Some("x"),
        "an empty note is replaced, not joined"
    );
    annotate(
        &mut e,
        &Annotations {
            notes: "y".into(),
            unanswered: vec!["Late one".into()],
            ..Default::default()
        },
    );
    assert_eq!(
        e.note.as_deref(),
        Some("x; y; Went on without the extension Late one, which did not answer in time"),
        "after what is there already"
    );
}

/// #1818: a gzip body of which the last part is cut off is shown as far as it
/// goes, and the row says that this is not all.
#[test]
fn a_body_that_could_not_be_decoded_to_its_end_has_a_note() {
    use std::io::Write as _;
    let part = |text: &[u8]| {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(text).unwrap();
        gz.finish().unwrap()
    };
    let mut body = [part(b"whole part"), part(b"cut part")].concat();
    body.truncate(body.len() - 6);
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend(body);
    let shared = Shared::in_memory();
    record(
        &shared,
        b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        Some(response),
        Some("seen".into()),
        80,
        false,
        8080,
        false,
        &Annotations::default(),
        Default::default(),
    );
    let row = shared.history.last().unwrap();
    let shown = String::from_utf8_lossy(row.resp_raw.as_deref().unwrap()).into_owned();
    assert!(shown.contains("whole part"), "{shown}");
    let note = row.note.as_deref().unwrap();
    assert!(
        note.starts_with("seen; ") && note.contains("cut off"),
        "{note}"
    );
}

#[test]
fn record_stores_the_exchange_with_derived_fields_and_increasing_ids() {
    let shared = Shared::new();
    let ann = Annotations {
        notes: "n".into(),
        highlight: Some(0),
        ..Default::default()
    };
    record(
        &shared,
        b"GET http://127.0.0.1:8081/p.html?q=1 HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n\r\n",
        Some(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\n<title>Gone</title>".to_vec()),
        Some("c".into()),
        80,
        false,
        8080,
        true,
        &ann,
        Default::default(),
    );
    record(
        &shared,
        b"POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        None,
        None,
        80,
        true,
        8080,
        false,
        &Annotations::default(),
        Default::default(),
    );
    let rows = shared.history.snapshot();
    assert_eq!(rows.len(), 2);
    assert!(rows[1].id > rows[0].id);
    let a = &rows[0];
    assert_eq!(
        (a.method.as_str(), a.host.as_str(), a.port),
        ("GET", "127.0.0.1", 8081)
    );
    assert_eq!(
        (a.path.as_str(), a.status.as_str(), a.extension.as_str()),
        ("/p.html?q=1", "404", "html")
    );
    assert_eq!(a.title, "Gone");
    assert!(a.params && a.edited && !a.https);
    assert_eq!(a.note.as_deref(), Some("c; n"));
    assert_eq!(a.highlight, Some(0));
    assert_eq!(a.listener_port, 8080);
    assert_eq!(
        a.resp_len,
        a.resp_raw.as_ref().unwrap().len(),
        "length counts headers"
    );
    let b = &rows[1];
    assert!(b.https && b.resp_raw.is_none() && b.status.is_empty() && b.resp_len == 0);
}

#[test]
fn a_repeated_post_is_the_stored_request_with_the_browsers_cookies() {
    let shared = Shared::new();
    let mut e = entry(
        "POST /api?q=a|b HTTP/1.1\r\nHost: h.test:8443\r\nContent-Type: application/json\r\nCookie: sid=alice\r\nX-Csrf: 1\r\nContent-Length: 9\r\n\r\n{\"a\":\"&\"}",
        None,
    );
    e.id = 9;
    e.method = "POST".into();
    e.host = "h.test".into();
    e.port = 8443;
    e.https = true;
    shared.history.push(e);
    // As a browser writes the address.
    let browser: &[u8] = b"GET /api?q=a%7Cb HTTP/1.1\r\nHost: h.test:8443\r\nCookie: sid=bob\r\nCookie: b=2\r\nAccept: */*\r\n\r\n";
    let repeat = |path: &str, browser: &[u8]| {
        let page = browser_item_response(&shared, path).unwrap();
        let page = String::from_utf8(page).unwrap();
        assert!(
            page.contains("Location: https://h.test:8443/api?q=a|b\r\n"),
            "{page}"
        );
        // A page's own request to the address is not the redirected one.
        let post = b"POST /api?q=a%7Cb HTTP/1.1\r\nHost: h.test:8443\r\n\r\n";
        assert!(apply_repeat_session(&shared, post, "h.test", 8443, true).is_none());
        let sent = apply_repeat_session(&shared, browser, "h.test", 8443, true);
        assert!(apply_repeat_session(&shared, browser, "h.test", 8443, true).is_none());
        String::from_utf8(sent.expect("the repeat")).unwrap()
    };
    let rest = "Host: h.test:8443\r\nContent-Type: application/json\r\nX-Csrf: 1\r\nContent-Length: 9\r\n\r\n{\"a\":\"&\"}";
    let line = "POST /api?q=a|b HTTP/1.1\r\n";
    assert_eq!(
        repeat("/repeat/9/", browser),
        format!("{line}Cookie: sid=bob; b=2\r\n{rest}")
    );
    assert_eq!(
        repeat("/repeat/9?session=original", browser),
        format!("{line}Cookie: sid=alice\r\n{rest}")
    );
    // A browser that has none.
    let bare = b"GET /api?q=a%7Cb HTTP/1.0\r\nHost: h.test:8443\r\n\r\n";
    assert_eq!(
        repeat("/repeat/9", bare),
        format!("POST /api?q=a|b HTTP/1.0\r\n{rest}")
    );
}

#[test]
fn a_request_offered_by_a_tool_is_repeated_by_the_browser() {
    let shared = Shared::in_memory();
    let mut e = entry("GET /a?x=1 HTTP/1.1\r\nHost: h.test\r\n\r\n", None);
    e.method = "GET".into();
    e.host = "h.test".into();
    e.port = 80;
    let id = offer_browser_request(&shared, e);
    let page = browser_item_response(&shared, &format!("/repeat/tool/{id}")).unwrap();
    let page = String::from_utf8(page).unwrap();
    assert!(page.contains("Location: http://h.test/a?x=1\r\n"), "{page}");
    assert!(browser_item_response(&shared, "/repeat/tool/999").is_none());
}
#[test]
fn repeat_in_original_session_sends_the_stored_cookies_once() {
    let shared = Shared::in_memory();
    let mut e = entry(
        "GET /account?tab=1 HTTP/1.1\r\nHost: h.test\r\nCookie: sid=alice\r\n\r\n",
        None,
    );
    e.id = 4;
    e.method = "GET".into();
    e.host = "h.test".into();
    e.port = 80;
    shared.history.push(e);
    let browser =
        b"GET /account?tab=1 HTTP/1.1\r\nHost: h.test\r\nCookie: sid=bob\r\nAccept: */*\r\n\r\n";

    // "In current session": nothing is registered, the browser's cookies go.
    browser_item_response(&shared, "/repeat/4").unwrap();
    assert!(apply_repeat_session(&shared, browser, "h.test", 80, false).is_none());

    // "In original session": the next matching request gets the stored cookies.
    let rep = browser_item_response(&shared, "/repeat/4?session=original").unwrap();
    assert!(String::from_utf8_lossy(&rep).contains("Location: http://h.test/account?tab=1"));
    let first = apply_repeat_session(&shared, browser, "h.test", 80, false).expect("the repeat");
    assert!(String::from_utf8_lossy(&first).contains("Cookie: sid=alice\r\n"));
    // That first call used the match up.
    assert!(apply_repeat_session(&shared, browser, "h.test", 80, false).is_none());

    browser_item_response(&shared, "/repeat/4?session=original").unwrap();
    // Another path, host, port or scheme is not the repeat.
    let other = b"GET /other HTTP/1.1\r\nHost: h.test\r\nCookie: sid=bob\r\n\r\n";
    assert!(apply_repeat_session(&shared, other, "h.test", 80, false).is_none());
    assert!(apply_repeat_session(&shared, browser, "x.test", 80, false).is_none());
    assert!(apply_repeat_session(&shared, browser, "h.test", 80, true).is_none());
    let sent = apply_repeat_session(&shared, browser, "H.TEST", 80, false).expect("the repeat");
    let sent = String::from_utf8(sent).unwrap();
    assert!(sent.contains("Cookie: sid=alice\r\n"), "{sent}");
    assert!(!sent.contains("sid=bob"), "{sent}");
    assert!(
        sent.starts_with("GET /account?tab=1 HTTP/1.1\r\n") && sent.contains("Accept: */*\r\n"),
        "{sent}"
    );

    // A stored request with no cookies: the browser's are removed.
    let mut bare = entry("GET /public HTTP/1.1\r\nHost: h.test\r\n\r\n", None);
    bare.id = 5;
    bare.method = "GET".into();
    bare.host = "h.test".into();
    bare.port = 80;
    shared.history.push(bare);
    browser_item_response(&shared, "/repeat/5?session=original").unwrap();
    let with = b"GET /public HTTP/1.1\r\nHost: h.test\r\nCookie: sid=bob\r\n\r\n";
    let sent = String::from_utf8(apply_repeat_session(&shared, with, "h.test", 80, false).unwrap())
        .unwrap();
    assert!(!sent.to_ascii_lowercase().contains("cookie:"), "{sent}");
}

#[test]
fn browser_item_routes_reject_bad_ids_and_missing_bodies() {
    let shared = Shared::new();
    assert!(browser_item_response(&shared, "/show/abc").is_none());
    assert!(browser_item_response(&shared, "/show/organizer/404").is_none());
    assert!(browser_item_response(&shared, "/show/").is_none());
    assert!(
        browser_item_response(&shared, "/show/404").is_none(),
        "unknown id"
    );
    let mut e = entry("GET / HTTP/1.1\r\n\r\n", None);
    e.id = 3;
    shared.history.push(e);
    assert!(
        browser_item_response(&shared, "/show/3").is_none(),
        "no response stored"
    );
    let rep = String::from_utf8(browser_item_response(&shared, "/repeat/3?x=1").unwrap()).unwrap();
    assert!(rep.starts_with("HTTP/1.1 302"), "{rep}");
}

#[test]
fn burp_mime_of_follows_the_response_content_type() {
    assert_eq!(burp_mime_of(&entry("GET / HTTP/1.1\r\n\r\n", None)), "");
    let html = entry(
        "GET / HTTP/1.1\r\n\r\n",
        Some("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>"),
    );
    assert_eq!(burp_mime_of(&html), "HTML");
    let json = entry(
        "GET / HTTP/1.1\r\n\r\n",
        Some("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"),
    );
    assert_eq!(burp_mime_of(&json), "JSON");
}

/// #933 slice 5: an Organizer item opens in the browser from its stored
/// service, request and response.
#[test]
fn organizer_items_open_in_the_browser() {
    let shared = Shared::in_memory();
    let id = shared.organizer().lock().add_with_service(
        "item",
        "",
        "GET /org-item?x=1 HTTP/1.1\r\nHost: lab.local:8443\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        1,
        "lab.local",
        8443,
        true,
    );
    let show = String::from_utf8(
        browser_item_response(&shared, &format!("/show/organizer/{id}")).unwrap(),
    )
    .unwrap();
    assert!(
        show.starts_with("HTTP/1.1 200 OK") && show.ends_with("ok"),
        "{show}"
    );
    let rep = String::from_utf8(
        browser_item_response(&shared, &format!("/repeat/organizer/{id}/")).unwrap(),
    )
    .unwrap();
    assert!(
        rep.contains("Location: https://lab.local:8443/org-item?x=1"),
        "{rep}"
    );
}

/// #1329 r3: the capture switch gates the crawl's processed-response
/// record (the app crate's render test writes the record through this
/// gated path).
#[test]
fn the_capture_switch_gates_the_crawls_processed_record() {
    let shared = Shared::in_memory();
    // The switch is on by default.
    shared.crawl.note_processed(7);
    shared.crawl.capture.store(false, Ordering::SeqCst);
    shared.crawl.note_processed(8);
    assert_eq!(
        shared
            .crawl
            .captured
            .lock()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![7],
        "a response that arrived while capturing was off is not a crawl item"
    );
    assert_eq!(shared.crawl.captured_seq.load(Ordering::SeqCst), 1);
    // The record clears with the history (a cleared or replaced history
    // reuses ids), and the stamp moves so a cache keyed on it refreshes.
    shared.crawl.clear_captured();
    assert!(shared.crawl.captured.lock().is_empty());
    assert_eq!(shared.crawl.captured_seq.load(Ordering::SeqCst), 2);
}

/// #1479: a cleared history takes the crawl's queued ids with it, and a
/// replaced project takes the counters, added URLs and task log too.
#[test]
fn the_crawls_queue_and_progress_do_not_outlive_their_history() {
    let shared = Shared::in_memory();
    {
        let mut progress = shared.crawl.progress.lock();
        progress.queue(4);
        progress.note_response("http://old.test/a");
    }
    shared.crawl.clear_captured();
    {
        let progress = shared.crawl.progress.lock();
        assert!(progress.queued.is_empty());
        assert_eq!(
            (progress.processed, progress.added, progress.log.len()),
            (1, 1, 1)
        );
    }
    shared.crawl.progress.lock().queue(5);
    shared.crawl.reset_for_project();
    let mut progress = shared.crawl.progress.lock();
    assert!(progress.queued.is_empty() && progress.log.is_empty());
    assert_eq!((progress.processed, progress.added), (0, 0));
    // The old project's URL is not remembered: it counts as new again.
    progress.note_response("http://old.test/a");
    assert_eq!(progress.added, 1);
}

/// #1329 r3: the record stays bounded and its stamp keeps counting after
/// the length saturates (a length-keyed cache would go stale).
#[test]
fn the_crawls_record_stays_bounded_and_its_stamp_keeps_counting() {
    let shared = Shared::in_memory();
    let n = crawl_state::CRAWL_CAPTURED_MAX as u64 + 5;
    for id in 0..n {
        shared.crawl.note_processed(id);
    }
    let captured = shared.crawl.captured.lock();
    assert_eq!(captured.len(), crawl_state::CRAWL_CAPTURED_MAX);
    assert_eq!(captured.front().copied(), Some(5), "the oldest drops first");
    drop(captured);
    assert_eq!(shared.crawl.captured_seq.load(Ordering::SeqCst), n);
}

/// #1324 D: while task execution is paused, the live crawl queues the
/// responses it would process (Burp's "Responses queued 3, processed 0")
/// and processes them in order on Resume ("Site map items added 1,
/// Responses processed 3, Responses queued 0"; live Burp 2026.7.3).
#[test]
fn the_live_crawl_queues_while_task_execution_is_paused() {
    let shared = Shared::in_memory();
    shared.scan.engine_paused.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        record(
            &shared,
            b"GET http://127.0.0.1:18766/rand HTTP/1.1\r\nHost: 127.0.0.1:18766\r\n\r\n",
            Some(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
                    .to_vec(),
            ),
            None,
            80,
            false,
            8080,
            false,
            &Annotations::default(),
            Default::default(),
        );
    }
    {
        let p = shared.crawl.progress.lock();
        assert_eq!((p.queued.len(), p.processed, p.added), (3, 0, 0));
    }
    assert!(
        shared.crawl.captured.lock().is_empty(),
        "nothing processed yet"
    );
    // Still paused: draining does nothing.
    crawl_drain_queue(&shared);
    assert_eq!(shared.crawl.progress.lock().queued.len(), 3);
    shared.scan.engine_paused.store(false, Ordering::SeqCst);
    crawl_drain_queue(&shared);
    let p = shared.crawl.progress.lock();
    assert_eq!((p.queued.len(), p.processed, p.added), (0, 3, 1));
    assert_eq!(
        p.log.iter().cloned().collect::<Vec<_>>(),
        ["> Adding response http://127.0.0.1:18766/rand to site map"]
    );
    drop(p);
    assert_eq!(shared.crawl.captured.lock().len(), 3);
}

/// F-27 slice 3: an HTTPS response that reaches history teaches the
/// egress its origin's HTTP/3 alternative; a plain-HTTP one does not
/// (RFC 7838 §2.1).
#[test]
fn an_https_response_records_its_alt_svc_h3_alternative() {
    let shared = Shared::in_memory();
    let resp = "HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":8443\"; ma=3600\r\nContent-Length: 0\r\n\r\n";
    let mut e = entry("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n", Some(resp));
    e.host = "a.test".into();
    e.port = 443;
    e.https = true;
    shared.push_history(e);
    let now = std::time::Instant::now();
    let h3 = shared
        .egress
        .alt_svc
        .h3_for("https://a.test:443", "a.test", now);
    assert_eq!(
        h3.map(|h| (h.host, h.port)),
        Some(("a.test".to_string(), 8443))
    );
    let mut plain = entry("GET / HTTP/1.1\r\nHost: b.test\r\n\r\n", Some(resp));
    plain.host = "b.test".into();
    shared.push_history(plain);
    assert_eq!(shared.egress.alt_svc.len(), 1, "plain HTTP teaches nothing");
}

/// #1824: the live audit goes on however many pages were seen, and a row says
/// it was audited only when it was.
#[test]
fn the_live_audit_does_not_stop_after_many_locations() {
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    let (queue, queued) = std::sync::mpsc::sync_channel(4096);
    assert!(live_audit(&shared).install_queue(queue));
    let proxied = |host: &str, path: &str| {
        let id = record(
            &shared,
            format!("GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
            Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok".to_vec()),
            None,
            80,
            false,
            8080,
            false,
            &Annotations::default(),
            Default::default(),
        );
        shared.history.get(id).unwrap().audited
    };
    for n in 0..1_600 {
        assert!(proxied("site.test", &format!("/orders/{n}")), "order {n}");
    }
    assert_eq!(queued.try_iter().count(), 1_600);

    // With a scope set, a row outside it is neither audited nor said to be.
    assert!(shared.scope.lock().add_url("http://site.test/", true));
    assert!(!proxied("other.test", "/"));
    assert!(proxied("site.test", "/last"));
    assert_eq!(queued.try_iter().count(), 1);
}

/// #1666: a Scanner request listed in history is only a row. The live
/// passive crawl does not process it, the live audit is not handed it, no
/// passive check runs on it; the same exchange through the proxy does all of
/// that.
#[test]
fn a_scanner_row_in_history_feeds_no_live_crawl_and_no_live_audit() {
    use webprobe_support::hist::HistSource;
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    let (queue, queued) = std::sync::mpsc::sync_channel(8);
    assert!(live_audit(&shared).install_queue(queue));
    assert!(shared.crawl.capture.load(Ordering::SeqCst));
    assert!(shared.scan_cfg.enabled.load(Ordering::SeqCst));
    let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=1\r\n\r\n<a href=\"/next\">next</a>";
    let mut ctx = SendContext::capture();
    ctx.tool = Some("Scanner");
    for (path, ctx) in [
        ("/page", ctx.clone()),
        ("/crawled", ctx.clone().listed_as(HistSource::Crawler)),
    ] {
        log_tool_exchange(
            &shared,
            &ctx,
            "127.0.0.1",
            18767,
            false,
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:18767\r\n\r\n").as_bytes(),
            &Upstream {
                resp: Some(resp.to_vec()),
                ..Upstream::default()
            },
        );
    }
    let rows = shared.history.snapshot();
    assert_eq!(
        rows.iter().map(|e| e.source).collect::<Vec<_>>(),
        [HistSource::Scanner, HistSource::Crawler]
    );
    assert!(rows.iter().all(|e| !e.audited));
    assert!(queued.try_recv().is_err(), "nothing for the live audit");
    assert!(shared.crawl.links.lock().is_empty(), "no crawled links");
    assert!(shared.crawl.captured.lock().is_empty());
    {
        let p = shared.crawl.progress.lock();
        assert_eq!((p.queued.len(), p.processed, p.added), (0, 0, 0));
    }
    assert!(shared.issues.lock().is_empty(), "no passive check ran");
    assert_eq!(shared.conn.messages.load(Ordering::SeqCst), 0);

    // The control: the proxy recording the same exchange feeds them.
    let id = record(
        &shared,
        b"GET http://127.0.0.1:18767/page HTTP/1.1\r\nHost: 127.0.0.1:18767\r\n\r\n",
        Some(resp.to_vec()),
        None,
        80,
        false,
        8080,
        false,
        &Annotations::default(),
        Default::default(),
    );
    let proxied = shared.history.get(id).unwrap();
    assert_eq!(proxied.source, HistSource::Proxy);
    assert!(proxied.audited);
    let (handed, _) = queued
        .try_recv()
        .expect("the live audit gets the proxied row");
    assert_eq!(handed.id, id);
    assert!(queued.try_recv().is_err());
    assert_eq!(
        shared
            .crawl
            .captured
            .lock()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [id]
    );
    assert!(!shared.crawl.links.lock().is_empty());
    assert_eq!((shared.history.len(), shared.history.proxied_len()), (3, 1));
}
