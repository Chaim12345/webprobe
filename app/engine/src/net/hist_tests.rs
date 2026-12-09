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
    // Cookie header or a urlencoded body count as params; a JSON body does not.
    assert!(derive_history_fields(&entry("GET / HTTP/1.1\r\nCookie: s=1\r\n\r\n", None)).0);
    let form = "POST /f HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=b";
    assert!(derive_history_fields(&entry(form, None)).0);
    let json = "POST /f HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    assert!(!derive_history_fields(&entry(json, None)).0);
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
fn repeat_of_a_post_builds_an_escaped_auto_submitting_form() {
    let shared = Shared::new();
    let mut e = entry(
        "POST /login HTTP/1.1\r\nHost: h\r\nContent-Length: 40\r\n\r\nu=a%22b&p=%3Cx%3E%26y&flag",
        None,
    );
    e.id = 9;
    e.method = "POST".into();
    e.host = "h.test".into();
    e.port = 8443;
    e.https = true;
    shared.history.push(e);
    let html = String::from_utf8(browser_item_response(&shared, "/repeat/9/").unwrap()).unwrap();
    assert!(
        html.contains("action=\"https://h.test:8443/login\""),
        "{html}"
    );
    assert!(html.contains("method=\"POST\""));
    assert!(
        html.contains("name=\"u\" value=\"a&quot;b\""),
        "quote escaped: {html}"
    );
    assert!(
        !html.contains("value=\"<x>&y\""),
        "angle bracket is escaped"
    );
    assert!(html.contains("&lt;x>&amp;y"), "{html}");
    assert!(html.contains("name=\"flag\" value=\"\""));
    assert!(html.contains("document.forms[0].submit()"));
    let declared: usize = html
        .split("Content-Length: ")
        .nth(1)
        .unwrap()
        .split("\r\n")
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(declared, html.split("\r\n\r\n").nth(1).unwrap().len());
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
    let id = shared.organizer.lock().add_with_service(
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

// #1324: the live passive crawl queues responses while task execution is
// paused and processes them on Resume, with Burp's counters and task log.

fn crawl_response(id: u64, path: &str, body: &str) -> HistEntry {
    HistEntry {
        id,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port: 80,
        path: path.into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .as_bytes()
            .to_vec()
            .into(),
        resp_raw: Some(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}")
                .as_bytes()
                .to_vec()
                .into(),
        ),
        ..Default::default()
    }
}

#[test]
fn the_live_crawl_queues_while_paused_and_drains_on_resume() {
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    shared
        .scan_cfg
        .enabled
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let e = crawl_response(41, "/rand", "<a href=\"/found-page\">x</a>");
    shared.push_history(e.clone());
    live_crawl_on_response(&shared, &e);
    assert_eq!(shared.crawl.queue.lock().len(), 1, "queued while paused");
    assert_eq!(
        shared
            .crawl
            .processed
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(shared.crawl.links.lock().is_empty());
    assert!(shared.crawl.log.lock().is_empty());

    shared
        .scan_cfg
        .enabled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    drain_live_crawl(&shared);
    assert!(shared.crawl.queue.lock().is_empty());
    assert_eq!(
        shared
            .crawl
            .processed
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert!(
        shared
            .crawl
            .links
            .lock()
            .contains(&("http://127.0.0.1".to_string(), "/found-page".to_string())),
        "the drained response's links joined the site map"
    );
    assert_eq!(shared.crawl.added.lock().len(), 1, "one new location");
    let log = shared.crawl.log.lock();
    assert_eq!(log.len(), 1);
    assert_eq!(
        log[0],
        "> Adding response http://127.0.0.1/rand to site map"
    );
}

#[test]
fn the_live_crawl_counts_a_location_once() {
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    shared
        .scan_cfg
        .enabled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for id in 1..=3 {
        let e = crawl_response(id, "/rand", "<a href=\"/f\">x</a>");
        shared.push_history(e.clone());
        live_crawl_on_response(&shared, &e);
    }
    assert_eq!(
        shared
            .crawl
            .processed
            .load(std::sync::atomic::Ordering::SeqCst),
        3
    );
    assert_eq!(
        shared.crawl.added.lock().len(),
        1,
        "the same location adds once"
    );
    assert!(
        shared.crawl.queue.lock().is_empty(),
        "nothing queues while running"
    );
}

#[test]
fn the_live_crawl_ignores_uncaptured_and_deleted_rows() {
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    shared
        .scan_cfg
        .enabled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    shared
        .crawl
        .capture
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let e = crawl_response(7, "/rand", "<a href=\"/f\">x</a>");
    shared.push_history(e.clone());
    live_crawl_on_response(&shared, &e);
    assert_eq!(
        shared
            .crawl
            .processed
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "capturing off"
    );
    assert!(shared.crawl.queue.lock().is_empty());

    // A row that left the history before Resume is skipped on drain.
    shared
        .crawl
        .capture
        .store(true, std::sync::atomic::Ordering::SeqCst);
    shared
        .scan_cfg
        .enabled
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let e = crawl_response(99, "/gone", "x");
    live_crawl_on_response(&shared, &e); // queued, never pushed to the history
    assert_eq!(shared.crawl.queue.lock().len(), 1);
    shared
        .scan_cfg
        .enabled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    drain_live_crawl(&shared);
    assert!(shared.crawl.queue.lock().is_empty());
    assert_eq!(
        shared
            .crawl
            .processed
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a deleted row is skipped"
    );
}

#[test]
fn the_drain_records_rows_admitted_before_the_capture_switch_flipped() {
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    // Paused and capturing: the response queues, admitted at arrival.
    shared.scan_cfg.enabled.store(false, Ordering::SeqCst);
    let e = crawl_response(51, "/rand", "<a href=\"/queued-page\">x</a>");
    shared.push_history(e.clone());
    live_crawl_on_response(&shared, &e);
    assert_eq!(shared.crawl.queue.lock().len(), 1, "queued while paused");
    // The capture switch flips off before Resume. Capture and pause are
    // different gates: the row was admitted at arrival, so the drain
    // still processes and records it.
    shared.crawl.capture.store(false, Ordering::SeqCst);
    shared.scan_cfg.enabled.store(true, Ordering::SeqCst);
    drain_live_crawl(&shared);
    assert!(shared.crawl.queue.lock().is_empty());
    assert_eq!(shared.crawl.processed.load(Ordering::SeqCst), 1);
    assert!(
        shared.crawl.captured.lock().iter().copied().eq([51]),
        "a queued row was admitted at arrival; the drain records it"
    );
}
