// Coverage for per-thread tool state (scopes), HTTP/2 downgrade, the tool
// log ring buffer and the tool streaming sink.
use super::*;
use webprobe_support::streaming::{BodyMode, ResponseSink};

fn up(resp: Option<&[u8]>) -> Upstream {
    Upstream {
        resp: resp.map(|r| r.to_vec()),
        error: None,
        ..Upstream::default()
    }
}

#[test]
fn as_http1_rewrites_only_an_h2_request_line() {
    let out = as_http1(b"GET /a HTTP/2\r\nHost: h\r\n\r\n");
    assert_eq!(&out[..], b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n");
    let out = as_http1(b"GET /a HTTP/2.0\nHost: h\n\n");
    assert_eq!(
        &out[..],
        b"GET /a HTTP/1.1\nHost: h\n\n",
        "bare LF line ends survive"
    );
    let h1 = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    assert!(
        matches!(as_http1(h1), std::borrow::Cow::Borrowed(_)),
        "no copy when unchanged"
    );
    assert_eq!(
        &as_http1(b"HTTP/2\r\n")[..],
        b"HTTP/2\r\n",
        "a bare version is not a request line"
    );
    assert_eq!(&as_http1(b"")[..], b"");
    // HTTP/2 inside a header or the body is left alone.
    let body = b"POST / HTTP/1.1\r\nX: HTTP/2\r\n\r\nHTTP/2";
    assert_eq!(&as_http1(body)[..], &body[..]);
}

#[test]
fn tool_scopes_nest_and_restore_on_drop() {
    assert!(TOOL.with(|t| t.get()).is_none());
    {
        let _a = tool_scope("Scanner");
        assert_eq!(TOOL.with(|t| t.get()), Some("Scanner"));
        {
            let _b = tool_scope("Intruder");
            assert_eq!(TOOL.with(|t| t.get()), Some("Intruder"));
        }
        assert_eq!(TOOL.with(|t| t.get()), Some("Scanner"));
    }
    assert!(TOOL.with(|t| t.get()).is_none());
}

#[test]
fn a_forced_http2_choice_does_not_reach_session_sends() {
    let forced = Http2Choice {
        want_h2: Some(true),
        strip_connection: true,
        force_h2: true,
        force_h3: false,
        reuse: Default::default(),
    };
    let pinned = Http2Choice {
        force_h2: false,
        force_h3: false,
        ..forced
    };
    let ctx = SendContext::capture().with_http2(Some(forced));
    assert_eq!(ctx.http2_choice(), Some(forced));
    let session = SendContext {
        in_session: true,
        ..ctx.clone()
    };
    assert_eq!(session.http2_choice(), None);
    let pinned_session = session.with_http2(Some(pinned));
    assert_eq!(pinned_session.http2_choice(), Some(pinned));
}

/// The HTTP/2 choice travels only in an explicit context: a context
/// captured from the thread carries none, even on a thread that installed
/// one with a choice.
#[test]
fn a_captured_context_has_no_ambient_http2_choice() {
    let choice = Http2Choice {
        want_h2: Some(true),
        strip_connection: false,
        force_h2: false,
        force_h3: false,
        reuse: Default::default(),
    };
    assert_eq!(SendContext::capture().http2_choice(), None);
    let _installed = SendContext::capture().with_http2(Some(choice)).install();
    assert_eq!(SendContext::capture().http2_choice(), None);
}

#[test]
fn tool_log_ignores_untagged_threads_and_handles_missing_responses() {
    let shared = Shared::new();
    log_tool_exchange(
        &shared,
        &SendContext::capture(),
        "h",
        80,
        false,
        b"GET / HTTP/1.1\r\n\r\n",
        &up(None),
    );
    assert!(tool_rows(&shared).is_empty());
    let _t = tool_scope("Sequencer");
    log_tool_exchange(
        &shared,
        &SendContext::capture(),
        "h",
        8080,
        true,
        b"POST /x?y HTTP/1.1\r\n\r\nbody",
        &up(None),
    );
    let log = tool_rows(&shared);
    let e = &log[0];
    assert_eq!(
        (e.tool.as_str(), e.method.as_str(), e.path.as_str()),
        ("Sequencer", "POST", "/x?y")
    );
    assert_eq!(
        (e.status.as_str(), e.resp_len, e.mime.as_str()),
        ("", 0, "")
    );
    assert!(e.response.is_none() && e.https && e.port == 8080);
}

#[test]
fn tool_log_is_a_ring_and_truncates_stored_messages() {
    let shared = Shared::new();
    let _t = tool_scope("Scanner");
    let req = b"GET / HTTP/1.1\r\n\r\n";
    let big = {
        let mut r = b"HTTP/1.1 200 OK\r\nContent-Type: Text/Plain; charset=x\r\n\r\n".to_vec();
        r.resize(webprobe_support::logger::DEFAULT_MESSAGE_CAP + 1000, b'a');
        r
    };
    log_tool_exchange(
        &shared,
        &SendContext::capture(),
        "h",
        80,
        false,
        req,
        &up(Some(&big)),
    );
    {
        let log = tool_rows(&shared);
        assert_eq!(log[0].resp_len, big.len(), "length is the real size");
        assert_eq!(
            log[0].response.as_ref().unwrap().len(),
            webprobe_support::logger::DEFAULT_MESSAGE_CAP,
            "stored copy is capped"
        );
        assert_eq!(log[0].mime, "text/plain", "parameters dropped, lowercased");
        assert_eq!(log[0].status, "200");
    }
    for i in 0..webprobe_support::logger::DEFAULT_CAP + 10 {
        let path = format!("GET /{i} HTTP/1.1\r\n\r\n");
        log_tool_exchange(
            &shared,
            &SendContext::capture(),
            "h",
            80,
            false,
            path.as_bytes(),
            &up(None),
        );
    }
    let log = tool_rows(&shared);
    assert_eq!(log.len(), webprobe_support::logger::DEFAULT_CAP);
    assert_eq!(
        log.last().unwrap().path,
        format!("/{}", webprobe_support::logger::DEFAULT_CAP + 9)
    );
    assert_eq!(
        log[0].path, "/10",
        "the oldest entries were dropped, including the big one"
    );
}

/// #661: a Scanner send that failed (an error and no response) is counted;
/// a failed send of another tool, a Scanner send that was answered and one
/// cut short without an error (stop, cancel) are not.
#[test]
fn failed_scanner_sends_are_counted_as_probe_errors() {
    let shared = Shared::in_memory();
    let req = b"GET / HTTP/1.1\r\n\r\n";
    let failed = || Upstream {
        error: Some("connect: refused".into()),
        ..Upstream::default()
    };
    let count = || shared.scan.probe_errors.load(Ordering::SeqCst);
    let mut ctx = SendContext::capture();
    ctx.tool = Some("Intruder");
    log_tool_exchange(&shared, &ctx, "h", 80, false, req, &failed());
    assert_eq!(count(), 0, "another tool's failure");
    ctx.tool = Some("Scanner");
    log_tool_exchange(
        &shared,
        &ctx,
        "h",
        80,
        false,
        req,
        &up(Some(b"HTTP/1.1 200 OK\r\n\r\n")),
    );
    log_tool_exchange(&shared, &ctx, "h", 80, false, req, &up(None));
    assert_eq!(count(), 0, "answered, or cut short without an error");
    log_tool_exchange(&shared, &ctx, "h", 80, false, req, &failed());
    log_tool_exchange(&shared, &ctx, "h", 443, true, req, &failed());
    assert_eq!(count(), 2);
}

/// AR-04 explicit passing: an exchange logged with an explicit context
/// is attributed to that context's tool, not the calling thread's scope
/// (and logs at all when the thread itself is untagged).
#[test]
fn log_tool_exchange_uses_the_explicit_context_not_the_thread() {
    let shared = Shared::in_memory();
    let req = b"GET / HTTP/1.1\r\n\r\n";
    {
        let _t = tool_scope("Intruder");
        let mut ctx = SendContext::capture();
        ctx.tool = Some("Scanner");
        log_tool_exchange(&shared, &ctx, "h", 80, false, req, &up(None));
    }
    {
        let mut ctx = SendContext::capture();
        ctx.tool = Some("Intruder");
        log_tool_exchange(&shared, &ctx, "h", 80, false, req, &up(None));
    }
    let log = tool_rows(&shared);
    assert_eq!(log.len(), 2);
    assert_eq!(
        log[0].tool, "Scanner",
        "explicit context wins on a tagged thread"
    );
    assert_eq!(
        log[1].tool, "Intruder",
        "explicit context logs with no thread tool"
    );
}

#[test]
fn tool_sink_is_off_for_proxy_repeater_and_untagged_threads() {
    let shared = Shared::new();
    let req = b"GET /s HTTP/1.1\r\n\r\n";
    assert!(
        tool_sink(&shared, &SendContext::capture(), "h", 80, false, req).is_none(),
        "no tool"
    );
    for tool in ["Proxy", "Repeater"] {
        let _t = tool_scope(tool);
        assert!(
            tool_sink(&shared, &SendContext::capture(), "h", 80, false, req).is_none(),
            "{tool}"
        );
    }
    let _t = tool_scope("Intruder");
    assert!(tool_sink(&shared, &SendContext::capture(), "h", 80, false, req).is_some());
}

#[test]
fn jar_and_session_hooks_pass_through_without_a_tool() {
    let shared = Shared::new();
    let req = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    assert!(matches!(
        jar_request(&shared, &SendContext::capture(), "h", false, req),
        std::borrow::Cow::Borrowed(_)
    ));
    let same = session_request(
        &shared,
        &SendContext::capture(),
        req,
        80,
        false,
        std::borrow::Cow::Borrowed(&req[..]),
    )
    .expect("no tool scope: passthrough cannot fail");
    assert_eq!(&same[..], &req[..]);
    session_after(&shared, &SendContext::capture(), ("h", 80, false), req);
    jar_response(
        &shared,
        &SendContext::capture(),
        "h",
        req,
        &up(Some(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\n\r\n")),
    );
    assert!(
        shared.session.cookie_jar.lock().cookies.is_empty(),
        "no tool: nothing stored"
    );
    // With a tool but an empty jar the request is also untouched.
    let _t = tool_scope("Scanner");
    assert!(matches!(
        jar_request(&shared, &SendContext::capture(), "h", false, req),
        std::borrow::Cow::Borrowed(_)
    ));
}

#[test]
fn tool_sink_buffers_normal_responses_without_logging() {
    let shared = Shared::new();
    let _t = tool_scope("Scanner");
    let mut sink = tool_sink(
        &shared,
        &SendContext::capture(),
        "h",
        80,
        false,
        b"GET /s HTTP/1.1\r\n\r\n",
    )
    .unwrap();
    let normal = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\n";
    assert!(matches!(sink.head(normal), BodyMode::Buffer));
    assert!(tool_rows(&shared).is_empty());
    sink.wire(b"x").unwrap();
    sink.payload(b"x");
    sink.end(true);
}

/// AR-04: a send context captured on one thread and installed on another
/// carries the tool, the HTTP/2 choice, the SNI override, the session
/// flag and the task run; dropping the guard gives the worker its
/// own back.
#[test]
fn a_captured_send_context_is_installed_on_a_worker_and_restored() {
    let _tool = tool_scope("Scanner");
    let captured = SendContext::capture();
    let empty = std::thread::spawn(SendContext::capture).join().unwrap();
    assert_ne!(captured, empty, "a new thread carries nothing");
    let worker = captured.clone();
    std::thread::spawn(move || {
        {
            let _installed = worker.install();
            assert_eq!(TOOL.with(|t| t.get()), Some("Scanner"));
            assert_eq!(SendContext::capture(), worker);
        }
        assert!(TOOL.with(|t| t.get()).is_none());
        assert_eq!(SendContext::capture(), empty);
    })
    .join()
    .unwrap();
    // The capturing thread is untouched.
    assert_eq!(SendContext::capture(), captured);
}

/// A Scanner send carries the scan task that was running, so the task's
/// own Logger on the Dashboard shows only its rows; other tools carry none.
#[test]
fn a_scanner_exchange_records_its_task() {
    use std::sync::atomic::Ordering;
    let shared = Shared::in_memory();
    let req = b"GET / HTTP/1.1\r\n\r\n";
    shared.scan.running_task.store(7, Ordering::SeqCst);
    for tool in ["Scanner", "Intruder"] {
        let mut ctx = SendContext::capture();
        ctx.tool = Some(tool);
        log_tool_exchange(&shared, &ctx, "h", 80, false, req, &up(None));
    }
    shared.scan.running_task.store(0, Ordering::SeqCst);
    let log = tool_rows(&shared);
    assert_eq!((log[0].tool.as_str(), log[0].task), ("Scanner", 7));
    assert_eq!((log[1].tool.as_str(), log[1].task), ("Intruder", 0));
    assert_eq!(shared.scan.sends_of(7), 1);
}

/// #1666: with the setting on (the default) a Scanner send is also an HTTP
/// history row with the Scanner as its source, the crawl's send one with
/// the Crawler, and another tool's send is not listed. The Logger's tool
/// exchange log has each send once either way.
#[test]
fn scanner_and_crawler_sends_are_listed_in_history_with_their_source() {
    use webprobe_support::hist::HistSource;
    let shared = Shared::in_memory();
    assert!(incoming_request_edits(&shared).tool_requests_in_history);
    let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: a=b; Path=/\r\n\r\n<title>Page</title>";
    let mut ctx = SendContext::capture();
    ctx.tool = Some("Scanner");
    log_tool_exchange(
        &shared,
        &ctx,
        "lab.test",
        8443,
        true,
        b"GET /a.php?x=1 HTTP/1.1\r\nHost: lab.test\r\n\r\n",
        &up(Some(resp)),
    );
    let crawl = ctx.clone().listed_as(HistSource::Crawler);
    log_tool_exchange(
        &shared,
        &crawl,
        "lab.test",
        80,
        false,
        b"GET /b HTTP/1.1\r\nHost: lab.test\r\n\r\n",
        &up(None),
    );
    ctx.tool = Some("Repeater");
    log_tool_exchange(
        &shared,
        &ctx,
        "lab.test",
        80,
        false,
        b"GET /c HTTP/1.1\r\nHost: lab.test\r\n\r\n",
        &up(Some(resp)),
    );
    // A context's own source does not list another tool's send.
    let repeater_as_crawler = ctx.clone().listed_as(HistSource::Crawler);
    log_tool_exchange(
        &shared,
        &repeater_as_crawler,
        "lab.test",
        80,
        false,
        b"GET /d HTTP/1.1\r\nHost: lab.test\r\n\r\n",
        &up(Some(resp)),
    );

    let rows = shared.history.snapshot();
    assert_eq!(
        rows.len(),
        2,
        "the Scanner's and the crawl's, not Repeater's"
    );
    let scan = &rows[0];
    assert_eq!(scan.source, HistSource::Scanner);
    assert_eq!(
        (
            scan.method.as_str(),
            scan.host.as_str(),
            scan.port,
            scan.https
        ),
        ("GET", "lab.test", 8443, true)
    );
    assert_eq!(
        (scan.path.as_str(), scan.status.as_str(), scan.resp_len),
        ("/a.php?x=1", "200", resp.len())
    );
    assert_eq!(scan.resp_raw.as_deref(), Some(resp));
    assert!(scan.params && scan.extension == "php");
    assert_eq!(
        (scan.title.as_str(), scan.cookies.as_str()),
        ("Page", "a=b")
    );
    // The row is only stored: not audited, no diff count.
    assert!(!scan.audited && scan.diffs.is_none() && scan.listener_port == 0);
    let crawled = &rows[1];
    assert_eq!(crawled.source, HistSource::Crawler);
    assert_eq!((crawled.path.as_str(), crawled.status.as_str()), ("/b", ""));
    assert!(crawled.resp_raw.is_none());
    // Ids come from the history's own counter, so each row can be read.
    assert!(scan.id != crawled.id && scan.id > 0 && crawled.id > 0);
    assert_eq!(shared.history.get(crawled.id).unwrap().path, "/b");
    assert_eq!((shared.history.len(), shared.history.proxied_len()), (2, 0));
    // Each send is one tool exchange for the Logger.
    assert_eq!(tool_rows(&shared).len(), 4);
}

/// #1666: with the setting off a Scanner send is logged for the Logger
/// and nothing is added to history.
#[test]
fn scanner_sends_stay_out_of_history_when_the_setting_is_off() {
    let shared = Shared::in_memory();
    let mut edits = incoming_request_edits(&shared);
    edits.tool_requests_in_history = false;
    set_incoming_request_edits(&shared, edits);
    let mut ctx = SendContext::capture();
    ctx.tool = Some("Scanner");
    let req = b"GET / HTTP/1.1\r\nHost: lab.test\r\n\r\n";
    let resp: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nok";
    log_tool_exchange(&shared, &ctx, "lab.test", 80, false, req, &up(Some(resp)));
    let crawl = ctx
        .clone()
        .listed_as(webprobe_support::hist::HistSource::Crawler);
    log_tool_exchange(&shared, &crawl, "lab.test", 80, false, req, &up(Some(resp)));
    assert!(shared.history.is_empty());
    assert_eq!(tool_rows(&shared).len(), 2);
    // On again, the next send is listed.
    edits.tool_requests_in_history = true;
    set_incoming_request_edits(&shared, edits);
    log_tool_exchange(&shared, &ctx, "lab.test", 80, false, req, &up(Some(resp)));
    assert_eq!(shared.history.len(), 1);
}

/// #1666: a fenced task run (its project was replaced) adds no history
/// row to the opened project, as it adds no Logger row.
#[test]
fn a_fenced_runs_scanner_send_adds_no_history_row() {
    let shared = Shared::in_memory();
    let run = Arc::new(webprobe_scan_state::scan_run::TaskRun::default());
    run.fenced.store(true, Ordering::SeqCst);
    let mut ctx = SendContext::capture();
    ctx.tool = Some("Scanner");
    ctx.task_run = Some(TaskRunRef(run));
    log_tool_exchange(
        &shared,
        &ctx,
        "lab.test",
        80,
        false,
        b"GET / HTTP/1.1\r\n\r\n",
        &up(Some(b"HTTP/1.1 200 OK\r\n\r\n")),
    );
    assert!(shared.history.is_empty());
    assert!(tool_rows(&shared).is_empty());
}

/// #1819: a scan's worker has a run of its own, made before the user opened
/// another project. What it still gets adds nothing to that project.
#[test]
fn a_waiting_workers_exchange_adds_nothing_after_a_project_switch() {
    let shared = Shared::in_memory();
    let worker = shared.scan.open_task_run(9101).child();
    let _run = enter_task_run(worker);
    let mut ctx = SendContext::capture();
    ctx.tool = Some("Scanner");
    assert!(ctx.task_run.is_some(), "the send works for the run");
    let send = || {
        let request = b"GET / HTTP/1.1\r\n\r\n";
        let response = up(Some(b"HTTP/1.1 200 OK\r\n\r\n"));
        log_tool_exchange(&shared, &ctx, "lab.test", 80, false, request, &response);
        shared.add_crawl_items([HistEntry::default()]);
    };
    send();
    let before = (tool_rows(&shared).len(), shared.crawl.items.len());
    assert_eq!(before, (1, 1), "the scan of an open project is recorded");
    let rows = shared.history.len();
    crate::tasks::fence_for_project_switch(&shared, std::time::Duration::ZERO);
    send();
    let after = (tool_rows(&shared).len(), shared.crawl.items.len());
    assert_eq!(after, before);
    assert_eq!(shared.history.len(), rows);
}
