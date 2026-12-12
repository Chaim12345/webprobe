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
    let _f = http2_scope(forced);
    assert_eq!(sender_choice(), Some(forced));
    assert_eq!(in_session(sender_choice), None);
    let _p = http2_scope(pinned);
    assert_eq!(in_session(sender_choice), Some(pinned));
}

#[test]
fn http2_scopes_nest_and_restore_on_drop() {
    let outer = Http2Choice {
        want_h2: Some(true),
        strip_connection: false,
        force_h2: false,
        force_h3: false,
        reuse: Default::default(),
    };
    let inner = Http2Choice {
        want_h2: Some(false),
        strip_connection: true,
        force_h2: false,
        force_h3: false,
        reuse: Default::default(),
    };
    {
        let _o = http2_scope(outer);
        {
            let _i = http2_scope(inner);
            assert_eq!(H2_CHOICE.with(|c| c.get()), Some(inner));
        }
        assert_eq!(H2_CHOICE.with(|c| c.get()), Some(outer));
    }
    assert_eq!(H2_CHOICE.with(|c| c.get()), None);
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
    assert!(shared.ui_events.tool_exchanges().is_empty());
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
    let log = shared.ui_events.tool_exchanges();
    let e = &log[0];
    assert_eq!(
        (e.tool, e.method.as_str(), e.path.as_str()),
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
        r.resize(TOOL_LOG_MESSAGE_MAX + 1000, b'a');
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
        let log = shared.ui_events.tool_exchanges();
        assert_eq!(log[0].resp_len, big.len(), "length is the real size");
        assert_eq!(
            log[0].response.as_ref().unwrap().len(),
            TOOL_LOG_MESSAGE_MAX,
            "stored copy is capped"
        );
        assert_eq!(log[0].mime, "text/plain", "parameters dropped, lowercased");
        assert_eq!(log[0].status, "200");
    }
    for i in 0..TOOL_LOG_MAX + 10 {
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
    let log = shared.ui_events.tool_exchanges();
    assert_eq!(log.len(), TOOL_LOG_MAX);
    assert_eq!(log.last().unwrap().path, format!("/{}", TOOL_LOG_MAX + 9));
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
    let log = shared.ui_events.tool_exchanges();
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
        80,
        false,
        std::borrow::Cow::Borrowed(&req[..]),
    )
    .expect("no tool scope: passthrough cannot fail");
    assert_eq!(&same[..], &req[..]);
    session_after(&shared, &SendContext::capture(), "h");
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
    assert!(shared.ui_events.tool_exchanges().is_empty());
    sink.wire(b"x").unwrap();
    sink.payload(b"x");
    sink.end(true);
}

/// AR-04: a send context captured on one thread and installed on another
/// carries the tool, the HTTP/2 choice, the SNI override, the session
/// flag and the listener port; dropping the guard gives the worker its
/// own back.
#[test]
fn a_captured_send_context_is_installed_on_a_worker_and_restored() {
    let choice = Http2Choice {
        want_h2: Some(true),
        strip_connection: false,
        force_h2: false,
        force_h3: false,
        reuse: Default::default(),
    };
    let _tool = tool_scope("Scanner");
    let _http2 = http2_scope(choice);
    let _sni = sni_scope("collab.example");
    let prev_listener_port = LISTENER_PORT.with(|p| p.get());
    LISTENER_PORT.with(|p| p.set(Some(8443)));
    let captured = SendContext::capture();
    let empty = std::thread::spawn(SendContext::capture).join().unwrap();
    assert_ne!(captured, empty, "a new thread carries nothing");
    let worker = captured.clone();
    std::thread::spawn(move || {
        {
            let _installed = worker.install();
            assert_eq!(TOOL.with(|t| t.get()), Some("Scanner"));
            assert_eq!(H2_CHOICE.with(|c| c.get()), Some(choice));
            assert_eq!(LISTENER_PORT.with(|p| p.get()), Some(8443));
            assert_eq!(SendContext::capture(), worker);
        }
        assert!(TOOL.with(|t| t.get()).is_none());
        assert_eq!(H2_CHOICE.with(|c| c.get()), None);
        assert_eq!(SendContext::capture(), empty);
    })
    .join()
    .unwrap();
    // The capturing thread is untouched.
    assert_eq!(SendContext::capture(), captured);
    LISTENER_PORT.with(|p| p.set(prev_listener_port));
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
    let log = shared.ui_events.tool_exchanges();
    assert_eq!((log[0].tool, log[0].task), ("Scanner", 7));
    assert_eq!((log[1].tool, log[1].task), ("Intruder", 0));
    assert_eq!(shared.scan.sends_of(7), 1);
}
