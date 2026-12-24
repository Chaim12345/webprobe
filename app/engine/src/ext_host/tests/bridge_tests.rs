//! The way of a message to the extension's handlers (MX-5): its order, and
//! what happens around the shutdown. Called from `ext_host.rs`, where CI's
//! corpus job looks for the names.

use super::*;
use std::time::{Duration, Instant};

fn request(id: u64, header: &str) -> serde_json::Value {
    let raw = format!("GET /a HTTP/1.1\r\nHost: qa.test\r\n{header}\r\n\r\n");
    serde_json::json!({
        "type": "request", "id": id, "stage": "http", "tool": "Proxy",
        "raw": webprobe_support::util::b64_encode(raw.as_bytes()),
        "host": "qa.test", "port": 80, "secure": false, "notes": "", "highlight": null,
    })
}

fn load(shared: &Arc<crate::net::Shared>) -> Option<(JavaSidecar, std::path::PathBuf)> {
    let Some(dir) = stage_extension("LaneOrderExtension") else {
        skip_without_java();
        return None;
    };
    let link = crate::ext_calls::host_link(shared);
    let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link)).expect("loads");
    Some((sc, dir))
}

/// Bodies of every size around the reader's buffer, small ones after large
/// ones, with notes full of characters that need an escape.
pub(super) fn bodies_of_any_size_go_both_ways_unchanged() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    let exts: Vec<Arc<dyn ProxyHooks>> = vec![Arc::new(sc)];
    let svc = HttpService::new("qa.test", 80, false);
    // 64 KB of line are about 48 KB of body.
    let around = (48_600..49_200).step_by(37);
    let sizes = [0, 1, 1_000_000, 2, 100_000].into_iter().chain(around);
    for size in sizes {
        let head =
            format!("POST /a HTTP/1.1\r\nHost: qa.test\r\nContent-Length: {size}\r\nX-Echo: 1\r\n");
        let body: Vec<u8> = (0..size).map(|i| (i * 7 % 256) as u8).collect();
        let mut req = [head.as_bytes(), b"\r\n", &body].concat();
        let notes = "a \"quoted\" \\ path\n\ttab \u{e9}\u{4e2d}\u{1f600} \u{1}";
        let mut ann = Annotations {
            notes: notes.into(),
            ..Annotations::default()
        };
        assert!(run_http_request_hooks(
            &exts, "Proxy", &svc, &mut req, &mut ann
        ));
        let want = [head.as_bytes(), b"X-Back: 1\r\n\r\n", &body].concat();
        assert!(req == want, "{size} bytes came back as {}", req.len());
        assert_eq!(ann.notes, notes);
    }
    drop(exts);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bodies_written_onto_a_line_read_as_fields_of_it() {
    let msg = serde_json::json!({"type": "response", "notes": "a \"b\""});
    let (raw, request) = ([0u8, 255, 34, 92, 10], b"GET / HTTP/1.1\r\n\r\n");
    let line = line_with(
        &msg,
        &[("raw", raw.as_slice()), ("request", request.as_slice())],
    );
    let mut want = msg.clone();
    want["raw"] = webprobe_support::util::b64_encode(&raw).into();
    want["request"] = webprobe_support::util::b64_encode(request).into();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&line).unwrap(),
        want
    );
    assert_eq!(line_with(&msg, &[]), msg.to_string());
}

/// A call that waits for a later one gets it, and calls that follow one
/// another share a thread.
#[test]
fn engine_calls_never_wait_for_each_other_and_reuse_their_threads() {
    let calls = crate::ext_send_pool::SendPool::new(
        crate::ext_send_pool::Limits {
            running: usize::MAX,
            queued: usize::MAX,
            ..Default::default()
        },
        |_: &str| {},
    );
    let (inner_done, inner) = std::sync::mpsc::channel::<()>();
    let inner = Mutex::new(inner);
    let threads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&threads);
    let link = Arc::new(HostLink {
        send: Box::new(|_, _, _| Err("unused".into())),
        event: Box::new(|_, _| {}),
        call: Box::new(move |_, op, args| {
            seen.lock().push(std::thread::current().id());
            match op {
                "outer" => inner
                    .lock()
                    .recv_timeout(Duration::from_secs(20))
                    .map_err(|e| e.to_string())?,
                "inner" => inner_done.send(()).unwrap(),
                "fails" => return Err("on purpose".into()),
                _ => {}
            }
            Ok(args.clone())
        }),
        ws: Box::new(|_, _| crate::net::ExtWsOpen::Failed("unused".into())),
        pool: Box::new(|_| None),
    });
    let (back, lines) = BridgeLink::to_channel();
    let call = |sid: u64, op: &str| {
        let msg = serde_json::json!({"sid": sid, "op": op, "args": {"n": sid}});
        let back = (back.clone(), None);
        serve_call(&calls, msg, Some(link.clone()), back, "ext".into());
    };
    let answer = || {
        let line = lines
            .recv_timeout(Duration::from_secs(20))
            .expect("a reply");
        serde_json::from_str::<serde_json::Value>(&line).unwrap()
    };
    call(1, "outer");
    call(2, "inner");
    let mut sids = [answer(), answer()].map(|a| {
        assert_eq!(a["result"]["n"], a["sid"], "{a}");
        a["sid"].as_u64()
    });
    sids.sort();
    assert_eq!(sids, [Some(1), Some(2)]);
    call(3, "fails");
    assert_eq!(answer()["error"], "on purpose");
    for sid in 4..54 {
        call(sid, "plain");
        assert_eq!(answer()["sid"], sid);
    }
    let threads = threads.lock();
    let distinct: std::collections::HashSet<_> = threads.iter().collect();
    // A thread that has just answered may not be waiting yet when the next
    // call comes, which then gets a new one.
    assert!(
        distinct.len() < threads.len() / 2,
        "{} threads for {} calls",
        distinct.len(),
        threads.len()
    );
}

/// Four hundred requests written without waiting for one, with messages for
/// the bridge's main loop between them.
pub(super) fn messages_of_a_lane_keep_their_order() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    for n in 0..400u64 {
        if n % 7 == 3 {
            sc.tell(r#"{"type":"persist-snapshot"}"#.into());
        }
        sc.tell(request(100_000 + n, &format!("X-N: {n}")).to_string());
    }
    let end = sc.exchange(request(200_000, "X-End: 1"), HOOK_TIMEOUT);
    let end = end.expect("the bridge answers");
    assert_eq!(end["notes"], "400 seen, wrong:");
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

/// Messages still on their way when the bridge shuts down are not handled,
/// and an unloading handler still gets answers from WebProbe.
pub(super) fn a_message_after_the_shutdown_does_not_cut_the_bridge_off() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    // The lane exists before the shutdown.
    let first = sc.exchange(request(1_000, "X-N: 0"), HOOK_TIMEOUT);
    first.expect("the bridge answers");
    sc.tell(r#"{"type":"shutdown"}"#.into());
    for n in 0..50 {
        sc.tell(request(2_000 + n, "X-Late: 1").to_string());
        std::thread::sleep(Duration::from_millis(2));
    }
    let until = Instant::now() + Duration::from_secs(20);
    let said = loop {
        let log = sc.errors();
        if let Some(line) = log.iter().find(|l| l.contains("unloading handler: ")) {
            break line.clone();
        }
        assert!(Instant::now() < until, "no word from the handler: {log:#?}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(said.contains("answered"), "{said}");
    let _ = std::fs::remove_dir_all(dir);
}
