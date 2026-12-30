//! A timed probe has its host to itself: an ordinary scanner request that
//! comes while it waits is held until it has its answer, as in Burp
//! (`qa/burp-captures-2026-12-11/timing-spot-check/`).

use super::*;
use std::io::{Read, Write};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Each request's first line, when it arrived and when it was answered.
type Log = Arc<Mutex<Vec<(String, Instant, Instant)>>>;

/// A loopback server that answers `/slow` after 400 ms and anything else
/// at once, recording when each request arrived and was answered.
fn server() -> (u16, Log) {
    let (port, log, _) = server_and_arrivals();
    (port, log)
}

/// [`server`], and each request's first line the moment it arrives.
fn server_and_arrivals() -> (u16, Log, Receiver<String>) {
    let (arrived, arrivals) = channel();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            let log = log2.clone();
            let arrived = arrived.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let start = Instant::now();
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                // Nobody listens in the tests that do not ask.
                let _ = arrived.send(line.clone());
                if line.contains("/slow") {
                    std::thread::sleep(Duration::from_millis(400));
                }
                // Recorded before the answer goes out, so the client never
                // sees an answer whose request is not in the log yet.
                log.lock().unwrap().push((line, start, Instant::now()));
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    (port, log, arrivals)
}

/// Wait until the server has the timed probe: a fixed wait was too short on
/// a busy machine, and the ordinary request then went out first.
fn wait_for_slow(arrivals: &Receiver<String>) {
    let line = arrivals.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(line.contains("/slow"), "{line}");
}

pub(super) fn ctx(shared: &Arc<crate::net::Shared>, port: u16) -> ScanCtx {
    let raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    ScanCtx {
        silent: Default::default(),
        shared: shared.clone(),
        entry: HistEntry {
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/".into(),
            ..Default::default()
        },
        req: raw.clone(),
        parts: util::parse_http(raw.as_bytes()),
        host: "127.0.0.1".into(),
        port,
        host_hdr: format!("127.0.0.1:{port}"),
        settings: Settings {
            speed: ScanSpeed::from_u8(0),
            accuracy: webprobe_variations::Accuracy::from_u8(0),
        },
        host_scope: crate::host_probe_state::experimental_scope(shared),
        baseline: Arc::new(Baseline {
            resp: None,
            raw: Vec::new(),
            body: String::new(),
            elapsed_ms: 0,
        }),
        oob: vec![],
        smtp: vec![],
        item: 0,
        stored_report: false,
        http2_enabled: true,
        collect_gen: 0,
        point: String::new(),
    }
}

#[test]
fn an_ordinary_request_waits_while_a_timed_probe_is_in_flight() {
    let (port, log, arrivals) = server_and_arrivals();
    let shared = crate::net::Shared::in_memory();
    let timed_cx = ctx(&shared, port);
    let other_cx = ctx(&shared, port);
    let timed = std::thread::spawn(move || {
        let raw = format!("GET /slow HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (up, probe) = timed_cx
            .exchange_timed(raw.as_bytes(), Duration::from_secs(5))
            .unwrap();
        assert!(up.resp.is_some());
        assert!(probe.elapsed_ms >= 400, "{probe:?}");
    });
    wait_for_slow(&arrivals);
    let raw = format!("GET /fast HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    assert!(other_cx.exchange(raw.as_bytes()).resp.is_some());
    timed.join().unwrap();
    let log = log.lock().unwrap();
    let slow = log
        .iter()
        .find(|r| r.0.contains("/slow"))
        .expect("slow seen");
    let fast = log
        .iter()
        .find(|r| r.0.contains("/fast"))
        .expect("fast seen");
    assert!(
        fast.1 >= slow.2,
        "the ordinary request reached the host while the timed probe was in flight"
    );
}

/// A detection method turned off for every type a check reports stops it;
/// the other methods of the same types still run.
#[test]
fn a_check_whose_method_is_off_does_not_run() {
    let shared = Arc::new(crate::net::Shared::in_memory());
    let tree = serde_json::json!({"scanner":{"issues_reported":{"select_individual_issues":true,"selected_issues":[
        {"type_index":"0x00100200","enabled":true,"detection_methods":[{"name":"Time delays","enabled":false}]},
        {"type_index":"0x00100c00","enabled":true,"detection_methods":[{"name":"Time delays","enabled":false}]},
        {"type_index":"0x00100e00","enabled":true,"detection_methods":[]}
    ]}}});
    let config = crate::scan_library::tree_to_config(&tree, &Default::default()).config;
    *crate::scan_config::shared_config(&shared).lock() = config;
    let cx = ctx(&shared, 9);
    assert!(!cx.runs_check("active.sql-injection-time", "SQL injection"));
    assert!(cx.runs_check("active.sql-injection-error", "SQL injection"));
    // PHP's time method is off, Perl's is not: the time check still runs,
    // for Perl.
    assert!(cx.runs_check("active.code-injection-time", "Unidentified code injection"));
    assert!(!cx.method_on("active.code-injection-time", "PHP code injection"));
    assert!(cx.method_on("active.code-injection-time", "Perl code injection"));
}

/// `use_dynamic_analysis` off (or 0 seconds per item): the DOM checks do
/// not run the page; no probe is started or cached.
#[test]
fn dynamic_analysis_off_runs_no_dom_probe() {
    let shared = Arc::new(crate::net::Shared::in_memory());
    for off in [
        crate::scan_config::DynamicJs {
            on: false,
            seconds: 30,
        },
        crate::scan_config::DynamicJs {
            on: true,
            seconds: 0,
        },
    ] {
        crate::scan_config::shared_config(&shared).lock().dynamic_js = off;
        let mut cx = ctx(&shared, 9);
        let page = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>document.write(location.hash)</script>";
        cx.baseline = Arc::new(Baseline {
            resp: Some(page.as_bytes().to_vec()),
            raw: page.as_bytes().to_vec(),
            body: "<script>document.write(location.hash)</script>".into(),
            elapsed_ms: 0,
        });
        let out = dom_analysis_hits(&cx);
        assert!(out.hits.is_empty());
        assert!(
            cx.state().dom_hits.lock().is_empty(),
            "no probe was started"
        );
    }
    assert_eq!(
        crate::scan_config::DynamicJs::default().watch(),
        Duration::from_millis(2500)
    );
    assert_eq!(
        crate::scan_config::DynamicJs {
            on: true,
            seconds: 1
        }
        .watch(),
        Duration::from_secs(1)
    );
}

/// With the WebProbe "parallel timing" setting, an ordinary request is not
/// held back by a timed probe to the same host.
#[test]
fn with_parallel_timing_an_ordinary_request_goes_beside_a_timed_probe() {
    let (port, log, arrivals) = server_and_arrivals();
    let shared = crate::net::Shared::in_memory();
    crate::scan_config::shared_config(&shared)
        .lock()
        .parallel_timing = true;
    let timed_cx = ctx(&shared, port);
    let other_cx = ctx(&shared, port);
    let timed = std::thread::spawn(move || {
        let raw = format!("GET /slow HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (up, probe) = timed_cx
            .exchange_timed(raw.as_bytes(), Duration::from_secs(5))
            .unwrap();
        assert!(up.resp.is_some());
        assert!(probe.elapsed_ms >= 400, "{probe:?}");
    });
    wait_for_slow(&arrivals);
    let raw = format!("GET /fast HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    assert!(other_cx.exchange(raw.as_bytes()).resp.is_some());
    timed.join().unwrap();
    let log = log.lock().unwrap();
    let slow = log
        .iter()
        .find(|r| r.0.contains("/slow"))
        .expect("slow seen");
    let fast = log
        .iter()
        .find(|r| r.0.contains("/fast"))
        .expect("fast seen");
    assert!(
        fast.1 < slow.2,
        "the ordinary request waited for the timed probe"
    );
}

/// #1837: a request that puts a target back as it was goes out after a stop,
/// which no other does. Its waits are bounded, whatever the task's own
/// timeouts are, and the scope still holds for it.
#[test]
fn a_restoring_request_goes_out_after_a_stop() {
    use crate::net::{OutOfScopeRequests, set_out_of_scope_requests};
    use std::sync::atomic::Ordering;
    let (port, log) = server();
    let shared = crate::net::Shared::in_memory();
    let cx = ctx(&shared, port);
    let raw = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    shared.scan.run().stop.store(true, Ordering::SeqCst);
    assert!(cx.send(raw("/probe").as_bytes()).is_none());
    assert!(cx.restore(raw("/restore").as_bytes()).is_some());

    // Dropping what is out of scope, with nothing in scope.
    set_out_of_scope_requests(
        &shared,
        OutOfScopeRequests {
            drop_all: true,
            ..Default::default()
        },
    );
    assert!(cx.restore(raw("/outside").as_bytes()).is_none());
    let seen: Vec<String> = log.lock().unwrap().iter().map(|r| r.0.clone()).collect();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("/restore"), "{seen:?}");

    let bound = Duration::from_secs(10);
    for (own, expected) in [
        ((Some(0), Some(0)), (Some(10_000), Some(10_000))),
        ((Some(500), Some(60_000)), (Some(500), Some(10_000))),
    ] {
        let _task = crate::net::TaskTimeouts::enter(own.0, own.1);
        let held = crate::net::SendContext::capture().restoring(bound);
        assert_eq!(held.task_timeouts, expected);
        assert_eq!(held.response_timeout_ms, expected.1);
    }
}
