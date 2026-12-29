//! A handler that is slow, and one that does not return (#1847). Called from
//! `ext_host.rs`, where CI's corpus job looks for the names.

use super::*;
use std::io::Read as _;
use std::time::{Duration, Instant};

const SECOND: Duration = Duration::from_secs(1);

/// What a handler may take for a message; a user's has fifteen seconds. Long
/// enough that a busy machine does not make a quick handler look slow.
const LIMIT: Duration = Duration::from_secs(3);

/// The extension, with [`LIMIT`].
fn load(shared: &Arc<crate::net::Shared>) -> Option<(Arc<JavaSidecar>, std::path::PathBuf)> {
    let Some(dir) = stage_extension("SlowHandlerExtension") else {
        skip_without_java();
        return None;
    };
    let link = crate::ext_calls::host_link(shared);
    let mut sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link)).expect("loads");
    sc.hook_timeout = LIMIT;
    sc.long_wait = SECOND / 2;
    // The bridge gives a hanging handler three seconds of it.
    sc.unload_time = 30 * SECOND;
    Some((Arc::new(sc), dir))
}

/// One request through the handler: whether it was handled, and the
/// extensions it went on without.
fn handle(sc: &Arc<JavaSidecar>, header: &str) -> (bool, Vec<String>) {
    handle_from("Proxy", sc, header)
}

fn handle_from(tool: &str, sc: &Arc<JavaSidecar>, header: &str) -> (bool, Vec<String>) {
    let exts: Vec<Arc<dyn ProxyHooks>> = vec![sc.clone()];
    let mut req = format!("GET /a HTTP/1.1\r\nHost: qa.test\r\n{header}\r\n\r\n").into_bytes();
    let mut ann = Annotations::default();
    let svc = HttpService::new("qa.test", 80, false);
    assert!(run_http_request_hooks(
        &exts, tool, &svc, &mut req, &mut ann
    ));
    let done = String::from_utf8_lossy(&req).contains("X-Done: 1");
    (done, ann.unanswered)
}

fn events(shared: &crate::net::Shared, about: &str) -> usize {
    let rows = crate::net::event_log_rows(shared);
    rows.iter().filter(|r| r.message.contains(about)).count()
}

/// Wait until `n` HTTP messages are in the bridge.
fn in_bridge(sc: &JavaSidecar, n: usize) {
    let until = Instant::now() + 20 * SECOND;
    while sc.lanes.in_bridge(Lane::Http as usize) != n {
        assert!(Instant::now() < until, "not {n} in the bridge");
        std::thread::sleep(SECOND / 100);
    }
}

/// The last of the first round wait about twice what a handler may take.
pub(super) fn requests_behind_a_slow_handler_all_go_through() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    for (round, count) in [(1, 20), (2, 2)] {
        std::thread::scope(|s| {
            // The others are all in line before this one is done.
            let first = s.spawn(|| handle(&sc, "X-Sleep: 1500"));
            in_bridge(&sc, 1);
            let calls: Vec<_> = (0..count)
                .map(|_| s.spawn(|| handle(&sc, "X-Sleep: 250")))
                .collect();
            for call in std::iter::once(first).chain(calls) {
                assert_eq!(call.join().unwrap(), (true, Vec::new()));
            }
        });
        assert!(sc.healthy(), "{:#?}", sc.errors());
        assert_eq!(events(&shared, "no reply within"), 0);
        // One line for each time that messages had to wait.
        assert_eq!(events(&shared, "waiting for its handlers"), round);
    }
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

pub(super) fn only_a_handler_that_does_not_return_stops_the_extension() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    let went_on = |(done, without): (bool, Vec<String>)| {
        assert!(!done);
        assert_eq!(without, [sc.extension_name()]);
    };
    // Three late ones in a row, and the message behind them gets its turn.
    std::thread::scope(|s| {
        let slow: Vec<_> = (0..3)
            .map(|_| s.spawn(|| handle(&sc, "X-Sleep: 5000")))
            .collect();
        in_bridge(&sc, 3);
        assert_eq!(handle(&sc, "X-Sleep: 1"), (true, Vec::new()));
        for late in slow {
            went_on(late.join().unwrap());
        }
    });
    assert!(sc.healthy(), "{:#?}", sc.errors());
    assert_eq!(events(&shared, "no reply within 3 s"), 3);
    // One that never returns: the next message finds that out.
    went_on(handle(&sc, "X-Sleep: 600000"));
    assert!(sc.healthy(), "{:#?}", sc.errors());
    went_on(handle(&sc, "X-Sleep: 1"));
    assert!(!sc.healthy(), "{:#?}", sc.errors());
    // Its unloading handlers still run, and what they save is kept.
    let until = Instant::now() + 40 * SECOND;
    while crate::ext_calls::stopped_extensions(&shared).is_empty() {
        assert!(Instant::now() < until, "nobody said so");
        std::thread::sleep(SECOND / 50);
    }
    let data = sc.extension_data().unwrap_or_default().to_string();
    assert!(data.contains("at the end"), "{data}: {:#?}", sc.errors());
    let _ = std::fs::remove_dir_all(dir);
}

/// The handler's own request takes twice what the handler may. That request
/// passes the handler by, which waits for it.
pub(super) fn the_time_of_a_handlers_own_request_is_not_its_own() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let served = std::thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        s.set_read_timeout(Some(20 * SECOND)).unwrap();
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        std::thread::sleep(2 * LIMIT);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
        String::from_utf8_lossy(&head).into_owned()
    });
    let since = Instant::now();
    assert_eq!(
        handle(&sc, &format!("X-Send: {port}")),
        (true, Vec::new()),
        "{:#?}",
        sc.errors()
    );
    assert!(since.elapsed() >= 2 * LIMIT);
    let own = served.join().unwrap();
    assert!(own.starts_with("GET /own "), "{own}");
    assert!(!own.contains("X-Done"), "{own}");
    assert!(sc.healthy(), "{:#?}", sc.errors());
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

/// A request that an extension sends waits for the handlers no longer than
/// they may take, since a handler may wait for it. That is not silent.
pub(super) fn an_extensions_request_that_waits_too_long_goes_on_and_says_so() {
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    std::thread::scope(|s| {
        let slow = s.spawn(|| handle(&sc, "X-Sleep: 6000"));
        in_bridge(&sc, 1);
        let (done, without) = handle_from("Extensions", &sc, "X-Sleep: 1");
        assert!(!done);
        assert_eq!(without, [sc.extension_name()]);
        slow.join().unwrap();
    });
    assert_eq!(events(&shared, "waited 3 s for its handlers"), 1);
    assert!(sc.healthy(), "{:#?}", sc.errors());
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}

/// The user hears of a JVM that ends by itself, without a message that finds
/// it out, and not of one that was unloaded.
pub(super) fn a_stopped_extension_is_reported_once_and_an_unloaded_one_is_not() {
    let shared = crate::net::Shared::in_memory();
    let Some((unloaded, dir)) = load(&shared) else {
        return;
    };
    unloaded.unload();
    let _ = std::fs::remove_dir_all(dir);
    assert!(!unloaded.healthy());
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    let stopped = || crate::ext_calls::stopped_extensions(&shared);
    assert_eq!(stopped(), Vec::<String>::new());
    sc.life.crash();
    let until = Instant::now() + 20 * SECOND;
    while stopped().is_empty() {
        assert!(Instant::now() < until, "nobody said so");
        std::thread::sleep(SECOND / 50);
    }
    assert!(!sc.healthy());
    // The next message finds nothing new.
    assert_eq!(handle(&sc, "X-Sleep: 1"), (false, Vec::new()));
    assert_eq!(stopped().len(), 1);
    assert!(stopped()[0].contains(sc.extension_name()));
    assert_eq!(events(&shared, "failed and has stopped"), 1);
    let _ = std::fs::remove_dir_all(dir);
}

/// A Stop ends the wait for a request that an extension is still building,
/// and points that are gone are no fault of the extension.
pub(super) fn a_stopped_scan_does_not_wait_for_an_insertion_point() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let shared = crate::net::Shared::in_memory();
    let Some((sc, dir)) = load(&shared) else {
        return;
    };
    let msg = ScanMessage {
        request: b"GET /a HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec(),
        response: None,
        service: HttpService::new("qa.test", 80, false),
        points: Vec::new(),
    };
    let (set, points) = sc.provide_points(&msg, &|| false).expect("its point");
    assert_eq!(points, [ScanPoint::new("delay", "0", "")]);
    let build = |payload: &[u8], stopped: &dyn Fn() -> bool| {
        let built = sc.build_point(set, 0, payload, stopped)?;
        Some(String::from_utf8_lossy(&built).into_owned())
    };
    let built = build(b"1", &|| false).expect("a request");
    assert!(built.starts_with("GET /1 HTTP/1.1"), "{built}");
    let stop = AtomicBool::new(false);
    let took = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(SECOND / 2);
            stop.store(true, Ordering::SeqCst);
        });
        let asked = Instant::now();
        assert_eq!(build(b"2500", &|| stop.load(Ordering::SeqCst)), None);
        asked.elapsed()
    });
    assert!(took < 2 * SECOND, "{took:?}");
    assert_eq!(events(&shared, "no reply within"), 0);
    // The one that was stopped is still finished first.
    sc.drop_points(set);
    assert_eq!(build(b"1", &|| false), None);
    assert!(sc.healthy(), "{:#?}", sc.errors());
    let log = sc.errors().join("\n");
    assert!(!log.contains("Exception"), "{log}");
    sc.unload();
    let _ = std::fs::remove_dir_all(dir);
}
