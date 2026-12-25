// Tests of `live_active::tests` that run real checks, and the helpers they use.

use crate::checks::*;
use crate::net::{LiveCrawlOptions, LiveKind, SendContext, observe_exchange};
use crate::net::{LiveTask, LiveUrlScope, live_tasks};
use std::io::{Read, Write};
use std::time::Duration;
use webprobe_engine_base::live_active::*;
use webprobe_support::sync::Mutex;

/// A loopback site that records each request line.
fn site() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]);
            log.lock()
                .push(head.lines().next().unwrap_or("").to_string());
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (port, seen)
}

fn active(scope: LiveUrlScope, skip_duplicates: bool) -> LiveTask {
    LiveTask {
        id: 0,
        kind: LiveKind::Audit,
        proxy: true,
        repeater: false,
        intruder: false,
        url_scope: scope,
        skip_duplicates,
        paused: false,
        taken: Vec::new(),
        crawl: LiveCrawlOptions::default(),
        active: true,
        configs: Vec::new(),
        settings: None,
        pool: None,
    }
}

fn proxied(shared: &Shared, port: u16, path: &str) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    observe_exchange(
        shared,
        &SendContext::capture(),
        "Proxy",
        "127.0.0.1",
        port,
        false,
        req.as_bytes(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
}

fn include(shared: &Shared, port: u16) {
    assert!(
        shared
            .scope
            .lock()
            .add_url(&format!("http://127.0.0.1:{port}/"), true)
    );
}

#[test]
fn a_live_active_audit_sends_to_the_item_in_scope_and_never_to_the_other() {
    crate::test_checks();
    crate::scan::register_scan_hooks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let (inside, inside_log) = site();
    let (outside, outside_log) = site();
    include(&shared, inside);
    let id = live_tasks(&shared).add(active(LiveUrlScope::Suite, true));
    proxied(&shared, outside, "/no?q=1");
    proxied(&shared, inside, "/yes?q=1");
    assert!(wait_idle(&shared, Duration::from_secs(120)));
    assert!(inside_log.lock().iter().any(|l| l.contains("/yes")));
    assert!(outside_log.lock().is_empty());
    assert_eq!(live_tasks(&shared).cards()[0].audited, 1);
    assert_eq!(live_tasks(&shared).queued(id), 0);
    assert!(
        shared.tasks.lock().is_empty(),
        "the batch is not listed after"
    );
}
