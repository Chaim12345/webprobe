// Tests of `scan::audit_ranges::tests` that run real checks, and the helpers they use.

use crate::audit_plan::{AuditPlan, totals};
use crate::audit_plan::{Mode, Span};
use crate::checks::*;
use crate::tasks::TaskState;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn origin() -> (u16, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            h.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
        }
    });
    (port, hits)
}

fn entry(port: u16, path: &str, with_response: bool) -> HistEntry {
    let resp: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
    HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: path.into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: with_response.then(|| resp.to_vec().into()),
        status: "200".into(),
        ..Default::default()
    }
}

fn enqueue(
    shared: &Arc<Shared>,
    name: String,
    entry: HistEntry,
    mode: Mode,
    ranges: Option<Vec<Span>>,
) -> u64 {
    let plan = AuditPlan {
        mode,
        ranges,
        points: 0,
        note: String::new(),
        count: 0,
    };
    crate::tasks::enqueue_audit(shared, name, entry, plan)
}

fn finished(shared: &Shared, id: u64) {
    let t0 = Instant::now();
    loop {
        let state = shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.state);
        if state == Some(TaskState::Finished) {
            return;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "task {id} is {state:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_passive_audit_sends_nothing() {
    crate::test_checks();
    crate::scan::register_task_ops();
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    let (port, hits) = origin();
    let id = enqueue(
        &shared,
        "passive".into(),
        entry(port, "/p?x=1", true),
        Mode::Passive,
        None,
    );
    finished(&shared, id);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a passive audit sends no request"
    );
    let (points, note) = totals(&shared, &[id]);
    assert_eq!(points, 0);
    assert!(note.contains("no request was sent"), "{note}");
}

#[test]
fn an_active_audit_without_ranges_is_unchanged() {
    crate::test_checks();
    crate::scan::register_task_ops();
    crate::scan::register_scan_hooks();
    let shared = Shared::in_memory();
    let (port, hits) = origin();
    let e = entry(port, "/a?x=1", true);
    let expected = crate::scan::insertion_points(&String::from_utf8_lossy(&e.req_raw)).len();
    let id = enqueue(&shared, "active".into(), e, Mode::Active, None);
    finished(&shared, id);
    assert!(hits.load(Ordering::SeqCst) > 0, "an active audit attacks");
    let (points, note) = totals(&shared, &[id]);
    assert_eq!(points, expected, "every point of the scan's own builder");
    assert!(note.is_empty(), "{note}");
}
