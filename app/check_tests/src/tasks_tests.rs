// The test of `tasks::tests` that runs a real check and saves the project,
// and the helpers it uses.

use crate::net::{HistEntry, Shared};
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use webprobe_core::tasks::*;

/// A local site whose requests are counted.
fn origin() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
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

fn entry(port: u16, path: &str) -> HistEntry {
    HistEntry {
        id: 1,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port,
        path: path.into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    }
}

fn wait_for(shared: &Shared, id: u64, want: TaskState, secs: u64) -> bool {
    let t0 = std::time::Instant::now();
    while t0.elapsed() < Duration::from_secs(secs) {
        if state_of(shared, id) == Some(want) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// A one-request scan started while another task runs waits its turn
/// instead of being dropped ("a scan is already running"), and is saved
/// with the project as a plain audit of that request.
#[test]
fn single_scan_queues_behind_a_running_task() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let (port, hits) = origin();
    let a = enqueue(
        &shared,
        "first",
        TaskKind::Audit(vec![entry(port, "/a?x=1")]),
    );
    assert!(wait_for(&shared, a, TaskState::Running, 10));
    let s = enqueue(
        &shared,
        "single",
        TaskKind::Single {
            entry: Box::new(entry(port, "/only?q=1")),
            oob: Vec::new(),
            smtp: Vec::new(),
        },
    );
    let saved = crate::project::ProjectScanTask::save_all(&shared);
    let single = saved
        .iter()
        .find(|t| t.name == "single")
        .expect("open single task saved");
    assert_eq!((single.entries.len(), single.urls.len()), (1, 0));
    assert!(
        wait_for(&shared, s, TaskState::Finished, 120),
        "{:?}",
        state_of(&shared, s)
    );
    let t = shared
        .tasks
        .lock()
        .iter()
        .find(|t| t.id == s)
        .cloned()
        .unwrap();
    assert_eq!((t.done, t.total), (1, Some(1)));
    assert!(hits.load(Ordering::SeqCst) > 0);
}
