// Tests of `tasks::tests` that run real checks, and the helpers they use.

use crate::checks::*;
use std::io::{Read, Write};
use std::time::Duration;
use webprobe_engine_base::tasks::*;
use webprobe_support::sync::Mutex;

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

/// #1433: pausing task execution holds a running task's requests and
/// keeps queued tasks queued; resuming lets both go on (Burp 2026.7.1,
/// `qa/burp-captures-2026-12-11/pause-running`).
#[test]
fn pausing_task_execution_holds_running_and_queued_tasks() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let (port, hits) = origin();
    let a = enqueue(
        &shared,
        "a",
        TaskKind::Audit(vec![entry(port, "/a?x=1"), entry(port, "/b?y=2")]),
    );
    assert!(wait_for(&shared, a, TaskState::Running, 10));
    set_engine_paused(&shared, true);
    assert!(engine_paused(&shared));
    let b = enqueue(&shared, "b", TaskKind::Audit(vec![entry(port, "/c?z=3")]));
    std::thread::sleep(Duration::from_millis(400));
    let held_at = hits.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        held_at,
        "no request while paused"
    );
    assert_eq!(
        state_of(&shared, b),
        Some(TaskState::Queued),
        "nothing is claimed"
    );
    assert_eq!(
        state_of(&shared, a),
        Some(TaskState::Running),
        "a task's own state is kept"
    );
    set_engine_paused(&shared, false);
    assert!(wait_for(&shared, a, TaskState::Finished, 120));
    assert!(wait_for(&shared, b, TaskState::Finished, 120));
    assert!(hits.load(Ordering::SeqCst) > held_at);
}

/// #1428: two audit tasks run side by side, as in Burp (eight active
/// audits started together all ran at once in Burp 2026.7.1). Each
/// counts its progress on its own run.
#[test]
fn two_audit_tasks_run_side_by_side() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf);
                // Slow enough that both tasks are mid-scan together.
                std::thread::sleep(Duration::from_millis(150));
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    let a = enqueue(&shared, "a", TaskKind::Audit(vec![entry(port, "/a?x=1")]));
    let b = enqueue(&shared, "b", TaskKind::Audit(vec![entry(port, "/b?y=2")]));
    let t0 = std::time::Instant::now();
    let mut together = false;
    while t0.elapsed() < Duration::from_secs(60) {
        if state_of(&shared, a) == Some(TaskState::Running)
            && state_of(&shared, b) == Some(TaskState::Running)
        {
            together = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(together, "both tasks were running at the same time");
    let (ra, rb) = (
        shared.scan.task_run(a).unwrap(),
        shared.scan.task_run(b).unwrap(),
    );
    assert!(!std::sync::Arc::ptr_eq(&ra, &rb), "each has its own run");
    for id in [a, b] {
        cancel(&shared, id);
    }
    assert!(wait_for(&shared, a, TaskState::Cancelled, 5));
    assert!(wait_for(&shared, b, TaskState::Cancelled, 5));
}

/// #1483: two audit tasks that overlap each count the issues they
/// reported themselves, not the growth of the project's whole list.
#[test]
fn overlapping_audit_tasks_count_their_own_issues() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                // The request target, echoed unescaped into HTML.
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split(' ').nth(1).unwrap_or("/");
                let target = webprobe_support::util::url_decode(target);
                let body = format!("<html><body>You asked for {target}</body></html>");
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    let a = enqueue(&shared, "a", TaskKind::Audit(vec![entry(port, "/a?x=1")]));
    let b = enqueue(&shared, "b", TaskKind::Audit(vec![entry(port, "/b?y=2")]));
    assert!(wait_for(&shared, a, TaskState::Finished, 120));
    assert!(wait_for(&shared, b, TaskState::Finished, 120));
    let found = |id: u64| {
        shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.issues_found)
            .unwrap()
    };
    let owners = crate::scan::issue_owners(&shared);
    let owned = |id: u64| owners.values().filter(|o| **o == id).count();
    assert!(found(a) > 0 && found(b) > 0, "{} {}", found(a), found(b));
    assert_eq!((found(a), found(b)), (owned(a), owned(b)));
    assert_eq!(found(a) + found(b), shared.issues.lock().len());
}

/// The review's R-6 at Burp's default: eight audit tasks started
/// together share one pool of 10 requests in flight (never more on the
/// wire), and each gets a fair share of it while all eight run (Burp
/// 2026.7.1 gave eight active audits equal shares).
#[test]
fn eight_audit_tasks_share_the_default_pool_fairly() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    assert_eq!(shared.scan_cfg.concurrency(), 10, "Burp's default pool");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let per_task = Arc::new(Mutex::new([0usize; 8]));
    {
        let (open, most, per_task) = (open.clone(), most.clone(), per_task.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let (open, most, per_task) = (open.clone(), most.clone(), per_task.clone());
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some(i) = head
                        .split_whitespace()
                        .nth(1)
                        .and_then(|t| t.strip_prefix("/t"))
                        .and_then(|t| t.chars().next())
                        .and_then(|c| c.to_digit(10))
                    {
                        per_task.lock()[i as usize] += 1;
                    }
                    let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(40));
                    open.fetch_sub(1, Ordering::SeqCst);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                });
            }
        });
    }
    let ids: Vec<u64> = (0..8)
        .map(|i| {
            enqueue(
                &shared,
                format!("t{i}"),
                TaskKind::Audit(vec![entry(port, &format!("/t{i}?q=1&r=2"))]),
            )
        })
        .collect();
    // Let all eight run against the pool for a while, counted from when
    // the last of them has started.
    let t0 = std::time::Instant::now();
    while t0.elapsed() < Duration::from_secs(60) && per_task.lock().contains(&0) {
        std::thread::sleep(Duration::from_millis(5));
    }
    // On a busy machine the shares of a few seconds differ by chance
    // (#1964). They level out over more requests; those of a pool that
    // keeps a task waiting do not.
    let fair = |counts: &[usize; 8]| {
        let share = counts.iter().sum::<usize>() / 8;
        share >= 10 && counts.iter().all(|c| *c * 2 >= share)
    };
    let before = *per_task.lock();
    let mut counts = [0; 8];
    for second in 1..=30 {
        std::thread::sleep(Duration::from_secs(1));
        let now = *per_task.lock();
        counts = std::array::from_fn(|i| now[i] - before[i]);
        if second >= 4 && fair(&counts) {
            break;
        }
    }
    // Read before the cancel: a cancel cuts every scanner send short at
    // once, so the server's threads still count sockets the client has
    // already closed and given back to the pool.
    let most = most.load(Ordering::SeqCst);
    for id in &ids {
        cancel(&shared, *id);
    }
    for id in &ids {
        assert!(wait_for(&shared, *id, TaskState::Cancelled, 10));
    }
    assert!(most <= 10, "at most 10 on the wire, saw {most}");
    assert!(most >= 8, "the pool was used, not run one by one: {most}");
    assert!(
        fair(&counts),
        "each task got at least half an equal share: {counts:?}"
    );
}

#[test]
fn tasks_run_in_order_and_can_be_paused_resumed_and_cancelled() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let (port, hits) = origin();
    let a = enqueue(
        &shared,
        "first",
        TaskKind::Audit(vec![entry(port, "/a?x=1"), entry(port, "/b?y=2")]),
    );
    assert!(wait_for(&shared, a, TaskState::Running, 10));
    // Pause: no further requests reach the site.
    pause(&shared, a);
    std::thread::sleep(Duration::from_millis(400));
    let paused_at = hits.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        paused_at,
        "no traffic while paused"
    );
    // #1428: tasks run side by side, as in Burp, so a task queued behind
    // a paused one still runs, and the paused one stays paused.
    let b = enqueue(
        &shared,
        "second",
        TaskKind::Audit(vec![entry(port, "/c?z=3")]),
    );
    assert!(
        wait_for(&shared, b, TaskState::Finished, 120),
        "{:?}",
        state_of(&shared, b)
    );
    assert_eq!(state_of(&shared, a), Some(TaskState::Paused));
    let paused_at = hits.load(Ordering::SeqCst);
    resume(&shared, a);
    assert!(
        wait_for(&shared, a, TaskState::Finished, 120),
        "{:?}",
        state_of(&shared, a)
    );
    let t = shared
        .tasks
        .lock()
        .iter()
        .find(|t| t.id == a)
        .cloned()
        .unwrap();
    assert_eq!((t.done, t.total), (2, Some(2)));
    assert!(hits.load(Ordering::SeqCst) > paused_at);
    let b = enqueue(
        &shared,
        "third",
        TaskKind::Audit(vec![entry(port, "/d?w=4")]),
    );
    // The second then runs; cancel it. Its one-request scan can finish
    // before the 50ms poll sees Running on a loaded or fast machine, so
    // wait for it to leave the queue, then cancel it if it is still open.
    let t0 = std::time::Instant::now();
    while state_of(&shared, b) == Some(TaskState::Queued) && t0.elapsed() < Duration::from_secs(30)
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    match state_of(&shared, b) {
        Some(TaskState::Running) => {
            cancel(&shared, b);
            assert_eq!(state_of(&shared, b), Some(TaskState::Cancelled));
            assert!(wait_for(&shared, b, TaskState::Cancelled, 5));
            // Let the interrupted item wind down. An item the cancel stopped
            // does not count as audited (done 0), but its one request can
            // finish just before the cancel takes effect on a loaded
            // machine, and then it counts (done 1, #673).
            std::thread::sleep(Duration::from_millis(800));
            let done = shared.tasks.lock().iter().find(|t| t.id == b).unwrap().done;
            assert!(done <= 1, "a one-request task audited {done} items");
        }
        // It ran to completion before the cancel landed: the run order
        // and the audit are still proven by its done count. Cancelling
        // a running task is covered by cancel_stops_a_running_task.
        Some(TaskState::Finished) => {
            assert_eq!(
                shared.tasks.lock().iter().find(|t| t.id == b).unwrap().done,
                1
            );
        }
        other => panic!("the second task should be running or finished, got {other:?}"),
    }
    // A cancelled or finished task can be removed; an open one cannot.
    let c = enqueue(&shared, "third", TaskKind::Audit(Vec::new()));
    pause(&shared, c);
    // The empty task can finish before the pause lands; Paused and
    // Finished are both stable, so read which one it is before removing.
    let c_state = state_of(&shared, c);
    remove(&shared, c);
    remove(&shared, a);
    let ids: Vec<u64> = shared.tasks.lock().iter().map(|t| t.id).collect();
    assert!(!ids.contains(&a) && ids.contains(&b));
    match c_state {
        Some(TaskState::Paused) => assert!(ids.contains(&c), "an open task is not removed"),
        Some(TaskState::Finished) => assert!(!ids.contains(&c), "a finished task is removed"),
        other => panic!("the third task should be paused or finished, got {other:?}"),
    }
}

/// Cancelling a running task stops it: the item in flight is not
/// counted as audited and the items after it never start.
#[test]
fn cancel_stops_a_running_task() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let (port, _hits) = origin();
    let entries: Vec<HistEntry> = (0..20)
        .map(|i| entry(port, &format!("/item{i}?x=1")))
        .collect();
    let a = enqueue(&shared, "long", TaskKind::Audit(entries));
    assert!(wait_for(&shared, a, TaskState::Running, 30));
    cancel(&shared, a);
    assert_eq!(state_of(&shared, a), Some(TaskState::Cancelled));
    // Let the item in flight wind down; a cancelled item is not counted.
    std::thread::sleep(Duration::from_millis(2500));
    let done = shared.tasks.lock().iter().find(|t| t.id == a).unwrap().done;
    assert!(
        done < 20,
        "a cancelled task stops before its last item, done={done}"
    );
    std::thread::sleep(Duration::from_millis(1000));
    assert_eq!(
        shared.tasks.lock().iter().find(|t| t.id == a).unwrap().done,
        done,
        "no further items run after a cancel"
    );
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

/// #2006: the requests a task sends first are held and ended with it, and
/// audited when they are all sent.
#[test]
fn a_task_that_sends_first_can_be_stopped_while_it_sends() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let (port, hits) = origin();
    let (sent, sending) = std::sync::mpsc::channel();
    let (go, gate) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let send = move |go_on: &dyn Fn() -> bool| {
        let mut entries = Vec::new();
        for path in ["/a?x=1", "/b?y=2"] {
            if !go_on() {
                break;
            }
            entries.push(entry(port, path));
            sent.send(path).unwrap();
            gate.lock().recv().unwrap();
        }
        entries
    };
    let first = webprobe_support::tasks::SendFirst {
        count: 2,
        send: Arc::new(send),
    };
    let listed = |id: u64| {
        let tasks = shared.tasks.lock();
        let task = tasks.iter().find(|t| t.id == id).unwrap();
        (task.kind.label(), task.total)
    };

    let stopped = enqueue(&shared, "stopped", TaskKind::Send(first.clone()));
    sending.recv().unwrap();
    assert_eq!(listed(stopped), ("api_scan", None));
    cancel(&shared, stopped);
    go.send(()).unwrap();

    let whole = enqueue(&shared, "whole", TaskKind::Send(first));
    for _ in 0..2 {
        sending.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 0, "audited too early");
        go.send(()).unwrap();
    }
    assert!(wait_for(&shared, whole, TaskState::Finished, 120));
    assert_eq!(listed(whole), ("audit", Some(2)));
    assert_eq!(listed(stopped), ("audit", Some(1)), "one was sent");
    assert_eq!(state_of(&shared, stopped), Some(TaskState::Cancelled));
    assert!(hits.load(Ordering::SeqCst) > 0);
}
