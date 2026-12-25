//! #2175: the issues of a crawl and audit belong to its task, and the task
//! knows how many items it audited, with one item at a time and with several.

use super::*;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

/// The pages the start page links to. Each writes its parameter back
/// unescaped, so its audit finds something.
const PAGES: [&str; 4] = ["/a?x=1", "/b?y=2", "/c?z=3", "/d?w=4"];

/// A loopback site: a start page with a link to each of [`PAGES`].
fn site() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let body = match target.split_once('?') {
                    None => {
                        let links: String = (PAGES.iter())
                            .map(|page| format!("<a href=\"{page}\">{page}</a>"))
                            .collect();
                        format!("<html><body>{links}</body></html>")
                    }
                    Some((_, query)) => {
                        let value = query.split_once('=').map_or("", |(_, v)| v);
                        let value = webprobe_support::util::url_decode(value);
                        format!("<html><body><p>You asked for {value}</p></body></html>")
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    port
}

/// Crawl and audit the site as a task of the queue, with a request pool of
/// `pool`, and check what the Dashboard reads of it.
fn the_task_owns_its_issues_and_counts_its_items(pool: usize, several_at_once: bool) {
    crate::test_checks();
    crate::scan::register_task_ops();
    let port = site();
    let shared = Shared::in_memory();
    shared.scan_cfg.concurrency.store(pool, Ordering::SeqCst);
    // Found with no scan running and by no task's thread: nobody's.
    let before = ScanIssue {
        name: "Found before the scan".into(),
        host: "elsewhere.test".into(),
        ..Default::default()
    };
    add_issues(&shared, vec![before]);

    let urls = vec![format!("http://127.0.0.1:{port}/")];
    let kind = crate::tasks::TaskKind::CrawlAudit {
        urls,
        audit_only: false,
    };
    let id = crate::tasks::enqueue(&shared, "crawl and audit", kind);
    // The live audit reports while the scan works, on a thread of its own.
    let live = ScanIssue {
        name: "Cookie without HttpOnly flag set".into(),
        host: "live.test".into(),
        path: "/".into(),
        ..Default::default()
    };
    let mut live_reported = false;
    // A batch of several workers counts items on the task's run; one worker
    // counts the requests of its item there.
    let mut counted_items = false;
    let t0 = Instant::now();
    loop {
        assert!(
            t0.elapsed() < Duration::from_secs(240),
            "task did not finish"
        );
        if !live_reported && shared.scan.is_busy() {
            add_passive_issues(&shared, vec![live.clone()]);
            live_reported = true;
        }
        counted_items |= (shared.scan.task_run(id))
            .is_some_and(|run| run.progress_text().starts_with("Auditing: item"));
        let tasks = shared.tasks.lock();
        let open = tasks
            .iter()
            .find(|t| t.id == id)
            .is_some_and(|t| t.state.is_open());
        drop(tasks);
        if !open && !shared.scan.is_busy() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(live_reported, "the scan was seen working");

    let owners = issue_owners(&shared);
    let issues = shared.issues.lock().clone();
    let (others, scans): (Vec<_>, Vec<_>) = issues
        .iter()
        .partition(|i| i.host == "elsewhere.test" || i.host == "live.test");
    let names: Vec<&str> = others.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
    for issue in &others {
        assert_eq!(
            owners.get(&issue.id),
            None,
            "{}: not the scan's",
            issue.name
        );
    }
    let active = scans
        .iter()
        .filter(|i| i.name.contains("scripting"))
        .count();
    assert!(
        active >= PAGES.len(),
        "an active finding for each page: {active}"
    );
    assert!(scans.len() > active, "passive findings too");
    for issue in &scans {
        let owner = owners.get(&issue.id);
        assert_eq!(owner, Some(&id), "{} at {}", issue.name, issue.path);
    }

    let tasks = shared.tasks.lock();
    let task = tasks.iter().find(|t| t.id == id).unwrap();
    let items = task
        .total
        .expect("the task knows its number of audit items");
    assert!(items >= PAGES.len(), "{items} items");
    assert_eq!(task.done, items, "all of them are audited");
    assert_eq!(task.issues_found, scans.len());
    drop(tasks);
    assert_eq!(counted_items, several_at_once, "items audited side by side");
}

#[test]
fn a_crawl_and_audit_of_several_items_at_once_owns_its_issues() {
    // A pool of 12 gives four item workers.
    the_task_owns_its_issues_and_counts_its_items(12, true);
}

#[test]
fn a_crawl_and_audit_of_one_item_at_a_time_owns_its_issues() {
    the_task_owns_its_issues_and_counts_its_items(3, false);
}
