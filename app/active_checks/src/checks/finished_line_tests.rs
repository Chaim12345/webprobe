//! #2162: a crawl and audit says that it finished once all of it is done,
//! the stored-input stage at the end of its batch included.

use super::*;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const STAGE: &str = "scan.stored.started";
const FINISHED: &str = "scan.crawl.finished";

/// A loopback site that keeps the `c` of `/save` and shows it on `/list`.
/// `on_request` runs before each answer.
fn site(on_request: impl Fn() + Send + 'static) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut saved = Vec::<String>::new();
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).unwrap_or(0);
            on_request();
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let target = head.split_whitespace().nth(1).unwrap_or("/");
            let text = if let Some(value) = target.strip_prefix("/save?c=") {
                saved.push(webprobe_support::util::url_decode(value));
                "thanks".to_string()
            } else if target.starts_with("/list") {
                saved.iter().map(|c| format!("<p>{c}</p>")).collect()
            } else {
                String::new()
            };
            let body = format!("<html><body>{text}</body></html>");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    port
}

fn urls(port: u16) -> Vec<String> {
    ["/save?c=hi", "/list"]
        .map(|path| format!("http://127.0.0.1:{port}{path}"))
        .to_vec()
}

/// Where the first log line with `text` is.
fn line_of(shared: &Shared, text: &str) -> Option<usize> {
    shared.events.lock().iter().position(|l| l.contains(text))
}

#[test]
fn finished_is_said_after_the_stored_input_stage() {
    crate::test_checks();
    let shared = Shared::in_memory();
    let port = site(|| ());
    crawl_and_audit(&shared, &urls(port), true);
    let stage = line_of(&shared, STAGE).expect("the stored-input stage ran");
    let finished = line_of(&shared, FINISHED).expect("the scan says it finished");
    assert!(stage < finished, "stage at {stage}, finished at {finished}");
}

#[test]
fn a_scan_stopped_in_the_stored_input_stage_does_not_say_finished() {
    crate::test_checks();
    let shared = Shared::in_memory();
    let seen = shared.clone();
    let port = site(move || {
        if line_of(&seen, STAGE).is_some() {
            seen.scan.default_run().stop.store(true, Ordering::SeqCst);
        }
    });
    crawl_and_audit(&shared, &urls(port), true);
    assert!(line_of(&shared, STAGE).is_some(), "the stage ran");
    assert!(shared.scan.default_run().stop.load(Ordering::SeqCst));
    assert_eq!(line_of(&shared, FINISHED), None);
}

/// In a task the stage runs as the task ends: only the task's own line, which
/// has the issue count, may say that the scan is done.
#[test]
fn a_crawl_and_audit_task_says_it_ended_after_the_stored_input_stage() {
    crate::test_checks();
    crate::scan::register_task_ops();
    let shared = Shared::in_memory();
    let kind = crate::tasks::TaskKind::CrawlAudit {
        urls: urls(site(|| ())),
        audit_only: true,
    };
    let id = crate::tasks::enqueue(&shared, "crawl and audit", kind);
    let ended = format!("Task {id} ended");
    let t0 = Instant::now();
    while line_of(&shared, &ended).is_none() {
        assert!(t0.elapsed() < Duration::from_secs(240), "task did not end");
        std::thread::sleep(Duration::from_millis(50));
    }
    let stage = line_of(&shared, STAGE).expect("the stored-input stage ran");
    assert!(stage < line_of(&shared, &ended).unwrap());
    assert_eq!(line_of(&shared, FINISHED), None);
}
