//! #2162: a round of the stored-input sweep asks for the plain pages side by
//! side, and for those that may write one after another behind them.

use super::*;
use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Seen {
    /// Request targets in the order they came in.
    asked: Vec<String>,
    /// Pages being answered now, and the most of them at once.
    open: usize,
    most: usize,
    /// What `?note=` was given last, shown by every page.
    slot: String,
}

/// A server with one stored value. It answers a plain page once `together` of
/// them are being asked for, or after a while.
fn site(together: usize) -> (u16, Arc<Mutex<Seen>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let log = log.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                {
                    let mut g = log.lock().unwrap();
                    g.asked.push(target.clone());
                    g.open += 1;
                    g.most = g.most.max(g.open);
                    if let Some((_, value)) = target.split_once("note=") {
                        g.slot = value.to_string();
                    }
                }
                let until = Instant::now() + Duration::from_secs(5);
                while !target.contains('?')
                    && log.lock().unwrap().most < together
                    && Instant::now() < until
                {
                    std::thread::yield_now();
                }
                let body = {
                    let mut g = log.lock().unwrap();
                    g.open -= 1;
                    format!("<html><body>{}</body></html>", g.slot)
                };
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
    (port, seen)
}

/// A batch of `paths` in which the first one's `note` was given its token.
fn batch(port: u16, limit: usize, paths: &[&str]) -> Arc<Shared> {
    let shared = Shared::in_memory();
    shared.scan_cfg.concurrency.store(limit, Ordering::SeqCst);
    let run = shared.scan.run();
    run.stored.open_batch();
    for path in paths {
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        run.stored.add_item(webprobe_stored::stored::Item {
            entry: HistEntry {
                method: "GET".into(),
                host: "127.0.0.1".into(),
                port,
                path: (*path).into(),
                req_raw: req.clone().into_bytes().into(),
                ..Default::default()
            },
            req,
            host: "127.0.0.1".into(),
            port,
            https: false,
        });
    }
    plant(&shared, 0);
    shared
}

/// Give the `note` of item `index` its token.
fn plant(shared: &Shared, index: usize) {
    let run = shared.scan.run();
    let item = run.stored.item(index).unwrap();
    let points = audit_points(&item.req, &Default::default());
    let point = points.iter().find(|p| p.name == "note").unwrap();
    let token = run.stored.token(index, point);
    let planted = inject_payload(&item.req, point, &token);
    run.stored.note_injection(&token, planted.as_bytes(), None);
}

/// The pages the token was found on, in the order they were noted.
fn found_on(shared: &Shared) -> Vec<String> {
    (shared.scan.run().stored.pairs().iter())
        .map(|p| p.retrieval.entry.path.clone())
        .collect()
}

#[test]
fn plain_pages_are_read_side_by_side_and_noted_in_order() {
    let (port, seen) = site(4);
    let paths = ["/save?note=old", "/a", "/b", "/c", "/d"];
    let shared = batch(port, 10, &paths);
    sweep_retrievals(&shared, 0);
    assert_eq!(seen.lock().unwrap().most, 4, "the four pages at once");
    assert_eq!(found_on(&shared), ["/a", "/b", "/c", "/d"]);
}

/// The page that stores is an item too, and is asked for with its own value:
/// that must not reach the store before the pages have been read.
#[test]
fn a_page_that_writes_the_value_waits_for_those_that_read_it() {
    let (port, seen) = site(2);
    let paths = ["/save?note=old", "/a", "/other?note=older", "/b"];
    let shared = batch(port, 10, &paths);
    sweep_retrievals(&shared, 0);
    assert_eq!(found_on(&shared), ["/a", "/b"]);
    let asked = seen.lock().unwrap().asked.clone();
    assert!(asked[0].starts_with("/save?note=zwq7"), "{asked:?}");
    assert_eq!(asked[3..], ["/save?note=old", "/other?note=older"]);
}

#[test]
fn a_request_limit_holds_for_the_pages_of_a_sweep() {
    for limit in [1, 2] {
        let (port, seen) = site(limit);
        let shared = batch(port, limit, &["/save?note=old", "/a", "/b", "/c", "/d"]);
        sweep_retrievals(&shared, 0);
        assert_eq!(seen.lock().unwrap().most, limit);
        assert_eq!(found_on(&shared), ["/a", "/b", "/c", "/d"]);
    }
}

#[test]
fn a_stopped_scan_reads_no_page() {
    let (port, seen) = site(1);
    let shared = batch(port, 10, &["/save?note=old", "/a", "/b"]);
    shared.scan.run().stop.store(true, Ordering::SeqCst);
    sweep_once(&shared, 0);
    assert_eq!(seen.lock().unwrap().asked, Vec::<String>::new());
}

/// #2259: a page the audit left out as a copy of others is looked at as well,
/// once for each stored value, and stays out of what counts as audited.
#[test]
fn a_page_left_out_as_a_copy_is_looked_at() {
    let (port, seen) = site(1);
    let shared = batch(port, 10, &["/save?note=old", "/a"]);
    let run = shared.scan.run();
    let mut copy = run.stored.item(1).unwrap();
    copy.req = copy.req.replace("GET /a ", "GET /copy ");
    copy.entry.path = "/copy".into();
    run.stored.add_copy(copy);
    sweep_retrievals(&shared, 0);
    assert_eq!(found_on(&shared), ["/a", "/copy"]);
    let asked = seen.lock().unwrap().asked.clone();
    assert_eq!(asked.iter().filter(|p| *p == "/copy").count(), 1);
    assert_eq!(run.stored.items().len(), 2);
}

/// #1458: with too many pages for rounds, every token is put back once, and the
/// audited pages and the copies are looked at after that. The copies had a round
/// of their own, which sent every storing request of the scan another time.
#[test]
fn many_tokens_are_put_back_once_for_audited_pages_and_copies() {
    let (port, seen) = site(1);
    let paths: Vec<String> = (0..46).map(|i| format!("/save{i}?note=old")).collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).chain(["/a"]).collect();
    let shared = batch(port, 1, &paths);
    let run = shared.scan.run();
    for item in 1..46 {
        plant(&shared, item);
    }
    for i in 0..12 {
        let mut copy = run.stored.item(46).unwrap();
        copy.req = copy.req.replace("GET /a ", &format!("GET /copy{i} "));
        copy.entry.path = format!("/copy{i}");
        run.stored.add_copy(copy);
    }
    sweep_retrievals(&shared, 0);
    let asked = seen.lock().unwrap().asked.clone();
    let times = |start: &str| asked.iter().filter(|p| p.starts_with(start)).count();
    assert_eq!(times("/save7?note=zwq7"), 1, "{asked:?}");
    assert_eq!(times("/save7?note=old"), 1, "{asked:?}");
    assert_eq!((times("/a"), times("/copy")), (1, 12), "{asked:?}");
    let found = found_on(&shared);
    assert_eq!(found.len(), 13, "the page and its copies: {found:?}");
    assert_eq!(run.stored.items().len(), 47);
}
