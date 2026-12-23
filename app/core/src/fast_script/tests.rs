//! The example scripts, and one that asks for too much, over the real engine
//! against a loopback server.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::*;
use crate::fast_send::{Limits, Options, Plan, Run, State, start};
use crate::net::Shared;
use crate::sync::Mutex;

type Seen = Arc<Mutex<Vec<(String, Instant)>>>;
type Answer = Arc<dyn Fn(&str) -> (u16, String) + Send + Sync>;

/// A keep-alive server: each request's path goes through `answer`.
fn site(answer: Answer) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let (log, answer) = (log.clone(), answer.clone());
            std::thread::spawn(move || serve(s, &log, &answer));
        }
    });
    (url, seen)
}

fn serve(mut s: TcpStream, log: &Seen, answer: &Answer) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        while let Some(end) = crate::util::find_sub(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let path = head.split(' ').nth(1).unwrap_or_default().to_string();
            buf.drain(..end + 4);
            log.lock().push((path.clone(), Instant::now()));
            let (status, body) = answer(&path);
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn run(url: &str, request: &str, source: &str, words: &[&str], limits: Limits) -> Arc<Run> {
    let shared = Shared::in_memory();
    assert!(shared.scope.lock().add_url(url, true));
    let words = words.iter().map(|w| w.to_string()).collect();
    let script = load(source.as_bytes(), words).unwrap();
    let mut options = Options {
        limits,
        ..Options::default()
    };
    options.encoding.enabled = false;
    let plan = Plan::from_script(request, url, script, options).unwrap();
    let run = start(&shared, plan).unwrap();
    assert!(run.wait(Duration::from_secs(30)), "{:?}", run.status());
    run
}

fn example(key: &str) -> &'static str {
    EXAMPLES.iter().find(|e| e.key == key).unwrap().source
}

fn limits(rate: usize, total: usize) -> Limits {
    Limits::new(rate, total).unwrap()
}

#[test]
fn the_race_example_gets_past_a_check_that_is_not_atomic() {
    let used = Arc::new(AtomicBool::new(false));
    let accepted = Arc::new(AtomicUsize::new(0));
    let (spent, count) = (used.clone(), accepted.clone());
    // The coupon works once, but is marked as used only after a while.
    let (url, seen) = site(Arc::new(move |_| {
        if spent.load(Ordering::SeqCst) {
            return (409, "already used".into());
        }
        std::thread::sleep(Duration::from_millis(400));
        spent.store(true, Ordering::SeqCst);
        count.fetch_add(1, Ordering::SeqCst);
        (200, "accepted".into())
    }));
    let request = "GET /redeem?code=§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let run = run(&url, request, example("race"), &["SAVE"], limits(50, 100));
    let status = run.status();
    assert_eq!((status.state, status.answered), (State::Finished, 20));
    assert_eq!(seen.lock().len(), 20);
    let accepted = accepted.load(Ordering::SeqCst);
    assert!(accepted > 1, "the race was not won: {accepted} accepted");
}

#[test]
fn the_follow_up_example_asks_for_a_backup_of_what_it_finds() {
    let (url, seen) = site(Arc::new(|path| match path {
        "/admin" | "/admin.bak" => (200, "here".into()),
        _ => (404, "no".into()),
    }));
    let request = "GET /§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let words = ["index", "admin", "login"];
    let run = run(
        &url,
        request,
        example("follow-up"),
        &words,
        limits(100, 100),
    );
    let mut paths: Vec<String> = seen.lock().iter().map(|(p, _)| p.clone()).collect();
    paths.sort();
    assert_eq!(paths, ["/admin", "/admin.bak", "/index", "/login"]);
    let mut listed: Vec<String> = run.rows_from(0).iter().map(|r| r.payload.clone()).collect();
    listed.sort();
    assert_eq!(listed, ["admin", "admin.bak"]);
}

#[test]
fn a_sandboxed_script_cannot_raise_the_ceilings() {
    // Asks for a thousand at the start and after each answer. Many more would
    // take an unoptimised build past a callback's half second, and the sandbox
    // would end the script before the ceilings were put to the test.
    let greedy = r#"(module
        (import "webprobe.attack.v1" "queue" (func $queue (param i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (func $many (local $i i32)
            (loop $next
                (drop (call $queue (i32.const 0) (i32.const 0) (i32.const 0)))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br_if $next (i32.lt_u (local.get $i) (i32.const 1000)))))
        (func (export "start") (call $many))
        (func (export "response") (result i32) (call $many) (i32.const 1)))"#;
    let (url, seen) = site(Arc::new(|_| (200, "ok".into())));
    let request = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let run = run(&url, request, greedy, &[], limits(30, 70));
    let status = run.status();
    assert_eq!(
        (status.state, status.sent),
        (State::Finished, 70),
        "{status:?}"
    );
    let at: Vec<Instant> = seen.lock().iter().map(|(_, at)| *at).collect();
    assert_eq!(at.len(), 70);
    for (i, from) in at.iter().enumerate() {
        let second = at[i..]
            .iter()
            .take_while(|t| t.saturating_duration_since(*from) < Duration::from_secs(1))
            .count();
        // A little slack for a busy machine.
        assert!(second <= 34, "{second} in one second");
    }
}

#[test]
fn a_script_that_fails_ends_the_run_and_says_why() {
    let source = r#"(module (memory (export "memory") 1)
        (import "webprobe.attack.v1" "log" (func $log (param i32 i32)))
        (func (export "start"))
        (func (export "response") (result i32) (i32.const 1)))"#;
    // An import after a definition is no module: the text is refused.
    assert!(matches!(
        load(source.as_bytes(), Vec::new()),
        Err(ScriptError::Load(_))
    ));
    let endless = r#"(module
        (import "webprobe.attack.v1" "queue" (func $queue (param i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (func (export "start") (drop (call $queue (i32.const 0) (i32.const 0) (i32.const 0))))
        (func (export "response") (result i32) (loop $l (br $l)) (i32.const 1)))"#;
    let (url, _) = site(Arc::new(|_| (200, "ok".into())));
    let request = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let run = run(&url, request, endless, &[], limits(30, 70));
    let status = run.status();
    assert_eq!(status.state, State::Failed);
    assert!(
        status.note.contains("the script was stopped"),
        "{}",
        status.note
    );
    assert_eq!(run.row_count(), 1, "the answer it failed on is listed");
}
