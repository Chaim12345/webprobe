use super::*;
use crate::net::Upstream;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A server that `serve`s each connection, with how many it had.
fn server(serve: impl Fn(usize, TcpStream) + Send + 'static) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            serve(seen.fetch_add(1, Ordering::SeqCst), stream);
        }
    });
    (port, count)
}

/// The next request's first line; None when the connection has ended.
fn request(stream: &mut TcpStream) -> Option<String> {
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap_or(0) == 0 {
            return None;
        }
        got.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&got).into_owned();
    text.lines().next().map(str::to_string)
}

fn answer(stream: &mut TcpStream) {
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
}

fn suite() -> Arc<Shared> {
    let shared = Shared::in_memory();
    crate::scan_config::shared_config(&shared)
        .lock()
        .reuse_connections = true;
    shared
}

fn send(shared: &Shared, port: u16, path: &str) -> Upstream {
    let raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    crate::resource_pool::pooled_exchange(shared, false, "127.0.0.1", port, raw.as_bytes())
}

fn ok(up: &Upstream) -> bool {
    up.resp.as_deref().is_some_and(|r| r.ends_with(b"ok"))
}

#[test]
fn a_request_a_server_may_frame_otherwise_has_its_own_connection() {
    let get = |lines: &str| format!("GET /?a=%0d%0a HTTP/1.1\r\nHost: h\r\n{lines}\r\n");
    let post = |head: &str, body: &str| format!("POST / HTTP/1.1\r\nHost: h\r\n{head}\r\n{body}");
    for kept in [
        get(""),
        get("X: a b: c\r\nConnection: close\r\n"),
        get("Content-Length: 0\r\n"),
        post("Content-Length: 3\r\n", "a=1"),
        get("").replace("HTTP/1.1", "HTTP/2"),
    ] {
        assert!(!needs_own(kept.as_bytes()), "{kept:?}");
    }
    for own in [
        get("").replace("HTTP/1.1", "HTTP/1.0"),
        get("").replace(" HTTP/1.1", ""),
        get("").replace("/?a", "/ ?a"),
        get("").replace("GET", "CONNECT"),
        get("X: a\nY: b\r\n"),
        get("X: a\rY: b\r\n"),
        get("X : a\r\n"),
        get("no colon\r\n"),
        get("X: a\0\r\n"),
        get(" folded: a\r\n"),
        get("Transfer-Encoding: chunked\r\n"),
        get("Upgrade: h2c\r\n"),
        post("Expect: 100-continue\r\nContent-Length: 3\r\n", "a=1"),
        post("Content-Length: 2\r\n", "a=1"),
        post("Content-Length: 4\r\n", "a=1"),
        post("Content-Length: x\r\n", "a=1"),
        post("", "a=1"),
        "GET / HTTP/1.1\r\nHost: h\r\n".into(),
    ] {
        assert!(needs_own(own.as_bytes()), "{own:?}");
    }
}

/// One connection for the ordinary requests of a scan, and one each for a
/// timed probe, a malformed request and what is sent with reuse off.
#[test]
fn a_scan_keeps_its_connection_and_a_timed_probe_has_its_own() {
    let (port, count) = server(|_, mut s| {
        std::thread::spawn(move || {
            while request(&mut s).is_some() {
                answer(&mut s);
            }
        });
    });
    let shared = suite();
    let opened = || count.load(Ordering::SeqCst);
    for _ in 0..5 {
        assert!(ok(&send(&shared, port, "/")));
    }
    assert_eq!(opened(), 1);
    let timed = SendContext {
        response_timeout_ms: Some(5_000),
        ..SendContext::capture()
    };
    let raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let with = |ctx: &SendContext, raw: &str| {
        crate::resource_pool::pooled_with(&shared, ctx, false, "127.0.0.1", port, raw.as_bytes())
    };
    assert!(ok(&with(&timed, &raw)));
    assert!(ok(&with(
        &SendContext::capture(),
        &raw.replace("HTTP/1.1", "HTTP/1.0")
    )));
    assert_eq!(opened(), 3);
    assert!(ok(&send(&shared, port, "/")));
    assert_eq!(opened(), 3, "the kept one is still there");
    crate::scan_config::shared_config(&shared)
        .lock()
        .reuse_connections = false;
    assert!(ok(&send(&shared, port, "/")));
    assert_eq!(opened(), 4);
}

/// The server takes the second request of each connection and closes: no
/// request is lost, none is sent a third time, and it is kept no longer.
#[test]
fn a_request_that_a_kept_connection_failed_goes_out_once_more() {
    let got = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = got.clone();
    let (port, count) = server(move |_, mut s| {
        let log = log.clone();
        std::thread::spawn(move || {
            for first in [true, false] {
                let Some(line) = request(&mut s) else { return };
                log.lock().unwrap().push(line);
                if first {
                    answer(&mut s);
                }
            }
        });
    });
    let shared = suite();
    // As a scan sends: the tool's own sink is there from the start.
    let _tool = crate::net::tool_scope("Scanner");
    for n in 0..12 {
        let up = send(&shared, port, &format!("/{n}"));
        assert!(ok(&up), "{n}: {:?}", up.error);
    }
    let got = got.lock().unwrap();
    let times = |n: usize| {
        let line = format!("GET /{n} HTTP/1.1");
        got.iter().filter(|l| **l == line).count()
    };
    assert_eq!((times(0), times(1)), (1, 2));
    assert!((0..12).all(|n| times(n) <= 2), "{got:?}");
    assert_eq!(got.len(), 12 + STALE as usize);
    assert_eq!(count.load(Ordering::SeqCst), 12);
}

/// Not for a request on a new connection, whose silence is the target's, nor
/// for one that got a part of an answer.
#[test]
fn an_answer_that_did_not_come_on_a_new_connection_is_not_asked_for_again() {
    let (port, count) = server(|n, mut s| {
        request(&mut s);
        if n == 1 {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            request(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhal");
        }
    });
    let shared = suite();
    assert!(!ok(&send(&shared, port, "/")));
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(ok(&send(&shared, port, "/")));
    let part = send(&shared, port, "/").resp.unwrap();
    assert!(part.ends_with(b"hal"));
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

/// A server that has one connection at a time, and waits long for the next
/// request on it.
#[test]
fn our_kept_connections_do_not_hold_up_a_server_with_one_worker() {
    let (port, _) = server(|_, mut s| {
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        while request(&mut s).is_some() {
            std::thread::sleep(Duration::from_millis(2));
            answer(&mut s);
        }
    });
    let shared = suite();
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..200 {
                    let up = send(&shared, port, "/");
                    assert!(ok(&up), "{:?}", up.error);
                }
            });
        }
    });
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );
    assert!(with(&shared, "127.0.0.1", port, |h| h.is_off() && h.waiting == 0));
}

/// Nor a timed probe, which has a connection of its own: what it waits would
/// be taken for the target's delay.
#[test]
fn our_kept_connection_does_not_delay_a_timed_probe_for_long() {
    let (port, _) = server(|_, mut s| {
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        while request(&mut s).is_some() {
            answer(&mut s);
        }
    });
    let shared = suite();
    let timed = SendContext {
        response_timeout_ms: Some(10_000),
        ..SendContext::capture()
    };
    let raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let took: Vec<Duration> = (0..3)
        .map(|_| {
            assert!(ok(&send(&shared, port, "/")));
            let started = Instant::now();
            let raw = raw.as_bytes();
            let up =
                crate::resource_pool::pooled_with(&shared, &timed, false, "127.0.0.1", port, raw);
            assert!(ok(&up), "{:?}", up.error);
            started.elapsed()
        })
        .collect();
    assert!(took[0] < WAITS[0] * 3, "{took:?}");
    assert!(took[1] < WAITS[1] * 2, "{took:?}");
    assert!(took[2] < WAITS[0], "none is kept there now: {took:?}");
}

/// A page that takes longer than the first wait is no sign of that, however
/// often it is asked for.
#[test]
fn a_slow_page_does_not_end_the_kept_connections() {
    let (port, _) = server(|_, mut s| {
        std::thread::spawn(move || {
            while let Some(line) = request(&mut s) {
                if line.contains("slow") {
                    std::thread::sleep(WAITS[0] + Duration::from_millis(100));
                }
                answer(&mut s);
            }
        });
    });
    let shared = suite();
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                for _ in 0..3 {
                    assert!(ok(&send(&shared, port, "/slow")));
                    assert!(ok(&send(&shared, port, "/")));
                }
            });
        }
    });
    let left = |h: &mut Host| (h.is_off(), h.waiting, h.strikes < WAITS.len());
    assert_eq!(with(&shared, "127.0.0.1", port, left), (false, 0, true));
}
