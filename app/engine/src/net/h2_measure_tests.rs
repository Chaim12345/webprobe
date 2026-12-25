//! #1803, measured by hand: a page of 100 small resources and a 50 MB
//! download, over HTTP/2 to a server 50 ms away.
//!
//!     cargo test --release -p webprobe-engine-base --lib h2_measure -- --ignored --nocapture
//!
//! The file needs nothing of the change it measures, so it runs on the
//! commit before it too.

use super::*;
use rustls::StreamOwned;
use std::time::Instant;

/// Each way, so that a round trip is 50 ms.
const DELAY: Duration = Duration::from_millis(25);

/// A TLS server on loopback that speaks HTTP/2 and answers with as many
/// bytes as `size=N` in the path asks for.
fn origin(shared: &Shared) -> u16 {
    let config = (shared.mitm)
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || {
                let _ = stream.set_nodelay(true);
                let Ok(conn) = rustls::ServerConnection::new(config) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, stream);
                while tls.conn.is_handshaking() {
                    if tls.conn.complete_io(&mut tls.sock).is_err() {
                        return;
                    }
                }
                let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(2)));
                let handler: webprobe_h2::h2_server::Handler = Arc::new(|request, mut out| {
                    let text = String::from_utf8_lossy(&request);
                    let size = text.split("size=").nth(1).and_then(|rest| {
                        let digits: String =
                            rest.chars().take_while(char::is_ascii_digit).collect();
                        digits.parse::<usize>().ok()
                    });
                    let size = size.unwrap_or(0);
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n");
                    let _ = out.write_all(head.as_bytes());
                    let piece = [b'x'; 16_000];
                    let mut left = size;
                    while left > 0 {
                        let n = left.min(piece.len());
                        if out.write_all(&piece[..n]).is_err() {
                            return;
                        }
                        left -= n;
                    }
                });
                webprobe_h2::h2_server::serve(&mut tls, handler);
            });
        }
    });
    port
}

/// Pass bytes from `from` to `to`, each [`DELAY`] after it was read.
fn delayed(mut from: TcpStream, mut to: TcpStream) {
    let (tx, rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 256 * 1024];
        while let Ok(n) = from.read(&mut buf) {
            if n == 0
                || tx
                    .send((Instant::now() + DELAY, buf[..n].to_vec()))
                    .is_err()
            {
                break;
            }
        }
    });
    std::thread::spawn(move || {
        for (due, bytes) in rx {
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            if to.write_all(&bytes).is_err() {
                break;
            }
        }
        let _ = to.shutdown(std::net::Shutdown::Write);
    });
}

/// A way to `origin` that is 50 ms long; its port, and how many connections
/// went through it.
fn far_away(origin: u16) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    std::thread::spawn(move || {
        for near in listener.incoming().flatten() {
            counted.fetch_add(1, Ordering::SeqCst);
            let Ok(far) = TcpStream::connect(("127.0.0.1", origin)) else {
                continue;
            };
            let _ = (near.set_nodelay(true), far.set_nodelay(true));
            delayed(near.try_clone().unwrap(), far.try_clone().unwrap());
            delayed(far, near);
        }
    });
    (port, count)
}

fn page(shared: &Arc<Shared>, port: u16, resources: usize) -> Duration {
    let start = Instant::now();
    let go = Arc::new(std::sync::Barrier::new(resources));
    let sends: Vec<_> = (0..resources)
        .map(|at| {
            let (shared, go) = (shared.clone(), go.clone());
            std::thread::spawn(move || {
                go.wait();
                let request = format!("GET /r/{at}?size=2000 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
                let up = send_tls_raw(&shared, "127.0.0.1", port, request.as_bytes());
                let response = up.resp.unwrap_or_else(|| panic!("{at}: {:?}", up.error));
                assert!(response.len() > 2000, "{at}");
            })
        })
        .collect();
    sends.into_iter().for_each(|send| send.join().unwrap());
    start.elapsed()
}

#[test]
#[ignore = "a measurement, not a check"]
fn h2_measure_a_page_and_a_download_50_ms_away() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, connections) = far_away(origin(&shared));
    for round in ["first", "second", "third"] {
        let before = connections.load(Ordering::SeqCst);
        let took = page(&shared, port, 100);
        let opened = connections.load(Ordering::SeqCst) - before;
        println!(
            "100 small resources at once, {round} page: {took:?}, {opened} connections opened"
        );
    }
    // One at a time, as a tool with one thread sends.
    let start = Instant::now();
    for at in 0..20 {
        let request = format!("GET /one/{at}?size=2000 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(
            send_tls_raw(&shared, "127.0.0.1", port, request.as_bytes())
                .resp
                .is_some()
        );
    }
    println!(
        "20 small requests one after the other: {:?}",
        start.elapsed()
    );
    for _ in 0..3 {
        let start = Instant::now();
        let request = b"GET /large?size=52428800 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let up = send_tls_raw(&shared, "127.0.0.1", port, request);
        let response = up.resp.unwrap_or_else(|| panic!("{:?}", up.error));
        assert!(response.len() > 50 << 20);
        let took = start.elapsed();
        let rate = 50.0 / took.as_secs_f64();
        println!("50 MB download: {took:?} ({rate:.0} MB/s)");
    }
    // A download and a page at the same time.
    let download = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let request = b"GET /large?size=52428800 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            let start = Instant::now();
            assert!(
                send_tls_raw(&shared, "127.0.0.1", port, request)
                    .resp
                    .is_some()
            );
            start.elapsed()
        })
    };
    std::thread::sleep(Duration::from_millis(150));
    let before = connections.load(Ordering::SeqCst);
    let took = page(&shared, port, 100);
    let opened = connections.load(Ordering::SeqCst) - before;
    println!("100 small resources during a download: {took:?}, {opened} connections opened");
    println!("that download: {:?}", download.join().unwrap());
}
