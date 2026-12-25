//! #1803: requests to one server share an HTTP/2 connection, through the
//! send path every tool uses.

use super::*;
use rustls::StreamOwned;
use std::time::Instant;

/// A loopback TLS server that speaks the protocols in `alpn`. Over HTTP/2
/// it answers each request with its path, after the milliseconds a
/// `wait=N` in the path asks for. Returns its port and how many
/// connections it has accepted.
fn lab(shared: &Shared, alpn: &[&str]) -> (u16, Arc<AtomicUsize>) {
    let alpn = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let config = (shared.mitm)
        .server_config_with_alpn("localhost", alpn)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let config = config.clone();
            std::thread::spawn(move || serve_one(stream, config));
        }
    });
    (port, accepted)
}

fn answer_to(request: &[u8]) -> Vec<u8> {
    let line = request.split(|b| *b == b'\r').next().unwrap_or_default();
    let path = line.split(|b| *b == b' ').nth(1).unwrap_or_default();
    let path = String::from_utf8_lossy(path);
    if let Some(ms) = path.split("wait=").nth(1) {
        std::thread::sleep(Duration::from_millis(ms.parse().unwrap_or(0)));
    }
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}",
        path.len()
    )
    .into_bytes()
}

fn serve_one(stream: TcpStream, config: Arc<rustls::ServerConfig>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let Ok(conn) = rustls::ServerConnection::new(config) else {
        return;
    };
    let mut tls = StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        if tls.conn.complete_io(&mut tls.sock).is_err() {
            return;
        }
    }
    if tls.conn.alpn_protocol() == Some(b"h2".as_slice()) {
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(20)));
        let handler: webprobe_h2::h2_server::Handler = Arc::new(|request, mut out| {
            let _ = out.write_all(&answer_to(&request));
        });
        webprobe_h2::h2_server::serve(&mut tls, handler);
        return;
    }
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while tls.read_exact(&mut byte).is_ok() {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            let answer = answer_to(&std::mem::take(&mut head));
            if tls.write_all(&answer).and_then(|()| tls.flush()).is_err() {
                return;
            }
        }
    }
}

fn get(shared: &Shared, ctx: &SendContext, port: u16, path: &str) -> Upstream {
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    send_tls_raw_with(shared, ctx, "127.0.0.1", port, request.as_bytes(), None)
}

/// `n` requests sent at the same moment, each answered after `wait` ms;
/// how long all of them took.
fn burst(shared: &Arc<Shared>, port: u16, n: usize, wait: u64) -> Duration {
    let start = Instant::now();
    let go = Arc::new(std::sync::Barrier::new(n));
    let sends: Vec<_> = (0..n)
        .map(|at| {
            let (shared, go) = (shared.clone(), go.clone());
            std::thread::spawn(move || {
                go.wait();
                let path = format!("/item/{at}?wait={wait}");
                let up = get(&shared, &SendContext::capture(), port, &path);
                let response = up.resp.unwrap_or_else(|| panic!("{at}: {:?}", up.error));
                assert!(response.ends_with(path.as_bytes()), "{at}");
            })
        })
        .collect();
    sends.into_iter().for_each(|send| send.join().unwrap());
    start.elapsed()
}

#[test]
fn requests_sent_together_to_a_new_server_share_one_connection() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, accepted) = lab(&shared, &["h2", "http/1.1"]);
    let took = burst(&shared, port, 40, 300);
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "one connection");
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 1);
    // One after the other they would take twelve seconds.
    assert!(took < Duration::from_secs(5), "{took:?}");
    // The next ones use it too.
    burst(&shared, port, 10, 0);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(shared.egress.h2_pool.lock().len(), 1);
}

#[test]
fn past_the_servers_stream_limit_a_further_connection_is_opened() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, accepted) = lab(&shared, &["h2"]);
    // The server's settings are in after one exchange.
    burst(&shared, port, 1, 0);
    let limit = webprobe_h2::h2_server::MAX_CONCURRENT_STREAMS;
    let took = burst(&shared, port, limit + 30, 700);
    assert_eq!(accepted.load(Ordering::SeqCst), 2, "one more, not thirty");
    assert!(took < Duration::from_secs(6), "{took:?}");
    assert_eq!(shared.egress.h2_pool.lock().len(), 2);
}

#[test]
fn requests_to_an_http1_server_each_have_a_connection_and_do_not_queue() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, accepted) = lab(&shared, &["http/1.1"]);
    // The first burst learns that the server speaks HTTP/1.
    burst(&shared, port, 8, 0);
    let before = accepted.load(Ordering::SeqCst);
    let took = burst(&shared, port, 8, 400);
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    assert!(accepted.load(Ordering::SeqCst) <= before + 8);
    assert_eq!(shared.egress.h2_pool.lock().len(), 0);
}

/// A stopped scan ends the Scanner's requests at once. They are streams of
/// a connection another tool uses too, and that tool's request goes on.
#[test]
fn a_stopped_scan_ends_its_streams_and_leaves_the_connection_to_the_others() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, accepted) = lab(&shared, &["h2"]);
    burst(&shared, port, 1, 0);
    let scanner = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let _tool = tool_scope("Scanner");
            get(&shared, &SendContext::capture(), port, "/scan?wait=5000")
        })
    };
    let repeater = {
        let shared = shared.clone();
        std::thread::spawn(move || get(&shared, &SendContext::capture(), port, "/mine?wait=900"))
    };
    let until = Instant::now() + Duration::from_secs(5);
    while super::send_abort::abort_scanner_sends(&shared) == 0 {
        assert!(Instant::now() < until, "the send registered itself");
        std::thread::sleep(Duration::from_millis(10));
    }
    let start = Instant::now();
    let stopped = scanner.join().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert!(stopped.resp.is_none(), "cut short");
    assert!(stopped.error.unwrap().contains("stopped"));
    let mine = repeater.join().unwrap();
    assert!(mine.resp.unwrap().ends_with(b"/mine?wait=900"));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    // And the connection carries the next request.
    burst(&shared, port, 1, 0);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A request waits for its own response no longer than its sender's
/// timeout, whatever else the connection is carrying.
#[test]
fn a_request_times_out_alone() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, accepted) = lab(&shared, &["h2"]);
    burst(&shared, port, 1, 0);
    let patient = {
        let shared = shared.clone();
        std::thread::spawn(move || get(&shared, &SendContext::capture(), port, "/long?wait=1500"))
    };
    let mut ctx = SendContext::capture();
    ctx.task_timeouts.1 = Some(300);
    let start = Instant::now();
    let hasty = get(&shared, &ctx, port, "/never?wait=6000");
    assert!(hasty.resp.is_none() && start.elapsed() < Duration::from_secs(2));
    assert!(
        patient
            .join()
            .unwrap()
            .resp
            .unwrap()
            .ends_with(b"wait=1500")
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}
