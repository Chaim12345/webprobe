//! #1803: requests to one server share an HTTP/2 connection, through the
//! send path every tool uses.

use super::*;
use rustls::StreamOwned;
use std::time::Instant;

/// A loopback TLS server that speaks the protocols in `alpn`. Over HTTP/2
/// it answers each request with its path, after the milliseconds a
/// `wait=N` in the path asks for. Returns its port and how many
/// connections it has accepted.
pub(crate) fn lab(shared: &Shared, alpn: &[&str]) -> (u16, Arc<AtomicUsize>) {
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
    let kind = if path.starts_with("/events") {
        "Content-Type: text/event-stream\r\n"
    } else {
        ""
    };
    format!(
        "HTTP/1.1 200 OK\r\n{kind}Content-Length: {}\r\n\r\n{path}",
        path.len()
    )
    .into_bytes()
}

fn serve_one(stream: TcpStream, config: Arc<rustls::ServerConfig>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let socket = stream.try_clone().ok();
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
        let handler: webprobe_h2::h2_server::Handler = Arc::new(move |request, mut out| {
            // As a firewall does for a request it does not like.
            if request.starts_with(b"GET /close ") {
                let _ = socket
                    .as_ref()
                    .map(|s| s.shutdown(std::net::Shutdown::Both));
                return;
            }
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

fn get_as(shared: &Arc<Shared>, tool: &'static str, port: u16, path: &'static str) -> Upstream {
    let _tool = tool_scope(tool);
    get(shared, &SendContext::capture(), port, path)
}

fn in_thread(
    shared: &Arc<Shared>,
    tool: &'static str,
    port: u16,
    path: &'static str,
) -> std::thread::JoinHandle<Upstream> {
    let shared = shared.clone();
    std::thread::spawn(move || get_as(&shared, tool, port, path))
}

/// A stopped scan ends the Scanner's requests at once. They are streams of
/// a connection Intruder uses too, and Intruder's request goes on.
#[test]
fn a_stopped_scan_ends_its_streams_and_leaves_the_connection_to_the_others() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, accepted) = lab(&shared, &["h2"]);
    assert!(get_as(&shared, "Intruder", port, "/first").resp.is_some());
    let scanner = in_thread(&shared, "Scanner", port, "/scan?wait=5000");
    let intruder = in_thread(&shared, "Intruder", port, "/mine?wait=1200");
    // Both are on their way as streams of the one connection.
    std::thread::sleep(Duration::from_millis(300));
    assert!(super::send_abort::abort_scanner_sends(&shared) > 0);
    let start = Instant::now();
    let stopped = scanner.join().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert!(stopped.resp.is_none(), "cut short");
    assert!(stopped.error.unwrap().contains("stopped"));
    let mine = intruder.join().unwrap();
    assert!(mine.resp.unwrap().ends_with(b"/mine?wait=1200"));
    // And the connection carries the next request.
    assert!(get_as(&shared, "Scanner", port, "/next").resp.is_some());
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// Scanner and Intruder do not share a connection with the proxy, Repeater
/// and the rest: what a server does to a connection for an attack request
/// does not reach the pages a user loads.
#[test]
fn attack_tools_have_connections_of_their_own() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, accepted) = lab(&shared, &["h2"]);
    for tool in ["Proxy", "Repeater", "Target"] {
        assert!(get_as(&shared, tool, port, "/by-hand").resp.is_some());
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    for tool in ["Scanner", "Intruder", "Scanner"] {
        assert!(get_as(&shared, tool, port, "/attack").resp.is_some());
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert_eq!(shared.egress.h2_pool.lock().len(), 2);
}

/// The same under a scan (#2162): what the others of the connection ask is
/// asked again, and the one it was closed for has no answer.
#[test]
fn a_scan_repeats_the_requests_that_another_ones_payload_cut() {
    let shared = Shared::in_memory();
    let run = shared.scan.run();
    run.reuse_connections.store(true, Ordering::SeqCst);
    let (port, accepted) = lab(&shared, &["h2"]);
    let scan = |path: &str| {
        let _tool = crate::net::tool_scope("Scanner");
        let raw = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        crate::resource_pool::pooled_exchange(&shared, true, "127.0.0.1", port, raw.as_bytes())
    };
    assert!(scan("/first").resp.is_some());
    assert!(scan("/second").resp.is_some());
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "they share one");
    std::thread::scope(|scope| {
        let scan = &scan;
        let others: Vec<_> = (0..3)
            .map(|_| scope.spawn(move || scan("/payload?wait=1500")))
            .collect();
        std::thread::sleep(Duration::from_millis(400));
        assert!(scan("/close").resp.is_none());
        for other in others {
            let up = other.join().unwrap();
            assert!(up.resp.is_some(), "{:?}", up.error);
        }
    });
}

/// A server (or a firewall before it) answers one request by closing the
/// connection, and every request on it fails. For a while after that the
/// requests to that server each have a connection, so that the one that
/// causes it fails alone.
#[test]
fn after_a_connection_was_cut_under_several_requests_they_go_apart() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, accepted) = lab(&shared, &["h2"]);
    assert!(get_as(&shared, "Intruder", port, "/first").resp.is_some());
    let others: Vec<_> = (0..3)
        .map(|_| in_thread(&shared, "Intruder", port, "/payload?wait=3000"))
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    // The lab closes the connection for this one.
    assert!(get_as(&shared, "Intruder", port, "/close").resp.is_none());
    for other in others {
        let cut = other.join().unwrap();
        assert!(cut.resp.is_none(), "an error that is not its own");
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(shared.egress.h2_pool.lock().len(), 0);
    // Apart now: three requests, three connections, and the one that the
    // server closes takes nobody with it.
    let others: Vec<_> = (0..2)
        .map(|_| in_thread(&shared, "Intruder", port, "/payload?wait=600"))
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    assert!(get_as(&shared, "Intruder", port, "/close").resp.is_none());
    for other in others {
        assert!(other.join().unwrap().resp.is_some(), "not cut this time");
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 4);
    // The other tools' lane is as it was.
    assert!(get_as(&shared, "Repeater", port, "/by-hand").resp.is_some());
    assert!(get_as(&shared, "Repeater", port, "/by-hand").resp.is_some());
    assert_eq!(accepted.load(Ordering::SeqCst), 5);
    assert_eq!(shared.egress.h2_pool.lock().len(), 1);
}

/// A server that does not answer the handshake: the requests sent together
/// fail together, after one timeout, not one after another.
#[test]
fn requests_to_a_server_that_cannot_be_reached_fail_together() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    // Accepts connections and says nothing.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let held: Vec<_> = listener.incoming().flatten().collect();
        drop(held);
    });
    let start = Instant::now();
    let sends: Vec<_> = (0..8)
        .map(|_| {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let mut ctx = SendContext::capture();
                ctx.task_timeouts.1 = Some(700);
                get(&shared, &ctx, port, "/unreachable")
            })
        })
        .collect();
    for send in sends {
        assert!(send.join().unwrap().resp.is_none());
    }
    // One after another they would take more than five seconds.
    let took = start.elapsed();
    assert!(took < Duration::from_millis(2_800), "{took:?}");
}

/// A connection that is gone without a word: one request finds out by its
/// timeout, and the next goes to a new connection, not to the dead one.
#[test]
fn a_connection_that_went_silent_is_not_used_again() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (origin, _) = lab(&shared, &["h2"]);
    // A way to the lab that can be cut without a close: what is on a
    // connection when it is cut goes nowhere from then on.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let cut = Arc::new(AtomicUsize::new(0));
    let (cuts, accepted) = (cut.clone(), Arc::new(AtomicUsize::new(0)));
    let count = accepted.clone();
    std::thread::spawn(move || {
        for near in listener.incoming().flatten() {
            let number = count.fetch_add(1, Ordering::SeqCst) + 1;
            let far = TcpStream::connect(("127.0.0.1", origin)).unwrap();
            for (mut from, mut to) in [
                (near.try_clone().unwrap(), far.try_clone().unwrap()),
                (far, near),
            ] {
                let cuts = cuts.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 16 * 1024];
                    while let Ok(n) = from.read(&mut buf) {
                        if n == 0 || cuts.load(Ordering::SeqCst) >= number {
                            // Cut: read on and pass nothing.
                            if n == 0 {
                                break;
                            }
                            continue;
                        }
                        if to.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });
    let mut ctx = SendContext::capture();
    ctx.task_timeouts.1 = Some(400);
    assert!(get(&shared, &ctx, port, "/first").resp.is_some());
    cut.store(1, Ordering::SeqCst);
    let start = Instant::now();
    assert!(get(&shared, &ctx, port, "/lost").resp.is_none());
    // The next one does not wait on the dead connection.
    assert!(get(&shared, &ctx, port, "/second").resp.is_some());
    assert!(get(&shared, &ctx, port, "/third").resp.is_some());
    let took = start.elapsed();
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    assert_eq!(accepted.load(Ordering::SeqCst), 2, "one new connection");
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

/// #2077: a streamed answer is kept as HTTP/2 too. The client gets HTTP/1.1.
#[test]
fn a_streamed_http2_answer_is_kept_as_http2_and_sent_as_http1() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, _) = lab(&shared, &["h2"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut accepted, _) = listener.accept().unwrap();
    let request = format!("GET /events HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
    engine::upstream_and_deliver(
        &shared,
        &mut accepted,
        request.into_bytes(),
        port,
        true,
        ReqState::default(),
        None,
    );
    drop(accepted);
    let mut seen = Vec::new();
    client.read_to_end(&mut seen).unwrap();
    let seen = String::from_utf8(seen).unwrap();
    assert!(seen.starts_with("HTTP/1.1 200 OK\r\n"), "{seen}");
    assert!(
        seen.contains("\r\nTransfer-Encoding: chunked\r\n"),
        "{seen}"
    );
    let kept = shared.history.snapshot();
    let raw = kept[0].resp_raw.as_ref().expect("a stored response");
    assert!(raw.starts_with(b"HTTP/2 200 OK\r\n"));
    assert!(raw.ends_with(b"\r\n\r\n/events"));
}
