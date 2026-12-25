//! Interim responses (UG-13): what is stored is the final response, and the
//! heads that came before it are kept beside it. The Proxy's client gets them
//! as the server sent them (#2158).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;

use webprobe_core::net::{self, Shared, handle_conn, interim, read_request};
use webprobe_core::tool_settings;

mod test_support;

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
const HINTS: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
const PAGE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\n<title>final</title>";
const EVENTS: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 9\r\n\r\ndata: 1\n\n";

fn suite() -> Arc<Shared> {
    let shared = test_support::shared();
    shared.intercept.on.store(false, Ordering::SeqCst);
    shared
}

/// A server for one request: reads it whole, then sends `parts` with a pause
/// before each but the first.
fn origin(parts: &[&[u8]], pause: Duration) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let parts: Vec<Vec<u8>> = parts.iter().map(|p| p.to_vec()).collect();
    let worker = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        read_request(&mut s).unwrap();
        for (n, part) in parts.iter().enumerate() {
            if n > 0 {
                std::thread::sleep(pause);
            }
            s.write_all(part).unwrap();
        }
    });
    (port, worker)
}

/// A request through the proxy to a server that answers with `parts`: what
/// the client got.
fn browse(shared: &Arc<Shared>, parts: &[&[u8]]) -> Vec<u8> {
    let (port, server) = origin(parts, Duration::from_millis(30));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let proxy = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_conn(shared, s);
        })
    };
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let request = format!(
        "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    proxy.join().unwrap();
    server.join().unwrap();
    got
}

fn send(shared: &Shared, port: u16) -> net::Upstream {
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    net::send_raw(shared, "127.0.0.1", port, request.as_bytes())
}

#[test]
fn the_stored_response_is_the_final_one_and_the_interim_heads_are_beside_it() {
    let shared = suite();
    let got = browse(&shared, &[CONTINUE, HINTS, PAGE]);
    assert_eq!(got, [CONTINUE, HINTS, PAGE].concat(), "in this order");
    let rows = shared.history.snapshot();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].resp_raw.as_deref(), Some(PAGE));
    assert_eq!(
        (rows[0].status.as_str(), rows[0].title.as_str()),
        ("200", "final")
    );
    let heads = interim::of_history(&shared, rows[0].id).expect("heads are kept");
    assert_eq!(&heads[..], [CONTINUE, HINTS].concat());
    assert_eq!(interim::summary(&heads), "100 Continue, 103 Early Hints");
}

#[test]
fn an_exchange_without_interim_responses_keeps_nothing() {
    let shared = suite();
    browse(&shared, &[PAGE]);
    assert_eq!(shared.history.len(), 1);
    assert!(interim::all(&shared).is_empty());
}

#[test]
fn an_interim_head_split_across_reads_is_put_together() {
    let shared = suite();
    let (last, page) = PAGE.split_at(9);
    let end = [&b"\n"[..], last].concat();
    let got = browse(&shared, &[b"HTTP/1.1 10", b"0 Continue\r\n\r", &end, page]);
    assert_eq!(got, [CONTINUE, PAGE].concat(), "passed on whole");
    let id = shared.history.snapshot()[0].id;
    assert_eq!(interim::of_history(&shared, id).as_deref(), Some(CONTINUE));
}

#[test]
fn a_streaming_response_keeps_its_interim_heads_too() {
    let shared = suite();
    let got = browse(&shared, &[CONTINUE, EVENTS]);
    assert_eq!(got, [CONTINUE, EVENTS].concat());
    let row = &shared.history.snapshot()[0];
    assert_eq!(row.status, "200");
    assert_eq!(
        interim::of_history(&shared, row.id).as_deref(),
        Some(CONTINUE)
    );
}

#[test]
fn nothing_is_kept_when_the_project_says_so() {
    let shared = suite();
    let mut tools = tool_settings::get(&shared);
    tools.keep_interim_responses = false;
    tool_settings::set(&shared, tools);
    assert_eq!(browse(&shared, &[CONTINUE, PAGE]), PAGE);
    assert!(interim::all(&shared).is_empty());
}

#[test]
fn switching_protocols_is_a_final_response() {
    let upgrade: &[u8] =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n";
    let shared = suite();
    let (port, server) = origin(&[upgrade], Duration::ZERO);
    let up = send(&shared, port);
    server.join().unwrap();
    assert_eq!(up.resp.as_deref(), Some(upgrade), "{:?}", up.error);
    assert!(up.interim.is_empty());
}

/// The server waits 400 ms between the two, so a first byte taken at the
/// interim head would come long before 300 ms.
#[test]
fn the_first_byte_is_timed_at_the_final_response() {
    let shared = suite();
    let (port, server) = origin(&[CONTINUE, PAGE], Duration::from_millis(400));
    let up = send(&shared, port);
    server.join().unwrap();
    assert_eq!(up.resp.as_deref(), Some(PAGE), "{:?}", up.error);
    assert_eq!(up.interim, CONTINUE);
    let start = up.timing.and_then(|t| t.start_nanos).expect("timed");
    assert!(start >= 300_000_000, "{start} ns");
}
