//! A client that sends `Expect: 100-continue` holds its body back until it is
//! told to go on. The proxy reads a request whole before it sends it on, so
//! it is the proxy that has to say so.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;

use webprobe_core::net::{handle_conn, read_request, read_response_head};

mod test_support;

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const BODY: &[u8] = b"a=1&b=2";

/// The read timeouts bound every wait: a proxy that leaves the client
/// waiting fails the test instead of hanging it.
#[test]
fn a_client_that_waits_for_a_100_is_told_to_go_on_by_the_proxy() {
    let shared = test_support::shared();
    shared.intercept.on.store(false, Ordering::SeqCst);

    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let request = read_request(&mut s).unwrap();
        s.write_all(&[CONTINUE, ANSWER].concat()).unwrap();
        request
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let worker = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let (s, _) = proxy.accept().unwrap();
            handle_conn(shared, s);
        })
    };

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let head = format!(
        "POST http://127.0.0.1:{port}/form HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Content-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
        BODY.len()
    );
    client.write_all(head.as_bytes()).unwrap();
    let go_on = read_response_head(&mut client).expect("an answer before the body");
    assert_eq!(go_on, CONTINUE);

    client.write_all(BODY).unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    worker.join().unwrap();
    assert!(server.join().unwrap().ends_with(BODY));
    // The server's own 100 is not a second one for the client.
    assert_eq!(got, ANSWER);
    let rows = shared.history.snapshot();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "200");
}
