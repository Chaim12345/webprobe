//! How soon the connection loop passes a handler's answer on (#1803).

use super::*;
use std::net::{TcpListener, TcpStream};
use std::time::Instant;

/// [`serve`] on a loopback socket; an HTTP/2 client on the other end.
fn client(handler: Handler) -> crate::h2::Conn<TcpStream> {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut s, _) = l.accept().unwrap();
    s.set_nonblocking(true).unwrap();
    s.set_nodelay(true).unwrap();
    client.set_nodelay(true).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    webprobe_support::util::spawn_contained("h2_test", move || serve(&mut s, handler));
    crate::h2::Conn::new(client)
}

fn get(c: &mut crate::h2::Conn<TcpStream>) {
    let raw = b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n";
    let req = crate::h2::request_from_raw(raw, "https").unwrap();
    let resp = c.exchange(&req, None).expect("an answer");
    assert!(resp.ends_with(b"\r\n\r\nok"));
}

/// The connection loop waits longer the longer nothing comes, but a
/// handler's answer ends that wait. The shortest of five delays, so a busy
/// machine does not decide.
#[test]
fn an_answer_is_passed_on_without_the_idle_wait() {
    let answered = Arc::new(std::sync::Mutex::new(Instant::now()));
    let at = answered.clone();
    let mut c = client(Arc::new(move |_, mut out| {
        // By now the loop waits its longest time between two looks.
        std::thread::sleep(Duration::from_millis(40));
        *at.lock().unwrap() = Instant::now();
        let _ = out.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    }));
    let shortest = (0..5)
        .map(|_| {
            get(&mut c);
            answered.lock().unwrap().elapsed()
        })
        .min()
        .unwrap();
    assert!(shortest < Duration::from_millis(8), "{shortest:?}");
}
