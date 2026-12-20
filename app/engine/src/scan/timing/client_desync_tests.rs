use super::*;
use crate::net::Shared;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

const REQ: &str = "GET /a?b=1 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

/// Test waits: the normal pass 300 ms, the pause pass 1.5 s.
const WAITS: Waits = Waits {
    normal: Duration::from_millis(300),
    pause: Duration::from_millis(1500),
};

#[test]
fn the_attack_is_a_form_post_declaring_the_given_length() {
    let a = attack(REQ, REQ.len(), "");
    assert!(a.starts_with("POST /a?b=1 HTTP/1.1\r\nHost: h\r\n"), "{a}");
    assert!(a.ends_with(&format!(
        "Content-Length: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: keep-alive\r\n\r\n",
        REQ.len()
    )));
    assert!(!a.contains("Connection: close"));
    assert!(attack(REQ, 3, "abc").ends_with("\r\n\r\nabc"));
    assert!(!has_body(REQ) && has_body("POST / HTTP/1.1\r\n\r\nx"));
}

#[test]
fn gadgets_are_recognised_as_burp_does() {
    let c = Gadget::Canary {
        path: "aaa".into(),
        header: "bbb".into(),
    };
    assert!(c.request("h").starts_with(
        "GET /aaa?aaa=aaa HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nX: bbb\r\n"
    ));
    assert!(c.matches(b"HTTP/1.1 404 x\r\n\r\nno /aaa here"));
    assert!(
        !c.matches(b"HTTP/1.1 200 x\r\nX: bbb\r\n\r\n/aaa"),
        "an echoed header is not the gadget"
    );
    assert!(Gadget::Robots.matches(b"HTTP/1.1 200 x\r\n\r\nAllow: /"));
    assert!(!Gadget::Robots.matches(b"HTTP/1.1 200 x\r\n\r\nallow: /"));
    assert!(Gadget::Favicon.matches(b"HTTP/1.1 200 x\r\nContent-Type: image/x-icon\r\n\r\n"));
    assert!(!Gadget::Favicon.matches(b"HTTP/1.1 200 x\r\nContent-Type: text/html\r\n\r\nimage/"));
    assert!(Gadget::Sitemap.matches(b"HTTP/1.1 200 x\r\n\r\n<urlset><url>"));
}

#[test]
fn the_wording_follows_the_pass_and_confidence() {
    let firm = detail("/p", false, Confidence::Firm);
    assert!(firm.starts_with("The server is vulnerable to client-side desync attacks. A POST request was sent to the path '/p' with a second request sent as the body."));
    let tentative = detail("/p", false, Confidence::Tentative);
    assert!(tentative.starts_with("The server may be vulnerable"));
    assert!(tentative.ends_with("review the response to 'Request 2' to identify whether it was influenced by the smuggled request."));
    assert!(
        detail("/p", true, Confidence::Firm)
            .ends_with("when the body was sent it was then interpreted as a new request.")
    );
}

#[derive(Clone, Copy)]
enum Server {
    /// Answers each request at once, whatever its Content-Length says.
    IgnoresLength,
    /// Waits for the whole body (never gives up).
    HonoursLength,
    /// Waits for the body this long, then answers 408 and keeps the connection.
    BodyTimeout(u64),
    /// Answers the first request with `Connection: close`, then half-closes
    /// cleanly (a FIN, no reset) and drains whatever else arrives.
    ClosesAfterAnswer,
    /// A WebSocket endpoint that upgrades whatever the method (BurpSy's
    /// `/wsip/ws/feed`): answers the first request at once with 101, one
    /// text frame and a close frame, then half-closes.
    Upgrades,
}

fn serve(kind: Server) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            std::thread::spawn(move || connection(kind, s));
        }
    });
    port
}

fn connection(kind: Server, mut s: TcpStream) {
    if let Server::ClosesAfterAnswer = kind {
        let mut chunk = [0u8; 4096];
        let _ = s.read(&mut chunk);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        let _ = s.shutdown(std::net::Shutdown::Write);
        // Read on until the client goes, so closing never resets the
        // connection: the client sees a clean end of stream.
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        while matches!(s.read(&mut chunk), Ok(n) if n > 0) {}
        return;
    }
    if let Server::Upgrades = kind {
        let mut chunk = [0u8; 4096];
        let _ = s.read(&mut chunk);
        let _ = s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x05hello",
        );
        let _ = s.write_all(b"\x88\x00");
        let _ = s.shutdown(std::net::Shutdown::Write);
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        while matches!(s.read(&mut chunk), Ok(n) if n > 0) {}
        return;
    }
    let long = Some(Duration::from_secs(10));
    let mut buf = Vec::new();
    let mut pending = String::new();
    let mut chunk = [0u8; 4096];
    loop {
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            s.set_read_timeout(long).unwrap();
            match s.read(&mut chunk) {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end + 4);
        let path = head.split(' ').nth(1).unwrap_or("/").to_string();
        let length = head
            .split("\r\n")
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut timed_out = false;
        match kind {
            Server::IgnoresLength | Server::ClosesAfterAnswer | Server::Upgrades => {}
            Server::HonoursLength | Server::BodyTimeout(_) => {
                let wait = match kind {
                    Server::BodyTimeout(ms) => Some(Duration::from_millis(ms)),
                    _ => long,
                };
                s.set_read_timeout(wait).unwrap();
                while buf.len() < length {
                    match s.read(&mut chunk) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        Ok(_) => return,
                        Err(_) => {
                            timed_out = true;
                            break;
                        }
                    }
                }
                if !timed_out {
                    buf.drain(..length);
                }
            }
        }
        let out = if timed_out {
            "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                .to_string()
        } else {
            let body = if path == "/robots.txt" {
                "User-agent: *\nAllow: /\n".to_string()
            } else {
                format!("you asked for {path}")
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            )
        };
        // Answers to requests that are already buffered go out in one
        // write, so the client can read two responses in one read.
        pending.push_str(&out);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            continue;
        }
        if s.write_all(std::mem::take(&mut pending).as_bytes())
            .is_err()
        {
            return;
        }
    }
}

/// The scanner's transport without a scan: [`crate::net::send_pair`] for
/// pairs, [`crate::net::send_raw`] for gadget probes.
struct Net {
    shared: Arc<Shared>,
    port: u16,
}

impl PairSend for Net {
    type Evidence = (String, Vec<u8>);
    fn pair(&mut self, first: &str, second: &str, wait: Duration) -> Option<Pair<Self::Evidence>> {
        let up = crate::net::send_pair(
            &self.shared,
            false,
            "127.0.0.1",
            self.port,
            first.as_bytes(),
            second.as_bytes(),
            wait,
        );
        Some(match (up.first, up.second) {
            (None, _) => Pair::FirstFailed,
            (Some(_), None) => Pair::SecondFailed,
            (Some(r1), Some(r2)) => Pair::Answered {
                e1: (first.to_string(), r1.clone()),
                e2: (second.to_string(), r2.clone()),
                r1,
                r2,
                sent2: up.second_sent.len(),
            },
        })
    }
    fn send(&mut self, request: &str) -> Option<Option<Vec<u8>>> {
        Some(crate::net::send_raw(&self.shared, "127.0.0.1", self.port, request.as_bytes()).resp)
    }
}

type Exchange = (String, Vec<u8>);

fn run(kind: Server) -> (Option<Hit<Exchange>>, GadgetCache) {
    let port = serve(kind);
    let mut net = Net {
        shared: Shared::in_memory(),
        port,
    };
    let mut cache = GadgetCache::default();
    let mut n = 0;
    let mut rnd = |len: usize| {
        n += 1;
        format!("{n:0>len$}")
    };
    let host = format!("127.0.0.1:{port}");
    let original = REQ.replace("Host: h", &format!("Host: {host}"));
    let hit = run_client_desync(&mut net, &original, &host, WAITS, &mut cache, &mut rnd);
    (hit, cache)
}

/// A server that closes the connection after its answer gives request 2
/// nothing: a clean end of stream is no response, so nothing is reported.
/// It used to read as an empty response 2 and raise a tentative issue
/// whenever the close arrived as a FIN rather than a reset (CI on #1452).
#[test]
fn a_server_that_closes_after_answering_is_not_reported() {
    for _ in 0..5 {
        let (hit, _) = run(Server::ClosesAfterAnswer);
        assert!(hit.is_none(), "reported against a closing server");
    }
}

/// A WebSocket endpoint that answers the attack POST with 101 has left
/// HTTP: what follows on the connection is frames, not a request, so
/// nothing is reported (a false positive on BurpSy's `/wsip/ws/feed`).
#[test]
fn a_server_that_switches_protocols_is_not_reported() {
    assert!(switched_protocols(
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
    ));
    assert!(!switched_protocols(b"HTTP/1.1 200 OK\r\n\r\n"));
    let (hit, _) = run(Server::Upgrades);
    assert!(hit.is_none(), "reported against a protocol switch");
}

/// A server that ignores Content-Length on a keep-alive POST answers both
/// requests in the 2 s pass; the canary gadget sent as the body then comes
/// back as the response to request 2: firm.
#[test]
fn a_server_that_ignores_content_length_is_firm() {
    let (hit, _) = run(Server::IgnoresLength);
    let hit = hit.expect("reported");
    assert!(!hit.pause);
    assert_eq!(hit.confidence, Confidence::Firm);
    let (sent1, r1) = &hit.e1;
    assert!(sent1.starts_with("POST /a?b=1 HTTP/1.1"));
    assert!(
        sent1.contains("GET /"),
        "the gadget is request 1's body: {sent1}"
    );
    assert!(
        String::from_utf8_lossy(&hit.e2.1).contains("you asked for /0"),
        "request 2 got the gadget's answer"
    );
    assert!(String::from_utf8_lossy(r1).contains("you asked for /a?b=1"));
}

/// A server that waits for the body past the normal wait, then times out,
/// answers and keeps the connection: the pause pass finds it, and the gadget
/// sent after the pause comes back to request 2.
#[test]
fn a_server_that_times_out_waiting_for_the_body_is_found_by_the_pause_pass() {
    let (hit, _) = run(Server::BodyTimeout(600));
    let hit = hit.expect("reported");
    assert!(hit.pause);
    assert_eq!(hit.confidence, Confidence::Firm);
    assert!(String::from_utf8_lossy(&hit.e1.1).starts_with("HTTP/1.1 408"));
    assert!(String::from_utf8_lossy(&hit.e2.1).contains("you asked for /0"));
}

/// A server that honours Content-Length leaves request 1 waiting in both
/// passes: nothing is reported.
#[test]
fn a_server_that_honours_content_length_is_not_reported() {
    let (hit, cache) = run(Server::HonoursLength);
    assert!(hit.is_none());
    assert!(
        !cache.looked_up_for_test(),
        "no gadget lookup without an answered pair"
    );
}
