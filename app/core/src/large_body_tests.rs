//! #1826 through the real proxy: bodies over the size it holds. The limit is
//! set low, so a body of a few hundred kilobytes is a large one.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::streaming_tests::{history_entry, proxy};
use crate::net::{Shared, set_body_limit};

const LIMIT: usize = 64 * 1024;
const PIECE: usize = 48 * 1024;

fn proxy_with_limit() -> Arc<Shared> {
    let shared = proxy();
    set_body_limit(&shared, LIMIT);
    shared
}

/// A body whose bytes tell where they belong, in pieces of [`PIECE`].
fn pieces(n: usize) -> Vec<Vec<u8>> {
    let body: Vec<u8> = (0..n * PIECE / 4)
        .flat_map(|i| (i as u32).to_be_bytes())
        .collect();
    body.chunks(PIECE).map(<[u8]>::to_vec).collect()
}

fn read_head(r: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        r.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    String::from_utf8(head).unwrap()
}

fn body_of(message: &[u8]) -> &[u8] {
    &message[crate::util::find_head_end(message).unwrap()..]
}

fn logged(shared: &Shared, text: &str) -> usize {
    let events = shared.events.lock();
    events.iter().filter(|l| l.contains(text)).count()
}

struct Handler;
impl crate::ext_host::ProxyHooks for Handler {
    fn extension_name(&self) -> &str {
        "handler"
    }
}

/// A server for one upload: reads its head, then its body as `chunked` says,
/// and answers with how much came. The head and the body are handed over.
fn upload_server(chunked: bool) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let (mut s, tx) = (s.unwrap(), tx.clone());
            // Each on its own: an idle connection stays open.
            std::thread::spawn(move || {
                let mut taken = Vec::new();
                loop {
                    let mut buf = [0u8; 16 * 1024];
                    let n = s.read(&mut buf).unwrap_or(0);
                    taken.extend_from_slice(&buf[..n]);
                    // What has come so far, for a test that follows the upload.
                    let _ = tx.send(buf[..n].to_vec());
                    let Some(head) = crate::util::find_head_end(&taken) else {
                        if n == 0 {
                            break;
                        }
                        continue;
                    };
                    let ended = if chunked {
                        taken.ends_with(b"\r\n0\r\n\r\n")
                    } else {
                        let parts = crate::util::parse_http(&taken[..head]);
                        let len = crate::util::get_header(&parts.headers, "Content-Length");
                        taken.len() >= head + len.map_or(0, |v| v.trim().parse().unwrap())
                    };
                    if ended {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone");
                        taken.clear();
                    } else if n == 0 {
                        break;
                    }
                }
            });
        }
    });
    (port, rx)
}

fn upload_client(shared: &Shared, port: u16, path: &str, headers: &str) -> TcpStream {
    let to = shared.listen.proxy_port.load(Ordering::SeqCst);
    let mut c = TcpStream::connect(("127.0.0.1", to)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    write!(
        c,
        "POST http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{headers}\r\n"
    )
    .unwrap();
    c
}

/// Bytes at the server until there are `n` or the test's time is up.
fn arrived(rx: &std::sync::mpsc::Receiver<Vec<u8>>, n: usize) -> Vec<u8> {
    let mut all = Vec::new();
    while all.len() < n {
        all.extend(rx.recv_timeout(Duration::from_secs(30)).unwrap());
    }
    all
}

/// An upload reaches the server while the client still sends it, whole, and
/// the connection serves the next request. History keeps the first part.
#[test]
fn an_upload_over_the_limit_arrives_whole_and_as_it_comes() {
    let body = pieces(5).concat();
    for chunked in [false, true] {
        let shared = proxy_with_limit();
        let (port, server) = upload_server(chunked);
        let (headers, sent) = if chunked {
            let mut sent = Vec::new();
            for piece in body.chunks(PIECE) {
                sent.extend(format!("{:x}\r\n", piece.len()).into_bytes());
                sent.extend([piece, b"\r\n"].concat());
            }
            sent.extend(b"0\r\n\r\n");
            ("Transfer-Encoding: chunked\r\n".to_string(), sent)
        } else {
            (format!("Content-Length: {}\r\n", body.len()), body.clone())
        };
        let mut c = upload_client(&shared, port, "/up", &headers);
        c.write_all(&sent[..2 * PIECE]).unwrap();
        // The rest is not sent yet, and the first part is there.
        let mut got = arrived(&server, 2 * PIECE);
        // A second request rides behind the body.
        let next =
            format!("GET /next HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\n");
        let next = if chunked { String::new() } else { next };
        c.write_all(&[&sent[2 * PIECE..], next.as_bytes()].concat())
            .unwrap();
        let head = read_head(&mut c);
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        let mut done = [0u8; 4];
        c.read_exact(&mut done).unwrap();
        assert_eq!(&done, b"done");
        while !got.windows(4).any(|w| w == b"\r\n\r\n") || body_of(&got).len() < sent.len() {
            got.extend(server.recv_timeout(Duration::from_secs(30)).unwrap());
        }
        assert!(body_of(&got)[..sent.len()] == sent, "chunked: {chunked}");
        if !chunked {
            let head = read_head(&mut c);
            assert!(
                head.starts_with("HTTP/1.1 200 "),
                "the next request: {head}"
            );
            history_entry(&shared, "/next");
        }
        let row = history_entry(&shared, "/up");
        let note = row.note.unwrap_or_default();
        let said = format!("stored body cut, the first {LIMIT} of {} bytes", body.len());
        assert!(note.contains(&said), "{note}");
        assert!(body_of(&row.req_raw) == &body[..LIMIT]);
        assert_eq!(row.status, "200");
        assert!(row.orig_req.is_none(), "nothing changed the request");
    }
}

/// A pooled connection may have been closed by the server, and an upload
/// cannot be sent twice: it gets a new one.
#[test]
fn an_upload_does_not_take_a_pooled_connection() {
    let shared = proxy_with_limit();
    let (port, _server) = upload_server(false);
    let mut c = upload_client(&shared, port, "/first", "Content-Length: 0\r\n");
    let answer = |c: &mut TcpStream| {
        assert!(read_head(c).starts_with("HTTP/1.1 200 "));
        c.read_exact(&mut [0u8; 4]).unwrap();
    };
    answer(&mut c);
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 1);
    let body = pieces(3).concat();
    let length = format!("Content-Length: {}\r\n", body.len());
    let mut c = upload_client(&shared, port, "/up", &length);
    c.write_all(&body).unwrap();
    answer(&mut c);
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 2);
    assert_eq!(shared.conn.pool_hits.load(Ordering::SeqCst), 0);
}

/// A client that asks first is told to go on, and one that leaves in the
/// middle ends the upload at the server too.
#[test]
fn an_upload_is_asked_for_and_can_be_given_up() {
    let shared = proxy_with_limit();
    let (port, server) = upload_server(false);
    let headers = "Expect: 100-continue\r\nContent-Length: 999999\r\n";
    let mut c = upload_client(&shared, port, "/gone", headers);
    assert_eq!(read_head(&mut c), "HTTP/1.1 100 Continue\r\n\r\n");
    c.write_all(&vec![b'x'; 5000]).unwrap();
    let got = arrived(&server, 5000);
    assert!(got.starts_with(b"POST /gone HTTP/1.1\r\n"));
    c.shutdown(std::net::Shutdown::Both).unwrap();
    // The server reads the end of its connection.
    while !server
        .recv_timeout(Duration::from_secs(30))
        .unwrap()
        .is_empty()
    {}
    let note = history_entry(&shared, "/gone").note.unwrap_or_default();
    assert!(
        note.contains("the client closed before the body ended"),
        "{note}"
    );
    assert!(note.contains("not passed on to the end"), "{note}");
}

/// A server that answers without reading the body, as one that refuses it
/// by its size does: the client has that answer.
#[test]
fn an_early_answer_to_an_upload_reaches_the_client() {
    let shared = proxy_with_limit();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        read_head(&mut s);
        let _ = s.write_all(b"HTTP/1.1 413 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = s.shutdown(std::net::Shutdown::Write);
        // Take the rest without a word, as servers do so that the answer
        // is not lost to a reset.
        let _ = std::io::copy(&mut s, &mut std::io::sink());
    });
    let body = pieces(3).concat();
    let headers = format!("Content-Length: {}\r\n", body.len());
    let mut c = upload_client(&shared, port, "/early", &headers);
    c.write_all(&body).unwrap();
    assert!(read_head(&mut c).starts_with("HTTP/1.1 413 No\r\n"));
}

/// What needs the whole request cannot have it: the client is answered 413,
/// and the event log and the history row say why.
#[test]
fn a_large_request_that_is_needed_whole_is_refused() {
    let intercept = |shared: &Shared| shared.intercept.on.store(true, Ordering::SeqCst);
    let replace = |shared: &Shared| {
        let mut rule = crate::rules::MrRule::new(crate::rules::MrScope::RequestBody);
        (rule.match_, rule.replacement) = ("a".into(), "b".into());
        let rules = crate::rules::CompiledMrRules::new(vec![rule]);
        *shared.mr.request.lock() = Arc::new(rules);
    };
    // Whether a rule on the body selects the request cannot be told.
    let body_rule = |shared: &Shared| {
        use crate::intercept_rules::{CompiledInterceptRules, InterceptRule, Kind, Operator};
        shared.intercept.on.store(true, Ordering::SeqCst);
        *shared.intercept.rules.lock() = CompiledInterceptRules::new(vec![InterceptRule {
            enabled: true,
            operator: Operator::And,
            kind: Kind::Body,
            negate: false,
            condition: "not in it".into(),
        }]);
    };
    let length = |shared: &Shared| {
        let mut rule = crate::rules::MrRule::new(crate::rules::MrScope::RequestHeader);
        (rule.match_, rule.replacement) = ("Content-Length: 1".into(), "Content-Length: 2".into());
        let rules = crate::rules::CompiledMrRules::new(vec![rule]);
        *shared.mr.request.lock() = Arc::new(rules);
    };
    let session = |shared: &Shared| {
        shared.session.rules.lock().push(crate::net::SessionRule {
            enabled: true,
            action: "run macro".into(),
            host_match: "127.0.0.1".into(),
            tools: vec!["Proxy".into()],
            ..crate::net::SessionRule::new()
        });
    };
    let extension = |shared: &Shared| {
        crate::ext_host::with_host(shared, |host| {
            let loaded = crate::ext_host::LoadedExtension::new(Handler);
            host.extensions.push(loaded);
        });
    };
    type Setup<'a> = &'a dyn Fn(&Shared);
    let cases: [(Setup, &str); 6] = [
        (&intercept, "request interception"),
        (&body_rule, "request interception"),
        (&replace, "match and replace"),
        (&length, "a rule that changes the length header"),
        (&session, "a session handling rule"),
        (&extension, "an extension"),
    ];
    let body = pieces(3).concat();
    let chunked = [
        format!("{:x}\r\n", body.len()).as_bytes(),
        &body,
        b"\r\n0\r\n\r\n",
    ]
    .concat();
    for (setup, needs) in cases {
        for (headers, sent) in [
            (format!("Content-Length: {}\r\n", body.len()), &body),
            ("Transfer-Encoding: chunked\r\n".to_string(), &chunked),
        ] {
            if needs.contains("length header") && headers.starts_with('T') {
                continue;
            }
            let shared = proxy_with_limit();
            setup(&shared);
            // Port 9 is not answered: the request must not get that far.
            let mut c = upload_client(&shared, 9, "/up", &headers);
            // All of it first: the answer must not be lost to a reset.
            c.write_all(sent).unwrap();
            let mut answer = String::new();
            c.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with("HTTP/1.1 413 "), "{needs}: {answer}");
            assert!(answer.contains(needs), "{needs}: {answer}");
            assert_eq!(logged(&shared, "Answered 413 to POST"), 1, "{needs}");
            let note = history_entry(&shared, "/up").note.unwrap_or_default();
            assert!(note.contains("not forwarded") && note.contains(needs));
        }
    }
}
