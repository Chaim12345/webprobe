//! #1826 through the real proxy: bodies over the size it holds. The limit is
//! set low, so a body of a few hundred kilobytes is a large one.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::streaming_tests::{Framing, client, history_entry, proxy, server};
use crate::net::{HistEntry, Shared, set_body_limit};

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

/// `n` body bytes, out of their chunks when the head says there are any.
fn read_body(r: &mut impl Read, chunks: &mut Option<Vec<u8>>, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < n {
        match chunks {
            None => {
                let mut buf = vec![0u8; n - out.len()];
                r.read_exact(&mut buf).unwrap();
                out = [out, buf].concat();
            }
            Some(left) => {
                if left.is_empty() {
                    let mut line = Vec::new();
                    let mut b = [0u8; 1];
                    while !line.ends_with(b"\r\n") {
                        r.read_exact(&mut b).unwrap();
                        line.push(b[0]);
                    }
                    let size = std::str::from_utf8(&line).unwrap().trim();
                    let mut data = vec![0u8; usize::from_str_radix(size, 16).unwrap() + 2];
                    r.read_exact(&mut data).unwrap();
                    data.truncate(data.len() - 2);
                    *left = data;
                }
                out.extend(left.drain(..left.len().min(n - out.len())));
            }
        }
    }
    out
}

fn body_of(message: &[u8]) -> &[u8] {
    &message[crate::util::find_head_end(message).unwrap()..]
}

/// The row says its body is cut, and holds the first [`LIMIT`] bytes.
fn assert_cut(row: &HistEntry, whole: &[u8]) {
    let note = row.note.clone().unwrap_or_default();
    let said = format!(
        "stored body cut, the first {LIMIT} of {} bytes",
        whole.len()
    );
    assert!(note.contains(&said), "{note}");
    assert!(body_of(row.resp_raw.as_deref().unwrap()) == &whole[..LIMIT]);
}

fn logged(shared: &Shared, text: &str) -> usize {
    let events = shared.events.lock();
    events.iter().filter(|l| l.contains(text)).count()
}

/// However the server delimits it: the client has the body's first part
/// while the last is not sent yet, then the whole of it.
#[test]
fn a_download_over_the_limit_arrives_whole_and_as_it_comes() {
    for (framing, path) in [
        (Framing::Length, "/length"),
        (Framing::Chunked, "/chunked"),
        (Framing::Close, "/close"),
    ] {
        let shared = proxy_with_limit();
        let sent = pieces(5);
        let whole = sent.concat();
        let (port, go, done) = server("application/octet-stream", framing, sent);
        let mut c = client(&shared, port, path);
        // A length is known to be over the limit at once; otherwise the
        // second piece takes the body over it.
        let early = if matches!(framing, Framing::Length) {
            PIECE
        } else {
            go.send(()).unwrap();
            2 * PIECE
        };
        let head = read_head(&mut c);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{path}: {head}");
        let mut chunks = matches!(framing, Framing::Chunked).then(Vec::new);
        let mut got = read_body(&mut c, &mut chunks, early);
        for _ in 0..4 {
            let _ = go.send(());
        }
        got.extend(read_body(&mut c, &mut chunks, whole.len() - early));
        assert!(got == whole, "{path}");
        assert!(done.recv_timeout(Duration::from_secs(30)).unwrap());
        let mut end = Vec::new();
        c.read_to_end(&mut end).unwrap();
        let last: &[u8] = if chunks.is_some() { b"0\r\n\r\n" } else { b"" };
        assert_eq!(end, last, "{path}: nothing after the body");
        let row = history_entry(&shared, path);
        assert_cut(&row, &whole);
        let stored = String::from_utf8_lossy(row.resp_raw.as_deref().unwrap()).to_lowercase();
        assert!(!stored.contains("transfer-encoding"), "{path}");
    }
}

/// A body at the limit is held, stored whole and not noted, as before.
#[test]
fn a_download_at_the_limit_is_held_as_before() {
    let shared = proxy_with_limit();
    let body = vec![b'x'; LIMIT];
    let (port, _go, _done) = server("text/plain", Framing::Length, vec![body.clone()]);
    let mut c = client(&shared, port, "/at");
    read_head(&mut c);
    assert!(read_body(&mut c, &mut None, LIMIT) == body);
    let row = history_entry(&shared, "/at");
    assert_eq!(row.note, None);
    assert!(body_of(row.resp_raw.as_deref().unwrap()) == body);
}

/// The proxy takes no more from the server than the client takes from it:
/// a client that reads nothing stops a large download, it does not fill
/// memory.
#[test]
fn a_large_download_is_held_back_by_its_client() {
    const SENT: usize = 256 * 1024 * 1024;
    let shared = proxy_with_limit();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.read(&mut [0u8; 4096]);
        write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {SENT}\r\n\r\n").unwrap();
        // A write that waits this long is one the proxy does not read.
        s.set_write_timeout(Some(Duration::from_millis(700)))
            .unwrap();
        let chunk = vec![7u8; 64 * 1024];
        let mut taken = 0;
        while taken < SENT {
            match s.write(&chunk) {
                Ok(n) => taken += n,
                Err(_) => break,
            }
        }
        taken
    });
    let c = client(&shared, port, "/unread");
    let taken = server.join().unwrap();
    // What the four socket buffers on the way hold, and no body.
    assert!(taken < 48 * 1024 * 1024, "{taken} bytes taken");
    drop(c);
    let row = history_entry(&shared, "/unread");
    assert!(row.note.unwrap().contains("client closed it"));
}

struct Handler;
impl crate::ext_host::ProxyHooks for Handler {
    fn extension_name(&self) -> &str {
        "handler"
    }
}

/// What needs the whole body cannot have it: the client is told, with a
/// 502, and so are the event log and the history row. Nothing is cut.
#[test]
fn a_large_response_that_is_needed_whole_is_refused() {
    let intercept = |shared: &Shared| {
        shared.intercept.on.store(true, Ordering::SeqCst);
        let mut edits = crate::net::incoming_request_edits(shared);
        edits.intercept_requests = false;
        crate::net::set_incoming_request_edits(shared, edits);
        shared.intercept.response_rules.lock().update(|r| {
            r.enabled = true;
            r.rules.iter_mut().for_each(|rule| rule.enabled = false);
        });
    };
    let replace = |shared: &Shared| {
        let mut rule = crate::rules::MrRule::new(crate::rules::MrScope::ResponseBody);
        (rule.match_, rule.replacement) = ("a".into(), "b".into());
        let rules = crate::rules::CompiledMrRules::new(vec![rule]);
        *shared.mr.response.lock() = Arc::new(rules);
    };
    let extension = |shared: &Shared| {
        crate::ext_host::with_host(shared, |host| {
            let loaded = crate::ext_host::LoadedExtension::new(Handler);
            host.extensions.push(loaded);
        });
    };
    type Setup<'a> = &'a dyn Fn(&Shared);
    let cases: [(Setup, &str); 3] = [
        (&intercept, "response interception"),
        (&replace, "match and replace"),
        (&extension, "an extension"),
    ];
    for (setup, needs) in cases {
        for framing in [Framing::Length, Framing::Chunked] {
            let shared = proxy_with_limit();
            setup(&shared);
            let (port, go, _done) = server("text/plain", framing, pieces(3));
            let _ = (go.send(()), go.send(()));
            let mut c = client(&shared, port, "/needed");
            let mut answer = String::new();
            c.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with("HTTP/1.1 502 "), "{needs}: {answer}");
            assert!(answer.contains(needs), "{needs}: {answer}");
            let row = history_entry(&shared, "/needed");
            let note = row.note.unwrap_or_default();
            assert!(note.contains("not passed on") && note.contains(needs));
            assert_eq!(row.status, "200", "the server's own head is kept");
            assert_eq!(logged(&shared, "Answered 502 to GET"), 1, "{needs}");
        }
    }
}

/// Rules that need only the head still apply to a large response.
#[test]
fn header_rules_apply_to_a_large_response() {
    let shared = proxy_with_limit();
    let mut rule = crate::rules::MrRule::new(crate::rules::MrScope::ResponseHeader);
    (rule.match_, rule.replacement) = ("text/plain".into(), "text/x-changed".into());
    let rules = crate::rules::CompiledMrRules::new(vec![rule]);
    *shared.mr.response.lock() = Arc::new(rules);
    let whole = pieces(3).concat();
    let (port, _go, _done) = server("text/plain", Framing::Length, vec![whole.clone()]);
    let mut c = client(&shared, port, "/head");
    let head = read_head(&mut c);
    assert!(head.contains("Content-Type: text/x-changed\r\n"), "{head}");
    assert!(read_body(&mut c, &mut None, whole.len()) == whole);
    let row = history_entry(&shared, "/head");
    assert_cut(&row, &whole);
    let original = String::from_utf8_lossy(row.orig_resp.as_deref().unwrap()).into_owned();
    assert!(original.contains("Content-Type: text/plain\r\n"));
}

/// A server for one upload: reads its head, then its body as `chunked` says,
/// and answers with how much came. The head and the body are handed over.
fn upload_server(chunked: bool) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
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
        assert_eq!(read_body(&mut c, &mut None, 4), b"done");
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
