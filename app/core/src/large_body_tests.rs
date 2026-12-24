//! #1826 through the real proxy: bodies over the size it holds. The limit is
//! set low, so a body of a few hundred kilobytes is a large one.

use std::io::{Read, Write};
use std::net::TcpListener;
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

/// An upload the proxy does not pass on is answered, not just closed on, and
/// the client that sends all of it first still gets the answer.
#[test]
fn an_upload_over_the_limit_is_answered() {
    let body = pieces(3).concat();
    let chunked = [
        format!("{:x}\r\n", body.len()).as_bytes(),
        &body,
        b"\r\n0\r\n\r\n",
    ]
    .concat();
    let length = format!("Content-Length: {}\r\n", body.len());
    for (framing, sent) in [
        (length.as_str(), &body),
        ("Transfer-Encoding: chunked\r\n", &chunked),
    ] {
        let shared = proxy_with_limit();
        let mut c = std::net::TcpStream::connect((
            "127.0.0.1",
            shared.listen.proxy_port.load(Ordering::SeqCst),
        ))
        .unwrap();
        c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        // Port 9 is not answered: the request must not get that far.
        write!(
            c,
            "POST http://127.0.0.1:9/up HTTP/1.1\r\nHost: 127.0.0.1:9\r\n{framing}\r\n"
        )
        .unwrap();
        c.write_all(sent).unwrap();
        let mut answer = String::new();
        c.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 413 "), "{framing}: {answer}");
        assert_eq!(logged(&shared, "Answered 413 to POST"), 1);
        let row = history_entry(&shared, "/up");
        let note = row.note.unwrap_or_default();
        assert!(note.contains("not forwarded") && note.contains("stored body is cut"));
    }
}
