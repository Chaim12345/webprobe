//! Several requests on one connection, against the server role of this
//! crate and against a server that is told frame by frame what to send.

use super::*;
use crate::h2_server::{Handler, serve};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// A connected pair of loopback sockets.
fn pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (server, _) = l.accept().unwrap();
    client.set_nodelay(true).unwrap();
    server.set_nodelay(true).unwrap();
    (client, server)
}

/// [`serve`] on a loopback socket, and a [`Mux`] on the other end.
fn mux(handler: Handler) -> Arc<Mux<TcpStream>> {
    let (client, mut server) = pair();
    server.set_nonblocking(true).unwrap();
    webprobe_support::util::spawn_contained("h2_test", move || serve(&mut server, handler));
    Arc::new(Mux::new(client))
}

fn request(method: &str, path: &str, body: &[u8]) -> H2Request {
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: h.test\r\nX-Kept: the same in every request\r\n\r\n"
    )
    .into_bytes();
    raw.extend_from_slice(body);
    request_from_raw(&raw, "https").unwrap()
}

fn get(mux: &Mux<TcpStream>, path: &str) -> Result<Vec<u8>, Failure> {
    let answer = mux.exchange(&request("GET", path, b""), None, &Limits::none())?;
    Ok(answer.response)
}

fn path_of(request: &[u8]) -> String {
    let line = request.split(|b| *b == b'\r').next().unwrap();
    String::from_utf8_lossy(line.split(|b| *b == b' ').nth(1).unwrap()).into_owned()
}

fn answer(out: &mut impl Write, body: &[u8]) {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
    let _ = out.write_all(head.as_bytes());
    let _ = body.chunks(16_000).try_for_each(|part| out.write_all(part));
}

/// The path with `seconds=N` waits that long; every answer is the path.
fn echo_after_a_wait() -> Handler {
    Arc::new(|request, mut out| {
        let path = path_of(&request);
        if let Some(ms) = path.split("wait=").nth(1) {
            std::thread::sleep(Duration::from_millis(ms.parse().unwrap()));
        }
        answer(&mut out, path.as_bytes());
    })
}

#[test]
fn requests_sent_together_share_the_connection_and_each_gets_its_answer() {
    let mux = mux(echo_after_a_wait());
    let start = Instant::now();
    let sends: Vec<_> = (0..40)
        .map(|n| {
            let mux = mux.clone();
            std::thread::spawn(move || {
                let path = format!("/item/{n}?wait=300");
                let response = get(&mux, &path).expect("an answer");
                assert!(response.ends_with(path.as_bytes()), "{n}");
            })
        })
        .collect();
    sends.into_iter().for_each(|send| send.join().unwrap());
    // One after the other they would take twelve seconds.
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(mux.open(), 0);
    assert!(mux.accepts() && mux.idle_since().is_some());
}

#[test]
fn a_slow_answer_does_not_hold_the_others() {
    let mux = mux(echo_after_a_wait());
    let slow = {
        let mux = mux.clone();
        std::thread::spawn(move || get(&mux, "/slow?wait=1500").expect("an answer"))
    };
    while mux.open() == 0 {
        std::thread::yield_now();
    }
    let start = Instant::now();
    for n in 0..5 {
        assert!(
            get(&mux, &format!("/quick/{n}"))
                .unwrap()
                .ends_with(b"/quick/4")
                == (n == 4)
        );
    }
    assert!(
        start.elapsed() < Duration::from_millis(900),
        "{:?}",
        start.elapsed()
    );
    assert!(slow.join().unwrap().ends_with(b"/slow?wait=1500"));
}

#[test]
fn a_stopped_request_is_reset_and_the_connection_goes_on() {
    let mux = mux(echo_after_a_wait());
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = {
        let (mux, stop) = (mux.clone(), stop.clone());
        std::thread::spawn(move || {
            let limits = Limits {
                idle: None,
                stopped: &|| stop.load(Ordering::SeqCst),
            };
            mux.exchange(&request("GET", "/held?wait=3000", b""), None, &limits)
        })
    };
    while mux.open() == 0 {
        std::thread::yield_now();
    }
    let start = Instant::now();
    stop.store(true, Ordering::SeqCst);
    mux.wake();
    let failure = stopped.join().unwrap().unwrap_err();
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "{:?}",
        start.elapsed()
    );
    assert!(failure.sent && !failure.replayable(), "{failure:?}");
    assert!(get(&mux, "/after").unwrap().ends_with(b"/after"));
    assert!(mux.accepts());
}

#[test]
fn a_stream_that_waits_too_long_ends_alone() {
    let mux = mux(echo_after_a_wait());
    let waiting = {
        let mux = mux.clone();
        std::thread::spawn(move || get(&mux, "/long?wait=1200"))
    };
    let limits = Limits {
        idle: Some(Duration::from_millis(200)),
        stopped: &|| false,
    };
    let start = Instant::now();
    let failure = mux
        .exchange(&request("GET", "/never?wait=5000", b""), None, &limits)
        .unwrap_err();
    assert_eq!(failure.error.message(), "h2 read: timed out");
    assert!(
        start.elapsed() < Duration::from_millis(900),
        "{:?}",
        start.elapsed()
    );
    assert!(waiting.join().unwrap().unwrap().ends_with(b"wait=1200"));
}

/// A sink that takes a streamed body as slowly as its test says.
struct SlowClient {
    pause: Duration,
    got: Arc<AtomicUsize>,
}

impl ResponseSink for SlowClient {
    fn head(&mut self, _: &[u8]) -> webprobe_support::streaming::BodyMode {
        webprobe_support::streaming::BodyMode::Stream
    }
    fn wire(&mut self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn payload(&mut self, bytes: &[u8]) {
        std::thread::sleep(self.pause);
        self.got.fetch_add(bytes.len(), Ordering::SeqCst);
    }
    fn end(&mut self, _: bool) {}
}

#[test]
fn a_download_that_is_read_slowly_stops_at_its_window_and_holds_nobody() {
    const LARGE: usize = 24 << 20;
    let mux = mux(Arc::new(|request, mut out| {
        if path_of(&request) == "/large" {
            answer(&mut out, &vec![b'z'; LARGE]);
        } else {
            answer(&mut out, b"small");
        }
    }));
    let got = Arc::new(AtomicUsize::new(0));
    let download = {
        let (mux, got) = (mux.clone(), got.clone());
        std::thread::spawn(move || {
            let mut sink = SlowClient {
                pause: Duration::from_micros(300),
                got,
            };
            let request = request("GET", "/large", b"");
            mux.exchange(&request, Some(&mut sink), &Limits::none())
        })
    };
    while got.load(Ordering::SeqCst) == 0 {
        std::thread::yield_now();
    }
    // While it runs, other requests are answered at once, and what waits
    // for the slow reader is no more than its stream's window.
    for _ in 0..20 {
        let start = Instant::now();
        assert!(get(&mux, "/small").unwrap().ends_with(b"small"));
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "{:?}",
            start.elapsed()
        );
        let waiting: usize = {
            let st = mux.lock();
            let events = st.inboxes.values().flat_map(|inbox| &inbox.events);
            events
                .map(|event| match event {
                    Event::Data { counted, .. } => *counted,
                    _ => 0,
                })
                .sum()
        };
        assert!(waiting <= RECV_WINDOW as usize, "{waiting}");
    }
    assert!(got.load(Ordering::SeqCst) < LARGE, "still on its way");
    download.join().unwrap().expect("the head");
    assert_eq!(got.load(Ordering::SeqCst), LARGE);
}

#[test]
fn large_bodies_go_both_ways_under_flow_control() {
    let mux = mux(Arc::new(|request, mut out| {
        let body = request.len() - webprobe_support::util::find_head_end(&request).unwrap();
        let mut reply = format!("{body}:").into_bytes();
        reply.resize(6 << 20, b'r');
        answer(&mut out, &reply);
    }));
    let sends: Vec<_> = (1..=4usize)
        .map(|n| {
            let mux = mux.clone();
            std::thread::spawn(move || {
                let upload = vec![b'u'; n * 700_000];
                let request = request("POST", "/upload", &upload);
                let answer = mux.exchange(&request, None, &Limits::none()).unwrap();
                let at = webprobe_support::util::find_head_end(&answer.response).unwrap();
                let body = &answer.response[at..];
                assert_eq!(body.len(), 6 << 20);
                assert!(body.starts_with(format!("{}:", n * 700_000).as_bytes()));
                assert!(answer.timing.start_nanos.is_some());
            })
        })
        .collect();
    sends.into_iter().for_each(|send| send.join().unwrap());
}

/// A server that sends what its test tells it to. It reads the preface and
/// answers the client's SETTINGS; `frames` are the frames it has read.
struct Scripted {
    io: TcpStream,
    enc: Encoder<'static>,
}

impl Scripted {
    fn start(settings: &[(u16, u32)]) -> (Arc<Mux<TcpStream>>, Scripted) {
        let (client, mut io) = pair();
        io.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut payload = Vec::new();
        for (id, value) in settings {
            payload.extend_from_slice(&id.to_be_bytes());
            payload.extend_from_slice(&value.to_be_bytes());
        }
        write_frame(&mut io, FRAME_SETTINGS, 0, 0, &payload).unwrap();
        let server = Scripted {
            io,
            enc: Encoder::new(),
        };
        (Arc::new(Mux::new(client)), server)
    }

    /// Read until the HEADERS of `n` more requests are in; their streams.
    fn requests(&mut self, n: usize, preface: bool) -> Vec<u32> {
        if preface {
            let mut hello = [0u8; 24];
            self.io.read_exact(&mut hello).unwrap();
            assert_eq!(&hello[..], PREFACE);
        }
        let mut streams = Vec::new();
        while streams.len() < n {
            let f = read_frame(&mut self.io).unwrap();
            if f.ty == FRAME_HEADERS {
                streams.push(f.stream);
            }
        }
        streams
    }

    fn send(&mut self, ty: u8, flags: u8, stream: u32, payload: &[u8]) {
        write_frame(&mut self.io, ty, flags, stream, payload).unwrap();
    }

    /// A whole response on `stream`, with a header the dynamic table keeps.
    fn respond(&mut self, stream: u32, body: &[u8]) {
        let fields: [(&[u8], &[u8]); 2] = [(b":status", b"200"), (b"x-server", b"scripted/1")];
        let block = self.enc.encode(fields);
        self.send(FRAME_HEADERS, FLAG_END_HEADERS, stream, &block);
        self.send(FRAME_DATA, FLAG_END_STREAM, stream, body);
    }
}

fn sent_together(
    mux: &Arc<Mux<TcpStream>>,
    n: usize,
) -> Vec<std::thread::JoinHandle<Result<Vec<u8>, Failure>>> {
    let mut sends = Vec::new();
    for at in 0..n {
        let before = mux.lock().conn.next_id;
        let sender = mux.clone();
        sends.push(std::thread::spawn(move || get(&sender, &format!("/{at}"))));
        // One after the other, so that the streams are numbered in order.
        while mux.lock().conn.next_id == before {
            std::thread::yield_now();
        }
    }
    sends
}

#[test]
fn a_goaway_lets_the_streams_it_names_finish_and_fails_the_rest_as_not_processed() {
    let (mux, mut server) = Scripted::start(&[]);
    let sends = sent_together(&mux, 3);
    assert_eq!(server.requests(3, true), [1, 3, 5]);
    let mut goaway = 3u32.to_be_bytes().to_vec();
    goaway.extend_from_slice(&0u32.to_be_bytes());
    server.send(FRAME_GOAWAY, 0, 0, &goaway);
    server.respond(3, b"three");
    server.respond(1, b"one");
    let mut results: Vec<_> = sends.into_iter().map(|s| s.join().unwrap()).collect();
    let last = results.pop().unwrap().unwrap_err();
    assert!(
        matches!(last.error, StreamError::GoAway { last: 3, .. }),
        "{last:?}"
    );
    assert!(last.sent && last.replayable());
    assert!(results[0].as_ref().unwrap().ends_with(b"one"));
    assert!(results[1].as_ref().unwrap().ends_with(b"three"));
    // No new request starts, and nothing of it is written.
    let refused = get(&mux, "/new").unwrap_err();
    assert!(!refused.sent && refused.replayable() && !mux.accepts());
}

#[test]
fn only_a_refused_stream_may_be_sent_again() {
    let (mux, mut server) = Scripted::start(&[]);
    let sends = sent_together(&mux, 3);
    assert_eq!(server.requests(3, true), [1, 3, 5]);
    server.send(FRAME_RST_STREAM, 0, 1, &REFUSED_STREAM.to_be_bytes());
    server.send(FRAME_RST_STREAM, 0, 3, &2u32.to_be_bytes());
    server.respond(5, b"five");
    let results: Vec<_> = sends.into_iter().map(|s| s.join().unwrap()).collect();
    assert!(results[0].as_ref().unwrap_err().replayable());
    let internal = results[1].as_ref().unwrap_err();
    assert!(matches!(internal.error, StreamError::Reset(2)) && !internal.replayable());
    assert!(results[2].as_ref().unwrap().ends_with(b"five"));
    assert!(mux.accepts(), "a reset ends a stream, not the connection");
}

#[test]
fn no_more_streams_are_opened_than_the_server_allows() {
    let (mux, mut server) = Scripted::start(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 2)]);
    // The first request brings the server's settings in.
    let first = sent_together(&mux, 1);
    assert_eq!(server.requests(1, true), [1]);
    while mux.lock().conn.peer_max_streams.is_none() {
        std::thread::sleep(Duration::from_millis(5));
    }
    let second = sent_together(&mux, 1);
    assert_eq!(server.requests(1, false), [3]);
    assert!(!mux.accepts());
    let third = get(&mux, "/third").unwrap_err();
    assert!(!third.sent && third.replayable(), "{third:?}");
    server.respond(1, b"one");
    assert!(
        first
            .into_iter()
            .next()
            .unwrap()
            .join()
            .unwrap()
            .unwrap()
            .ends_with(b"one")
    );
    // A place is free again.
    assert!(mux.accepts());
    let fourth = sent_together(&mux, 1);
    assert_eq!(server.requests(1, false), [5]);
    server.respond(5, b"five");
    server.respond(3, b"three");
    for (send, body) in [(second, &b"three"[..]), (fourth, b"five")] {
        assert!(
            send.into_iter()
                .next()
                .unwrap()
                .join()
                .unwrap()
                .unwrap()
                .ends_with(body)
        );
    }
}

/// What the server sent for a stream before it knew the stream was given up
/// is read: its header block changes the connection's header table, and its
/// data counts in the connection's window.
#[test]
fn what_arrives_for_a_stream_that_was_given_up_is_read_and_dropped() {
    let (mux, mut server) = Scripted::start(&[]);
    let limits = Limits {
        idle: Some(Duration::from_millis(100)),
        stopped: &|| false,
    };
    let given_up = mux.exchange(&request("GET", "/given-up", b""), None, &limits);
    assert_eq!(given_up.unwrap_err().error.message(), "h2 read: timed out");
    assert_eq!(server.requests(1, true), [1]);
    // The late answer puts `x-server` into the header table, in two frames;
    // the next answer refers to it there.
    let fields: [(&[u8], &[u8]); 2] = [(b":status", b"200"), (b"x-server", b"scripted/1")];
    let block = server.enc.encode(fields);
    let (head, rest) = block.split_at(2);
    server.send(FRAME_HEADERS, 0, 1, head);
    server.send(FRAME_CONTINUATION, FLAG_END_HEADERS, 1, rest);
    server.send(FRAME_DATA, 0, 1, &vec![b'x'; 16_000]);
    let next = sent_together(&mux, 1);
    assert_eq!(server.requests(1, false), [3]);
    server.respond(3, b"three");
    let response = next.into_iter().next().unwrap().join().unwrap().unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.contains("x-server: scripted/1") && text.ends_with("three"),
        "{text}"
    );
    assert_eq!(mux.lock().conn.unacked, 16_000 + 5);
}

#[test]
fn the_end_of_the_connection_ends_every_stream_on_it() {
    let (mux, mut server) = Scripted::start(&[]);
    let sends = sent_together(&mux, 2);
    assert_eq!(server.requests(2, true), [1, 3]);
    server.respond(3, b"three");
    drop(server);
    let results: Vec<_> = sends.into_iter().map(|s| s.join().unwrap()).collect();
    let cut = results[0].as_ref().unwrap_err();
    assert!(cut.sent && !cut.replayable(), "{cut:?}");
    assert!(results[1].as_ref().unwrap().ends_with(b"three"));
    assert!(!mux.accepts());
}
