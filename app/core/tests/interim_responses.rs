//! "Understand 100 Continue responses" and "Remove 100 Continue headers"
//! (UG-13), through the proxy and through a tool's send. The first is one per
//! process, so the tests here run one at a time, in a binary of their own.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, atomic::Ordering};
use std::time::Duration;

use webprobe_core::burp_config::{self, HttpOptions};
use webprobe_core::net::{self, HistEntry, Shared, handle_conn, read_response_head};
use webprobe_core::scan_config::{apply_http_options, http_options};

mod test_support;

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
const HINTS: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
const PAGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\n<title>final</title>";
const BODY: &[u8] = b"a=1&b=2";

/// A suite with the two switches set, held alone; dropping it puts
/// Burp's defaults back.
struct Suite {
    shared: Arc<Shared>,
    _held: MutexGuard<'static, ()>,
}

impl Suite {
    fn with(understand: bool, remove: bool) -> Self {
        static HELD: Mutex<()> = Mutex::new(());
        let held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        let shared = test_support::shared();
        shared.intercept.on.store(false, Ordering::SeqCst);
        apply_http_options(
            &shared,
            &HttpOptions {
                understand_100_continue: understand,
                remove_100_continue: remove,
                ..HttpOptions::default()
            },
        );
        Suite {
            shared,
            _held: held,
        }
    }

    /// The one row the exchange left in HTTP history.
    fn row(&self) -> HistEntry {
        let rows = self.shared.history.snapshot();
        assert_eq!(rows.len(), 1, "one exchange, one row");
        rows[0].clone()
    }
}

impl Drop for Suite {
    fn drop(&mut self) {
        apply_http_options(&self.shared, &HttpOptions::default());
    }
}

/// A server for one request: reads it whole, then sends `parts` with a pause
/// before each but the first. Joining gives the request it read.
fn origin(
    parts: Vec<Vec<u8>>,
    pause: Duration,
) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let worker = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let request = net::read_request(&mut s).unwrap();
        for (n, part) in parts.iter().enumerate() {
            if n > 0 {
                std::thread::sleep(pause);
            }
            s.write_all(part).unwrap();
        }
        request
    });
    (port, worker)
}

/// [`origin`] with a short pause, long enough for one read per part.
fn quick_origin(parts: &[&[u8]]) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let parts = parts.iter().map(|p| p.to_vec()).collect();
    origin(parts, Duration::from_millis(30))
}

/// A client connection to a proxy that serves it.
fn proxied(shared: &Arc<Shared>) -> (TcpStream, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = shared.clone();
    let worker = std::thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        handle_conn(shared, s);
    });
    let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    (client, worker)
}

fn post_head(port: u16, more: &str) -> Vec<u8> {
    format!(
        "POST http://127.0.0.1:{port}/form HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Content-Length: {}\r\nConnection: close\r\n{more}\r\n",
        BODY.len()
    )
    .into_bytes()
}

/// A POST through the proxy to a server that answers with `parts`: what
/// the client got.
fn post(suite: &Suite, parts: &[&[u8]]) -> Vec<u8> {
    let (port, server) = quick_origin(parts);
    let (mut client, proxy) = proxied(&suite.shared);
    client
        .write_all(&[post_head(port, ""), BODY.to_vec()].concat())
        .unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    proxy.join().unwrap();
    assert!(server.join().unwrap().ends_with(BODY));
    got
}

fn stored(row: &HistEntry) -> &[u8] {
    row.resp_raw.as_ref().expect("the response is stored")
}

fn has(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|w| w == part)
}

#[test]
fn an_understood_interim_response_leaves_the_final_status_on_the_row() {
    let suite = Suite::with(true, false);
    let got = post(&suite, &[CONTINUE, PAGE]);
    let row = suite.row();
    assert_eq!((row.status.as_str(), row.title.as_str()), ("200", "final"));
    assert!(stored(&row).starts_with(&[CONTINUE, b"HTTP/1.1 200 OK\r\n"].concat()));
    assert_eq!(row.resp_len, stored(&row).len());
    assert_eq!(got, [CONTINUE, PAGE].concat(), "the client gets it all");
}

/// Off, the first head is the response's: the exchange is still read to its
/// end, and the client is still given the whole of it.
#[test]
fn an_interim_response_that_is_not_understood_gives_the_row_its_status() {
    let suite = Suite::with(false, false);
    let got = post(&suite, &[CONTINUE, PAGE]);
    let row = suite.row();
    assert_eq!((row.status.as_str(), row.title.as_str()), ("100", ""));
    assert!(stored(&row).starts_with(CONTINUE));
    assert!(has(stored(&row), b"HTTP/1.1 200 OK"));
    assert_eq!(got, [CONTINUE, PAGE].concat());
}

#[test]
fn removed_interim_heads_are_neither_stored_nor_passed_on() {
    for understand in [true, false] {
        let suite = Suite::with(understand, true);
        let got = post(&suite, &[CONTINUE, HINTS, PAGE]);
        let row = suite.row();
        assert_eq!(row.status, "200");
        assert!(stored(&row).starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert_eq!(got, PAGE);
    }
}

#[test]
fn a_client_that_waits_for_a_100_is_told_to_go_on_by_the_proxy() {
    for remove in [true, false] {
        let suite = Suite::with(true, remove);
        let (port, server) = quick_origin(&[CONTINUE, PAGE]);
        let (mut client, proxy) = proxied(&suite.shared);
        client
            .write_all(&post_head(port, "Expect: 100-continue\r\n"))
            .unwrap();
        // The read timeout bounds the wait: a proxy that swallowed the
        // answer fails here instead of hanging.
        let go_on = read_response_head(&mut client).expect("an answer before the body");
        assert_eq!(go_on, CONTINUE, "remove {remove}");
        client.write_all(BODY).unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).unwrap();
        proxy.join().unwrap();
        assert!(server.join().unwrap().ends_with(BODY));
        let want = if remove {
            PAGE.to_vec()
        } else {
            [CONTINUE, PAGE].concat()
        };
        assert_eq!(got, want, "remove {remove}");
        assert_eq!(suite.row().status, "200");
    }
}

#[test]
fn several_interim_heads_in_a_row_are_all_read_past() {
    let suite = Suite::with(true, false);
    let got = post(&suite, &[CONTINUE, HINTS, CONTINUE, PAGE]);
    let row = suite.row();
    assert_eq!(row.status, "200");
    let heads = [CONTINUE, HINTS, CONTINUE].concat();
    assert!(stored(&row).starts_with(&heads));
    assert_eq!(got, [&heads[..], PAGE].concat());
}

#[test]
fn an_interim_head_split_across_reads_is_put_together() {
    for remove in [true, false] {
        let suite = Suite::with(true, remove);
        let (last, page) = PAGE.split_at(9);
        let got = post(
            &suite,
            &[
                b"HTTP/1.1 10",
                b"0 Continue\r\n\r",
                &[&b"\n"[..], last].concat(),
                page,
            ],
        );
        assert_eq!(suite.row().status, "200");
        assert_eq!(got.starts_with(CONTINUE), !remove);
        assert!(got.ends_with(PAGE));
    }
}

/// A streaming response goes to the client from the reader itself, not after
/// it: the interim head goes first there too.
#[test]
fn a_streaming_response_keeps_or_loses_its_interim_head_as_set() {
    let events = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 9\r\n\r\ndata: 1\n\n";
    for remove in [true, false] {
        let suite = Suite::with(true, remove);
        let got = post(&suite, &[CONTINUE, events]);
        let row = suite.row();
        assert_eq!(row.status, "200");
        assert_eq!(stored(&row).starts_with(CONTINUE), !remove);
        assert_eq!(got.starts_with(CONTINUE), !remove);
        assert!(got.ends_with(events));
    }
}

#[test]
fn switching_protocols_is_a_final_response() {
    let upgrade: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n";
    for remove in [true, false] {
        let suite = Suite::with(true, remove);
        let (port, server) = quick_origin(&[upgrade]);
        let up = send(&suite, port);
        server.join().unwrap();
        assert!(up.interim.is_empty());
        assert_eq!(up.resp.as_deref(), Some(upgrade), "{:?}", up.error);
    }
}

fn send(suite: &Suite, port: u16) -> net::Upstream {
    let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    net::send_raw(&suite.shared, "127.0.0.1", port, request.as_bytes())
}

/// A tool works on the final response; what it stores has the rest too.
#[test]
fn a_tools_send_holds_the_interim_heads_beside_the_response() {
    let whole = [CONTINUE, PAGE].concat();
    for (understand, remove, resp, kept) in [
        (true, false, PAGE, &whole[..]),
        (true, true, PAGE, PAGE),
        (false, false, &whole[..], &whole[..]),
        (false, true, PAGE, PAGE),
    ] {
        let suite = Suite::with(understand, remove);
        let (port, server) = quick_origin(&[CONTINUE, PAGE]);
        let up = send(&suite, port);
        server.join().unwrap();
        let case = format!("understand {understand}, remove {remove}: {:?}", up.error);
        assert_eq!(up.resp.as_deref(), Some(resp), "{case}");
        assert_eq!(up.stored_response().as_deref(), Some(kept), "{case}");
    }
}

/// The time to the first byte is the final response's, or the interim
/// head's while that one counts as the response.
#[test]
fn the_first_byte_is_timed_at_the_head_that_counts() {
    let pause = Duration::from_millis(400);
    for understand in [true, false] {
        let suite = Suite::with(understand, false);
        let (port, server) = origin(vec![CONTINUE.to_vec(), PAGE.to_vec()], pause);
        let up = send(&suite, port);
        server.join().unwrap();
        let timing = up.timing.expect("an HTTP/1 send is timed");
        let ms = |nanos: Option<u64>| nanos.expect("measured") / 1_000_000;
        let (start, end) = (ms(timing.start_nanos), ms(timing.end_nanos));
        if understand {
            assert!(start >= 300, "start {start} ms, end {end} ms");
        } else {
            assert!(start + 100 < end, "start {start} ms, end {end} ms");
        }
    }
}

#[test]
fn the_switches_survive_a_saved_project() {
    use webprobe_core::project::{ProjectData, apply_engine_settings};
    let suite = Suite::with(true, false);
    let mut data = ProjectData::default();
    data.proxy.understand_100_continue = false;
    data.proxy.remove_100_continue = true;
    let text = serde_json::to_string(&data).unwrap();
    let back: ProjectData = serde_json::from_str(&text).unwrap();
    apply_engine_settings(&suite.shared, &back);
    let http = http_options(&suite.shared);
    assert!(!http.understand_100_continue && http.remove_100_continue);
    assert!(!webprobe_core::util::understand_interim());
    assert!(!net::keeps_interim(&suite.shared));

    // A project saved before the switches existed opens with Burp's defaults.
    let mut old = serde_json::to_value(&data).unwrap();
    let proxy = old["proxy"].as_object_mut().unwrap();
    assert!(proxy.remove("understand_100_continue").is_some());
    assert!(proxy.remove("remove_100_continue").is_some());
    let old: ProjectData = serde_json::from_value(old).unwrap();
    assert!(old.proxy.understand_100_continue && !old.proxy.remove_100_continue);
}

#[test]
fn imported_project_options_decide_what_is_stored() {
    let suite = Suite::with(true, false);
    let options: serde_json::Value = serde_json::from_str(
        r#"{"project_options": {"http": {"status_100_responses": {
            "understand_100_continue_responses": true,
            "remove_100_continue_responses": true}}}}"#,
    )
    .unwrap();
    let mut listener = burp_config::ProxyListener::of(&suite.shared);
    let mut http = http_options(&suite.shared);
    let mut notes = Vec::new();
    burp_config::apply_project_options(&options, &mut listener, &mut http, &mut notes);
    assert!(notes.is_empty(), "{notes:?}");
    apply_http_options(&suite.shared, &http);
    post(&suite, &[CONTINUE, PAGE]);
    assert!(stored(&suite.row()).starts_with(b"HTTP/1.1 200 OK\r\n"));
}
