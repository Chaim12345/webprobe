//! Runs against loopback servers that note every request they get.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use webprobe_support::sync::Mutex;

use super::script::{Actions, Order, Reply};
use super::*;

const LONG: Duration = Duration::from_secs(30);

/// One request as the server got it, whole.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) path: String,
    pub(crate) at: Instant,
}

/// When a connection is answered.
#[derive(Clone)]
enum Answers {
    /// As soon as this many requests are in on it, all in order.
    After(usize),
    /// Once every party of the barrier has a request.
    Together(Arc<Barrier>),
    /// Never: the connection is closed instead.
    Never,
}

/// A keep-alive server. `/found` exists; every other path is a 404 that names
/// the path.
pub(crate) struct Site {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
}

impl Site {
    pub(crate) fn start() -> Site {
        Self::answering(Answers::After(1))
    }

    fn answering(answers: Answers) -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let site = Site {
            port,
            seen: seen.clone(),
            connections: connections.clone(),
        };
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                connections.fetch_add(1, Ordering::SeqCst);
                let (seen, answers) = (seen.clone(), answers.clone());
                std::thread::spawn(move || serve(s, &seen, &answers));
            }
        });
        site
    }

    pub(crate) fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().clone()
    }

    fn paths(&self) -> Vec<String> {
        self.seen().into_iter().map(|s| s.path).collect()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn serve(mut s: TcpStream, seen: &Mutex<Vec<Seen>>, answers: &Answers) {
    let _ = s.set_nodelay(true);
    let mut buf = Vec::new();
    let mut waiting: Vec<String> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        while let Some(end) = webprobe_support::util::find_sub(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            if buf.len() < end + 4 + length {
                break;
            }
            let path = head.split(' ').nth(1).unwrap_or_default().to_string();
            buf.drain(..end + 4 + length);
            seen.lock().push(Seen {
                path: path.clone(),
                at: Instant::now(),
            });
            waiting.push(path);
        }
        let ready = match answers {
            Answers::After(n) => waiting.len() >= *n,
            Answers::Together(_) | Answers::Never => !waiting.is_empty(),
        };
        if ready {
            match answers {
                Answers::After(_) => {}
                Answers::Together(barrier) => {
                    barrier.wait();
                }
                Answers::Never => return,
            }
            for path in waiting.drain(..) {
                let _ = s.write_all(answer(&path).as_bytes());
            }
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn answer(path: &str) -> String {
    let (status, body) = if path == "/found" {
        (
            "200 OK",
            "<h1>welcome</h1><p>this page exists</p>".to_string(),
        )
    } else {
        ("404 Not Found", format!("<p>no page {path}</p>"))
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A session with the site, and nothing else, in scope.
pub(crate) fn shared_for(site: &Site) -> Arc<Shared> {
    let shared = Shared::in_memory();
    assert!(shared.scope.lock().add_url(&site.url(), true));
    shared
}

const REQUEST: &str = "GET /§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

fn words(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("w{i}")).collect()
}

fn limits(rate: usize, total: usize) -> Limits {
    Limits::new(rate, total).unwrap()
}

fn finished(run: &Run) -> Status {
    assert!(run.wait(LONG), "{:?}", run.status());
    let status = run.status();
    assert_eq!(status.state, State::Finished, "{status:?}");
    status
}

/// The most requests the server got within one second.
fn busiest_second(seen: &[Seen]) -> usize {
    let mut at: Vec<Instant> = seen.iter().map(|s| s.at).collect();
    at.sort();
    (0..at.len())
        .map(|i| {
            at[i..]
                .iter()
                .take_while(|t| t.duration_since(at[i]) < Duration::from_secs(1))
                .count()
        })
        .max()
        .unwrap_or(0)
}

fn spread(seen: &[Seen]) -> Duration {
    let first = seen.iter().map(|s| s.at).min().unwrap();
    let last = seen.iter().map(|s| s.at).max().unwrap();
    last - first
}

#[test]
fn a_word_list_goes_over_the_connections_it_was_given_and_no_more() {
    let site = Site::start();
    let shared = shared_for(&site);
    let mut list = words(40);
    list.push("found".into());
    let options = Options {
        connections: 3,
        limits: limits(400, 100),
        ..Options::default()
    };
    let plan = Plan::from_words(REQUEST, &site.url(), &list, 1, options).unwrap();
    let run = start(&shared, plan).unwrap();
    let status = finished(&run);
    // Three nonsense words first, which the baseline is learned from. They
    // differ in length: the 404 page repeats the path, so its own length must
    // not count as something the usual answers share.
    assert_eq!((status.sent, status.answered), (44, 44));
    let paths = site.paths();
    assert_eq!(paths.len(), 44);
    let lengths: std::collections::BTreeSet<usize> = paths[..3].iter().map(String::len).collect();
    assert_eq!(lengths.len(), 3, "{:?}", &paths[..3]);
    assert!(
        (1..=3).contains(&site.connections()),
        "{}",
        site.connections()
    );
    assert_eq!(status.connections, site.connections());
    let rows = run.rows_from(0);
    let marked: Vec<&str> = rows
        .iter()
        .filter(|r| r.different)
        .map(|r| r.payload.as_str())
        .collect();
    assert_eq!(marked, ["found"]);
    let found = rows.iter().find(|r| r.different).unwrap();
    assert_eq!(found.status, 200);
    assert!(found.request.starts_with(b"GET /found HTTP/1.1"));
}

#[test]
fn pipelined_requests_are_written_together_and_answered_in_order() {
    // The server is silent until four requests are in on the connection: a
    // client that waited for the first answer would never send the second.
    let site = Site::answering(Answers::After(4));
    let shared = shared_for(&site);
    let options = Options {
        connections: 1,
        pipeline: 4,
        learn: 0,
        limits: limits(100, 100),
        ..Options::default()
    };
    let plan = Plan::from_words(REQUEST, &site.url(), &words(12), 1, options).unwrap();
    let run = start(&shared, plan).unwrap();
    assert_eq!(finished(&run).answered, 12);
    let expected: Vec<String> = words(12).iter().map(|w| format!("/{w}")).collect();
    assert_eq!(site.paths(), expected);
    assert_eq!(site.connections(), 1);
    for row in run.rows_from(0) {
        let body = String::from_utf8_lossy(&row.response).into_owned();
        assert!(
            body.ends_with(&format!("no page /{}</p>", row.payload)),
            "{}: {body}",
            row.payload
        );
    }
}

#[test]
fn a_gate_over_http1_completes_its_requests_together() {
    const N: usize = 10;
    let site = Site::answering(Answers::Together(Arc::new(Barrier::new(N))));
    let shared = shared_for(&site);
    let options = Options {
        gate: N,
        limits: limits(100, 100),
        ..Options::default()
    };
    let request = "POST /redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\ncode=§x§";
    let plan = Plan::from_words(request, &site.url(), &["once".into()], N, options).unwrap();
    let run = start(&shared, plan).unwrap();
    let status = finished(&run);
    assert_eq!((status.sent, status.answered), (N, N));
    let seen = site.seen();
    assert_eq!(seen.len(), N);
    assert_eq!(site.connections(), N, "one connection for each request");
    assert!(
        spread(&seen) < Duration::from_millis(200),
        "{:?}",
        spread(&seen)
    );
    assert!(run.rows_from(0).iter().all(|r| r.gate == 1));
}

#[test]
fn a_gate_over_http2_completes_its_requests_together_on_one_connection() {
    const N: usize = 20;
    let mut shared = Shared::in_memory();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(shared.mitm.ca_der()).unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = Arc::new(client);
    let config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let server = std::thread::spawn(move || {
        // One connection is all it serves; a second would hang.
        let (s, _) = listener.accept().unwrap();
        let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), s);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        tls.sock.set_nonblocking(true).unwrap();
        let barrier = Barrier::new(N);
        let handler: webprobe_h2::h2_server::Handler = Arc::new(move |raw, mut out| {
            log.lock().push(Seen {
                path: String::from_utf8_lossy(&raw).into_owned(),
                at: Instant::now(),
            });
            barrier.wait();
            let _ = out.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        webprobe_h2::h2_server::serve(&mut tls, handler);
    });
    let url = format!("https://localhost:{port}/");
    assert!(shared.scope.lock().add_url(&url, true));
    let options = Options {
        connections: 1,
        gate: N,
        limits: limits(100, 100),
        ..Options::default()
    };
    let request = "POST /redeem HTTP/2\r\nHost: localhost\r\n\r\ncode=§x§";
    let plan = Plan::from_words(request, &url, &["once".into()], N, options).unwrap();
    let run = start(&shared, plan).unwrap();
    let status = finished(&run);
    assert_eq!((status.answered, status.connections), (N, 1), "{status:?}");
    server.join().unwrap();
    let seen = seen.lock().clone();
    assert_eq!(seen.len(), N);
    assert!(seen.iter().all(|s| s.path.ends_with("code=once")));
    assert!(
        spread(&seen) < Duration::from_millis(200),
        "{:?}",
        spread(&seen)
    );
}

/// Asks for far more than any run allows, at the start and at each answer.
struct Greedy;

impl Greedy {
    fn more(n: usize) -> Actions {
        Actions {
            orders: (0..n)
                .map(|i| Order::Payload {
                    payload: format!("g{i}"),
                    gate: 0,
                })
                .collect(),
            keep: true,
            ..Actions::default()
        }
    }
}

impl Script for Greedy {
    fn start(&mut self, _room: usize) -> Result<Actions, ScriptError> {
        Ok(Self::more(MAX_REQUESTS * 2))
    }
    fn response(&mut self, _: &Reply, _room: usize) -> Result<Actions, ScriptError> {
        Ok(Self::more(100))
    }
}

#[test]
fn a_script_cannot_pass_the_rate_or_the_total() {
    let site = Site::start();
    let shared = shared_for(&site);
    let options = Options {
        connections: MAX_CONNECTIONS,
        pipeline: 5,
        limits: limits(40, 100),
        ..Options::default()
    };
    let plan = Plan::from_script(REQUEST, &site.url(), Box::new(Greedy), options).unwrap();
    let run = start(&shared, plan).unwrap();
    let status = finished(&run);
    assert_eq!((status.queued, status.sent), (100, 100));
    assert!(status.note.contains("refused"), "{}", status.note);
    let seen = site.seen();
    assert_eq!(seen.len(), 100);
    // Slack for a busy machine, which hands requests over in lumps; the whole
    // run's time below has no part in that.
    assert!(busiest_second(&seen) <= 50, "{}", busiest_second(&seen));
    assert!(status.seconds >= 1.9, "{}", status.seconds);
}

/// Queues what it is given and logs nothing.
struct Once(Vec<Order>);

impl Script for Once {
    fn start(&mut self, _room: usize) -> Result<Actions, ScriptError> {
        Ok(Actions {
            orders: std::mem::take(&mut self.0),
            ..Actions::default()
        })
    }
    fn response(&mut self, _: &Reply, _room: usize) -> Result<Actions, ScriptError> {
        Ok(Actions {
            keep: true,
            ..Actions::default()
        })
    }
}

#[test]
fn a_whole_request_of_a_script_is_one_request_in_scope() {
    let site = Site::start();
    let shared = shared_for(&site);
    let raw = |text: &str| Order::Request {
        raw: text.as_bytes().to_vec(),
        gate: 0,
    };
    let one = "GET /one HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let script = Once(vec![
        // The second request in it is the body of the first.
        raw(&format!(
            "{one}GET /two HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )),
        raw("GET /three HTTP/1.1\r\nHost: other.test\r\n\r\n"),
        raw("GET http://other.test/four HTTP/1.1\r\nHost: other.test\r\n\r\n"),
        raw(
            "POST /five HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        // Held at a gate that is never released.
        Order::Request {
            raw: one.as_bytes().to_vec(),
            gate: 7,
        },
    ]);
    let plan =
        Plan::from_script(REQUEST, &site.url(), Box::new(script), Options::default()).unwrap();
    let run = start(&shared, plan).unwrap();
    let status = finished(&run);
    assert_eq!(site.paths(), ["/one"]);
    assert_eq!((status.sent, status.failed), (1, 3));
    assert!(status.note.contains("never released"), "{}", status.note);
}

#[test]
fn each_request_is_held_to_the_scope() {
    let site = Site::start();
    let shared = Shared::in_memory();
    let options = || {
        let mut options = Options {
            learn: 0,
            ..Options::default()
        };
        options.encoding.enabled = false;
        options
    };
    let request = REQUEST.replace("§x§", "§in/x§");
    let list = ["in/a", "out/b", "in/../out/c"].map(String::from);
    let plan = || Plan::from_words(&request, &site.url(), &list, 1, options()).unwrap();
    assert!(matches!(
        start(&shared, plan()),
        Err(FastSendError::NoScope)
    ));
    let prefix = format!("{}in/", site.url());
    assert!(shared.scope.lock().add_url(&prefix, true));
    let run = start(&shared, plan()).unwrap();
    let status = finished(&run);
    assert_eq!((status.sent, status.failed), (1, 2));
    assert_eq!(site.paths(), ["/in/a"]);
    let refused = run.rows_from(0);
    let refused: Vec<_> = refused.iter().filter(|r| r.status == 0).collect();
    assert!(refused.iter().all(|r| r.note.contains("out of scope")));
    // A template that is out of scope as it stands does not start at all.
    let plan = Plan::from_words(REQUEST, &site.url(), &list, 1, options()).unwrap();
    assert!(matches!(
        start(&shared, plan),
        Err(FastSendError::Refused(_))
    ));
}

#[test]
fn cancel_ends_the_run_within_a_second_even_while_a_server_is_silent() {
    let site = Site::answering(Answers::After(usize::MAX));
    let shared = shared_for(&site);
    let options = Options {
        learn: 0,
        limits: limits(100, 1_000),
        ..Options::default()
    };
    let plan = Plan::from_words(REQUEST, &site.url(), &words(500), 1, options).unwrap();
    let run = start(&shared, plan).unwrap();
    let until = Instant::now() + LONG;
    while site.seen().len() < 5 {
        assert!(Instant::now() < until, "nothing arrived");
        std::thread::sleep(Duration::from_millis(5));
    }
    // One run at a time.
    let another = Plan::from_words(REQUEST, &site.url(), &words(1), 1, Options::default());
    assert!(matches!(
        start(&shared, another.unwrap()),
        Err(FastSendError::Busy)
    ));
    run.cancel();
    assert!(run.wait(Duration::from_secs(1)), "{:?}", run.status());
    assert_eq!(run.status().state, State::Cancelled);
    let sent = site.seen().len();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(site.seen().len(), sent, "nothing is sent after a cancel");
}

#[test]
fn a_paused_run_sends_nothing_until_it_goes_on() {
    let site = Site::start();
    let shared = shared_for(&site);
    let options = Options {
        learn: 0,
        limits: limits(50, 1_000),
        ..Options::default()
    };
    let plan = Plan::from_words(REQUEST, &site.url(), &words(40), 1, options).unwrap();
    let run = start(&shared, plan).unwrap();
    let until = Instant::now() + LONG;
    while site.seen().len() < 5 {
        assert!(Instant::now() < until, "nothing arrived");
        std::thread::sleep(Duration::from_millis(5));
    }
    run.set_paused(true);
    // What had left when the button was pressed may still arrive.
    std::thread::sleep(Duration::from_millis(200));
    let held = site.seen().len();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(site.seen().len(), held);
    assert_eq!(run.status().state, State::Paused);
    run.set_paused(false);
    assert_eq!(finished(&run).answered, 40);
}

#[test]
fn a_request_without_an_answer_is_not_sent_again() {
    let site = Site::answering(Answers::Never);
    let shared = shared_for(&site);
    let options = Options {
        learn: 0,
        limits: limits(100, 100),
        ..Options::default()
    };
    let plan = Plan::from_words(REQUEST, &site.url(), &words(6), 1, options).unwrap();
    let run = start(&shared, plan).unwrap();
    let status = finished(&run);
    assert_eq!((status.sent, status.answered, status.failed), (6, 0, 6));
    let mut paths = site.paths();
    paths.sort();
    assert_eq!(paths, ["/w0", "/w1", "/w2", "/w3", "/w4", "/w5"]);
}

#[test]
fn a_plan_over_its_cap_or_with_a_gate_over_the_rate_is_refused() {
    let site = Site::start();
    let small = Options {
        limits: limits(10, 5),
        ..Options::default()
    };
    assert!(matches!(
        Plan::from_words(REQUEST, &site.url(), &words(6), 1, small.clone()),
        Err(FastSendError::TooMany { wanted: 6, cap: 5 })
    ));
    for gate in [1, 11, MAX_GATE + 1] {
        let options = Options {
            gate,
            ..small.clone()
        };
        assert!(
            Plan::from_words(REQUEST, &site.url(), &words(1), 1, options).is_err(),
            "{gate}"
        );
    }
}
