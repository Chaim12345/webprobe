//! However a proxied request ends, Proxy history has a row that says how.
use super::open_rows::OpenStage;
use super::*;
use crate::signing::{OAuth1, Signing};

/// A server that answers "served", and how many requests it got.
fn server() -> (String, Arc<AtomicUsize>) {
    server_with(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nserved")
}

fn server_with(answer: &'static [u8]) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = stream.write_all(answer);
        }
    });
    (host, count)
}

/// A listener, and its address.
fn listener() -> (TcpListener, String) {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = format!("127.0.0.1:{}", proxy.local_addr().unwrap().port());
    (proxy, host)
}

/// Ask for `/a` of `host` through the proxy listener `proxy`: the client's
/// connection and the thread that serves it.
fn ask(
    shared: &Arc<Shared>,
    proxy: &TcpListener,
    method: &str,
    host: &str,
) -> (TcpStream, std::thread::JoinHandle<()>) {
    let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
    let (stream, _) = proxy.accept().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(
        client,
        "{method} http://{host}/a HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let sh = shared.clone();
    let worker = std::thread::spawn(move || handle_conn(sh, stream));
    (client, worker)
}

/// What the client gets for GET `/a` of `host`. A held message is forwarded
/// when `forward` says so, and dropped when not.
fn through(shared: &Arc<Shared>, host: &str, forward: impl Fn(&InterceptKind) -> bool) -> String {
    let (client, worker) = ask(shared, &listener().0, "GET", host);
    answer_to(shared, client, worker, forward)
}

fn answer_to(
    shared: &Shared,
    mut client: TcpStream,
    worker: std::thread::JoinHandle<()>,
    forward: impl Fn(&InterceptKind) -> bool,
) -> String {
    let started = std::time::Instant::now();
    while !worker.is_finished() {
        assert!(started.elapsed() < Duration::from_secs(20), "no end");
        let item = shared.intercept.queue.lock().pop();
        if let Some(item) = item {
            let verdict = forward(&item.kind).then_some(item.bytes);
            item.tx.send(verdict).unwrap();
        }
        std::thread::yield_now();
    }
    worker.join().unwrap();
    let mut answer = Vec::new();
    let _ = client.read_to_end(&mut answer);
    String::from_utf8_lossy(&answer).into_owned()
}

/// The note of the only row, and whether it has a response.
fn only_row(shared: &Shared) -> (String, Option<String>) {
    let rows = shared.history.snapshot();
    assert_eq!(rows.len(), 1);
    let response = (rows[0].resp_raw.as_ref())
        .map(|response| String::from_utf8_lossy(&response[..]).into_owned());
    (rows[0].note.clone().unwrap_or_default(), response)
}

#[test]
fn a_request_dropped_in_interception_has_a_row_without_a_response() {
    let (host, count) = server();
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    assert_eq!(through(&shared, &host, |_| false), "");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let (note, response) = only_row(&shared);
    assert_eq!(
        (note.as_str(), response),
        ("Request dropped in interception", None)
    );
}

/// Requests and responses are both held.
fn holding_both() -> Arc<Shared> {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    shared.intercept.response_rules.lock().update(|r| {
        r.enabled = true;
        r.rules[0].enabled = false;
    });
    shared
}

#[test]
fn a_client_that_leaves_while_its_response_is_held_has_a_row() {
    let (host, _) = server();
    let shared = holding_both();
    let (client, worker) = ask(&shared, &listener().0, "GET", &host);
    let (mut client, mut held) = (Some(client), None);
    let started = std::time::Instant::now();
    while !worker.is_finished() {
        assert!(started.elapsed() < Duration::from_secs(20), "no end");
        let item = shared.intercept.queue.lock().pop();
        match item {
            Some(item) if matches!(item.kind, InterceptKind::Request { .. }) => {
                item.tx.send(Some(item.bytes)).unwrap();
            }
            Some(item) => {
                held = Some(item);
                drop(client.take());
            }
            None => std::thread::yield_now(),
        }
    }
    worker.join().unwrap();
    assert!(held.is_some(), "the response was held");
    let (note, response) = only_row(&shared);
    assert!(note.contains("client closed the connection"), "{note}");
    assert!(response.unwrap().ends_with("served"));
}

#[test]
fn a_response_dropped_in_interception_is_kept_as_the_server_sent_it() {
    let (host, count) = server();
    let shared = holding_both();
    let forward = |kind: &InterceptKind| matches!(kind, InterceptKind::Request { .. });
    assert_eq!(through(&shared, &host, forward), "");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let (note, response) = only_row(&shared);
    assert_eq!(note, "Response dropped in interception");
    assert!(response.unwrap().ends_with("served"));
}

#[test]
fn a_request_that_cannot_be_signed_has_a_row_that_says_why() {
    let (host, count) = server();
    let shared = Shared::in_memory();
    let broken = Signing::OAuth1(OAuth1 {
        consumer_key: "client".into(),
        signature_method: "RSA-SHA256".into(),
        private_key: "not a key".into(),
        ..OAuth1::default()
    });
    shared.session.rules.lock().push(SessionRule {
        name: "broken".into(),
        action: SIGN_ACTION.into(),
        tools: vec!["Proxy".into()],
        sign: Some(broken),
        ..SessionRule::new()
    });
    assert_eq!(through(&shared, &host, |_| true), "");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let (note, response) = only_row(&shared);
    assert!(note.contains("could not sign the request"), "{note}");
    assert!(!note.contains("not a key"), "{note}");
    assert_eq!(response, None);
}

/// The proxy's own pages are not part of the test.
#[test]
fn a_dropped_request_for_the_proxys_own_page_has_no_row() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    through(&shared, "webprobe", |_| false);
    assert!(shared.history.snapshot().is_empty());
}

/// An extension that stops every request: its proxy handler drops it, or its
/// HTTP handler answers it.
struct Stops {
    in_proxy: bool,
}
impl crate::ext_host::ProxyHooks for Stops {
    fn extension_name(&self) -> &str {
        "stops"
    }
    fn handle_request_received(
        &self,
        _: &crate::ext_host::HttpService,
        _: &str,
        _: &str,
        _: &mut Vec<u8>,
    ) -> crate::ext_host::ProxyAction {
        if self.in_proxy {
            crate::ext_host::ProxyAction::Drop
        } else {
            crate::ext_host::ProxyAction::Continue
        }
    }
    fn handle_http_request(
        &self,
        _: &str,
        _: &crate::ext_host::HttpService,
        _: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> crate::ext_host::ProxyAction {
        ann.spoofed_response = Some(b"HTTP/1.1 299 Own\r\nContent-Length: 4\r\n\r\nfake".to_vec());
        crate::ext_host::ProxyAction::Drop
    }
}

/// An extension that sends every request to this port of 127.0.0.1.
struct Moves(u16);
impl crate::ext_host::ProxyHooks for Moves {
    fn extension_name(&self) -> &str {
        "moves"
    }
    fn handle_request(
        &self,
        _: &crate::ext_host::HttpService,
        _: &str,
        _: &str,
        _: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> crate::ext_host::ProxyAction {
        ann.service = Some(crate::ext_host::HttpService::new(
            "127.0.0.1",
            self.0,
            false,
        ));
        crate::ext_host::ProxyAction::Continue
    }
}

fn with_extension(hooks: impl crate::ext_host::ProxyHooks + 'static) -> Arc<Shared> {
    let shared = Shared::in_memory();
    crate::ext_host::with_host(&shared, |loaded| {
        loaded.extensions.push(crate::ext_host::LoadedExtension {
            enabled: true,
            hooks: Arc::new(hooks),
            source: None,
            launch: Default::default(),
        });
    });
    shared
}

fn drop_out_of_scope(shared: &Shared, scope: &str) {
    *shared.scope.lock() = ScopeRules::new(vec![ScopeRule::include(scope, false)]);
    set_out_of_scope_requests(
        shared,
        OutOfScopeRequests {
            drop_all: true,
            ..Default::default()
        },
    );
}

fn logged(shared: &Shared, text: &str) -> bool {
    shared.events.lock().iter().any(|line| line.contains(text))
}

#[test]
fn a_request_an_extension_stops_has_a_row_without_a_response() {
    for (in_proxy, answer, event) in [
        (
            true,
            "dropped&#32;by",
            "Request dropped by an extension hook",
        ),
        (
            false,
            "fake",
            "Request answered by an extension's HTTP handler",
        ),
    ] {
        let (host, count) = server();
        let shared = with_extension(Stops { in_proxy });
        let got = through(&shared, &host, |_| true);
        assert!(got.contains(answer), "{got}");
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert_eq!(only_row(&shared).1, None);
        assert!(logged(&shared, event), "{event}");
    }
}

#[test]
fn a_streamed_response_has_a_row_that_says_so() {
    let (host, _) = server_with(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: one\n\n",
    );
    let shared = Shared::in_memory();
    let got = through(&shared, &host, |_| true);
    assert!(got.contains("data: one"), "{got}");
    let (note, _) = only_row(&shared);
    assert!(note.starts_with("Streaming response"), "{note}");
    let events = crate::net::event_log_rows(&shared);
    assert!(events.iter().any(|e| e.message.starts_with("Streamed GET")));
}

#[test]
fn a_request_an_extension_sends_back_to_this_proxy_has_a_row() {
    let (proxy, own) = listener();
    let shared = with_extension(Moves(proxy.local_addr().unwrap().port()));
    let (client, worker) = ask(&shared, &proxy, "GET", "own.invalid");
    let got = answer_to(&shared, client, worker, |_| true);
    assert!(got.contains("No&#32;response"), "{got}");
    assert_eq!(only_row(&shared).1, None);
    assert_eq!(shared.history.last().unwrap().host, "own.invalid");
    assert!(logged(&shared, "to this proxy's own address"), "{own}");
}

#[test]
fn a_request_moved_out_of_scope_is_dropped_under_its_own_host() {
    let (host, count) = server();
    let shared = with_extension(Moves(host.rsplit(':').next().unwrap().parse().unwrap()));
    drop_out_of_scope(&shared, "http://own.invalid/");
    let got = through(&shared, "own.invalid", |_| true);
    assert!(got.contains("No&#32;response"), "{got}");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert_eq!(only_row(&shared).1, None);
    assert_eq!(shared.history.last().unwrap().host, "own.invalid");
}

#[test]
fn a_head_request_gets_no_body_from_the_proxy_itself() {
    let (proxy, own) = listener();
    let dropped = with_extension(Stops { in_proxy: true });
    let out_of_scope = Shared::in_memory();
    drop_out_of_scope(&out_of_scope, "http://in.invalid/");
    let own_address = Shared::in_memory();
    let mut edits = incoming_request_edits(&own_address);
    edits.disable_web_interface = true;
    set_incoming_request_edits(&own_address, edits);
    for (what, shared, host) in [
        ("dropped", dropped, "own.invalid"),
        ("out of scope", out_of_scope, "own.invalid"),
        ("own address", own_address, own.as_str()),
    ] {
        let (client, worker) = ask(&shared, &proxy, "HEAD", host);
        let got = answer_to(&shared, client, worker, |_| true);
        let (head, body) = got.split_once("\r\n\r\n").expect(what);
        assert!(head.starts_with("HTTP/1.1 200"), "{what}: {head}");
        assert_eq!(body, "", "{what}");
    }
}

/// The next held message.
fn held(shared: &Shared) -> InterceptItem {
    let started = std::time::Instant::now();
    loop {
        if let Some(item) = shared.intercept.queue.lock().pop() {
            return item;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "nothing held");
        std::thread::yield_now();
    }
}

/// The only open request: its id, path, how far it is.
fn only_open(shared: &Shared) -> (u64, String, OpenStage) {
    let open = shared.open_rows().shown(Duration::ZERO);
    assert_eq!(open.len(), 1);
    (open[0].entry.id, open[0].entry.path.clone(), open[0].stage)
}

#[test]
fn a_request_is_listed_as_open_until_it_has_its_row() {
    let (server, host) = listener();
    let shared = holding_both();
    let (client, worker) = ask(&shared, &listener().0, "GET", &host);
    let request = held(&shared);
    let (id, path, stage) = only_open(&shared);
    assert_eq!((path.as_str(), stage), ("/a", OpenStage::Taken));
    assert!(is_open_row(id));
    assert!(shared.open_rows().shown(Duration::from_secs(60)).is_empty());
    // The user changes it, and the server takes its time.
    let edited = String::from_utf8(request.bytes).unwrap();
    let edited = edited.replace("/a HTTP", "/edited HTTP").into_bytes();
    request.tx.send(Some(edited)).unwrap();
    let (mut connection, _) = server.accept().unwrap();
    let mut byte = [0u8; 1];
    connection.read_exact(&mut byte).unwrap();
    let sent = only_open(&shared);
    assert_eq!(sent, (id, "/edited".to_string(), OpenStage::Sent));
    assert!(shared.open_rows().version(id) > 0);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") && connection.read(&mut byte).unwrap_or(0) == 1 {
        head.push(byte[0]);
    }
    connection
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nserved")
        .unwrap();
    let response = held(&shared);
    assert_eq!(only_open(&shared).2, OpenStage::Answered);
    assert!(shared.history.is_empty());
    response.tx.send(Some(response.bytes)).unwrap();
    let got = answer_to(&shared, client, worker, |_| true);
    assert!(got.ends_with("served"), "{got}");
    assert!(shared.open_rows().shown(Duration::ZERO).is_empty());
    let row = shared.history.last().unwrap();
    assert_eq!((shared.history.len(), row.path.as_str()), (1, "/edited"));
    assert_eq!(shared.open_rows().became(id), Some(row.id));
}

#[test]
fn a_request_dropped_in_interception_is_no_longer_open() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let (client, worker) = ask(&shared, &listener().0, "GET", "own.invalid");
    let request = held(&shared);
    let (id, ..) = only_open(&shared);
    request.tx.send(None).unwrap();
    answer_to(&shared, client, worker, |_| true);
    assert!(shared.open_rows().shown(Duration::ZERO).is_empty());
    let row = shared.history.last().unwrap().id;
    assert_eq!(shared.open_rows().became(id), Some(row));
}

/// A project that closes keeps the request; what comes later completes that
/// row, or goes nowhere when another project is open.
#[test]
fn a_request_that_is_open_when_the_project_closes_has_one_row() {
    for replaced in [false, true] {
        let (host, count) = server();
        let shared = Shared::in_memory();
        shared.intercept.on.store(true, Ordering::SeqCst);
        let (client, worker) = ask(&shared, &listener().0, "GET", &host);
        let request = held(&shared);
        close_open_rows(&shared);
        let (note, response) = only_row(&shared);
        assert_eq!(note, "Not sent when the project was closed");
        assert_eq!(response, None);
        assert!(shared.open_rows().shown(Duration::ZERO).is_empty());
        if replaced {
            shared.history.clear();
        }
        request.tx.send(Some(request.bytes)).unwrap();
        let got = answer_to(&shared, client, worker, |_| true);
        assert!(got.ends_with("served"), "{got}");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        if replaced {
            assert!(shared.history.is_empty());
        } else {
            let (note, response) = only_row(&shared);
            assert_eq!(note, "");
            assert!(response.unwrap().ends_with("served"));
        }
    }
}

#[test]
fn what_gets_no_row_of_its_own_is_not_listed_as_open() {
    let to = ("h.test".to_string(), 80);
    let opens = |shared: &Shared, request: &[u8]| {
        super::open_rows::OpenRow::new(shared, request, &to, false, 8080).is_some()
    };
    let plain = b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n";
    let shared = Shared::in_memory();
    assert!(opens(&shared, plain));
    assert!(!opens(
        &shared,
        b"GET / HTTP/1.1\r\nHost: h.test\r\nUpgrade: WebSocket\r\n\r\n"
    ));
    set_incoming_request_edits(
        &shared,
        IncomingRequestEdits {
            disable_logging: true,
            ..Default::default()
        },
    );
    assert!(!opens(&shared, plain));
}
