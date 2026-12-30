//! However a proxied request ends, Proxy history has a row that says how.
use super::*;
use crate::signing::{OAuth1, Signing};

/// A server that answers "served", and how many requests it got.
fn server() -> (String, Arc<AtomicUsize>) {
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
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nserved",
            );
        }
    });
    (host, count)
}

/// GET `/a` of `host` through a proxy listener: the client's connection and
/// the thread that serves it.
fn ask(shared: &Arc<Shared>, host: &str) -> (TcpStream, std::thread::JoinHandle<()>) {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
    let (stream, _) = proxy.accept().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(
        client,
        "GET http://{host}/a HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let sh = shared.clone();
    let worker = std::thread::spawn(move || handle_conn(sh, stream));
    (client, worker)
}

/// What the client gets for GET `/a` of `host`. A held message is forwarded
/// when `forward` says so, and dropped when not.
fn through(shared: &Arc<Shared>, host: &str, forward: impl Fn(&InterceptKind) -> bool) -> String {
    let (mut client, worker) = ask(shared, host);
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
    let (client, worker) = ask(&shared, &host);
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
