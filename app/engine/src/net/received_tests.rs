//! The two stages of an extension's proxy request handlers (#1863): the
//! "received" ones run before interception and decide on it and on the server,
//! the "to be sent" ones see what the user made of the request.
use super::*;
use webprobe_support::ext::{Annotations, HttpService, ProxyAction, ProxyHooks};

type OnReceived = dyn Fn(&mut Vec<u8>, &mut Annotations) -> ProxyAction + Send + Sync;

/// An extension whose "received" handler is `received`; what its "to be sent"
/// handler gets is kept.
struct Handler {
    received: Box<OnReceived>,
    ran: AtomicUsize,
    to_be_sent: Mutex<Vec<String>>,
}

impl ProxyHooks for Handler {
    fn extension_name(&self) -> &str {
        "handler"
    }
    fn request_received(
        &self,
        _svc: &HttpService,
        req: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        self.ran.fetch_add(1, Ordering::SeqCst);
        (self.received)(req, ann)
    }
    fn handle_request(
        &self,
        _svc: &HttpService,
        _method: &str,
        _path: &str,
        req: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        let text = String::from_utf8_lossy(req).into_owned();
        self.to_be_sent
            .lock()
            .push(format!("received={} {text}", ann.received));
        ProxyAction::Continue
    }
}

struct Source(Arc<Handler>);
impl ext_source::ExtHookSource for Source {
    fn active_hooks(&self) -> Vec<Arc<dyn ProxyHooks>> {
        vec![self.0.clone()]
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

fn with_handler(
    received: impl Fn(&mut Vec<u8>, &mut Annotations) -> ProxyAction + Send + Sync + 'static,
) -> (Arc<Shared>, Arc<Handler>) {
    let handler = Arc::new(Handler {
        received: Box::new(received),
        ran: AtomicUsize::new(0),
        to_be_sent: Mutex::new(Vec::new()),
    });
    let shared = Shared::in_memory();
    *shared.ext_hooks.lock() = Box::new(Source(handler.clone()));
    (shared, handler)
}

/// A server that answers each request with its name and what it received.
fn server(name: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = listener.accept() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let body = format!("{name} got {}", String::from_utf8_lossy(&head));
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

/// Send `req` through a proxy listener and return the answer. A request that
/// is held is forwarded as `edit` makes it; the flag says whether one was.
fn through(shared: &Arc<Shared>, req: &str, edit: impl Fn(&str) -> String) -> (String, bool) {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
    let (stream, _) = proxy.accept().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    client.write_all(req.as_bytes()).unwrap();
    let sh = shared.clone();
    let worker = std::thread::spawn(move || handle_conn(sh, stream));
    let started = std::time::Instant::now();
    let mut held = false;
    while !worker.is_finished() {
        assert!(started.elapsed() < Duration::from_secs(20), "no answer");
        let item = shared.intercept.queue.lock().pop();
        if let Some(item) = item {
            held = true;
            item.tx.send(Some(edit(&item.edited).into_bytes())).unwrap();
        }
        std::thread::yield_now();
    }
    worker.join().unwrap();
    let mut answer = Vec::new();
    let _ = client.read_to_end(&mut answer);
    (String::from_utf8_lossy(&answer).into_owned(), held)
}

fn get(host: &str) -> String {
    format!("GET http://{host}/a HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

#[test]
fn do_not_intercept_passes_a_request_the_rules_would_hold() {
    let host = format!("127.0.0.1:{}", server("own"));
    let (shared, _) = with_handler(|_, _| ProxyAction::Continue);
    shared.intercept.on.store(true, Ordering::SeqCst);
    let (answer, held) = through(&shared, &get(&host), str::to_string);
    assert!(held && answer.contains("own got"), "held={held} {answer}");

    let (shared, _) = with_handler(|_, ann| {
        ann.intercept = Some(false);
        ProxyAction::Continue
    });
    shared.intercept.on.store(true, Ordering::SeqCst);
    let (answer, held) = through(&shared, &get(&host), str::to_string);
    assert!(!held && answer.contains("own got"), "held={held} {answer}");
}

#[test]
fn intercept_holds_a_request_and_to_be_sent_sees_the_users_edit() {
    let host = format!("127.0.0.1:{}", server("own"));
    let (shared, handler) = with_handler(|req, ann| {
        *req = util::replace_or_add_header(req, "X-Received", "1");
        ann.intercept = Some(true);
        ProxyAction::Continue
    });
    let mut edits = incoming_request_edits(&shared);
    edits.intercept_requests = false;
    set_incoming_request_edits(&shared, edits);
    shared.intercept.on.store(true, Ordering::SeqCst);
    let edit = |shown: &str| {
        assert!(shown.contains("X-Received: 1"), "{shown}");
        shown.replace("/a ", "/edited ")
    };
    let (answer, held) = through(&shared, &get(&host), edit);
    assert!(held && answer.contains("/edited "), "held={held} {answer}");
    let seen = handler.to_be_sent.lock().clone();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].starts_with("received=true GET ") && seen[0].contains("/edited "),
        "{seen:?}"
    );
    // History's original is the request as the client sent it.
    let row = shared.history.last().unwrap();
    let original = row.orig_req.as_ref().expect("an original is kept");
    let original = String::from_utf8_lossy(original).into_owned();
    assert!(!original.contains("X-Received"), "{original}");

    // With interception off there is nobody to ask.
    shared.intercept.on.store(false, Ordering::SeqCst);
    let (answer, held) = through(&shared, &get(&host), str::to_string);
    assert!(!held && answer.contains("own got"), "held={held} {answer}");
}

#[test]
fn a_request_goes_to_the_service_a_handler_gave_it() {
    let port = server("other");
    let (shared, _) = with_handler(move |_, ann| {
        ann.service = Some(HttpService::new("127.0.0.1", port, false));
        ProxyAction::Continue
    });
    let (answer, _) = through(&shared, &get("own.invalid"), str::to_string);
    assert!(
        answer.contains("other got") && answer.contains("Host: own.invalid"),
        "{answer}"
    );
    assert_eq!(shared.history.last().unwrap().host, "own.invalid");

    // The scope is that of the server it really goes to.
    set_out_of_scope_requests(
        &shared,
        OutOfScopeRequests {
            drop_all: true,
            ..Default::default()
        },
    );
    *shared.scope.lock() = crate::burp_config::scope_from_options(
        &serde_json::json!({"target": {"scope": {"advanced_mode": true, "include":
            [{"enabled": true, "protocol": "any", "host": "^own\\.invalid$"}]}}}),
        &mut Vec::new(),
    )
    .unwrap();
    let (answer, _) = through(&shared, &get("own.invalid"), str::to_string);
    assert!(!answer.contains("other got"), "{answer}");
}

#[test]
fn another_host_header_does_not_move_the_request() {
    let host = format!("127.0.0.1:{}", server("own"));
    let (shared, _) = with_handler(|req, _| {
        *req = util::replace_or_add_header(req, "Host", "written.invalid");
        ProxyAction::Continue
    });
    let (answer, _) = through(&shared, &get(&host), str::to_string);
    assert!(
        answer.contains("own got") && answer.contains("Host: written.invalid"),
        "{answer}"
    );
}

#[test]
fn a_request_dropped_on_arrival_goes_no_further() {
    let host = format!("127.0.0.1:{}", server("own"));
    let (shared, handler) = with_handler(|_, _| ProxyAction::Drop);
    shared.intercept.on.store(true, Ordering::SeqCst);
    let (answer, held) = through(&shared, &get(&host), str::to_string);
    assert!(!held && !answer.contains("own got"), "held={held} {answer}");
    assert!(answer.contains("dropped&#32;by"), "{answer}");
    assert!(handler.to_be_sent.lock().is_empty());
    assert!(shared.history.last().unwrap().resp_raw.is_none());
}

/// A WebSocket handshake has one stage: its handlers run with the handshake,
/// once, and it goes to its own server.
#[test]
fn a_websocket_handshake_is_not_received_twice() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = closed.local_addr().unwrap().to_string();
    drop(closed);
    let (shared, handler) = with_handler(|_, _| ProxyAction::Continue);
    let req = get(&host).replace(
        "Connection: close",
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13",
    );
    through(&shared, &req, str::to_string);
    assert_eq!(handler.ran.load(Ordering::SeqCst), 0);
    let seen = handler.to_be_sent.lock().clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].starts_with("received=false "), "{seen:?}");
}
