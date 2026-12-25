use super::*;
use crate::test_origin::origin;

fn client(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

#[test]
fn a_request_goes_over_http3_and_returns_a_raw_response() {
    let (port, roots) = origin();
    let raw = b"POST /api/items?x=1 HTTP/1.1\r\nHost: localhost:8443\r\nConnection: keep-alive\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    let out = send(
        "127.0.0.1",
        port,
        "localhost",
        raw,
        &client(roots),
        Duration::from_secs(10),
    )
    .expect("HTTP/3 exchange");
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/3 200 OK\r\n"), "{text}");
    assert!(
        text.contains("content-length: 10\r\n") || text.contains("Content-Length: 10\r\n"),
        "{text}"
    );
    assert!(text.contains("x-echo-path: /api/items\r\n"), "{text}");
    assert!(
        text.contains("x-echo-authority: localhost:8443\r\n"),
        "{text}"
    );
    assert!(text.ends_with("\r\n\r\nPOST hello"), "{text}");
}

#[test]
fn an_untrusted_certificate_fails_so_the_caller_falls_back() {
    let (port, _) = origin();
    let err = send(
        "127.0.0.1",
        port,
        "localhost",
        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        &client(rustls::RootCertStore::empty()),
        Duration::from_secs(10),
    )
    .unwrap_err();
    assert!(matches!(err, H3Error::Quic(_)), "{err}");
}

#[test]
fn a_silent_endpoint_times_out() {
    // A UDP socket that never answers: QUIC's handshake gets nothing back.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let t0 = std::time::Instant::now();
    let err = send(
        "127.0.0.1",
        port,
        "localhost",
        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        &client(rustls::RootCertStore::empty()),
        Duration::from_millis(500),
    )
    .unwrap_err();
    assert!(matches!(err, H3Error::Timeout), "{err}");
    assert!(t0.elapsed() < Duration::from_secs(5));
}

#[test]
fn requests_that_http3_cannot_carry_are_refused_before_any_packet() {
    let tls = client(rustls::RootCertStore::empty());
    let chunked = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let e = send("127.0.0.1", 9, "a", chunked, &tls, Duration::from_secs(1)).unwrap_err();
    assert!(matches!(e, H3Error::Request(_)), "{e}");
    let e = send(
        "127.0.0.1",
        9,
        "a",
        b"GET / HTTP/1.1\r\n",
        &tls,
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert!(matches!(e, H3Error::Request(_)), "{e}");
}

#[test]
fn the_response_drops_framing_and_connection_headers() {
    let head = http::Response::builder()
        .status(404)
        .header("content-length", "999")
        .header("transfer-encoding", "chunked")
        .header("connection", "close")
        .header("x-kept", "1")
        .body(())
        .unwrap();
    let raw = render_response(&head, b"gone");
    assert_eq!(
        raw,
        b"HTTP/3 404 Not Found\r\nx-kept: 1\r\nContent-Length: 4\r\n\r\ngone"
    );
}

const GET: &[u8] = b"GET /pooled HTTP/1.1\r\nHost: localhost\r\n\r\n";

/// F-27 slice 3: sends to one endpoint share one QUIC connection.
#[test]
fn pooled_sends_reuse_one_quic_connection() {
    let (port, roots, connections) = crate::test_origin::counting_origin();
    let tls = client(roots);
    let pool = Pool::default();
    let to = Target {
        host: "127.0.0.1",
        port,
        server_name: "localhost",
        tls_key: "default",
    };
    for _ in 0..3 {
        let out = pool
            .send_timed(&to, GET, &tls, Duration::from_secs(10))
            .expect("HTTP/3 exchange");
        let text = String::from_utf8(out.raw).unwrap();
        assert!(text.contains("x-echo-path: /pooled\r\n"), "{text}");
        assert!(out.to_first_byte <= out.to_end);
    }
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(pool.len(), 1);
    // Another TLS policy never shares the connection.
    let other = Target {
        tls_key: "other",
        ..to
    };
    pool.send_timed(&other, GET, &tls, Duration::from_secs(10))
        .expect("HTTP/3 exchange");
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(pool.len(), 2);
}

/// A pooled connection the origin closed is replaced, not reused.
#[test]
fn a_closed_pooled_connection_is_replaced() {
    let (port, roots, connections) = crate::test_origin::counting_origin();
    let tls = client(roots);
    let pool = Pool::default();
    let to = Target {
        host: "127.0.0.1",
        port,
        server_name: "localhost",
        tls_key: "default",
    };
    pool.send_timed(&to, GET, &tls, Duration::from_secs(10))
        .expect("first exchange");
    // Close the pooled connection from our side, as an idle timeout would.
    for conn in pool.open.lock().unwrap().values() {
        conn.quic.close(0u32.into(), b"idle");
    }
    assert_eq!(pool.len(), 0);
    pool.send_timed(&to, GET, &tls, Duration::from_secs(10))
        .expect("second exchange on a new connection");
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(pool.len(), 1);
}

/// #1804: the user's hostname overrides apply to HTTP/3 as to every other
/// connection, on a connection of its own and on a pooled one. The name has
/// no address of its own (RFC 2606).
#[test]
fn a_hostname_override_says_where_the_request_goes() {
    use webprobe_support::dns::{HostnameOverride, set_hostname_overrides};
    set_hostname_overrides(vec![HostnameOverride {
        enabled: true,
        hostname: "h3.test".into(),
        ip_address: "127.0.0.1".into(),
    }]);
    let (port, roots) = origin();
    let tls = client(roots);
    let to = Target {
        host: "h3.test",
        port,
        server_name: "localhost",
        tls_key: "default",
    };
    let wait = Duration::from_secs(10);
    let own = send_timed(to.host, port, to.server_name, GET, &tls, wait).expect("own connection");
    let pooled = Pool::default()
        .send_timed(&to, GET, &tls, wait)
        .expect("pooled connection");
    for out in [own, pooled] {
        let text = String::from_utf8(out.raw).unwrap();
        assert!(text.contains("x-echo-path: /pooled\r\n"), "{text}");
    }
}

/// [`connect_any`] on a runtime of its own: the address that answered and
/// how long it took.
fn connect_to(
    addrs: &[SocketAddr],
    roots: rustls::RootCertStore,
) -> (Result<SocketAddr, H3Error>, Duration) {
    let quic = quic_config(&client(roots)).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let t = std::time::Instant::now();
    let to = rt.block_on(async {
        let (addr, open) = connect_any(addrs, "localhost", quic).await?;
        open.close();
        Ok(addr)
    });
    (to, t.elapsed())
}

/// #1804: `localhost` is often ::1 first, and a server may listen on one
/// family only; a UDP port nobody answers on says nothing.
#[test]
fn an_address_that_stays_silent_does_not_hide_the_next() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (port, roots) = origin();
    let answers = SocketAddr::from(([127, 0, 0, 1], port));
    let (to, took) = connect_to(&[silent.local_addr().unwrap(), answers], roots);
    assert_eq!(to.expect("the second address"), answers);
    assert!(took >= NEXT_ADDRESS_AFTER, "the first had its turn");
    assert!(took < CONNECT_TIMEOUT, "{took:?}");
}

/// Where UDP is blocked the caller falls back to TCP after one connect
/// timeout, however many addresses the name has.
#[test]
fn silent_addresses_share_one_connect_timeout() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addrs = [silent.local_addr().unwrap(); 6];
    let (to, took) = connect_to(&addrs, rustls::RootCertStore::empty());
    assert!(matches!(to, Err(H3Error::Timeout)), "{to:?}");
    assert!(took < CONNECT_TIMEOUT + Duration::from_secs(2), "{took:?}");
}

/// Notes what it is given; lets the origin go on when it has seen an event.
struct Events<'a> {
    mode: BodyMode,
    release: &'a dyn Fn(),
    cancel_after: Option<&'static str>,
    idle_ms: Option<u64>,
    /// Takes a response it wanted whole as a stream when it is too large.
    large: bool,
    client: Vec<u8>,
    stored: Vec<u8>,
    ended: Vec<bool>,
}

impl<'a> Events<'a> {
    fn new(mode: BodyMode, release: &'a dyn Fn()) -> Self {
        Events {
            mode,
            release,
            cancel_after: None,
            idle_ms: Some(20_000),
            large: false,
            client: Vec::new(),
            stored: Vec::new(),
            ended: Vec::new(),
        }
    }
    fn stored(&self) -> String {
        String::from_utf8_lossy(&self.stored).into_owned()
    }
}

impl ResponseSink for Events<'_> {
    fn head(&mut self, head: &[u8]) -> BodyMode {
        assert!(head.starts_with(b"HTTP/3 200 OK\r\n"));
        assert!(head.ends_with(b"\r\n\r\n"));
        self.mode
    }
    fn oversized(&mut self, _head: &[u8]) -> bool {
        self.large
    }
    fn wire(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.client.extend_from_slice(bytes);
        Ok(())
    }
    fn payload(&mut self, bytes: &[u8]) {
        self.stored.extend_from_slice(bytes);
        (self.release)();
    }
    fn end(&mut self, complete: bool) {
        self.ended.push(complete);
    }
    fn idle_timeout_ms(&self) -> Option<u64> {
        self.idle_ms
    }
    fn cancelled(&self) -> bool {
        self.cancel_after
            .is_some_and(|text| self.stored().contains(text))
    }
}

/// One GET to an [`test_origin::event_origin`], over a pooled connection or
/// one of its own.
fn events_through(
    pooled: bool,
    (port, roots): (u16, rustls::RootCertStore),
    deadline: Duration,
    sink: &mut Events<'_>,
) -> Result<Timed, H3Error> {
    let raw = b"GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let tls = client(roots);
    if pooled {
        let to = Target {
            host: "127.0.0.1",
            port,
            server_name: "localhost",
            tls_key: "test",
        };
        Pool::default().send_to(&to, raw, &tls, deadline, Some(sink))
    } else {
        send_to(
            "127.0.0.1",
            port,
            "localhost",
            raw,
            &tls,
            deadline,
            Some(sink),
        )
    }
}

/// #1805: the origin sends its second event only when the sink has the first,
/// and ends the stream only when it has the second.
#[test]
fn a_streamed_body_is_passed_on_as_it_arrives() {
    for pooled in [true, false] {
        let (port, roots, go) = test_origin::event_origin();
        let mut sink = Events::new(BodyMode::Stream, &*go);
        let answer =
            events_through(pooled, (port, roots), Duration::from_secs(20), &mut sink).unwrap();
        assert_eq!(sink.stored(), "data: event 1\n\ndata: event 2\n\n");
        assert_eq!(sink.ended, [true]);
        let client = String::from_utf8_lossy(&sink.client);
        assert!(client.contains("Transfer-Encoding: chunked\r\n\r\nf\r\ndata: event 1"));
        assert!(client.ends_with("\r\n0\r\n\r\n"), "{client}");
        assert!(answer.raw.ends_with(b"\r\n\r\n"), "the head alone");
    }
}

/// #1826: a body over the limit goes on to a sink that takes it, whole and
/// once. Without one the send fails, as it does with no sink.
#[test]
fn a_body_over_the_limit_goes_on_as_a_stream() {
    let (port, roots) = test_origin::large_origin(3);
    let limit = Duration::from_secs(20);
    let mut sink = Events::new(BodyMode::Buffer, &|| {});
    let refused = events_through(false, (port, roots.clone()), limit, &mut sink);
    // The request went out, so the failure says that too.
    assert!(
        matches!(&refused, Err(H3Error::AfterSend(why)) if *why == H3Error::TooLarge.to_string())
    );
    assert!(sink.client.is_empty() && sink.ended.is_empty());

    sink.large = true;
    let answer = events_through(false, (port, roots), limit, &mut sink).unwrap();
    assert!(answer.raw.ends_with(b"\r\n\r\n"), "the head alone");
    assert_eq!(sink.stored.len(), 3 << 20);
    assert!(sink.stored.iter().all(|b| *b == b'x'));
    assert_eq!(sink.ended, [true]);
    let head = webprobe_support::util::find_head_end(&sink.client).unwrap();
    assert!(sink.client[..head].ends_with(b"Transfer-Encoding: chunked\r\n\r\n"));
    let mut sent = Vec::new();
    webprobe_support::streaming::Dechunker::default()
        .feed(&sink.client[head..], |b| sent.extend_from_slice(b));
    assert!(sent == sink.stored);
}

/// The time limit of a send is not one for a stream that goes on.
#[test]
fn a_stream_may_outlive_the_deadline() {
    let (port, roots, go) = test_origin::event_origin();
    let slow = || {
        let go = go.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            go();
        });
    };
    let mut sink = Events::new(BodyMode::Stream, &slow);
    events_through(true, (port, roots), Duration::from_secs(2), &mut sink).unwrap();
    assert_eq!(sink.ended, [true]);
    assert!(sink.stored().ends_with("event 2\n\n"));
}

/// The origin is never let go on in these: nobody waits for it.
#[test]
fn a_stream_nobody_waits_for_is_left() {
    // Only the head is wanted.
    let (port, roots, _go) = test_origin::event_origin();
    let mut sink = Events::new(BodyMode::HeadOnly, &|| ());
    let answer = events_through(true, (port, roots), Duration::from_secs(20), &mut sink).unwrap();
    assert!(answer.raw.ends_with(b"\r\n\r\n"));
    assert!(sink.client.is_empty() && sink.ended.is_empty());
    // The user cancels after the first event.
    let (port, roots, _go) = test_origin::event_origin();
    let mut sink = Events::new(BodyMode::Stream, &|| ());
    sink.cancel_after = Some("event 1");
    events_through(true, (port, roots), Duration::from_secs(20), &mut sink).unwrap();
    assert_eq!(
        (sink.stored().as_str(), &sink.ended[..]),
        ("data: event 1\n\n", &[false][..])
    );
    // Nothing comes for as long as the sink waits.
    let (port, roots, _go) = test_origin::event_origin();
    let mut sink = Events::new(BodyMode::Stream, &|| ());
    sink.idle_ms = Some(300);
    events_through(false, (port, roots), Duration::from_secs(20), &mut sink).unwrap();
    assert_eq!(
        (sink.stored().as_str(), &sink.ended[..]),
        ("data: event 1\n\n", &[false][..])
    );
}
