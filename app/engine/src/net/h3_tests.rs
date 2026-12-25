//! F-27 slice 3c: HTTPS sends over HTTP/3 to an origin that advertised it
//! in Alt-Svc, and the silent fall back to TCP.

use super::*;
use std::sync::atomic::Ordering;
use std::time::Instant;

const GET: &[u8] = b"GET /h3/item HTTP/1.1\r\nHost: localhost\r\n\r\n";

/// A shared state whose Alt-Svc cache sends `https://localhost:<tcp>` to
/// the loopback HTTP/3 origin on `h3_port`.
fn advertised(tcp_port: u16, h3_port: u16, on: bool) -> std::sync::Arc<Shared> {
    let shared = Shared::in_memory();
    shared.conn.http3.store(on, Ordering::SeqCst);
    shared.egress.alt_svc.record(
        &format!("https://localhost:{tcp_port}"),
        &format!(r#"h3="127.0.0.1:{h3_port}"; ma=60"#),
        Instant::now(),
    );
    shared
}

/// A TCP port with nothing listening on it.
fn closed_tcp_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[test]
fn an_advertised_origin_answers_over_http3_when_switched_on() {
    let (h3_port, _) = webprobe_h3::test_origin::origin();
    let tcp = closed_tcp_port();
    let shared = advertised(tcp, h3_port, true);
    let up = send_tls_raw(&shared, "localhost", tcp, GET);
    assert_eq!(up.protocol, "HTTP/3", "{:?}", up.error);
    let resp = String::from_utf8(up.resp.expect("a response")).unwrap();
    assert!(resp.starts_with("HTTP/3 200 OK\r\n"), "{resp}");
    assert!(resp.contains("x-echo-path: /h3/item\r\n"), "{resp}");
    assert!(resp.ends_with("Content-Length: 4\r\n\r\nGET "), "{resp}");
    // F-27 slice 3: the exchange is timed, as an HTTP/1 one is.
    let timing = up.timing.expect("an HTTP/3 send is timed");
    let (first, end) = (timing.start_nanos.unwrap(), timing.end_nanos.unwrap());
    assert!(first > 0 && first <= end, "{timing:?}");
    let now = webprobe_support::util::now_millis();
    assert!(
        timing.sent_ms <= now && now - timing.sent_ms < 60_000,
        "{timing:?}"
    );
}

#[test]
fn http3_is_off_by_default_and_tcp_is_used() {
    let (h3_port, _) = webprobe_h3::test_origin::origin();
    let tcp = closed_tcp_port();
    let shared = advertised(tcp, h3_port, false);
    assert!(!Shared::in_memory().conn.http3.load(Ordering::SeqCst));
    let up = send_tls_raw(&shared, "localhost", tcp, GET);
    // Nothing listens on the TCP port: the send fails there, never on h3.
    assert!(up.resp.is_none(), "went over HTTP/3 while switched off");
    assert!(up.error.is_some());
}

#[test]
fn a_failed_http3_attempt_falls_back_to_tcp_and_forgets_the_endpoint() {
    // An Alt-Svc endpoint that never answers QUIC, and a TCP origin that
    // does answer.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let h3_port = silent.local_addr().unwrap().port();
    let shared = advertised(1, h3_port, true);
    let origin = "https://localhost:1";
    assert!(
        shared
            .egress
            .alt_svc
            .h3_for(origin, "localhost", Instant::now())
            .is_some()
    );
    // TCP to port 1 is refused, so the send fails over TCP after h3 did.
    let t0 = Instant::now();
    let up = send_tls_raw(&shared, "localhost", 1, GET);
    assert!(up.resp.is_none());
    assert_ne!(up.protocol, "HTTP/3");
    assert!(
        shared
            .egress
            .alt_svc
            .h3_for(origin, "localhost", Instant::now())
            .is_none(),
        "the broken endpoint is forgotten"
    );
    assert!(t0.elapsed() < std::time::Duration::from_secs(60));
}

/// A write whose HTTP/3 response is lost is not sent again over TCP: the
/// origin may already have acted on it, so the loss is the request's error.
#[test]
fn a_write_whose_http3_answer_is_lost_is_not_resent_over_tcp() {
    let (h3_port, _, received) = webprobe_h3::test_origin::dropping_origin();
    // A TCP origin that counts every connection made to it.
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let tcp_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits = tcp_hits.clone();
    std::thread::spawn(move || {
        for s in tcp.incoming() {
            hits.fetch_add(1, Ordering::SeqCst);
            drop(s);
        }
    });
    let shared = advertised(tcp_port, h3_port, true);
    let post = b"POST /h3/charge HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\namount=10";
    let up = send_tls_raw(&shared, "localhost", tcp_port, post);
    assert_eq!(
        received.load(Ordering::SeqCst),
        1,
        "the origin got the POST once"
    );
    assert!(up.resp.is_none());
    let err = up.error.expect("the lost answer is the request's error");
    assert!(err.contains("HTTP/3 request sent"), "{err}");
    assert_eq!(
        tcp_hits.load(Ordering::SeqCst),
        0,
        "the POST was sent again over TCP"
    );
    assert!(
        shared
            .egress
            .alt_svc
            .h3_for(
                &format!("https://localhost:{tcp_port}"),
                "localhost",
                Instant::now()
            )
            .is_none(),
        "the endpoint is forgotten"
    );
}

#[test]
fn a_pinned_protocol_or_an_upstream_proxy_keeps_the_send_on_tcp() {
    let (h3_port, _) = webprobe_h3::test_origin::origin();
    let tcp = closed_tcp_port();
    let shared = advertised(tcp, h3_port, true);
    shared.egress.upstream.lock().kind = webprobe_upstream::upstream::UpstreamKind::Http;
    shared.egress.upstream.lock().host = "127.0.0.1".into();
    shared.egress.upstream.lock().port = closed_tcp_port().to_string();
    let up = send_tls_raw(&shared, "localhost", tcp, GET);
    assert_ne!(up.protocol, "HTTP/3", "an upstream proxy cannot carry QUIC");
}

/// The switch is saved in the project only when on, and read back.
#[test]
fn the_http3_switch_round_trips_through_the_project_file() {
    let off = crate::project::ProjectProxy::default();
    assert!(!off.http3);
    let json = serde_json::to_string(&off).unwrap();
    assert!(!json.contains("http3"), "off is not written: {json}");
    let on = crate::project::ProjectProxy { http3: true, ..off };
    let json = serde_json::to_string(&on).unwrap();
    let back: crate::project::ProjectProxy = serde_json::from_str(&json).unwrap();
    assert!(back.http3);
}

/// F-27 slice 3: HTTP/3 sends share a pooled QUIC connection while
/// keep-alive is on, and each opens its own while it is off.
#[test]
fn http3_sends_share_a_pooled_connection_under_keep_alive() {
    for (keep_alive, want) in [(true, 1), (false, 3)] {
        let (h3_port, _, connections) = webprobe_h3::test_origin::counting_origin();
        let tcp = closed_tcp_port();
        let shared = advertised(tcp, h3_port, true);
        shared.conn.keep_alive.store(keep_alive, Ordering::SeqCst);
        for _ in 0..3 {
            let up = send_tls_raw(&shared, "localhost", tcp, GET);
            assert_eq!(up.protocol, "HTTP/3", "{:?}", up.error);
        }
        assert_eq!(
            connections.load(Ordering::SeqCst),
            want,
            "keep-alive {keep_alive}"
        );
    }
}

/// The sender's own HTTP/3 choice (Repeater's protocol control, #1318).
fn forced_h3() -> crate::net::Http2Choice {
    crate::net::Http2Choice {
        want_h2: None,
        strip_connection: true,
        force_h2: false,
        force_h3: true,
        reuse: Default::default(),
    }
}

/// #1826: a send pinned to HTTP/1 stays off HTTP/3. A large upload relies on
/// it: its body is not in the request that an HTTP/3 send would take.
#[test]
fn a_send_pinned_to_http1_does_not_go_over_http3() {
    let (h3_port, _) = webprobe_h3::test_origin::origin();
    let tcp = closed_tcp_port();
    let shared = advertised(tcp, h3_port, true);
    let mut ctx = SendContext::capture();
    ctx.http2 = Some(crate::net::Http2Choice {
        want_h2: Some(false),
        force_h3: false,
        ..forced_h3()
    });
    let up = send_tls_raw_with(&shared, &ctx, "localhost", tcp, GET, None);
    assert!(up.resp.is_none(), "answered over {}", up.protocol);
}

/// #1318: a forced HTTP/3 send goes over HTTP/3 with the project's switch
/// off, to the advertised endpoint.
#[test]
fn a_forced_http3_send_ignores_the_switch() {
    let (h3_port, _) = webprobe_h3::test_origin::origin();
    let tcp = closed_tcp_port();
    let shared = advertised(tcp, h3_port, false);
    let ctx = crate::net::SendContext::capture().with_http2(Some(forced_h3()));
    let up = crate::net::send_tls_raw_with(&shared, &ctx, "localhost", tcp, GET, None);
    assert_eq!(up.protocol, "HTTP/3", "{:?}", up.error);
    assert!(up.timing.is_some());
}

/// #1318: with no Alt-Svc endpoint a forced send tries the origin's own
/// host and port over UDP, and a failure is the send's error: nothing goes
/// over TCP.
#[test]
fn a_forced_http3_send_without_alt_svc_never_falls_back_to_tcp() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    // A TCP listener on the same port number counts any fallback.
    let tcp = std::net::TcpListener::bind(("127.0.0.1", port));
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    if let Ok(tcp) = tcp {
        let hits = hits.clone();
        std::thread::spawn(move || {
            for s in tcp.incoming() {
                hits.fetch_add(1, Ordering::SeqCst);
                drop(s);
            }
        });
    }
    let shared = Shared::in_memory();
    let ctx = crate::net::SendContext::capture().with_http2(Some(forced_h3()));
    let up = crate::net::send_tls_raw_with(&shared, &ctx, "127.0.0.1", port, GET, None);
    assert!(up.resp.is_none());
    assert!(up.error.is_some());
    assert_eq!(hits.load(Ordering::SeqCst), 0, "fell back to TCP");
}

/// #1318: a forced HTTP/3 send through an upstream proxy is refused.
#[test]
fn a_forced_http3_send_needs_a_direct_route() {
    let shared = Shared::in_memory();
    shared.egress.upstream.lock().kind = webprobe_upstream::upstream::UpstreamKind::Http;
    shared.egress.upstream.lock().host = "127.0.0.1".into();
    shared.egress.upstream.lock().port = closed_tcp_port().to_string();
    let ctx = crate::net::SendContext::capture().with_http2(Some(forced_h3()));
    let up = crate::net::send_tls_raw_with(&shared, &ctx, "localhost", 443, GET, None);
    let err = up.error.expect("refused");
    assert!(err.contains("upstream proxy"), "{err}");
}

/// #1805: Repeater shows an HTTP/3 event stream as it arrives. The origin
/// sends its second event only when the first has been shown.
#[test]
fn repeater_shows_an_http3_stream_as_it_arrives() {
    let (h3_port, _, go) = webprobe_h3::test_origin::event_origin();
    let tcp = closed_tcp_port();
    let shared = advertised(tcp, h3_port, false);
    let ctx = crate::net::SendContext::capture().with_http2(Some(forced_h3()));
    let shown = std::sync::Mutex::new(Vec::new());
    let progress = |bytes: &[u8], _: bool| {
        shown
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(bytes).into_owned());
        if String::from_utf8_lossy(bytes).contains("data: event") {
            go();
        }
    };
    let settings = shared.streaming().lock().clone();
    let mut sink = webprobe_support::streaming::LiveSink::new(
        "https://localhost/h3/item",
        settings,
        &|| false,
        &progress,
    );
    let up = crate::net::send_tls_raw_with(&shared, &ctx, "localhost", tcp, GET, Some(&mut sink));
    assert_eq!(up.protocol, "HTTP/3", "{:?}", up.error);
    assert!(sink.complete());
    let shown = shown.into_inner().unwrap();
    assert!(shown[0].starts_with("HTTP/3 200 OK\r\n"), "{shown:?}");
    assert_eq!(shown[1..], ["data: event 1\n\n", "data: event 2\n\n"]);
}

/// #1805: a proxied one reaches the client as it arrives, and history whole.
#[test]
fn the_proxy_passes_an_http3_stream_on_as_it_arrives() {
    let (h3_port, _, go) = webprobe_h3::test_origin::event_origin();
    let tcp = closed_tcp_port();
    let shared = advertised(tcp, h3_port, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut accepted, _) = listener.accept().unwrap();
    let sh = shared.clone();
    let served = std::thread::spawn(move || {
        let req = format!(
            "GET /h3/events HTTP/1.1\r\nHost: localhost:{tcp}\r\nConnection: close\r\n\r\n"
        );
        engine::upstream_and_deliver(
            &sh,
            &mut accepted,
            req.into_bytes(),
            tcp,
            true,
            ReqState::default(),
            None,
        );
    });
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    for event in ["event 1", "event 2"] {
        while !String::from_utf8_lossy(&seen).contains(event) {
            client.read_exact(&mut byte).expect(event);
            seen.push(byte[0]);
        }
        go();
    }
    served.join().unwrap();
    let e = shared
        .history
        .newest(webprobe_session::history::Which::All, 1, |e| {
            e.path() == "/h3/events"
        })
        .pop()
        .expect("recorded");
    let raw = e.resp_raw.clone().unwrap();
    assert!(raw.ends_with(b"data: event 1\n\ndata: event 2\n\n"));
    // The client speaks HTTP/1.1; what is kept says what the server spoke.
    assert!(seen.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(raw.starts_with(b"HTTP/3 200 OK\r\n"));
}
