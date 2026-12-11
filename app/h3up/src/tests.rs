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
    assert!(text.starts_with("HTTP/1.1 200\r\n"), "{text}");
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
        b"HTTP/1.1 404\r\nx-kept: 1\r\nContent-Length: 4\r\n\r\ngone"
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
