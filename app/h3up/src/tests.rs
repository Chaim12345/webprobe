use super::*;

/// A loopback HTTP/3 origin: answers every request with 200, an
/// `x-echo-path` header naming the path, and a body that echoes the
/// method and the request body. Returns its port and the trusted roots.
fn origin() -> (u16, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der.clone()], key)
    .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let endpoint = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(quic)),
                "127.0.0.1:0".parse().unwrap(),
            )
            .unwrap();
            tx.send(endpoint.local_addr().unwrap().port()).unwrap();
            while let Some(incoming) = endpoint.accept().await {
                let Ok(conn) = incoming.await else { continue };
                let mut h3c: h3::server::Connection<_, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn))
                        .await
                        .unwrap();
                while let Ok(Some(resolver)) = h3c.accept().await {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        continue;
                    };
                    let mut body = Vec::new();
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        while chunk.has_remaining() {
                            let part = chunk.chunk().to_vec();
                            chunk.advance(part.len());
                            body.extend_from_slice(&part);
                        }
                    }
                    let resp = http::Response::builder()
                        .status(200)
                        .header("x-echo-path", req.uri().path())
                        .header(
                            "x-echo-authority",
                            req.uri().authority().map(|a| a.as_str()).unwrap_or(""),
                        )
                        .body(())
                        .unwrap();
                    stream.send_response(resp).await.unwrap();
                    let echo = format!("{} {}", req.method(), String::from_utf8_lossy(&body));
                    stream.send_data(Bytes::from(echo)).await.unwrap();
                    stream.finish().await.unwrap();
                }
            }
        });
    });
    let port = rx.recv().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    (port, roots)
}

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
