//! #633: what an extension's `RequestOptions` ask of one send, over TLS:
//! its response timeout on HTTP/2 and the check of the server's certificate.

use super::*;
use std::time::Instant;
use webprobe_support::tls::CustomCa;

/// A loopback TLS server for `localhost`, with a certificate of `shared`'s
/// own CA. Over HTTP/2 it waits the milliseconds after `wait=` before it
/// answers. It counts its connections and the requests it read.
struct Lab {
    port: u16,
    opened: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
}

impl Lab {
    fn new(shared: &Shared, alpn: &str) -> Self {
        let config = (shared.mitm)
            .server_config_with_alpn("localhost", vec![alpn.as_bytes().to_vec()])
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let lab = Lab {
            port: listener.local_addr().unwrap().port(),
            opened: Default::default(),
            requests: Default::default(),
        };
        let (opened, requests) = (lab.opened.clone(), lab.requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                opened.fetch_add(1, Ordering::SeqCst);
                let (config, requests) = (config.clone(), requests.clone());
                std::thread::spawn(move || serve_one(stream, config, requests));
            }
        });
        lab
    }

    fn get(&self, shared: &Shared, ctx: &SendContext, path: &str) -> Upstream {
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        send_tls_raw_with(
            shared,
            ctx,
            "localhost",
            self.port,
            request.as_bytes(),
            None,
        )
    }
}

fn answer_to(request: &[u8]) -> Vec<u8> {
    let head = String::from_utf8_lossy(request);
    let path = head.split(' ').nth(1).unwrap_or_default();
    if let Some(ms) = path.split("wait=").nth(1) {
        std::thread::sleep(Duration::from_millis(ms.parse().unwrap()));
    }
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}",
        path.len()
    )
    .into_bytes()
}

fn serve_one(stream: TcpStream, config: Arc<rustls::ServerConfig>, requests: Arc<AtomicUsize>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let Ok(conn) = rustls::ServerConnection::new(config) else {
        return;
    };
    let mut tls = rustls::StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        if tls.conn.complete_io(&mut tls.sock).is_err() {
            return;
        }
    }
    if tls.conn.alpn_protocol() == Some(b"h2".as_slice()) {
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(20)));
        let handler: webprobe_h2::h2_server::Handler = Arc::new(move |request, mut out| {
            requests.fetch_add(1, Ordering::SeqCst);
            let _ = out.write_all(&answer_to(&request));
        });
        webprobe_h2::h2_server::serve(&mut tls, handler);
        return;
    }
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while tls.read_exact(&mut byte).is_ok() {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            requests.fetch_add(1, Ordering::SeqCst);
            let answer = answer_to(&std::mem::take(&mut head));
            if tls.write_all(&answer).and_then(|()| tls.flush()).is_err() {
                return;
            }
        }
    }
}

/// The context of an extension's send with these fields on the wire.
fn wired(fields: serde_json::Value) -> SendContext {
    let opts = crate::ext_host::SendOpts::from_wire(&fields);
    SendContext {
        response_timeout_ms: opts.timeout_ms,
        verify_upstream: opts.verify_upstream,
        ..SendContext::capture()
    }
    .with_http2(opts.mode)
}

fn within(ms: u64) -> SendContext {
    SendContext {
        response_timeout_ms: Some(ms),
        ..SendContext::capture()
    }
}

fn checked() -> SendContext {
    wired(serde_json::json!({"verifyUpstreamTls": true}))
}

fn trust_own_ca(shared: &Shared) {
    let notes = set_network_options(
        shared,
        NetworkOptions {
            custom_ca_certificates: vec![CustomCa {
                name: "lab".into(),
                pem: shared.mitm.ca_pem().to_string(),
            }],
            ..network_options(shared)
        },
    );
    assert!(notes.is_empty(), "{notes:?}");
}

/// `withResponseTimeout` ends the wait of its own request; a request beside
/// it on the shared connection gets its answer, and the connection stays.
#[test]
fn a_response_timeout_ends_its_own_http2_request_only() {
    let shared = Shared::in_memory();
    shared.conn.keep_alive.store(true, Ordering::SeqCst);
    let lab = Lab::new(&shared, "h2");
    let warm = lab.get(&shared, &SendContext::capture(), "/warm");
    assert_eq!(warm.protocol, "HTTP/2", "{:?}", warm.error);
    std::thread::scope(|s| {
        let beside = s.spawn(|| lab.get(&shared, &SendContext::capture(), "/beside?wait=1500"));
        let start = Instant::now();
        let slow = lab.get(&shared, &within(300), "/slow?wait=6000");
        let waited = start.elapsed();
        assert!(slow.resp.is_none());
        let error = slow.error.unwrap_or_default();
        assert!(error.contains("timed out"), "{error}");
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        assert!(waited < Duration::from_millis(3000), "{waited:?}");
        let beside = beside.join().unwrap();
        let response = beside.resp.unwrap_or_else(|| panic!("{:?}", beside.error));
        assert!(response.ends_with(b"/beside?wait=1500"));
    });
    // An answer inside the time arrives, over the same connection.
    let quick = lab.get(&shared, &within(5000), "/quick?wait=50");
    assert!(quick.resp.is_some(), "{:?}", quick.error);
    assert_eq!(lab.opened.load(Ordering::SeqCst), 1);
}

/// The same for a send that has an HTTP/2 connection of its own
/// (`HTTP_2_IGNORE_ALPN`).
#[test]
fn a_response_timeout_ends_a_forced_http2_request() {
    let shared = Shared::in_memory();
    let lab = Lab::new(&shared, "h2");
    let start = Instant::now();
    let ctx =
        wired(serde_json::json!({"httpMode": "HTTP_2_IGNORE_ALPN", "responseTimeoutMs": 300}));
    let slow = lab.get(&shared, &ctx, "/slow?wait=6000");
    let waited = start.elapsed();
    assert!(slow.resp.is_none());
    assert_eq!(lab.requests.load(Ordering::SeqCst), 1, "{:?}", slow.error);
    assert!(waited >= Duration::from_millis(250), "{waited:?}");
    assert!(waited < Duration::from_millis(3000), "{waited:?}");
    let quick = lab.get(&shared, &ctx, "/quick");
    assert!(quick.resp.is_some(), "{:?}", quick.error);
}

/// `withUpstreamTLSVerification`: the request goes out only to a server
/// whose certificate checks out, and never over a connection that was made
/// without the check. Other sends are as before.
#[test]
fn a_checked_send_reaches_only_a_trusted_server() {
    for alpn in ["http/1.1", "h2"] {
        let shared = Shared::in_memory();
        shared.conn.keep_alive.store(true, Ordering::SeqCst);
        let lab = Lab::new(&shared, alpn);
        let plain = lab.get(&shared, &SendContext::capture(), "/plain");
        assert!(plain.resp.is_some(), "{alpn}: {:?}", plain.error);
        assert_eq!(lab.opened.load(Ordering::SeqCst), 1, "{alpn}");
        let refused = lab.get(&shared, &checked(), "/secret");
        assert!(refused.resp.is_none(), "{alpn}");
        let error = refused.error.unwrap_or_default();
        assert!(error.contains("certificate"), "{alpn}: {error}");
        assert_eq!(lab.requests.load(Ordering::SeqCst), 1, "{alpn}");
        let before = lab.opened.load(Ordering::SeqCst);
        assert!(before > 1, "{alpn}: not over the unchecked connection");
        assert!(!tls_negotiation(&shared).enforce_upstream_trust);

        trust_own_ca(&shared);
        for path in ["/first", "/second"] {
            let up = lab.get(&shared, &checked(), path);
            let response = up.resp.unwrap_or_else(|| panic!("{alpn}: {:?}", up.error));
            assert!(response.ends_with(path.as_bytes()), "{alpn}");
        }
        assert_eq!(
            lab.opened.load(Ordering::SeqCst),
            before + 1,
            "{alpn}: checked sends share a checked connection"
        );
    }
}

/// The same for a host with a client certificate, whose rule is the same for
/// both kinds of send: the kept connection of an unchecked send is not the
/// checked one's.
#[test]
fn a_checked_send_with_a_client_certificate_has_a_connection_of_its_own() {
    for alpn in ["http/1.1", "h2"] {
        let shared = Shared::in_memory();
        shared.conn.keep_alive.store(true, Ordering::SeqCst);
        let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
        shared.egress.client_certs.lock().push(ClientCertRule {
            host_pattern: "localhost".into(),
            cert_pem,
            key_pem,
            cert_path: String::new(),
            key_path: String::new(),
            key_from_project_path: false,
            key_keychain: String::new(),
        });
        let lab = Lab::new(&shared, alpn);
        for path in ["/one", "/two"] {
            let plain = lab.get(&shared, &SendContext::capture(), path);
            assert!(plain.resp.is_some(), "{alpn}: {:?}", plain.error);
        }
        let opened = || lab.opened.load(Ordering::SeqCst);
        assert_eq!(opened(), 1, "{alpn}: the unchecked connection is kept");
        let refused = lab.get(&shared, &checked(), "/secret");
        assert!(refused.resp.is_none(), "{alpn}");
        let error = refused.error.unwrap_or_default();
        assert!(error.contains("certificate"), "{alpn}: {error}");
        assert_eq!(lab.requests.load(Ordering::SeqCst), 2, "{alpn}");

        // Trusted, under one set of roots: still two connections.
        trust_own_ca(&shared);
        let plain = lab.get(&shared, &SendContext::capture(), "/three");
        assert!(plain.resp.is_some(), "{alpn}: {:?}", plain.error);
        let before = opened();
        let up = lab.get(&shared, &checked(), "/four");
        assert!(up.resp.is_some(), "{alpn}: {:?}", up.error);
        assert_eq!(opened(), before + 1, "{alpn}");
        let up = lab.get(&shared, &checked(), "/five");
        assert!(up.resp.is_some(), "{alpn}: {:?}", up.error);
        assert_eq!(opened(), before + 1, "{alpn}: the checked one is kept");
    }
}

/// An extension's `HttpMode` that asks for HTTP/2 sends no Connection
/// header: a server that keeps to RFC 9113 resets a request that has one.
#[test]
fn an_http2_mode_is_accepted_by_a_strict_server() {
    let shared = Shared::in_memory();
    let lab = Lab::new(&shared, "h2");
    for mode in ["HTTP_2", "HTTP_2_IGNORE_ALPN"] {
        let ctx = wired(serde_json::json!({ "httpMode": mode }));
        let up = lab.get(&shared, &ctx, "/");
        assert!(up.resp.is_some(), "{mode}: {:?}", up.error);
    }
}

/// The check includes the server's name.
#[test]
fn a_checked_send_refuses_a_certificate_for_another_name() {
    let shared = Shared::in_memory();
    let lab = Lab::new(&shared, "http/1.1");
    trust_own_ca(&shared);
    let ctx = checked().with_sni(Some("other.test".into()));
    let up = lab.get(&shared, &ctx, "/");
    assert!(up.resp.is_none());
    assert_eq!(lab.requests.load(Ordering::SeqCst), 0);
}

/// Legacy TLS cannot check a certificate, so a checked send to a listed
/// host fails before it connects.
#[cfg(feature = "legacy-tls")]
#[test]
fn a_checked_send_to_a_legacy_host_is_refused() {
    let shared = Shared::in_memory();
    let lab = Lab::new(&shared, "http/1.1");
    set_tls_negotiation(
        &shared,
        webprobe_support::tls::TlsNegotiation {
            legacy_tls_hosts: vec!["localhost".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let up = lab.get(&shared, &checked(), "/");
    assert!(up.resp.is_none());
    let error = up.error.unwrap_or_default();
    assert!(error.contains("do not verify"), "{error}");
    assert_eq!(lab.opened.load(Ordering::SeqCst), 0);
}
