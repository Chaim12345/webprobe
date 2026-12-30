// Split from net.rs (L5, issue #35): one of the file's cfg(test) suites.
// Every item in this file is test-only code gated by #[cfg(test)] in mod.rs.
use super::*;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};

/// An HTTP/1.1 client of the proxy listener (no ALPN: the listener
/// would otherwise negotiate h2, R-05).
fn browser_config(ca: rustls::pki_types::CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca).unwrap();
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

pub(super) fn client_config(ca: rustls::pki_types::CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca).unwrap();
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // A-05: offer HTTP/2 via ALPN; servers without it fall back to HTTP/1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

#[test]
fn connect_intercepts_https_with_a_ca_signed_host_certificate() {
    https_through_connect(true);
}

/// #1827: it went to port 443 of the same host.
#[test]
fn https_with_a_portless_host_goes_to_the_connect_port() {
    https_through_connect(false);
}

/// One HTTPS request through a CONNECT tunnel to a server on a port of its
/// own; `with_port` says whether its Host header names that port too.
fn https_through_connect(with_port: bool) {
    let mut shared = Shared::new();
    // Trust our temporary CA for both sides of this isolated local test.
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_config = shared.mitm.server_config("localhost").unwrap();
    let upstream_thread = std::thread::spawn(move || {
        let (stream, _) = upstream.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let req = read_request(&mut tls).unwrap();
        assert!(req.starts_with(b"GET /private HTTP/1.1\r\n"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntls-ok")
            .unwrap();
        tls.conn.send_close_notify();
        tls.flush().unwrap();
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    let mut connect_response = Vec::new();
    while !connect_response.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        connect_response.push(byte[0]);
    }
    assert!(connect_response.starts_with(b"HTTP/1.1 200"));

    let conn = ClientConnection::new(
        browser_config(shared.mitm.ca_der()),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, client);
    let host = if with_port {
        format!("localhost:{upstream_port}")
    } else {
        "localhost".to_string()
    };
    write!(
        tls,
        "GET /private HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).unwrap();
    assert!(response.ends_with(b"tls-ok"));

    upstream_thread.join().unwrap();
    proxy_thread.join().unwrap();
    let history = shared.history.snapshot();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].host, "localhost");
    assert_eq!(history[0].port, upstream_port);
    assert!(history[0].https);
    assert_eq!(history[0].path, "/private");
    assert_eq!(history[0].status, "200");
}

/// F9 (#241): a request held by the intercept on a MITM'd HTTPS
/// connection leaves the queue when its client closes TLS cleanly
/// (close_notify, then FIN). The close_notify record stays unread in the
/// socket, so a peek sees data; on Linux the kernel reports the FIN behind
/// it. Other platforms keep the documented gap, so this runs on Linux only.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn held_https_request_is_released_when_the_client_closes_tls_cleanly() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    shared.intercept.on.store(true, Ordering::SeqCst);
    shared.intercept.rules.lock().clear();

    // An upstream that accepts and holds: the request must never be
    // forwarded, so nothing has to answer.
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    upstream.set_nonblocking(true).unwrap();
    let stop_upstream = Arc::new(AtomicBool::new(false));
    let stop2 = stop_upstream.clone();
    let upstream_thread = std::thread::spawn(move || {
        let mut held = Vec::new();
        while !stop2.load(Ordering::SeqCst) {
            if let Ok((s, _)) = upstream.accept() {
                held.push(s);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    let mut connect_response = Vec::new();
    while !connect_response.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        connect_response.push(byte[0]);
    }
    assert!(connect_response.starts_with(b"HTTP/1.1 200"));
    let conn = ClientConnection::new(
        browser_config(shared.mitm.ca_der()),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, client);
    write!(
        tls,
        "GET /held HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    tls.flush().unwrap();

    let wait_for = |want: usize| {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < end {
            if shared.intercept.queue.lock().len() == want {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    };
    assert!(wait_for(1), "the HTTPS request was not held");

    // A clean TLS close: close_notify, then the socket.
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let _ = tls.sock.shutdown(std::net::Shutdown::Both);
    drop(tls);

    assert!(
        wait_for(0),
        "a held HTTPS request outlived a client that closed TLS cleanly"
    );
    proxy_thread.join().unwrap();
    stop_upstream.store(true, Ordering::SeqCst);
    upstream_thread.join().unwrap();
    // Its row says that it was not sent.
    let rows = shared.history.snapshot();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].resp_raw.is_none());
    let note = rows[0].note.clone().unwrap_or_default();
    assert!(note.starts_with("Request held in interception"), "{note}");
}

/// F9 (#241): the same clean TLS close while a *response* is held. The
/// request is held and forwarded, the upstream answers over TLS, the
/// response is held, and the client then closes TLS cleanly.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn held_https_response_is_released_when_the_client_closes_tls_cleanly() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    shared.intercept.on.store(true, Ordering::SeqCst);
    shared.intercept.rules.lock().clear();
    shared.intercept.response_rules.lock().update(|r| {
        r.enabled = true;
        r.rules[0].enabled = false;
    });

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_config = shared.mitm.server_config("localhost").unwrap();
    let upstream_thread = std::thread::spawn(move || {
        let (stream, _) = upstream.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let req = read_request(&mut tls).unwrap();
        assert!(req.starts_with(b"GET /held-response HTTP/1.1\r\n"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntls-ok")
            .unwrap();
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    let mut connect_response = Vec::new();
    while !connect_response.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        connect_response.push(byte[0]);
    }
    assert!(connect_response.starts_with(b"HTTP/1.1 200"));
    let conn = ClientConnection::new(
        browser_config(shared.mitm.ca_der()),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, client);
    write!(
        tls,
        "GET /held-response HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    tls.flush().unwrap();

    let held = |kind_is_response: bool| {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < end {
            let queue = shared.intercept.queue.lock();
            if queue.len() == 1
                && matches!(queue[0].kind, InterceptKind::Response { .. }) == kind_is_response
            {
                return true;
            }
            drop(queue);
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    };
    assert!(held(false), "the HTTPS request was not held");
    assert_eq!(
        intercept_release_all(&shared, false),
        1,
        "forward the request"
    );
    assert!(held(true), "the HTTPS response was not held");
    upstream_thread.join().unwrap();

    tls.conn.send_close_notify();
    let _ = tls.flush();
    let _ = tls.sock.shutdown(std::net::Shutdown::Both);
    drop(tls);

    let end = std::time::Instant::now() + Duration::from_secs(5);
    while !shared.intercept.queue.lock().is_empty() && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        shared.intercept.queue.lock().is_empty(),
        "a held HTTPS response outlived a client that closed TLS cleanly"
    );
    proxy_thread.join().unwrap();
}

struct DropRequest;
impl crate::ext_host::ProxyHooks for DropRequest {
    fn extension_name(&self) -> &str {
        "Drop regression"
    }
    fn handle_request_received(
        &self,
        _: &crate::ext_host::HttpService,
        _: &str,
        _: &str,
        _: &mut Vec<u8>,
    ) -> crate::ext_host::ProxyAction {
        crate::ext_host::ProxyAction::Drop
    }
}

fn extension_drop_shared() -> Arc<Shared> {
    let shared = Shared::new();
    crate::ext_host::with_host(&shared, |host| {
        host.extensions
            .push(crate::ext_host::LoadedExtension::new(DropRequest));
    });
    shared
}

fn assert_extension_drop_page(response: &[u8]) {
    // Burp 2026.7.1's page, headers and escaping (golden montoya-proxy):
    // no length, the connection closes.
    let parsed = util::parse_http(response);
    assert_eq!(parsed.first, "HTTP/1.1 200 OK");
    assert_eq!(
        util::get_header(&parsed.headers, "Content-Type").as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        util::get_header(&parsed.headers, "Connection").as_deref(),
        Some("close")
    );
    assert!(util::get_header(&parsed.headers, "Content-Length").is_none());
    let body_start = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let html = std::str::from_utf8(&response[body_start..]).unwrap();
    assert!(html.starts_with("<html><head><title>WebProbe</title>"));
    assert!(html.contains("<p>Request&#32;was&#32;dropped&#32;by&#32;Burp&#32;extension&#46;</p>"));
    assert!(html.ends_with("</html>\r\n"));
    assert!(
        !html.contains("<script>"),
        "request content must not be reflected"
    );
}

/// Burp keeps a dropped request in Proxy history, without a response.
fn assert_dropped_in_history(shared: &Shared, count: usize) {
    let entries = shared.history.snapshot();
    assert_eq!(
        entries.len(),
        count,
        "one history entry per dropped request"
    );
    assert!(entries.iter().all(|e| e.resp_raw.is_none()));
}

/// An HTTP handler (the stage after the proxy handlers) that answers
/// every request with its own response.
struct SpoofAll;
impl crate::ext_host::ProxyHooks for SpoofAll {
    fn extension_name(&self) -> &str {
        "Spoof regression"
    }
    fn handle_request_received(
        &self,
        _: &crate::ext_host::HttpService,
        _: &str,
        _: &str,
        _: &mut Vec<u8>,
    ) -> crate::ext_host::ProxyAction {
        crate::ext_host::ProxyAction::Continue
    }
    fn handle_http_request(
        &self,
        _tool: &str,
        _svc: &crate::ext_host::HttpService,
        _req: &mut Vec<u8>,
        ann: &mut webprobe_support::ext::Annotations,
    ) -> crate::ext_host::ProxyAction {
        ann.spoofed_response =
            Some(b"HTTP/1.1 299 Spoofed\r\nContent-Length: 4\r\n\r\nfake".to_vec());
        crate::ext_host::ProxyAction::Drop
    }
}

/// #831, #1383: with "Drop all out-of-scope requests" on, an out-of-scope
/// request is answered as Burp 2026.7.1 answers it
/// (qa/burp-captures-2026-12-09/scope-drop/): Burp's "No response received
/// from remote server." page, the request in Proxy history without a
/// response, the origin not contacted and the event log saying why. An
/// extension's answer (a proxy handler's drop page, an HTTP handler's
/// spoof) never reaches the client for it, and the HTTP handler does not
/// run. An in-scope request still gets the handler's answer.
#[test]
fn out_of_scope_drop_comes_before_an_extensions_early_answer() {
    for what in ["proxy handler drop", "HTTP handler spoof"] {
        let shared = Shared::in_memory();
        let hooks: Arc<dyn webprobe_support::ext::ProxyHooks> = if what.starts_with("proxy") {
            Arc::new(DropRequest)
        } else {
            Arc::new(SpoofAll)
        };
        crate::ext_host::with_host(&shared, |host| {
            host.extensions.push(crate::ext_host::LoadedExtension {
                enabled: true,
                hooks,
                source: None,
                launch: Default::default(),
            });
        });
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let port = origin.local_addr().unwrap().port();
        *shared.scope.lock() =
            ScopeRules::new(vec![ScopeRule::include("http://127.0.0.1/in", false)]);
        super::set_out_of_scope_requests(
            &shared,
            super::OutOfScopeRequests {
                drop_all: true,
                ..Default::default()
            },
        );
        let exchange = |path: &str| {
            let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = proxy.local_addr().unwrap();
            let proxy_shared = shared.clone();
            let worker = std::thread::spawn(move || {
                let (stream, _) = proxy.accept().unwrap();
                handle_conn(proxy_shared, stream);
            });
            let mut client = TcpStream::connect(address).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            write!(
                client,
                "GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = Vec::new();
            let _ = client.read_to_end(&mut response);
            worker.join().unwrap();
            response
        };
        let out = exchange("/out");
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\nConnection: close\r\n")
                && text.contains(
                    "<p>No&#32;response&#32;received&#32;from&#32;remote&#32;server&#46;</p>"
                ),
            "{what}: the out-of-scope request did not get Burp's page: {text}"
        );
        assert!(
            shared.events.lock().iter().any(|l| l
                .contains("Dropped out-of-scope request to http://127.0.0.1:")
                && l.contains("/out")),
            "{what}: the event log does not say why"
        );
        let rows = shared.history.snapshot();
        assert!(
            rows.len() == 1 && rows[0].resp_raw.is_none(),
            "{what}: Proxy history keeps the dropped request, without a response"
        );
        // In scope, the handler's answer is served as before.
        let inside = exchange("/in/a");
        assert!(
            inside.starts_with(b"HTTP/1.1 "),
            "{what}: the in-scope request lost the handler's answer"
        );
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "{what}: the origin was contacted"
        );
    }
}

#[test]
fn extension_drop_returns_html_without_contacting_origin() {
    for method in ["GET", "POST"] {
        let shared = extension_drop_shared();
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let port = origin.local_addr().unwrap().port();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = proxy.local_addr().unwrap();
        let proxy_shared = shared.clone();
        let worker = std::thread::spawn(move || {
            let (stream, _) = proxy.accept().unwrap();
            handle_conn(proxy_shared, stream);
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // A buffered follow-up must not be served after this local response's
        // Connection: close. This also guards future HTTP/1 pipelining work.
        let sent = write!(
            client,
            "{method} http://127.0.0.1:{port}/admin-drop?<script> HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntestGET http://127.0.0.1:{port}/after-drop HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        // The proxy answers the drop and closes (Connection: close) while this
        // single write may still be sending the pipelined follow-up, so the write
        // can fail with a broken pipe or a reset. That is the behaviour under
        // test, not a failure: the assertions below read the answer and check
        // that the follow-up is not served (#670).
        if let Err(error) = sent {
            assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ),
                "unexpected write error: {error}"
            );
        }
        // The same race can reset the connection while the answer is read. Keep
        // what arrived: the drop page assertion below fails if it is incomplete.
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match client.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => response.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(error) => panic!("unexpected read error: {error}"),
            }
        }
        worker.join().unwrap();
        assert_extension_drop_page(&response);
        assert_eq!(
            String::from_utf8_lossy(&response)
                .matches("HTTP/1.1")
                .count(),
            1,
            "the pipelined follow-up must not be served after Connection: close"
        );
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_dropped_in_history(&shared, 1);
    }
}

#[test]
fn extension_drop_head_returns_get_metadata_without_a_body_or_origin_connection() {
    let shared = extension_drop_shared();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let port = origin.local_addr().unwrap().port();
    let mut responses = Vec::new();
    for method in ["GET", "HEAD"] {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = proxy.local_addr().unwrap();
        let proxy_shared = shared.clone();
        let worker = std::thread::spawn(move || {
            let (stream, _) = proxy.accept().unwrap();
            handle_conn(proxy_shared, stream);
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(client, "{method} http://127.0.0.1:{port}/admin-drop HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        worker.join().unwrap();
        responses.push(response);
    }
    assert_extension_drop_page(&responses[0]);
    let get_head_end = responses[0]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap()
        + 4;
    assert_eq!(responses[1], responses[0][..get_head_end]);
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_dropped_in_history(&shared, 2);
}

#[test]
fn extension_drop_returns_html_through_https_connect_without_contacting_origin() {
    let shared = extension_drop_shared();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let port = origin.local_addr().unwrap().port();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = proxy.local_addr().unwrap();
    let proxy_shared = shared.clone();
    let worker = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"
    )
    .unwrap();
    let mut connect = Vec::new();
    while !connect.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        client.read_exact(&mut byte).unwrap();
        connect.push(byte[0]);
    }
    assert!(connect.starts_with(b"HTTP/1.1 200"));
    let conn = ClientConnection::new(
        browser_config(shared.mitm.ca_der()),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, client);
    write!(
        tls,
        "GET /admin-drop HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).unwrap();
    worker.join().unwrap();
    assert_extension_drop_page(&response);
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_dropped_in_history(&shared, 1);
}

#[test]
fn browser_item_routes_show_and_repeat() {
    let shared = Shared::new();
    let e = HistEntry {
        id: 7,
        method: "GET".into(),
        host: "h".into(),
        port: 80,
        req_raw: b"GET http://h/a?b=1 HTTP/1.1\r\nHost: h\r\n\r\n"
            .to_vec()
            .into(),
        resp_raw: Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                .to_vec()
                .into(),
        ),
        ..Default::default()
    };
    shared.history.push(e);
    let show = String::from_utf8(browser_item_response(&shared, "/show/7").unwrap()).unwrap();
    assert!(show.ends_with("ok") && show.contains("200 OK"));
    let rep = String::from_utf8(browser_item_response(&shared, "/repeat/7").unwrap()).unwrap();
    assert!(rep.contains("Location: http://h/a?b=1"), "{rep}");
    assert!(browser_item_response(&shared, "/other").is_none());
}

#[test]
fn title_with_closing_tag_before_opening_tag_does_not_panic() {
    // Audit H1: two independent find() calls used to give a reversed range.
    let mut e = HistEntry {
        req_raw: b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec().into(),
        resp_raw: Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n</title>hello<title>"
                .to_vec()
                .into(),
        ),
        ..Default::default()
    };
    assert_eq!(derive_history_fields(&e).2, "");
    e.resp_raw = Some(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>ok</title>"
            .to_vec()
            .into(),
    );
    assert_eq!(derive_history_fields(&e).2, "ok");
}

#[test]
fn extension_comes_from_the_last_path_segment_of_absolute_form() {
    let mut e = HistEntry {
        req_raw:
            b"GET http://127.0.0.1:3001/rest/user/login HTTP/1.1\r\nHost: 127.0.0.1:3001\r\n\r\n"
                .to_vec()
                .into(),
        ..Default::default()
    };
    assert_eq!(derive_history_fields(&e).1, "");
    e.req_raw = b"GET http://127.0.0.1:3001/main.js?v=1 HTTP/1.1\r\nHost: x\r\n\r\n"
        .to_vec()
        .into();
    assert_eq!(derive_history_fields(&e).1, "js");
    e.req_raw = b"GET /a.b/c HTTP/1.1\r\nHost: x\r\n\r\n".to_vec().into();
    assert_eq!(derive_history_fields(&e).1, "");
}

fn read_request_head<R: Read>(s: &mut R) -> Vec<u8> {
    read_request(s).unwrap()
}

/// A-01/A-02: a chunked, gzip-encoded response is stored decoded, with the
/// byte count of the decoded body. With Burp's "Unpack gzip / deflate in
/// responses" off it is forwarded byte-for-byte.
#[test]
fn proxy_decodes_chunked_gzip_response_for_history() {
    gzip_response_through_the_proxy(false);
}

/// With the switch on (Burp's default) the client gets the unpacked body.
#[test]
fn proxy_unpacks_a_gzip_response_for_the_client_by_default() {
    gzip_response_through_the_proxy(true);
}

fn gzip_response_through_the_proxy(unpack: bool) {
    let shared = Shared::new();
    assert!(incoming_request_edits(&shared).unpack_responses);
    if !unpack {
        set_incoming_request_edits(
            &shared,
            IncomingRequestEdits {
                unpack_responses: false,
                ..Default::default()
            },
        );
    }
    let plain = b"decoded hello world";
    let mut gz = Vec::new();
    {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
        e.write_all(plain).unwrap();
    }
    let mut chunked = Vec::new();
    let (a, b) = gz.split_at(gz.len() / 2);
    for part in [a, b] {
        chunked.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        chunked.extend_from_slice(part);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let wire_response = {
        let mut r = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        r.extend_from_slice(&chunked);
        r
    };
    let expected_wire = wire_response.clone();
    let t = std::thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(&wire_response).unwrap();
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let pt = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET http://127.0.0.1:{upstream_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    let mut wire = Vec::new();
    // The proxy keeps the connection open for the next request; half-close ends it.
    client.shutdown(std::net::Shutdown::Write).unwrap();
    client.read_to_end(&mut wire).unwrap();
    t.join().unwrap();
    pt.join().unwrap();

    if unpack {
        assert_eq!(
            wire,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 19\r\n\r\ndecoded hello world",
            "the client receives the unpacked body"
        );
    } else {
        assert_eq!(
            wire, expected_wire,
            "the client must receive the original bytes"
        );
    }
    let hist = shared.history.snapshot();
    assert_eq!(hist.len(), 1);
    let e = &hist[0];
    let raw = e.resp_raw.as_ref().expect("a stored response");
    let text = String::from_utf8_lossy(raw);
    assert!(
        text.contains("Content-Length: 19"),
        "corrected length: {text}"
    );
    assert!(!text.to_ascii_lowercase().contains("transfer-encoding"));
    assert!(!text.to_ascii_lowercase().contains("content-encoding"));
    assert!(raw.ends_with(plain), "decoded body stored");
    assert_eq!(
        e.resp_len,
        raw.len(),
        "Length is the whole response, as in Burp"
    );
}

/// Reuse-correctness (CTO ruling): pooling follows the authoritative
/// method-aware read_message outcome plus the connection headers, never a
/// head-only heuristic.
// Regression guard for the CTO reuse-correctness ruling.
#[test]
fn pool_retires_connection_close_responses() {
    let shared = Shared::new();
    crate::scan_config::set_keep_alive(&shared, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        for i in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = read_request_head(&mut s);
            if i == 0 {
                s.write_all(
                    b"HTTP/1.1 200 OK
Content-Length: 2
Connection: close

ok",
                )
                .unwrap();
            } else {
                s.write_all(
                    b"HTTP/1.1 200 OK
Content-Length: 2

hi",
                )
                .unwrap();
            }
        }
    });
    let one = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET /a HTTP/1.1
Host: x

",
    );
    let two = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET /b HTTP/1.1
Host: x

",
    );
    t.join().unwrap();
    assert!(
        one.resp.as_deref().unwrap_or_default().ends_with(b"ok"),
        "{:?}",
        one.error
    );
    assert!(
        two.resp.as_deref().unwrap_or_default().ends_with(b"hi"),
        "{:?}",
        two.error
    );
    // A self-delimited response that says Connection: close is complete but
    // must NOT be pooled: the second request needs a fresh connection.
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 2);
}

// Regression guard for the CTO reuse-correctness ruling.
#[test]
fn pool_retires_until_eof_and_leftover_bytes() {
    for with_leftover in [false, true] {
        let shared = Shared::new();
        crate::scan_config::set_keep_alive(&shared, true);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            for i in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let _ = read_request_head(&mut s);
                if i == 0 && !with_leftover {
                    // UntilEof: no framing, body ends with the close.
                    s.write_all(
                        b"HTTP/1.1 200 OK
Content-Type: text/plain

hello",
                    )
                    .unwrap();
                } else if i == 0 {
                    // Self-delimited, but the server already sent bytes past
                    // the response: the pool cannot own what it cannot see.
                    s.write_all(
                        b"HTTP/1.1 200 OK
Content-Length: 2

okXX",
                    )
                    .unwrap();
                } else {
                    s.write_all(
                        b"HTTP/1.1 200 OK
Content-Length: 2

hi",
                    )
                    .unwrap();
                }
            }
        });
        let one = send_raw(
            &shared,
            "127.0.0.1",
            port,
            b"GET /a HTTP/1.1
Host: x

",
        );
        let two = send_raw(
            &shared,
            "127.0.0.1",
            port,
            b"GET /b HTTP/1.1
Host: x

",
        );
        t.join().unwrap();
        assert!(one.resp.is_some(), "{:?}", one.error);
        assert!(
            two.resp.as_deref().unwrap_or_default().ends_with(b"hi"),
            "{:?}",
            two.error
        );
        assert_eq!(
            shared.conn.opened.load(Ordering::SeqCst),
            2,
            "with_leftover={with_leftover}"
        );
    }
}

/// Valid bodyless responses keep the connection reusable; an interim 100
/// is skipped and only the final response decides.
#[test]
fn head_204_304_and_interim_100_keep_the_connection_reusable() {
    let shared = Shared::new();
    crate::scan_config::set_keep_alive(&shared, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let replies: [&[u8]; 4] = [
            b"HTTP/1.1 200 OK
Content-Length: 5

", // HEAD: no body follows
            b"HTTP/1.1 204 No Content

",
            b"HTTP/1.1 304 Not Modified

",
            b"HTTP/1.1 100 Continue

HTTP/1.1 200 OK
Content-Length: 2

ok",
        ];
        for reply in replies {
            let _ = read_request_head(&mut s);
            s.write_all(reply).unwrap();
        }
    });
    let reqs: [&[u8]; 4] = [
        b"HEAD /h HTTP/1.1
Host: x

",
        b"GET /n HTTP/1.1
Host: x

",
        b"GET /m HTTP/1.1
Host: x

",
        b"GET /c HTTP/1.1
Host: x

",
    ];
    let mut last = None;
    for req in reqs {
        let r = send_raw(&shared, "127.0.0.1", port, req);
        last = Some(
            r.resp
                .unwrap_or_else(|| panic!("request failed: {:?}", r.error)),
        );
    }
    t.join().unwrap();
    assert!(last.unwrap().ends_with(b"ok"));
    // One connection carried all four exchanges.
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 1);
}

/// With a streaming sink attached, the 101 head is still delivered to the
/// sink (head + end) before the socket leaves the pool's reach.
#[test]
fn switching_protocols_reaches_the_sink() {
    struct Rec {
        head: Vec<u8>,
        ended: Option<bool>,
    }
    impl webprobe_support::streaming::ResponseSink for Rec {
        fn head(&mut self, head: &[u8]) -> webprobe_support::streaming::BodyMode {
            self.head = head.to_vec();
            webprobe_support::streaming::BodyMode::Buffer
        }
        fn wire(&mut self, _b: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn payload(&mut self, _b: &[u8]) {}
        fn end(&mut self, complete: bool) {
            self.ended = Some(complete);
        }
    }
    let shared = Shared::new();
    crate::scan_config::set_keep_alive(&shared, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        for i in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = read_request_head(&mut s);
            if i == 0 {
                s.write_all(
                    b"HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade

",
                )
                .unwrap();
            } else {
                s.write_all(
                    b"HTTP/1.1 200 OK
Content-Length: 2

hi",
                )
                .unwrap();
            }
        }
    });
    let mut sink = Rec {
        head: Vec::new(),
        ended: None,
    };
    let one = crate::net::send_raw_with(
        &shared,
        &crate::net::SendContext::capture(),
        "127.0.0.1",
        port,
        b"GET /ws HTTP/1.1
Host: x
Upgrade: websocket
Connection: Upgrade

",
        Some(&mut sink),
    );
    let two = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET /b HTTP/1.1
Host: x

",
    );
    t.join().unwrap();
    assert!(
        sink.head.starts_with(b"HTTP/1.1 101"),
        "sink saw no 101 head"
    );
    assert_eq!(sink.ended, Some(true));
    assert!(
        one.resp
            .as_deref()
            .unwrap_or_default()
            .starts_with(b"HTTP/1.1 101")
    );
    assert!(
        two.resp.as_deref().unwrap_or_default().ends_with(b"hi"),
        "{:?}",
        two.error
    );
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 2);
}

/// A streaming sink receives every response head on the wire (stream_body
/// sends the head first); the 101 head is the whole upgraded message, so a
/// Stream-mode sink must get it via wire before end.
#[test]
fn switching_protocols_streams_the_head_to_a_stream_sink() {
    struct Rec {
        wired: Vec<u8>,
        events: Vec<&'static str>,
    }
    impl webprobe_support::streaming::ResponseSink for Rec {
        fn head(&mut self, _head: &[u8]) -> webprobe_support::streaming::BodyMode {
            self.events.push("head");
            webprobe_support::streaming::BodyMode::Stream
        }
        fn wire(&mut self, b: &[u8]) -> std::io::Result<()> {
            self.events.push("wire");
            self.wired.extend_from_slice(b);
            Ok(())
        }
        fn payload(&mut self, _b: &[u8]) {}
        fn end(&mut self, complete: bool) {
            assert!(complete, "a complete 101 ends complete");
            self.events.push("end");
        }
    }
    let shared = Shared::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .unwrap();
    });
    let mut sink = Rec {
        wired: Vec::new(),
        events: Vec::new(),
    };
    let one = crate::net::send_raw_with(
        &shared,
        &crate::net::SendContext::capture(),
        "127.0.0.1",
        port,
        b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        Some(&mut sink),
    );
    t.join().unwrap();
    assert!(
        one.resp
            .as_deref()
            .unwrap_or_default()
            .starts_with(b"HTTP/1.1 101")
    );
    assert_eq!(
        sink.wired,
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        "the stream sink got the 101 head on the wire"
    );
    assert_eq!(sink.events, ["head", "wire", "end"]);
}

/// Regression guard (fails on the old head-only heuristic): a 101
/// Switching Protocols reply upgrades the socket; it must never be pooled,
/// or a later Repeater send would talk HTTP/1.1 into an upgraded socket.
#[test]
fn switching_protocols_retires_the_connection() {
    let shared = Shared::new();
    crate::scan_config::set_keep_alive(&shared, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        for i in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = read_request_head(&mut s);
            if i == 0 {
                s.write_all(
                    b"HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade

",
                )
                .unwrap();
            } else {
                s.write_all(
                    b"HTTP/1.1 200 OK
Content-Length: 2

hi",
                )
                .unwrap();
            }
        }
    });
    let one = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET /ws HTTP/1.1
Host: x
Upgrade: websocket
Connection: Upgrade

",
    );
    let two = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET /b HTTP/1.1
Host: x

",
    );
    t.join().unwrap();
    assert!(
        one.resp
            .as_deref()
            .unwrap_or_default()
            .starts_with(b"HTTP/1.1 101"),
        "{:?}",
        one.error
    );
    assert!(
        two.resp.as_deref().unwrap_or_default().ends_with(b"hi"),
        "{:?}",
        two.error
    );
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 2);
}

#[test]
fn declined_h2c_upgrade_is_not_pooled() {
    let shared = Shared::new();
    crate::scan_config::set_keep_alive(&shared, true);
    shared.conn.h2c_upgrade.store(true, Ordering::SeqCst);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut served = 0usize;
        while std::time::Instant::now() < deadline && served < 8 {
            match listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let req = read_request_head(&mut s);
                    if req.is_empty() {
                        continue;
                    }
                    served += 1;
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .unwrap();
                    // Let the client finish reading before the close.
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        served
    });
    for _ in 0..2 {
        let r = send_raw(
            &shared,
            "127.0.0.1",
            port,
            b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert!(
            r.resp.as_deref().unwrap_or_default().ends_with(b"ok"),
            "{:?}",
            r.error
        );
    }
    let served = t.join().unwrap();
    assert!(served >= 2, "server saw {served} connections");
    // The declined-upgrade reply is read without the authoritative
    // read_message outcome, so the connection must NOT enter the pool.
    assert_eq!(shared.conn.pool_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn response_headers_allow_reuse_covers_http10_and_connection_close() {
    assert!(!crate::net::conn_reuse::response_headers_allow_reuse(
        b"HTTP/1.0 200 OK
Content-Length: 2

ok"
    ));
    assert!(crate::net::conn_reuse::response_headers_allow_reuse(
        b"HTTP/1.0 200 OK
Content-Length: 2
Connection: keep-alive

ok"
    ));
    assert!(!crate::net::conn_reuse::response_headers_allow_reuse(
        b"HTTP/1.1 200 OK
Content-Length: 2
Connection: close

ok"
    ));
    assert!(crate::net::conn_reuse::response_headers_allow_reuse(
        b"HTTP/1.1 200 OK
Content-Length: 2

ok"
    ));
}

/// A-03: with keep-alive on, two requests reuse one upstream connection.
#[test]
fn keep_alive_pool_reuses_upstream_socket() {
    let shared = Shared::new();
    crate::scan_config::set_keep_alive(&shared, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        for i in 0..2 {
            let req = read_request_head(&mut s);
            assert!(
                req.starts_with(b"GET /"),
                "server got: {}",
                String::from_utf8_lossy(&req)
            );
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok{i}").as_bytes())
                .unwrap();
        }
    });

    let one = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    let two = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET /b HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    eprintln!("one error: {:?}", one.error);
    eprintln!("two error: {:?}", two.error);
    t.join().unwrap();
    assert!(
        one.resp
            .as_deref()
            .map(|r| r.to_vec())
            .unwrap_or_default()
            .ends_with(b"ok0")
    );
    assert!(two.resp.as_ref().unwrap().ends_with(b"ok1"));
    assert_eq!(
        shared.conn.opened.load(Ordering::SeqCst),
        1,
        "one upstream connection for two requests"
    );
    assert_eq!(shared.conn.pool_hits.load(Ordering::SeqCst), 1);
}

/// #1472: a connection taken from the pool gets the caller's normal read
/// and write timeouts, whatever the sender before left on the socket.
#[test]
fn a_reused_connection_gets_the_callers_timeouts() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for i in 0..2 {
            let _ = read_request_head(&mut s);
            // Slower than the read timeout left on the socket below.
            std::thread::sleep(Duration::from_millis(150 * i));
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok{i}").as_bytes())
                .unwrap();
        }
    });
    let request = b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let one = send_raw(&shared, "127.0.0.1", port, request);
    assert!(one.resp.as_ref().unwrap().ends_with(b"ok0"));
    {
        let mut pool = shared.egress.pool.lock();
        let tcp = pool.newest_mut("127.0.0.1", port).unwrap().tcp();
        tcp.set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        tcp.set_write_timeout(Some(Duration::from_millis(7)))
            .unwrap();
    }
    let two = send_raw(&shared, "127.0.0.1", port, request);
    t.join().unwrap();
    assert!(
        two.resp.as_ref().unwrap().ends_with(b"ok1"),
        "{:?}",
        two.error
    );
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 1);
    let normal = webprobe_support::dns::socket_timeout(webprobe_support::dns::read_timeout_ms());
    let mut pool = shared.egress.pool.lock();
    let tcp = pool.newest_mut("127.0.0.1", port).unwrap().tcp();
    assert_eq!(tcp.read_timeout().unwrap(), normal);
    assert_eq!(tcp.write_timeout().unwrap(), normal);
}

/// #1818: the proxy refuses a client's request with lengths that differ; a
/// tool that sends one on purpose, as the smuggling checks do, is not in its
/// way.
#[test]
fn a_tool_can_send_lengths_that_differ() {
    for lengths in [
        "Content-Length: 4\r\nContent-Length: 9",
        "Content-Length: 4, 9",
        "Content-Length: 4\r\nTransfer-Encoding: chunked",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            // The head only: these bodies have no end a reader could wait for.
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                s.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            // Unread bytes would turn the close into a reset.
            let _ = s.read(&mut [0u8; 64]);
            String::from_utf8_lossy(&head).into_owned()
        });
        let request = format!(
            "POST /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n{lengths}\r\n\r\n0\r\n\r"
        );
        let shared = Shared::in_memory();
        let answer = send_raw(&shared, "127.0.0.1", port, request.as_bytes());
        let resp = answer.resp.unwrap_or_default();
        assert!(
            resp.starts_with(b"HTTP/1.1 200"),
            "{lengths}: {:?}",
            answer.error
        );
        let sent = server.join().unwrap();
        assert!(sent.contains(&format!("\r\n{lengths}\r\n")), "{sent}");
    }
}

/// A-04: a chunked request body is reassembled for storage.
#[test]
fn chunked_request_is_normalised_for_storage() {
    let raw = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let out = webprobe_codec::codec::normalize_request(raw);
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("Content-Length: 5"));
    assert!(!text.to_ascii_lowercase().contains("transfer-encoding"));
    assert!(out.ends_with(b"hello"));
}

/// A-04: malformed or hostile framing never panics the parser.
#[test]
fn malformed_messages_do_not_panic() {
    let samples: [&[u8]; 6] = [
        b"",
        b"HTTP/1.1",
        b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nshort",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"\x00\x01\x02\r\n\r\n",
    ];
    for s in samples {
        let _ = webprobe_codec::codec::normalize_response(s);
        let _ = util::parse_http(s);
        let _ = webprobe_codec::codec::body_complete(s, "GET");
    }
}

// ---------- A-05: HTTP/2 upstream and h2c ----------

/// Read one HTTP/2 frame (test-local copy of the wire format).
fn read_frame<R: Read>(r: &mut R) -> (u8, u8, u32, Vec<u8>) {
    let mut head = [0u8; 9];
    r.read_exact(&mut head).unwrap();
    let len = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | head[2] as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).unwrap();
    let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
    (head[3], head[4], stream, payload)
}

/// The client acknowledges our SETTINGS when it reads them; absorb that
/// instead of dropping the socket under it (the write would otherwise race
/// the close and surface as EPIPE).
fn drain_settings_ack<S: Read>(s: &mut S) {
    let mut sink = [0u8; 512];
    let _ = s.read(&mut sink);
}

/// Speak the server side of one h2 request/response exchange on `s`.
/// `upgrade` writes the 101 first (h2c); stream 1 is then the HTTP/1.1
/// request already sent, so no HEADERS may follow.
fn serve_h2<S: Read + Write>(s: &mut S, upgrade: bool, expected_path: &str) {
    if upgrade {
        // consume the HTTP/1.1 upgrade request head
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with(&format!("GET {expected_path} ")),
            "upgrade request: {text}"
        );
        assert!(text.to_ascii_lowercase().contains("upgrade: h2c"));
        s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
        )
        .unwrap();
    }
    // client preface
    let mut preface = [0u8; 24];
    s.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, webprobe_h2::h2::PREFACE);
    // client SETTINGS
    let (ty, flags, _, _) = read_frame(s);
    assert_eq!(ty, 0x4);
    assert_eq!(flags & 0x1, 0);
    // server SETTINGS
    let mut f = Vec::new();
    f.extend_from_slice(&[0, 0, 0]);
    f.push(0x4);
    f.push(0);
    f.extend_from_slice(&[0, 0, 0, 0]);
    s.write_all(&f).unwrap();
    if upgrade {
        // Stream 1 is the upgrade request: the client may only open the
        // connection's window (WINDOW_UPDATE) and ACK our SETTINGS, never
        // resend HEADERS/DATA for it.
        loop {
            let (ty, flags, stream, _) = read_frame(s);
            assert!(
                matches!(ty, 0x4 | 0x8),
                "unexpected frame type {ty} on upgraded stream 1"
            );
            assert_eq!(stream, 0);
            if ty == 0x4 && flags & 0x1 != 0 {
                break;
            }
        }
    } else {
        // read frames until the request HEADERS on stream 1 are complete
        let mut block = Vec::new();
        loop {
            let (ty, flags, stream, payload) = read_frame(s);
            match ty {
                0x1 if stream == 1 => {
                    block.extend_from_slice(&payload);
                    if flags & 0x4 != 0 {
                        break;
                    }
                }
                0x4 if flags & 0x1 == 0 => {
                    // ack the client's settings
                    s.write_all(&[0, 0, 0, 0x4, 0x1, 0, 0, 0, 0]).unwrap();
                }
                _ => {}
            }
        }
        let mut dec = hpack::Decoder::new();
        let headers = dec.decode(&block).unwrap();
        let mut method = String::new();
        let mut path = String::new();
        for (k, v) in headers {
            let k = String::from_utf8_lossy(&k).into_owned();
            let v = String::from_utf8_lossy(&v).into_owned();
            // RFC 9113 §8.2: field names must be lowercase on the wire.
            assert_eq!(k, k.to_ascii_lowercase(), "uppercase h2 field name {k}");
            if k == ":method" {
                method = v;
            } else if k == ":path" {
                path = v;
            }
        }
        assert_eq!(method, "GET");
        assert_eq!(path, expected_path);
    }
    // response: HEADERS(:status 200) + DATA, both END_STREAM on DATA.
    // The content-length field lets the client deduplicate framing headers.
    let mut enc = hpack::Encoder::new();
    let hb = enc.encode(vec![
        (b":status".as_ref(), b"200".as_ref()),
        (b"content-type".as_ref(), b"text/plain".as_ref()),
        (b"content-length".as_ref(), b"8".as_ref()),
    ]);
    let mut out = Vec::new();
    out.extend_from_slice(&[
        (hb.len() >> 16) as u8,
        (hb.len() >> 8) as u8,
        hb.len() as u8,
    ]);
    out.extend_from_slice(&[0x1, 0x4, 0, 0, 0, 1]); // END_HEADERS, stream 1
    out.extend_from_slice(&hb);
    let body = b"hello h2";
    out.extend_from_slice(&[0, 0, body.len() as u8, 0x0, 0x1, 0, 0, 0, 1]); // DATA + END_STREAM
    out.extend_from_slice(body);
    s.write_all(&out).unwrap();
    s.flush().unwrap();
    drain_settings_ack(s);
}

/// Serve several sequential h2 requests on ONE accepted connection: streams
/// 1, 3, 5, ... in order, each a GET for the expected path answered 200.
/// Accepting a second TCP connection fails the test (see the callers).
fn serve_h2_many<S: Read + Write>(s: &mut S, expected_paths: &[&str]) {
    use hpack::{Decoder, Encoder};
    // client preface + SETTINGS
    let mut preface = [0u8; 24];
    s.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, webprobe_h2::h2::PREFACE);
    let (ty, _, _, _) = read_frame(s);
    assert_eq!(ty, 0x4);
    // server SETTINGS
    s.write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0]).unwrap();
    let mut dec = Decoder::new();
    let mut enc = Encoder::new();
    let mut acked = false;
    for (i, expected_path) in expected_paths.iter().enumerate() {
        let want_stream = (2 * i + 1) as u32;
        let mut block = Vec::new();
        loop {
            let (ty, flags, stream, payload) = read_frame(s);
            match ty {
                0x1 => {
                    assert_eq!(stream, want_stream, "request on the wrong stream");
                    block.extend_from_slice(&payload);
                    if flags & 0x4 != 0 {
                        break;
                    }
                }
                // ack the client's SETTINGS; ignore WINDOW_UPDATE etc.
                0x4 if flags & 0x1 == 0 => {
                    s.write_all(&[0, 0, 0, 0x4, 0x1, 0, 0, 0, 0]).unwrap();
                }
                0x4 => acked = true,
                _ => {}
            }
        }
        let headers = dec.decode(&block).unwrap();
        let path = headers
            .iter()
            .find(|(k, _)| k == b":path")
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        assert_eq!(&path, expected_path);
        let hb = enc.encode(vec![
            (b":status".as_ref(), b"200".as_ref()),
            (b"content-type".as_ref(), b"text/plain".as_ref()),
        ]);
        let body = format!("served {expected_path}").into_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(&[
            (hb.len() >> 16) as u8,
            (hb.len() >> 8) as u8,
            hb.len() as u8,
        ]);
        out.extend_from_slice(&[0x1, 0x4]);
        out.extend_from_slice(&want_stream.to_be_bytes());
        out.extend_from_slice(&hb);
        out.extend_from_slice(&[
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ]);
        out.extend_from_slice(&[0x0, 0x1]);
        out.extend_from_slice(&want_stream.to_be_bytes());
        out.extend_from_slice(&body);
        s.write_all(&out).unwrap();
        s.flush().unwrap();
    }
    if !acked {
        drain_settings_ack(s);
    }
}

/// Exactly one framing header and the status line of the protocol the server spoke (#2077).
fn assert_normalised_h2_view(resp: &[u8]) {
    assert_h2_view(resp, "HTTP/2 200");
}

/// [`assert_normalised_h2_view`] with the status line's start: what a
/// client that speaks HTTP/1.1 is given says `HTTP/1.1`.
fn assert_h2_view(resp: &[u8], start: &str) {
    let text = String::from_utf8_lossy(resp);
    assert!(text.starts_with(start), "{text}");
    assert_eq!(text.matches("Content-Length:").count(), 1, "{text}");
    assert_eq!(
        text.to_ascii_lowercase().matches("content-length:").count(),
        1,
        "{text}"
    );
    assert!(resp.ends_with(b"hello h2"), "{text}");
}

/// A-05: a plain HTTP request upgrades to h2c when the server offers it.
#[test]
fn http2c_upgrade_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        serve_h2(&mut s, true, "/h2c");
    });
    let shared = Shared::new();
    shared.conn.h2c_upgrade.store(true, Ordering::SeqCst);
    let resp = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET /h2c HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    t.join().unwrap();
    let resp = resp.resp.expect("h2c response");
    assert_normalised_h2_view(&resp);
}

/// A-05: when the server ignores the upgrade, the HTTP/1.1 reply is used.
#[test]
fn http2c_declined_falls_back_to_http1() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain")
            .unwrap();
    });
    let shared = Shared::new();
    shared.conn.h2c_upgrade.store(true, Ordering::SeqCst);
    let resp = send_raw(
        &shared,
        "127.0.0.1",
        port,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    t.join().unwrap();
    let resp = resp.resp.expect("http/1.1 fallback response");
    assert!(resp.ends_with(b"plain"));
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
}

/// A-05: TLS with ALPN h2 runs the request through the HTTP/2 client.
#[test]
fn tls_alpn_h2_roundtrip() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        serve_h2(&mut tls, false, "/secure");
    });
    // Trust our CA for the upstream side.
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    let resp = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /secure HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    t.join().unwrap();
    let resp = resp
        .resp
        .unwrap_or_else(|| panic!("h2 over TLS failed: {:?}", resp.error));
    assert_normalised_h2_view(&resp);
    let agreed = tls_seen::last(&shared, "localhost", port).unwrap_or_default();
    assert!(agreed.starts_with("TLS 1.3, TLS_"), "{agreed}");
}

/// CTO fixture (a): on a REUSED pooled-h2 connection, a POST whose response
/// is lost AFTER the request was committed (head + body fully written) is
/// never replayed: the origin sees exactly one request, the caller gets the
/// error, and no fresh connection is opened.
#[test]
fn pooled_h2_post_on_a_reused_connection_is_never_replayed() {
    use hpack::Encoder;
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let posts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let posts_srv = posts.clone();
    let t = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let mut preface = [0u8; 24];
        tls.read_exact(&mut preface).unwrap();
        let (ty, _, _, _) = read_frame(&mut tls);
        assert_eq!(ty, 0x4);
        tls.write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0]).unwrap();
        let mut enc = Encoder::new();
        let mut primed = false;
        loop {
            let (ty, flags, stream, payload) = read_frame(&mut tls);
            match ty {
                0x1 if stream == 1 && flags & 0x4 != 0 => {
                    // GET /prime: respond so the connection enters the pool.
                    let hb = enc.encode(vec![(b":status".as_ref(), b"200".as_ref())]);
                    let body = b"served /prime";
                    let mut out = Vec::new();
                    for (ty, flags, sid, data) in
                        [(0x1u8, 0x4u8, 1u32, &hb[..]), (0x0, 0x1, 1, &body[..])]
                    {
                        let len = data.len();
                        out.extend_from_slice(&[
                            (len >> 16) as u8,
                            (len >> 8) as u8,
                            len as u8,
                            ty,
                            flags,
                        ]);
                        out.extend_from_slice(&sid.to_be_bytes());
                        out.extend_from_slice(data);
                    }
                    tls.write_all(&out).unwrap();
                    tls.flush().unwrap();
                    primed = true;
                }
                0x0 if stream == 3 && flags & 0x1 != 0 => {
                    assert!(primed, "POST arrived before the prime exchange");
                    posts_srv.fetch_add(1, Ordering::SeqCst);
                    // Request fully committed: drop the socket with no response.
                    break;
                }
                0x4 if flags & 0x1 == 0 => {
                    tls.write_all(&[0, 0, 0, 0x4, 0x1, 0, 0, 0, 0]).unwrap();
                }
                _ => {}
            }
            let _ = payload;
        }
        drop(tls);
        // No second connection may be attempted for a replay.
        listener.set_nonblocking(true).unwrap();
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            listener.accept().unwrap_err().kind() == std::io::ErrorKind::WouldBlock,
            "a replay opened a second origin connection"
        );
    });
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    crate::scan_config::set_keep_alive(&shared, true);
    let before = shared.conn.opened.load(Ordering::SeqCst);
    let prime = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /prime HTTP/1.1
Host: localhost

",
    );
    assert!(prime.resp.is_some(), "{:?}", prime.error);
    // The connection is pooled before the effectful POST.
    assert_eq!(shared.egress.h2_pool.lock().len(), 1, "pool not primed");
    let r = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"POST /submit HTTP/1.1
Host: localhost
Content-Length: 4

data",
    );
    t.join().unwrap();
    assert!(r.resp.is_none(), "expected an error, got {:?}", r.resp);
    assert!(r.error.is_some());
    assert_eq!(posts.load(Ordering::SeqCst), 1, "origin request count");
    assert_eq!(
        shared.conn.opened.load(Ordering::SeqCst) - before,
        1,
        "no fresh connection for a committed POST"
    );
}

/// Net-level companion to the h2 GOAWAY units: a GOAWAY that names the
/// completed exchange (last=1) retires the pooled connection; the next
/// effectful POST runs exactly once, on a fresh connection.
#[test]
fn goaway_after_a_completed_effect_retires_the_pooled_connection() {
    use hpack::Encoder;
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let effects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let effects_srv = effects.clone();
    let t = std::thread::spawn(move || {
        // Conn 1: serve GET /a, then GOAWAY(last_stream_id=1) and linger.
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config.clone()).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let mut preface = [0u8; 24];
        tls.read_exact(&mut preface).unwrap();
        let (ty, _, _, _) = read_frame(&mut tls);
        assert_eq!(ty, 0x4);
        tls.write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0]).unwrap();
        let mut enc = Encoder::new();
        loop {
            let (ty, flags, stream, _) = read_frame(&mut tls);
            if ty == 0x1 && stream == 1 && flags & 0x4 != 0 {
                break;
            }
            if ty == 0x4 && flags & 0x1 == 0 {
                tls.write_all(&[0, 0, 0, 0x4, 0x1, 0, 0, 0, 0]).unwrap();
            }
        }
        let hb = enc.encode(vec![(b":status".as_ref(), b"200".as_ref())]);
        let body = b"served /a";
        let mut out = Vec::new();
        for (ty, flags, sid, data) in [(0x1u8, 0x4u8, 1u32, &hb[..]), (0x0, 0x1, 1, &body[..])] {
            let len = data.len();
            out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, ty, flags]);
            out.extend_from_slice(&sid.to_be_bytes());
            out.extend_from_slice(data);
        }
        // GOAWAY naming stream 1 (the completed one) only.
        let mut go = 1u32.to_be_bytes().to_vec();
        go.extend_from_slice(&0u32.to_be_bytes());
        let l = go.len();
        out.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8, 0x7, 0]);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&go);
        tls.write_all(&out).unwrap();
        tls.flush().unwrap();
        std::thread::sleep(Duration::from_millis(800));
        drop(tls);
        // Conn 2: the POST arrives here, exactly once; count and respond.
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let mut preface = [0u8; 24];
        tls.read_exact(&mut preface).unwrap();
        let (ty, _, _, _) = read_frame(&mut tls);
        assert_eq!(ty, 0x4);
        tls.write_all(&[0, 0, 0, 0x4, 0, 0, 0, 0, 0]).unwrap();
        let mut enc = Encoder::new();
        loop {
            let (ty, flags, stream, _) = read_frame(&mut tls);
            match ty {
                0x0 if stream == 1 && flags & 0x1 != 0 => {
                    effects_srv.fetch_add(1, Ordering::SeqCst);
                    let hb = enc.encode(vec![(b":status".as_ref(), b"200".as_ref())]);
                    let body = b"effected";
                    let mut out = Vec::new();
                    for (ty, flags, sid, data) in
                        [(0x1u8, 0x4u8, 1u32, &hb[..]), (0x0, 0x1, 1, &body[..])]
                    {
                        let len = data.len();
                        out.extend_from_slice(&[
                            (len >> 16) as u8,
                            (len >> 8) as u8,
                            len as u8,
                            ty,
                            flags,
                        ]);
                        out.extend_from_slice(&sid.to_be_bytes());
                        out.extend_from_slice(data);
                    }
                    tls.write_all(&out).unwrap();
                    tls.flush().unwrap();
                    break;
                }
                0x4 if flags & 0x1 == 0 => {
                    tls.write_all(&[0, 0, 0, 0x4, 0x1, 0, 0, 0, 0]).unwrap();
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    });
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    crate::scan_config::set_keep_alive(&shared, true);
    let before = shared.conn.opened.load(Ordering::SeqCst);
    let ra = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /a HTTP/1.1
Host: localhost

",
    );
    assert!(ra.resp.is_some(), "{:?}", ra.error);
    assert_eq!(shared.egress.h2_pool.lock().len(), 1, "pool not primed");
    let rb = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"POST /effect HTTP/1.1
Host: localhost
Content-Length: 2

ok",
    );
    t.join().unwrap();
    assert!(
        rb.resp
            .as_deref()
            .unwrap_or_default()
            .ends_with(b"effected"),
        "{:?}",
        rb.error
    );
    assert_eq!(
        effects.load(Ordering::SeqCst),
        1,
        "effect ran more than once"
    );
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst) - before, 2);
}

/// Net-level companion to the concurrent-limit units: a pooled connection
/// whose peer advertised MAX_CONCURRENT_STREAMS=0 admits no new stream, so
/// the next request falls back to a fresh connection before any write.
#[test]
fn peer_zero_concurrent_streams_forces_a_fresh_connection() {
    use hpack::Encoder;
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        // Conn 1: SETTINGS with MAX_CONCURRENT_STREAMS=0, then serve /a.
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config.clone()).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let mut preface = [0u8; 24];
        tls.read_exact(&mut preface).unwrap();
        let (ty, _, _, _) = read_frame(&mut tls);
        assert_eq!(ty, 0x4);
        // SETTINGS_MAX_CONCURRENT_STREAMS (0x3) = 0
        tls.write_all(&[0, 0, 6, 0x4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0])
            .unwrap();
        let mut enc = Encoder::new();
        loop {
            let (ty, flags, stream, _) = read_frame(&mut tls);
            if ty == 0x1 && stream == 1 && flags & 0x4 != 0 {
                break;
            }
            if ty == 0x4 && flags & 0x1 == 0 {
                tls.write_all(&[0, 0, 0, 0x4, 0x1, 0, 0, 0, 0]).unwrap();
            }
        }
        let hb = enc.encode(vec![(b":status".as_ref(), b"200".as_ref())]);
        let body = b"served /a";
        let mut out = Vec::new();
        for (ty, flags, sid, data) in [(0x1u8, 0x4u8, 1u32, &hb[..]), (0x0, 0x1, 1, &body[..])] {
            let len = data.len();
            out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, ty, flags]);
            out.extend_from_slice(&sid.to_be_bytes());
            out.extend_from_slice(data);
        }
        tls.write_all(&out).unwrap();
        tls.flush().unwrap();
        std::thread::sleep(Duration::from_millis(800));
        drop(tls);
        // Conn 2: ordinary SETTINGS, serve /b.
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        serve_h2_many(&mut tls, &["/b"]);
    });
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    crate::scan_config::set_keep_alive(&shared, true);
    let before = shared.conn.opened.load(Ordering::SeqCst);
    let ra = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /a HTTP/1.1
Host: localhost

",
    );
    assert!(ra.resp.is_some(), "{:?}", ra.error);
    assert_eq!(shared.egress.h2_pool.lock().len(), 1, "pool not primed");
    let rb = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /b HTTP/1.1
Host: localhost

",
    );
    t.join().unwrap();
    assert!(
        rb.resp
            .as_deref()
            .unwrap_or_default()
            .ends_with(b"served /b"),
        "{:?}",
        rb.error
    );
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst) - before, 2);
}

/// CTO fixture (c): keep-alive off pools nothing — proven by priming the
/// pool WITH keep-alive on, then turning it off: the next request opens a
/// second connection instead of taking the pooled one.
#[test]
fn keep_alive_off_pools_no_h2_connection() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config.clone()).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        serve_h2_many(&mut tls, &["/a"]);
        // Keep the pooled connection genuinely alive: the second request
        // could reuse it if keep-alive were still on.
        std::thread::sleep(Duration::from_millis(800));
        drop(tls);
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        serve_h2_many(&mut tls, &["/b"]);
    });
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    crate::scan_config::set_keep_alive(&shared, true);
    let before = shared.conn.opened.load(Ordering::SeqCst);
    let ra = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /a HTTP/1.1
Host: localhost

",
    );
    assert!(ra.resp.is_some(), "{:?}", ra.error);
    assert_eq!(shared.egress.h2_pool.lock().len(), 1, "pool not primed");
    // With keep-alive now off, /b must not take the pooled connection.
    crate::scan_config::set_keep_alive(&shared, false);
    let rb = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /b HTTP/1.1
Host: localhost

",
    );
    t.join().unwrap();
    assert!(rb.resp.is_some(), "{:?}", rb.error);
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst) - before, 2);
}

/// CTO fixture (c): a forced-HTTP/1.1 request never takes a pooled h2
/// connection, and later h2 requests still reuse it.
#[test]
fn forced_http1_bypasses_the_pooled_h2_connection() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let mut handlers = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let cfg = upstream_config.clone();
            handlers.push(std::thread::spawn(move || {
                let conn = ServerConnection::new(cfg).unwrap();
                let mut tls = StreamOwned::new(conn, stream);
                tls.conn.complete_io(&mut tls.sock).unwrap();
                match tls.conn.alpn_protocol() {
                    Some(b"h2") => serve_h2_many(&mut tls, &["/a", "/c"]),
                    Some(b"http/1.1") => {
                        let _ = read_request_head(&mut tls);
                        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nh1-ok")
                            .unwrap();
                    }
                    other => panic!("unexpected ALPN: {other:?}"),
                }
            }));
        }
        for h in handlers {
            h.join().unwrap();
        }
    });
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    crate::scan_config::set_keep_alive(&shared, true);
    let before = shared.conn.opened.load(Ordering::SeqCst);
    let send = |path: &str, want: Option<bool>| {
        let ctx = SendContext::capture().with_http2(Some(crate::net::Http2Choice {
            want_h2: want,
            strip_connection: true,
            force_h2: false,
            force_h3: false,
            reuse: Default::default(),
        }));
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        send_tls_raw_with(&shared, &ctx, "localhost", port, req.as_bytes(), None)
    };
    let ra = send("/a", None);
    let rb = send("/b", Some(false));
    let rc = send("/c", None);
    t.join().unwrap();
    for (r, want) in [(&ra, "served /a"), (&rb, "h1-ok"), (&rc, "served /c")] {
        let body = r.resp.as_deref().unwrap_or_default();
        assert!(
            body.ends_with(want.as_bytes()),
            "want {want}: {:?}",
            r.error
        );
    }
    // Two connections total: the pooled h2 one (/a, /c) and the forced-h1 one.
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst) - before, 2);
}

/// CTO fixture (b): same host and port but a changed TLS policy is a
/// different pool identity: no reuse across the change, reuse after it.
#[test]
fn tls_policy_change_uses_a_fresh_h2_connection() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let batches: [&[&str]; 2] = [&["/a"], &["/b", "/c"]];
        let mut handlers = Vec::new();
        for paths in batches {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let cfg = upstream_config.clone();
            handlers.push(std::thread::spawn(move || {
                let conn = ServerConnection::new(cfg).unwrap();
                let mut tls = StreamOwned::new(conn, stream);
                serve_h2_many(&mut tls, paths);
            }));
        }
        for h in handlers {
            h.join().unwrap();
        }
    });
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca.clone());
    crate::scan_config::set_keep_alive(&shared, true);
    let before = shared.conn.opened.load(Ordering::SeqCst);
    let req = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let ra = send_tls_raw(&shared, "localhost", port, req("/a").as_bytes());
    // TLS policy change: a fresh client config is a new pool identity.
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    let rb = send_tls_raw(&shared, "localhost", port, req("/b").as_bytes());
    let rc = send_tls_raw(&shared, "localhost", port, req("/c").as_bytes());
    t.join().unwrap();
    for (r, want) in [(&ra, "served /a"), (&rb, "served /b"), (&rc, "served /c")] {
        let body = r.resp.as_deref().unwrap_or_default();
        assert!(
            body.ends_with(want.as_bytes()),
            "want {want}: {:?}",
            r.error
        );
    }
    // /a on conn 1; the policy change forces conn 2 for /b; /c reuses conn 2.
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst) - before, 2);
}

/// CTO fixture (b), key level: route, TLS identity and protocol choice all
/// discriminate the pool key, and a client-cert rule that cannot build
/// falls back to the shared TLS identity.
#[test]
fn h2_pool_key_covers_route_tls_and_protocol_choice() {
    let mut shared = Shared::new();
    let config = shared.upstream_for("localhost");
    let key = |shared: &Shared,
               config: &webprobe_upstream::upstream::UpstreamConfig,
               want: Option<bool>| {
        let policy = crate::net::tls_client::EffectiveTlsPolicy::capture(shared, "localhost");
        let lane = crate::net::conn_reuse::Lane::Hand;
        crate::net::conn_reuse::h2_pool_key(&policy, "localhost", 443, config, want, lane)
    };
    let base = key(&shared, &config, None);
    // Protocol choice.
    assert_ne!(base, key(&shared, &config, Some(false)));
    // Route change (effective upstream config).
    let mut proxied = config.clone();
    proxied.kind = webprobe_upstream::upstream::UpstreamKind::Http;
    assert_ne!(base, key(&shared, &proxied, None));
    // A matching client-cert rule that cannot build (bad PEM) falls back to
    // the shared upstream identity: same effective policy, same key.
    shared
        .egress
        .client_certs
        .lock()
        .push(crate::net::tls_client::ClientCertRule {
            host_pattern: "localhost".into(),
            cert_pem: "not a pem".into(),
            key_pem: "not a key".into(),
            ..Default::default()
        });
    assert_eq!(base, key(&shared, &config, None));
    // A valid matching mTLS rule is a different identity than the fallback.
    let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
    {
        let mut certs = shared.egress.client_certs.lock();
        certs.clear();
        certs.push(crate::net::tls_client::ClientCertRule {
            host_pattern: "localhost".into(),
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            ..Default::default()
        });
    }
    let mtls = key(&shared, &config, None);
    assert_ne!(base, mtls);
    // Changing the rule's key is a different identity.
    let (_cert2, key_pem2) = shared.mitm.client_certificate("client2").unwrap();
    shared.egress.client_certs.lock()[0].key_pem = key_pem2;
    assert_ne!(mtls, key(&shared, &config, None));
    // Valid back to invalid: the rule stops building and the shared
    // fallback identity returns, so the key matches the no-rule key again.
    shared.egress.client_certs.lock()[0].cert_pem = "not a pem".into();
    assert_eq!(base, key(&shared, &config, None));
    shared.egress.client_certs.lock().clear();
    // A constraints-only root change (same subject and SPKI, name
    // constraints added) is a different TLS policy.
    let original_roots = shared.egress.tls_roots.lock().clone();
    let mut constrained = rustls::RootCertStore::empty();
    for anchor in original_roots.roots.iter() {
        let mut anchor = anchor.clone();
        anchor.name_constraints = Some(rustls::pki_types::Der::from(vec![0x30u8, 0x00]));
        constrained.roots.push(anchor);
    }
    let before_constraints = key(&shared, &config, None);
    *shared.egress.tls_roots.lock() = constrained;
    assert_ne!(before_constraints, key(&shared, &config, None));
    // A different root store altogether is a different TLS policy.
    *shared.egress.tls_roots.lock() = rustls::RootCertStore::empty();
    assert_ne!(before_constraints, key(&shared, &config, None));
    *shared.egress.tls_roots.lock() = original_roots;
    // A different shared upstream config is a different identity.
    let ca = shared.mitm.ca_der();
    let pre_swap = key(&shared, &config, None);
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    assert_ne!(pre_swap, key(&shared, &config, None));
}

/// A-05 end to end: a browser-style CONNECT + MITM request through the
/// proxy listener reaches an upstream that negotiated h2 via ALPN, and the
/// client still receives a normal HTTP/1.1 response.
#[test]
fn tls_alpn_h2_end_to_end_through_proxy_listener() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let upstream_thread = std::thread::spawn(move || {
        let (stream, _) = upstream.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        tls.conn.complete_io(&mut tls.sock).unwrap();
        // Proof that the upstream side really spoke HTTP/2.
        assert_eq!(tls.conn.alpn_protocol(), Some(b"h2".as_slice()));
        serve_h2(&mut tls, false, "/e2e");
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    // Certificates are RSA-2048 generated per host; debug builds can take a
    // while under a parallel test run.
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    write!(
        client,
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    let mut connect_response = Vec::new();
    while !connect_response.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        connect_response.push(byte[0]);
    }
    assert!(connect_response.starts_with(b"HTTP/1.1 200"));

    let conn = ClientConnection::new(
        browser_config(shared.mitm.ca_der()),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, client);
    write!(
        tls,
        "GET /e2e HTTP/1.1\r\nHost: localhost:{upstream_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).unwrap();

    assert_h2_view(&response, "HTTP/1.1 200");
    upstream_thread.join().unwrap();
    proxy_thread.join().unwrap();
    let history = shared.history.snapshot();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].path, "/e2e");
    assert_eq!(history[0].status, "200");
    assert!(history[0].https);
    // #2077: the client spoke HTTP/1.1 and got HTTP/1.1; what is kept says
    // what the server spoke, as the request line does for a client's HTTP/2.
    let kept = history[0].resp_raw.as_ref().expect("a stored response");
    assert_h2_view(kept, "HTTP/2 200 OK\r\n");
}

/// #2077: the two conversions of a response kept as HTTP/2 on its way to
/// a client. Only the version of the status line changes.
#[test]
fn a_response_kept_as_http2_reaches_an_http1_client_as_http1() {
    let kept = b"HTTP/2 200\r\nx-a: HTTP/2 1\r\nContent-Length: 6\r\n\r\nHTTP/2";
    assert_eq!(
        &response_as_http1(kept)[..],
        b"HTTP/1.1 200\r\nx-a: HTTP/2 1\r\nContent-Length: 6\r\n\r\nHTTP/2"
    );
    assert_eq!(
        &response_as_http1(b"HTTP/2.0 404 Not Found\r\n\r\n")[..],
        b"HTTP/1.1 404 Not Found\r\n\r\n"
    );
    assert_eq!(
        &response_as_http1(b"HTTP/3 200 OK\r\n\r\nHTTP/3 ")[..],
        b"HTTP/1.1 200 OK\r\n\r\nHTTP/3 "
    );
    for same in [
        &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        b"HTTP/1.0 200 OK\r\n\r\n",
        b"HTTP/2",
        b"",
    ] {
        assert!(matches!(
            response_as_http1(same),
            std::borrow::Cow::Borrowed(_)
        ));
    }
    // "Use HTTP/1.0 in responses to client" gives an HTTP/1.0 status line
    // for a server that spoke HTTP/2 as for one that spoke HTTP/1.1.
    let old = response_as_http10(kept);
    assert!(old.starts_with(b"HTTP/1.0 200\r\n"), "{old:?}");
    assert!(old.ends_with(b"\r\n\r\nHTTP/2"));
    // A client's connection is kept open after such a response.
    let wire = response_as_http1(kept);
    assert!(stream_head_reusable(&wire, "GET"));
    assert!(!stream_head_reusable(kept, "GET"));
}

/// A-05 end to end: a plain request through the proxy listener upgrades to
/// h2c and the client sees the normalized HTTP/1.1 response. The upgraded
/// socket must not be pooled as if it were HTTP/1.x.
#[test]
fn http2c_end_to_end_through_proxy_listener() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_thread = std::thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        serve_h2(&mut s, true, "/h2c-e2e");
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let shared = Shared::new();
    shared.conn.h2c_upgrade.store(true, Ordering::SeqCst);
    let proxy_shared = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
            client,
            "GET http://127.0.0.1:{upstream_port}/h2c-e2e HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();

    assert_h2_view(&response, "HTTP/1.1 200");
    upstream_thread.join().unwrap();
    proxy_thread.join().unwrap();
    assert!(
        shared.egress.pool.lock().is_empty(),
        "h2c connection must not enter the HTTP/1.x pool"
    );
}

/// A-06: a bypassed host gets a raw byte tunnel, not a MITM connection.
#[test]
fn tls_bypass_relays_raw_bytes() {
    let shared = Shared::new();
    shared.egress.tls_bypass.lock().push("localhost".into());
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = echo.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        s.write_all(b"pong").unwrap();
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let pt = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT localhost:{echo_port} HTTP/1.1\r\nHost: localhost:{echo_port}\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    client.write_all(b"ping").unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    drop(client); // close so the relay copies see EOF
    t.join().unwrap();
    pt.join().unwrap();
}

/// Two connected sockets on loopback: (near end, far end).
fn socket_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (far, _) = listener.accept().unwrap();
    (near, far)
}

/// A running tunnel whose own sockets time out after `timeout`: (client,
/// server, relay thread).
fn tunnel_with_timeout(timeout: Duration) -> (TcpStream, TcpStream, std::thread::JoinHandle<()>) {
    let (client, client_side) = socket_pair();
    let (mut upstream_side, server) = socket_pair();
    for s in [&client_side, &upstream_side] {
        s.set_read_timeout(Some(timeout)).unwrap();
        s.set_write_timeout(Some(timeout)).unwrap();
    }
    for s in [&client, &server] {
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    }
    let relay = std::thread::spawn(move || relay_tunnel(&client_side, &mut upstream_side));
    (client, server, relay)
}

/// A tunnel that is silent for longer than the read timeout stays open and
/// then carries bytes both ways (#1822).
#[test]
fn a_silent_tunnel_outlives_the_read_timeout() {
    let (mut client, mut server, relay) = tunnel_with_timeout(Duration::from_millis(100));
    let mut buf = [0u8; 4];
    client.write_all(b"ping").unwrap();
    server.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");

    std::thread::sleep(Duration::from_millis(600));
    server.write_all(b"push").unwrap();
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"push");
    client.write_all(b"pong").unwrap();
    server.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");

    drop(client);
    assert_eq!(server.read(&mut buf).unwrap(), 0, "the close is passed on");
    drop(server);
    relay.join().unwrap();
}

/// After one side has closed, the other may still finish its answer, but a
/// peer that stays silent and never closes does not hold the tunnel (#1822).
#[test]
fn a_half_closed_tunnel_ends_after_one_timeout_of_silence() {
    let (mut client, mut server, relay) = tunnel_with_timeout(Duration::from_millis(500));
    let mut buf = [0u8; 4];
    client.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(server.read(&mut buf).unwrap(), 0);
    server.write_all(b"last").unwrap();
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"last");

    // The server keeps its socket open and says nothing more.
    assert_eq!(client.read(&mut buf).unwrap(), 0);
    relay.join().unwrap();
    drop(server);
}

/// A-06: a configured client certificate is presented to an upstream that
/// requires mTLS.
#[test]
fn client_certificate_presented_to_mtls_server() {
    let shared = Shared::new();
    let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(shared.mitm.ca_der()).unwrap();
    *shared.egress.tls_roots.lock() = roots.clone();
    shared.egress.client_certs.lock().push(ClientCertRule {
        host_pattern: "localhost".into(),
        cert_pem,
        key_pem,
        ..Default::default()
    });
    let server_config = shared
        .mitm
        .server_config_with_client_auth("localhost", roots)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let conn = ServerConnection::new(server_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        let req = read_request(&mut tls).unwrap();
        assert!(req.starts_with(b"GET /secure HTTP/1.1"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nmtls")
            .unwrap();
        tls.flush().unwrap();
    });
    let resp = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /secure HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    t.join().unwrap();
    let resp = resp
        .resp
        .unwrap_or_else(|| panic!("mTLS failed: {:?}", resp.error));
    assert!(resp.ends_with(b"mtls"));
}

#[test]
fn host_matching_exact_and_wildcard() {
    assert!(host_matches("example.com", "example.com"));
    // Hostnames are case-insensitive.
    assert!(host_matches("example.com", "EXAMPLE.com"));
    assert!(host_matches("*.example.com", "api.example.com"));
    assert!(!host_matches("*.example.com", "example.com"));
    assert!(!host_matches("*.example.com", "a.b.example.com"));
}

/// #2361: the certificate goes wherever its rule says, as an upstream proxy.
#[test]
fn a_client_certificate_rule_has_the_wildcards_of_the_upstream_rules() {
    let shared = Shared::in_memory();
    let presented = |pattern: &str, host: &str| {
        *shared.egress.client_certs.lock() = vec![ClientCertRule {
            host_pattern: pattern.into(),
            ..Default::default()
        }];
        client_cert_rule_for(&shared, host).is_some()
    };
    for (pattern, host) in [
        ("*", "example.com"),
        ("*.example.com", "a.b.example.com"),
        ("*.example.com", "API.example.com"),
        ("api?.example.com", "api1.example.com"),
    ] {
        assert!(presented(pattern, host), "{pattern} {host}");
    }
    assert!(!presented("*.example.com", "example.org"));
    assert!(!presented("api?.example.com", "api.example.com"));
}

/// Issue #506's open headless check: a scan sends its (up to ten)
/// insertion points against one mTLS server at once, so the server has to
/// hold several TLS connections concurrently. The check hung for 100 s
/// because `openssl s_server -www` serves one connection at a time, not
/// because the scan stalls: ten connections to a threaded server all come
/// back with the client certificate presented.
#[test]
fn ten_concurrent_mtls_connections_all_get_the_client_certificate() {
    const CLIENTS: usize = 10;
    let shared = Shared::in_memory();
    let (cert_pem, key_pem) = shared.mitm.client_certificate("client").unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(shared.mitm.ca_der()).unwrap();
    *shared.egress.tls_roots.lock() = roots.clone();
    shared.egress.client_certs.lock().push(ClientCertRule {
        host_pattern: "localhost".into(),
        cert_pem,
        key_pem,
        ..Default::default()
    });
    let server_config = shared
        .mitm
        .server_config_with_client_auth("localhost", roots)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let mut served = Vec::new();
        for _ in 0..CLIENTS {
            let (stream, _) = listener.accept().unwrap();
            let cfg = server_config.clone();
            served.push(std::thread::spawn(move || {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let conn = ServerConnection::new(cfg).unwrap();
                let mut tls = StreamOwned::new(conn, stream);
                let req = read_request(&mut tls).unwrap();
                assert!(req.starts_with(b"GET /secure HTTP/1.1"));
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nmtls")
                    .unwrap();
                tls.flush().unwrap();
            }));
        }
        for s in served {
            s.join().unwrap();
        }
    });
    let mut clients = Vec::new();
    for _ in 0..CLIENTS {
        let shared = shared.clone();
        clients.push(std::thread::spawn(move || {
            let resp = send_tls_raw(
                &shared,
                "localhost",
                port,
                b"GET /secure HTTP/1.1\r\nHost: localhost\r\n\r\n",
            );
            resp.resp
                .unwrap_or_else(|| panic!("mTLS failed: {:?}", resp.error))
        }));
    }
    for c in clients {
        assert!(c.join().unwrap().ends_with(b"mtls"));
    }
    t.join().unwrap();
}

// ---------- A-07: proxy listener options ----------

/// A free TCP port on 127.0.0.1 (bind, read, drop).
fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A-07: an extra listener accepts connections and serves requests through
/// the normal proxy pipeline.
#[test]
fn connections_beyond_the_limit_get_a_503_and_slots_are_returned() {
    let shared = Shared::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // A limit already reached: the connection is refused with a 503.
    let client = std::thread::spawn(move || {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut resp = Vec::new();
        let _ = c.read_to_end(&mut resp);
        String::from_utf8_lossy(&resp).into_owned()
    });
    let (mut server_side, _) = listener.accept().unwrap();
    assert!(!stream_limit_check(&shared, &mut server_side, 0));
    drop(server_side);
    let refusal = client.join().unwrap();
    assert!(refusal.starts_with("HTTP/1.1 503"));
    // A client that waits for as many bytes as named must get them (#1827).
    let (head, body) = refusal.split_once("\r\n\r\n").unwrap();
    assert!(
        head.contains(&format!("\r\nContent-Length: {}", body.len())),
        "{refusal}"
    );
    assert_eq!(
        shared.conn.active.load(Ordering::SeqCst),
        0,
        "a refused connection holds no slot"
    );
    // Within the limit a slot is taken and released when the handler ends.
    let mut a = TcpStream::connect(addr).unwrap();
    let (mut b, _) = listener.accept().unwrap();
    assert!(stream_limit_check(&shared, &mut b, 10));
    assert_eq!(shared.conn.active.load(Ordering::SeqCst), 1);
    spawn_connection_limited(shared.clone(), true, b);
    let _ = a.write_all(b"\r\n\r\n");
    drop(a);
    let t0 = std::time::Instant::now();
    while shared.conn.active.load(Ordering::SeqCst) > 0 && t0.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        shared.conn.active.load(Ordering::SeqCst),
        0,
        "the handler gave its slot back"
    );
}

#[test]
fn listener_redirect_and_non_proxy_style_requests() {
    let shared = Shared::new();
    // An origin that says which Host header it was sent.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in origin.incoming().flatten() {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let head = String::from_utf8_lossy(&read_request_head(&mut s)).into_owned();
            let host = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                .unwrap_or("Host: ?")
                .to_string();
            let body = format!("origin saw [{host}]");
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let spec = ListenerSpec::new("127.0.0.1", free_port());
    let state = Arc::new(ListenerState::new(spec.clone()));
    let r#gen = shared.listen.generation.load(Ordering::SeqCst);
    let (sh, st) = (shared.clone(), state.clone());
    let worker = std::thread::spawn(move || listener_worker(sh, st, r#gen));
    let addr = format!("127.0.0.1:{}", spec.port);
    let ask = |request: String| -> String {
        let mut client = None;
        for _ in 0..50 {
            if let Ok(s) = TcpStream::connect(&addr) {
                client = Some(s);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut client = client.expect("listener should accept connections");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(request.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp);
        String::from_utf8_lossy(&resp).into_owned()
    };
    // Invisible proxying of plain HTTP: a client that is not proxy-aware
    // sends an origin-form request; the Host header says where it goes.
    let direct = ask(format!(
        "GET /x HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    ));
    assert!(
        direct.contains(&format!("origin saw [Host: 127.0.0.1:{origin_port}]")),
        "{direct}"
    );

    // Redirect: the request names a host that does not exist, yet it is
    // delivered to the redirect target with its Host header unchanged.
    shared
        .listen
        .redirects
        .lock()
        .insert(spec.port, ("127.0.0.1".to_string(), origin_port).into());
    let redirected = ask("GET http://no-such-host.invalid/y HTTP/1.1\r\nHost: no-such-host.invalid\r\nConnection: close\r\n\r\n".to_string());
    assert!(
        redirected.contains("origin saw [Host: no-such-host.invalid]"),
        "{redirected}"
    );
    // Only a port, and only a host: the rest is as the client asked (#2365).
    let only_port = Redirect {
        host: None,
        port: Some(origin_port),
        force_tls: false,
    };
    let only_host = Redirect {
        host: Some("127.0.0.1".into()),
        port: None,
        force_tls: false,
    };
    for (to, asked) in [
        (only_port, "127.0.0.1:9".to_string()),
        (only_host, format!("no-such-host.invalid:{origin_port}")),
    ] {
        shared.listen.redirects.lock().insert(spec.port, to);
        let redirected = ask(format!(
            "GET http://{asked}/y HTTP/1.1\r\nHost: {asked}\r\nConnection: close\r\n\r\n"
        ));
        assert!(
            redirected.contains(&format!("origin saw [Host: {asked}]")),
            "{redirected}"
        );
    }
    // Without the redirect the same request cannot be delivered. The target is
    // a closed loopback port rather than a `.invalid` name, so the refusal is
    // immediate and does not depend on the system resolver (#1780).
    shared.listen.redirects.lock().clear();
    let closed_port = free_port();
    let failed = ask(format!(
        "GET http://127.0.0.1:{closed_port}/y HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\nConnection: close\r\n\r\n"
    ));
    assert!(failed.starts_with("HTTP/1.1 502"), "{failed}");

    shared.listen.generation.fetch_add(1, Ordering::SeqCst);
    worker.join().unwrap();
}

#[test]
fn extra_listener_serves_traffic() {
    let shared = Shared::new();
    // Plain origin server that answers one request.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let ot = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nresp")
            .unwrap();
    });
    let spec = ListenerSpec::new("127.0.0.1", free_port());
    let state = Arc::new(ListenerState::new(spec.clone()));
    let r#gen = shared.listen.generation.load(Ordering::SeqCst);
    let sh = shared.clone();
    let st = state.clone();
    let worker = std::thread::spawn(move || listener_worker(sh, st, r#gen));
    // Wait for the worker to bind.
    let addr = format!("127.0.0.1:{}", spec.port);
    let mut up = None;
    for _ in 0..50 {
        if let Ok(s) = TcpStream::connect(&addr) {
            up = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        state.running.load(Ordering::SeqCst),
        "listener should be running"
    );
    let mut client = up.expect("listener should accept connections");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET http://127.0.0.1:{origin_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let mut resp = Vec::new();
    // The proxy keeps the connection open for the next request; half-close ends it.
    client.shutdown(std::net::Shutdown::Write).unwrap();
    client.read_to_end(&mut resp).unwrap();
    assert!(
        String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"),
        "via extra listener: {resp:?}"
    );
    ot.join().unwrap();
    // Stop the worker and wait for it to exit.
    shared.listen.generation.fetch_add(1, Ordering::SeqCst);
    worker.join().unwrap();
    assert!(!state.running.load(Ordering::SeqCst));
    assert_eq!(shared.history.len(), 1);
}

/// A-07: set_listeners validates its input.
#[test]
fn listener_validation() {
    let shared = Shared::new();
    assert!(set_listeners(&shared, vec![ListenerSpec::new("", 8081)]).is_err());
    assert!(set_listeners(&shared, vec![ListenerSpec::new("127.0.0.1", 0)]).is_err());
    assert!(
        set_listeners(
            &shared,
            vec![
                ListenerSpec::new("127.0.0.1", 8081),
                ListenerSpec::new("127.0.0.1", 8081),
            ]
        )
        .is_err()
    );
    assert!(set_listeners(&shared, vec![ListenerSpec::new("127.0.0.1", 8081)]).is_ok());
    let status = listener_status(&shared);
    // primary + one extra
    assert_eq!(status.len(), 2);
    assert!(status[1].0.ends_with(":8081"));
    assert_eq!(
        listener_specs(&shared),
        vec![ListenerSpec::new("127.0.0.1", 8081)]
    );
}

/// P-10: the matrix runner sends one request per matrix row and records a row per request.
#[test]
fn intruder_runner_sends_the_matrix() {
    use webprobe_intruder::intruder::{AttackType, SetSpec};
    let shared = Shared::new();
    // Mock origin: answers one request per connection with a 200. The GET
    // template also gets the automatic unmodified baseline (request 0).
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let ot = std::thread::spawn(move || {
        for _ in 0..5 {
            let (mut s, _) = origin.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = read_request_head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        }
    });
    // Cluster bomb over two positions: 2 x 2 = 4 requests.
    let template = format!("GET /p?a=§1§&b=§2§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let specs = vec![
        SetSpec::List(vec!["x".to_string(), "y".to_string()]),
        SetSpec::List(vec!["1".to_string(), "2".to_string()]),
    ];
    let mut settings = crate::intruder_run::AttackSettings::default();
    settings.pool.max_concurrent = 1;
    let run = crate::intruder_run::start(
        shared.clone(),
        &template,
        AttackType::ClusterBomb,
        specs,
        ("127.0.0.1".into(), port, false),
        settings,
    )
    .expect("attack starts");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while run.is_running() {
        assert!(
            std::time::Instant::now() < deadline,
            "Intruder did not finish"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    ot.join().unwrap();
    let rows = run.snapshot_rows();
    let matrix: Vec<_> = rows.iter().filter(|r| r.number > 0).collect();
    assert_eq!(matrix.len(), 4, "one row per matrix request");
    assert!(matrix.iter().all(|r| !r.error && r.status == "200"));
}

/// "Diff count" (burp.Zxwu.java:56): changed, added and removed response
/// attributes count against the previous exchange of the same location.
#[test]
fn diff_counts_changed_attributes_per_location() {
    let mut t = DiffTracker::default();
    let a = vec![
        ("status".to_string(), "200".to_string()),
        ("h:Server".to_string(), "nginx".to_string()),
    ];
    assert_eq!(
        t.diff("GET|example.com:80/a", a.clone()),
        Some(0),
        "first sighting diffs nothing"
    );
    assert_eq!(
        t.diff("GET|example.com:80/a", a.clone()),
        Some(0),
        "identical repeat diffs nothing"
    );
    let b = vec![
        ("status".to_string(), "500".to_string()),
        ("h:Server".to_string(), "lighttpd".to_string()),
    ];
    assert_eq!(
        t.diff("GET|example.com:80/a", b),
        Some(2),
        "each changed attribute counts"
    );
    assert_eq!(
        t.diff("GET|example.com:80/b", a),
        Some(0),
        "another location is independent"
    );
    let c = vec![("h:WWW-Authenticate".to_string(), "Basic".to_string())];
    assert_eq!(
        t.diff("GET|example.com:80/a", c),
        Some(3),
        "2 removed + 1 added"
    );
}

/// DL-6: past the limit the location used longest ago is forgotten, and a
/// location that may be a forgotten one has no count instead of a 0.
#[test]
fn a_forgotten_location_has_no_diff_count() {
    let status = |code: &str| vec![("status".to_string(), code.to_string())];
    let mut t = DiffTracker::remembering(2);
    // One location over and over is one location.
    for _ in 0..10 {
        assert_eq!(t.diff("/a", status("200")), Some(0));
    }
    assert_eq!(t.diff("/b", status("200")), Some(0));
    // Used again, so /b is now the oldest, and goes for /c.
    assert_eq!(t.diff("/a", status("500")), Some(1));
    assert_eq!(t.diff("/c", status("200")), Some(0));
    assert_eq!(t.diff("/a", status("200")), Some(1), "still known");
    assert_eq!(t.diff("/b", status("500")), None, "forgotten");
    assert_eq!(t.diff("/b", status("200")), Some(1), "known again");
    assert_eq!(t.diff("/never-seen", status("200")), None);
}

/// resolve_ip: empty hosts never resolve; the cache answers without DNS.
#[test]
fn resolve_ip_uses_cache_and_handles_empty_host() {
    let shared = Shared::new();
    assert_eq!(
        resolve_ip(&shared, ""),
        "",
        "empty host resolves to nothing"
    );
    super::types::ip_cache(&shared)
        .lock()
        .insert("cached.example".into(), "203.0.113.7".into());
    assert_eq!(
        resolve_ip(&shared, "cached.example"),
        "203.0.113.7",
        "cache hit avoids DNS"
    );
}

/// record() stamps the diff count into each history entry.
#[test]
fn record_stamps_diff_count_against_previous_exchange() {
    let shared = Shared::new();
    let req = b"GET /diff HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let r1 = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok".to_vec();
    record(
        &shared,
        &req,
        Some(r1),
        None,
        80,
        false,
        8080,
        false,
        &Default::default(),
        Default::default(),
    );
    let r2 = b"HTTP/1.1 304 Not Modified\r\nContent-Type: text/plain\r\n\r\n".to_vec();
    record(
        &shared,
        &req,
        Some(r2),
        None,
        80,
        false,
        8080,
        false,
        &Default::default(),
        Default::default(),
    );
    let h = shared.history.snapshot();
    assert_eq!(h[0].diffs, Some(0));
    // The 304 changes the status, the length and the recomputed
    // Content-Length header normalize_response stamps in.
    assert_eq!(
        h[1].diffs,
        Some(3),
        "status, length and Content-Length all changed"
    );
}

/// WS frame rebuild roundtrips: masked and unmasked, short, 16-bit and
/// 64-bit length encodings all survive a parse after a rebuild, and the
/// FIN bit of the original first byte is kept.
#[test]
fn build_ws_frame_roundtrips_through_parse() {
    for (len, masked) in [(5usize, true), (200, false), (300, true), (70_000, false)] {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let frame = build_ws_frame(0x81, &payload, masked);
        assert_eq!(frame[0], 0x81, "FIN + text opcode kept");
        let (op, m, parsed, consumed) = parse_ws_frame(&frame).expect("complete frame");
        assert_eq!(op, 0x1);
        assert_eq!(m, masked);
        assert_eq!(
            parsed, payload,
            "payload survives the roundtrip at len {len}"
        );
        assert_eq!(consumed, frame.len());
    }
}

/// With interception off, frames pass through byte-identical and are
/// recorded once; a frame split across reads is forwarded when complete.
/// Control frames relay untouched even when intercepting.
#[test]
fn ws_intercept_off_relays_raw_bytes_and_control_frames_pass() {
    let shared = Shared::new();
    let mut st = WsStream::default();
    let frame = build_ws_frame(0x81, b"plain", true);
    let out = intercept_ws_stream(&shared, "example.com", &frame, &mut st, true);
    assert_eq!(
        out, frame,
        "with interception off, bytes pass through unchanged"
    );
    // Split frame: nothing forwarded until the second half arrives.
    let big = build_ws_frame(0x82, &[7u8; 300], false);
    assert!(intercept_ws_stream(&shared, "example.com", &big[..10], &mut st, false).is_empty());
    assert_eq!(
        intercept_ws_stream(&shared, "example.com", &big[10..], &mut st, false),
        big
    );
    // Ping frames are control frames: relayed even when intercepting.
    shared.intercept.on.store(true, Ordering::SeqCst);
    let ping = build_ws_frame(0x89, b"keepalive", true);
    let out = intercept_ws_stream(&shared, "example.com", &ping, &mut st, true);
    assert_eq!(out, ping, "control frames are never queued");
    assert!(st.buf.is_empty());
    assert!(shared.intercept.queue.lock().is_empty());
    let h = shared.ws.history.every_row();
    let rows: Vec<(String, String, usize)> = h
        .iter()
        .map(|e| (e.direction.clone(), e.opcode.clone(), e.payload.len()))
        .collect();
    assert_eq!(
        rows,
        vec![
            ("client -> server".to_string(), "text".to_string(), 5),
            ("server -> client".to_string(), "binary".to_string(), 300),
            ("client -> server".to_string(), "ping".to_string(), 9),
        ]
    );
}

/// Messages are only held while Intercept is on and the direction is
/// enabled (Burp: both directions default to on).
#[test]
fn ws_hold_follows_intercept_toggle_and_direction_flags() {
    let shared = Shared::new();
    assert!(!ws_should_hold(&shared, true), "Intercept off: never held");
    shared.intercept.on.store(true, Ordering::SeqCst);
    assert!(ws_should_hold(&shared, true) && ws_should_hold(&shared, false));
    shared.ws.intercept_server.store(false, Ordering::SeqCst);
    assert!(ws_should_hold(&shared, true) && !ws_should_hold(&shared, false));
}

/// Intercept on: text frames are queued, Forward rewrites the payload,
/// Drop skips the frame; history records the edited text as edited.
#[test]
fn ws_intercept_queues_edits_and_drops() {
    let shared = Shared::new();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let q_shared = shared.clone();
    let answerer = std::thread::spawn(move || {
        for verdict in ["HELLO", ""] {
            loop {
                let item = {
                    let mut queue = q_shared.intercept.queue.lock();
                    if queue.is_empty() {
                        None
                    } else {
                        Some(queue.remove(0))
                    }
                };
                if let Some(item) = item {
                    assert_eq!(item.kind, InterceptKind::WebSocket { to_server: true });
                    let edited = if verdict.is_empty() {
                        None
                    } else {
                        Some(verdict.as_bytes().to_vec())
                    };
                    item.tx.send(edited).unwrap();
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });
    let mut st = WsStream::default();
    let mut chunk = build_ws_frame(0x81, b"hello", true);
    chunk.extend_from_slice(&build_ws_frame(0x81, b"dropme", true));
    let out = intercept_ws_stream(&shared, "example.com", &chunk, &mut st, true);
    let (op, masked, payload, consumed) = parse_ws_frame(&out).expect("one frame forwarded");
    assert_eq!(
        (op, masked, payload.as_slice(), consumed),
        (0x1, true, &b"HELLO"[..], out.len()),
        "first frame edited, second dropped"
    );
    assert_eq!(out[0], 0x81, "the edited frame is still final");
    assert!(st.buf.is_empty());
    answerer.join().unwrap();
    let h = shared.ws.history.every_row();
    assert_eq!(h.len(), 1, "the dropped frame is not recorded");
    assert_eq!(h[0].payload, "HELLO");
    assert!(shared.ws.edited.lock().contains(&h[0].id));
}

/// B-09 loopback: browser -> proxy -> WebSocket server on 127.0.0.1.
/// With Intercept on, the handshake request is held and forwarded, the
/// client's message is held, edited and forwarded, the server's echo is
/// held and forwarded, and both land in WebSockets history.
#[test]
fn ws_messages_are_held_edited_and_forwarded_end_to_end() {
    let shared = Shared::new();
    shared.intercept.on.store(true, Ordering::SeqCst);
    // Echo WebSocket server.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n").unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let payload = loop {
            if let Some((_, _, p, _)) = parse_ws_frame(&buf) {
                break p;
            }
            let n = s.read(&mut chunk).unwrap();
            assert!(n > 0, "client frame never arrived");
            buf.extend_from_slice(&chunk[..n]);
        };
        let mut echo = b"echo:".to_vec();
        echo.extend_from_slice(&payload);
        s.write_all(&build_ws_frame(0x81, &echo, false)).unwrap();
        payload
    });
    // The proxy side: one connection handled by the normal pipeline.
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    // The user at the Intercept tab.
    let ui_shared = shared.clone();
    let user = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while seen.len() < 3 && Instant::now() < deadline {
            let head = ui_shared
                .intercept
                .queue
                .lock()
                .first()
                .map(|i| (i.id, i.kind, i.edited.clone()));
            match head {
                Some((id, kind, text)) => {
                    let edit = match kind {
                        InterceptKind::WebSocket { to_server: true } => Some(text.to_uppercase()),
                        _ => None,
                    };
                    assert!(intercept_release(&ui_shared, id, false, edit));
                    seen.push(kind);
                }
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        seen
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
            client,
            "GET http://127.0.0.1:{origin_port}/ws HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"),
        "{head:?}"
    );
    client
        .write_all(&build_ws_frame(0x81, b"hello", true))
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let reply = loop {
        if let Some((_, masked, p, _)) = parse_ws_frame(&buf) {
            assert!(!masked, "server frames reach the client unmasked");
            break p;
        }
        let n = client.read(&mut chunk).unwrap();
        assert!(n > 0, "echo never arrived");
        buf.extend_from_slice(&chunk[..n]);
    };
    assert_eq!(
        server.join().unwrap(),
        b"HELLO",
        "the server got the edited message"
    );
    assert_eq!(reply, b"echo:HELLO");
    let kinds = user.join().unwrap();
    assert_eq!(
        kinds,
        vec![
            InterceptKind::Request { https: false },
            InterceptKind::WebSocket { to_server: true },
            InterceptKind::WebSocket { to_server: false },
        ]
    );
    let h = shared.ws.history.every_row();
    let frames: Vec<(String, String)> = h
        .iter()
        .filter(|e| e.direction != "handshake")
        .map(|e| (e.direction.clone(), e.text().into_owned()))
        .collect();
    assert_eq!(
        frames,
        vec![
            ("client -> server".to_string(), "HELLO".to_string()),
            ("server -> client".to_string(), "echo:HELLO".to_string())
        ]
    );
    let edited = shared.ws.edited.lock();
    assert_eq!(
        h.iter().filter(|e| edited.contains(&e.id)).count(),
        1,
        "only the edited message is marked"
    );
}

/// What a creation hook found when it was told of a WebSocket.
#[derive(Debug, PartialEq)]
struct WsAtCreation {
    /// The client already had its answer.
    client_answered: bool,
    /// The handshake rows of the socket in WebSockets history.
    handshake: Vec<String>,
    /// The paths in Proxy history.
    history: Vec<String>,
}

/// An extension that looks around when it hears of a proxied WebSocket.
struct WsCreationWatcher {
    shared: std::sync::Mutex<Option<Arc<Shared>>>,
    client: std::sync::Mutex<Option<TcpStream>>,
    found: std::sync::Mutex<Option<WsAtCreation>>,
}

impl webprobe_support::ext::ProxyHooks for WsCreationWatcher {
    fn extension_name(&self) -> &str {
        "ws-order"
    }

    fn ws_open(
        &self,
        socket: u64,
        _svc: &webprobe_support::ext::HttpService,
        _upgrade: &[u8],
    ) -> bool {
        let (shared, client) = (
            self.shared.lock().unwrap().take(),
            self.client.lock().unwrap().take(),
        );
        if let (Some(shared), Some(client)) = (shared, client) {
            // An answer that comes first would be here within this time.
            client
                .set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let client_answered = client.peek(&mut [0u8; 1]).is_ok_and(|n| n > 0);
            // The timeout is the test's too: both have the one socket.
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let rows = shared.ws.history.every_row();
            let handshake = rows
                .iter()
                .filter(|r| r.socket == socket && r.direction == "handshake")
                .map(|r| r.opcode.clone())
                .collect();
            let history = shared
                .history
                .snapshot()
                .iter()
                .map(|e| e.path.clone())
                .collect();
            *self.found.lock().unwrap() = Some(WsAtCreation {
                client_answered,
                handshake,
                history,
            });
        }
        false
    }
}

/// A WebSocket handshake through the proxy, to a server that gives `answer`:
/// what the creation hook found, what the client got, and the proxy.
fn ws_handshake_watched(answer: &'static [u8]) -> (Option<WsAtCreation>, Vec<u8>, Arc<Shared>) {
    struct Src(Vec<Arc<dyn webprobe_support::ext::ProxyHooks>>);
    impl ext_source::ExtHookSource for Src {
        fn active_hooks(&self) -> Vec<Arc<dyn webprobe_support::ext::ProxyHooks>> {
            self.0.clone()
        }
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
    }
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(answer).unwrap();
        // Hold the socket until the client leaves.
        let _ = s.read(&mut [0u8; 16]);
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let shared = Shared::in_memory();
    let watcher = Arc::new(WsCreationWatcher {
        shared: std::sync::Mutex::new(Some(shared.clone())),
        client: std::sync::Mutex::new(Some(client.try_clone().unwrap())),
        found: std::sync::Mutex::new(None),
    });
    let hooks: Arc<dyn webprobe_support::ext::ProxyHooks> = watcher.clone();
    *shared.ext_hooks.lock() = Box::new(Src(vec![hooks]));
    let sh = shared.clone();
    std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    write!(
        client,
        "GET http://127.0.0.1:{origin_port}/ws HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .unwrap();
    // Nothing is read here until the hook has looked: a read would take the
    // answer out of the socket, and the hook would then see none. The hook is
    // not called for a refusal, whose answer can be read at once.
    let upgraded = answer.starts_with(b"HTTP/1.1 101");
    let deadline = Instant::now() + Duration::from_secs(10);
    while upgraded && watcher.found.lock().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let head = read_request_head(&mut client);
    let found = watcher.found.lock().unwrap().take();
    (found, head, shared)
}

/// An extension hears of a proxied WebSocket when its handshake is recorded
/// and before the client is told the upgrade succeeded: a creation handler
/// finds the connection in the history, and its message handlers are in
/// place before the client can send a frame or anything watching the client
/// can see the socket open. With the client answered first, a busy machine
/// left the socket open for most of a second before the extension knew of it.
#[test]
fn an_extension_hears_of_a_websocket_before_the_client_does() {
    let (found, head, _shared) = ws_handshake_watched(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n",
    );
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    assert_eq!(
        found,
        Some(WsAtCreation {
            client_answered: false,
            handshake: vec!["request".into(), "response".into()],
            history: vec!["/ws".into()],
        })
    );
}

/// An upgrade the server refuses is recorded and the client gets the answer;
/// no extension hears of a socket.
#[test]
fn a_refused_websocket_is_recorded_and_no_extension_hears_of_it() {
    let (found, head, shared) = ws_handshake_watched(
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(
        head.starts_with(b"HTTP/1.1 403"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    // The client has its answer, so all that comes before it has happened.
    assert_eq!(found, None);
    assert_eq!(shared.ws.history.every_row().len(), 2);
    assert_eq!(shared.history.snapshot().len(), 1);
    assert!(shared.ws.live.lock().is_empty());
}

/// B-09 over TLS: CONNECT, MITM handshake, WebSocket upgrade to a local
/// TLS server; with Intercept on the client's message is held, edited
/// and forwarded, and the server's reply reaches the client.
#[test]
fn tls_ws_messages_are_held_edited_and_forwarded_end_to_end() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    shared.intercept.on.store(true, Ordering::SeqCst);
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_config = shared.mitm.server_config("localhost").unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = upstream.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(upstream_config).unwrap(), stream);
        let _ = read_request_head(&mut tls);
        tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
        tls.flush().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let payload = loop {
            if let Some((_, _, p, _)) = parse_ws_frame(&buf) {
                break p;
            }
            let n = tls.read(&mut chunk).unwrap();
            assert!(n > 0, "client frame never arrived");
            buf.extend_from_slice(&chunk[..n]);
        };
        tls.write_all(&build_ws_frame(0x81, b"pong", false))
            .unwrap();
        tls.flush().unwrap();
        // Hold the socket until the client has read the reply.
        std::thread::sleep(Duration::from_millis(500));
        payload
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let ui_shared = shared.clone();
    let user = std::thread::spawn(move || {
        let mut kinds = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        while kinds.len() < 3 && Instant::now() < deadline {
            let head = ui_shared
                .intercept
                .queue
                .lock()
                .first()
                .map(|i| (i.id, i.kind, i.edited.clone()));
            match head {
                Some((id, kind, text)) => {
                    let edit = matches!(kind, InterceptKind::WebSocket { to_server: true })
                        .then(|| format!("{text}!"));
                    assert!(intercept_release(&ui_shared, id, false, edit));
                    kinds.push(kind);
                }
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        kinds
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    write!(
        client,
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    let mut connect_response = Vec::new();
    while !connect_response.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        connect_response.push(byte[0]);
    }
    assert!(connect_response.starts_with(b"HTTP/1.1 200"));
    let conn = ClientConnection::new(
        browser_config(shared.mitm.ca_der()),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, client);
    write!(
            tls,
            "GET /ws HTTP/1.1\r\nHost: localhost:{upstream_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .unwrap();
    tls.flush().unwrap();
    let head = read_response_head(&mut tls).unwrap();
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"),
        "{head:?}"
    );
    tls.write_all(&build_ws_frame(0x81, b"ping", true)).unwrap();
    tls.flush().unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let reply = loop {
        if let Some((_, _, p, _)) = parse_ws_frame(&buf) {
            break p;
        }
        let n = tls.read(&mut chunk).unwrap();
        assert!(n > 0, "reply never arrived");
        buf.extend_from_slice(&chunk[..n]);
    };
    assert_eq!(reply, b"pong");
    assert_eq!(
        server.join().unwrap(),
        b"ping!",
        "the server got the edited message"
    );
    let kinds = user.join().unwrap();
    assert_eq!(
        kinds,
        vec![
            InterceptKind::Request { https: true },
            InterceptKind::WebSocket { to_server: true },
            InterceptKind::WebSocket { to_server: false },
        ]
    );
    let h = shared.ws.history.every_row();
    let frames: Vec<String> = h
        .iter()
        .filter(|e| e.direction != "handshake")
        .map(|e| e.text().into_owned())
        .collect();
    assert_eq!(frames, vec!["ping!", "pong"]);
}

/// A-07: replacing the listener set leaves history intact.
#[test]
fn listener_restart_keeps_history() {
    let shared = Shared::new();
    shared.history.push(HistEntry {
        mime_memo: Default::default(),
        id: 1,
        ts: 0,
        method: "GET".into(),
        host: "example.com".into(),
        port: 443,
        https: true,
        path: "/".into(),
        status: "200".into(),
        resp_len: 0,
        req_raw: Vec::new().into(),
        resp_raw: None,
        note: None,
        highlight: None,
        audited: false,
        params: false,
        edited: false,
        orig_req: None,
        orig_resp: None,
        extension: String::new(),
        title: String::new(),
        cookies: String::new(),
        listener_port: 0,
        ip: String::new(),
        diffs: None,
        source: Default::default(),
        item_uuid: None,
        timing: None,
    });
    assert!(set_listeners(&shared, vec![ListenerSpec::new("127.0.0.1", free_port())]).is_ok());
    std::thread::sleep(Duration::from_millis(600));
    assert!(set_listeners(&shared, vec![ListenerSpec::new("127.0.0.1", free_port())]).is_ok());
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(shared.history.len(), 1, "history survives listener changes");
}

/// #1827: a change of the set restarts every extra listener. One that keeps
/// its port must not find it still taken by its own predecessor.
#[test]
fn an_extra_listener_keeps_its_port_through_changes_of_the_set() {
    let shared = Shared::in_memory();
    let port = free_port();
    start_extra_listeners(shared.clone());
    for change in 0..8 {
        set_listeners(&shared, vec![ListenerSpec::new("127.0.0.1", port)]).unwrap();
        let until = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let (address, running, error) = listener_status(&shared).remove(1);
            assert_eq!(error, None, "{address} after change {change}");
            if running {
                break;
            }
            assert!(std::time::Instant::now() < until, "{address} is down");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
    }
}

/// #1882: while the project is still being read no client is taken, on the
/// first listener or another; then the project's own port opens.
#[test]
fn held_listeners_open_when_they_are_let_go() {
    let shared = Shared::in_memory();
    let (early, main, extra) = (free_port(), free_port(), free_port());
    shared.listen.held.store(true, Ordering::SeqCst);
    shared.listen.proxy_port.store(early, Ordering::SeqCst);
    start_proxy(shared.clone());
    set_listeners(&shared, vec![ListenerSpec::new("127.0.0.1", extra)]).unwrap();
    std::thread::sleep(Duration::from_millis(600));
    let up = |port: u16| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
    // Asked of the engine, not of the ports: another process may have taken
    // a port since it was picked, and would answer there.
    let bound = || shared.listen.bound_port.load(Ordering::SeqCst);
    assert!(!shared.listen.running.load(Ordering::SeqCst));
    assert_eq!(bound(), 0);
    let extras = shared.listen.all.lock().clone();
    assert_eq!(extras.len(), 1);
    assert!(extras.iter().all(|l| !l.running.load(Ordering::SeqCst)));

    shared.listen.proxy_port.store(main, Ordering::SeqCst);
    shared.listen.held.store(false, Ordering::SeqCst);
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while !(up(main) && up(extra)) {
        assert!(std::time::Instant::now() < end, "the listeners stay closed");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(bound(), main);
}

/// A port change moves the primary listener without waiting for a client
/// to connect (a blocking accept used to hold the old port until then).
#[test]
fn primary_listener_moves_on_restart_without_a_connection() {
    let shared = Shared::new();
    let (a, b) = (free_port(), free_port());
    shared.listen.proxy_port.store(a, Ordering::SeqCst);
    start_proxy(shared.clone());
    let bound = |p: u16| std::net::TcpStream::connect(("127.0.0.1", p)).is_ok();
    let wait = |cond: &dyn Fn() -> bool| {
        let t0 = std::time::Instant::now();
        while !cond() && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        cond()
    };
    assert!(
        wait(&|| shared.listen.running.load(Ordering::SeqCst)),
        "listener up"
    );
    shared.listen.proxy_port.store(b, Ordering::SeqCst);
    shared.listen.restart.store(true, Ordering::SeqCst);
    // No connection to the old port in between: the new one must come up.
    assert!(
        wait(&|| std::net::TcpListener::bind(("127.0.0.1", a)).is_ok()),
        "old port released"
    );
    assert!(wait(&|| bound(b)), "new port listening");
}

// ---------- A-08: invisible proxying ----------

/// A-08: an origin-form request with a Host header (invisible proxying) is
/// routed by Host and forwarded upstream as origin-form.
#[test]
fn invisible_proxying_uses_host_header() {
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let ot = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ninvis")
            .unwrap();
        req
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let pt = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET /invisible HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
    let upstream_req = ot.join().unwrap();
    let text = String::from_utf8_lossy(&upstream_req);
    assert!(
        text.starts_with("GET /invisible HTTP/1.1"),
        "upstream got: {text}"
    );
    pt.join().unwrap();
}

/// A-08: an absolute-form request is converted to origin-form upstream, and
/// a rule for the request line sees it that way too (#2050).
#[test]
fn absolute_form_forwarded_as_origin_form() {
    use webprobe_analysis::rules::{CompiledMrRules, MrRule, MrScope};
    let shared = Shared::new();
    let mut rule = MrRule::new(MrScope::RequestFirstLine);
    (rule.enabled, rule.is_regex) = (true, true);
    (rule.match_, rule.replacement) = ("^GET /abs ".into(), "GET /ruled ".into());
    *shared.mr.request.lock() = Arc::new(CompiledMrRules::new(vec![rule]));
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let ot = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabs")
            .unwrap();
        req
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let pt = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET http://127.0.0.1:{origin_port}/abs HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let mut resp = Vec::new();
    // The proxy keeps the connection open for the next request; half-close ends it.
    client.shutdown(std::net::Shutdown::Write).unwrap();
    client.read_to_end(&mut resp).unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
    let upstream_req = ot.join().unwrap();
    let text = String::from_utf8_lossy(&upstream_req);
    assert!(
        text.starts_with("GET /ruled HTTP/1.1"),
        "upstream got: {text}"
    );
    pt.join().unwrap();
    let entry = shared.history.last().unwrap();
    assert!(entry.req_raw.starts_with(b"GET /ruled HTTP/1.1\r\n"));
    let original = entry.orig_req.as_ref().unwrap();
    assert!(original.starts_with(b"GET /abs HTTP/1.1\r\n"));
}

#[test]
fn setup_host_is_served_locally_instead_of_upstream() {
    // Burp answers http://burpsuite itself; WebProbe answers http://webprobe
    // (and the Burp host, so a Burp tutorial still works).
    let shared = Shared::new();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let t = std::thread::spawn(move || {
        // Two requests: the page, then the CA download.
        for _ in 0..2 {
            let (stream, _) = proxy.accept().unwrap();
            handle_conn(proxy_shared.clone(), stream);
        }
    });

    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET http://webprobe/ HTTP/1.1\r\nHost: webprobe\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("WebProbe proxy"), "{text}");
    assert!(text.contains("127.0.0.1:"));

    // The CA is reachable from the same page, in both formats.
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(client, "GET http://webprobe/webprobe-ca.pem HTTP/1.1\r\nHost: webprobe\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("application/x-pem-file"), "{text}");
    assert!(text.contains("BEGIN CERTIFICATE"), "{text}");

    // Like http://burpsuite, the internal page stays out of history (and
    // so out of the scanner).
    assert_eq!(shared.history.len(), 0);
    t.join().unwrap();
}

/// A request for the proxy's own address is answered here, once: sent on, it
/// would come back in until no connection is left.
#[test]
fn a_request_for_the_proxys_own_address_does_not_go_round() {
    for (web_interface, upgrade) in [(true, ""), (true, "Upgrade: websocket\r\n"), (false, "")] {
        let shared = Shared::in_memory();
        let mut edits = incoming_request_edits(&shared);
        edits.disable_web_interface = !web_interface;
        set_incoming_request_edits(&shared, edits);
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        for host in ["127.0.0.1", "0.0.0.0"] {
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            write!(
                client,
                "GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\n{upgrade}Connection: close\r\n\r\n"
            )
            .unwrap();
            // Only this one connection is served: a second would wait.
            let (stream, _) = proxy.accept().unwrap();
            let proxy_shared = shared.clone();
            let t = std::thread::spawn(move || handle_conn(proxy_shared, stream));
            let mut response = Vec::new();
            client.read_to_end(&mut response).unwrap();
            t.join().unwrap();
            let text = String::from_utf8_lossy(&response);
            assert!(text.starts_with("HTTP/1.1 200"), "{host}: {text}");
            // The error page writes its spaces as entities.
            let page = if web_interface {
                "WebProbe proxy"
            } else {
                "No&#32;response&#32;received"
            };
            assert!(text.contains(page), "{host}: {text}");
        }
        assert_eq!(shared.history.len(), 0);
    }
}

/// A stored message is answered through the proxy by the link the user was
/// given, and by nothing that a page could count up to.
#[test]
fn a_stored_response_is_served_by_its_link_only() {
    let shared = Shared::in_memory();
    let mut response =
        b"HTTP/1.1 200 OK\r\nContent-Security-Policy: img-src *\r\nContent-Length: 4\r\n\r\n"
            .to_vec();
    response.extend([0x89, 0xff, 0x00, 0xfe]);
    shared.history.push(HistEntry {
        id: 7,
        method: "GET".into(),
        host: "h.test".into(),
        port: 80,
        req_raw: b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec().into(),
        resp_raw: Some(response.into()),
        ..Default::default()
    });
    let link = browser_link(&shared, "/show/7");
    let name = link.rsplit('/').next().unwrap().to_string();
    assert_eq!(name.len(), 32, "{link}");
    let paths = [
        link.trim_start_matches("http://webprobe").to_string(),
        "/show/7".into(),
        "/repeat/7".into(),
        format!("/repeat/{name}"),
        "/show/".into(),
    ];
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let count = paths.len();
    let t = std::thread::spawn(move || {
        for _ in 0..count {
            let (stream, _) = proxy.accept().unwrap();
            handle_conn(proxy_shared.clone(), stream);
        }
    });
    let answers: Vec<Vec<u8>> = paths
        .iter()
        .map(|path| {
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            write!(
                client,
                "GET http://webprobe{path} HTTP/1.1\r\nHost: webprobe\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).unwrap();
            answer
        })
        .collect();
    t.join().unwrap();
    let shown = String::from_utf8_lossy(&answers[0]).into_owned();
    assert!(
        answers[0].ends_with(&[0x89, 0xff, 0x00, 0xfe]),
        "the body as it was: {shown}"
    );
    assert!(shown.contains("Content-Security-Policy: sandbox allow-scripts"));
    assert!(shown.contains("Content-Security-Policy: img-src *"));
    for (path, answer) in paths.iter().zip(&answers).skip(1) {
        let text = String::from_utf8_lossy(answer);
        assert!(!text.contains("img-src"), "{path}: {text}");
        assert!(!text.contains("Location:"), "{path}: {text}");
    }
    assert!(!shared.events.lock().join("\n").contains(&name));
}

/// "Request in browser" of a PUT with a binary body, as a browser follows it:
/// the server gets the stored request, and history shows it.
#[test]
fn a_repeated_put_reaches_the_server_as_it_was() {
    let shared = Shared::in_memory();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = origin.accept().unwrap();
        let request = read_request(&mut stream).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        request
    });
    let body = [0x89, b'&', 0xff, b'=', 0x00];
    let mut stored =
        format!("PUT /img HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\n\r\n")
            .into_bytes();
    stored.extend(body);
    let id = offer_browser_request(
        &shared,
        HistEntry {
            method: "PUT".into(),
            host: "127.0.0.1".into(),
            port,
            req_raw: stored.into(),
            ..Default::default()
        },
    );
    let link = browser_link(&shared, &format!("/repeat/tool/{id}"));
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let t = std::thread::spawn(move || {
        for _ in 0..2 {
            let (stream, _) = proxy.accept().unwrap();
            handle_conn(proxy_shared.clone(), stream);
        }
    });
    let get = |url: &str, host: &str| {
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            client,
            "GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        String::from_utf8_lossy(&answer).into_owned()
    };
    let address = format!("http://127.0.0.1:{port}/img");
    let redirect = get(&link, "webprobe");
    assert!(
        redirect.contains(&format!("Location: {address}\r\n")),
        "{redirect}"
    );
    let answer = get(&address, &format!("127.0.0.1:{port}"));
    assert!(answer.ends_with("ok"), "{answer}");
    t.join().unwrap();
    let sent = server.join().unwrap();
    assert!(sent.starts_with(b"PUT /img HTTP/1.1\r\n"));
    assert!(sent.ends_with(&body), "{sent:?}");
    let row = shared.history.last().expect("a history row");
    assert_eq!((row.method.as_str(), row.path.as_str()), ("PUT", "/img"));
}

/// Burp's "Disable web interface at http://burpsuite": the proxy stops
/// answering the setup host itself, so the request goes on like any other
/// (here to a host that does not resolve).
#[test]
fn setup_host_is_not_served_when_the_web_interface_is_disabled() {
    let shared = Shared::in_memory();
    let mut edits = incoming_request_edits(&shared);
    edits.disable_web_interface = true;
    set_incoming_request_edits(&shared, edits);
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let t = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        client,
        "GET http://webprobe/webprobe-ca.pem HTTP/1.1\r\nHost: webprobe\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    let _ = client.read_to_end(&mut response);
    let text = String::from_utf8_lossy(&response);
    // With the interface on this path returns the CA certificate.
    assert!(!text.contains("BEGIN CERTIFICATE"), "{text}");
    t.join().unwrap();
    let log = shared.events.lock().join("\n");
    assert!(log.contains("The web interface is disabled"), "{log}");
    assert!(!log.contains("Served the local setup page"), "{log}");
}

/// PIPELINE-FIX: two requests coalesced in one client write are two separate
/// exchanges: each is rewritten to origin form, forwarded on its own and
/// recorded in history. Before the fix, read_request returned both requests
/// as one buffer: the upstream got them concatenated (only the first request
/// line rewritten), the client received only the first response and history
/// recorded a single row.
#[test]
fn pipelined_requests_are_separate_exchanges() {
    let shared = Shared::new();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let seen = Arc::new(webprobe_support::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_t = seen.clone();
    let t = std::thread::spawn(move || {
        // Both exchanges come on one connection: the Proxy's keep-alive is
        // on by default. Closing after each response instead raced with the
        // pool's idle check: when the close was seen late, the second
        // request went out on the dead connection and got no response
        // (docs/specs/h1-replay-safety.md), and this thread then waited for
        // a second connection for ever.
        let (mut s, _) = upstream.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for body in [b"one".as_slice(), b"two".as_slice()] {
            let req = read_request(&mut s).unwrap();
            seen_t.lock().push(req);
            s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    String::from_utf8_lossy(body)
                )
                .as_bytes(),
            )
            .unwrap();
        }
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let pt = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let first = format!(
        "GET http://127.0.0.1:{upstream_port}/first HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    let second = format!(
        "GET http://127.0.0.1:{upstream_port}/second HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all([first.as_bytes(), second.as_bytes()].concat().as_slice())
        .unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).unwrap();
    t.join().unwrap();
    pt.join().unwrap();

    let seen = seen.lock();
    assert_eq!(
        seen.len(),
        2,
        "each pipelined request reaches upstream once, on its own: {seen:?}"
    );
    assert!(
        seen[0].starts_with(b"GET /first HTTP/1.1\r\n"),
        "first request rewritten to origin form: {}",
        String::from_utf8_lossy(&seen[0])
    );
    assert!(
        seen[1].starts_with(b"GET /second HTTP/1.1\r\n"),
        "second request rewritten to origin form: {}",
        String::from_utf8_lossy(&seen[1])
    );
    assert!(
        !seen[0].windows(7).any(|w| w == b"/second"),
        "the pipelined next request must not ride into the first exchange unmanaged"
    );
    let text = String::from_utf8_lossy(&wire);
    let one = text.find("one").expect("first response delivered");
    let two = text.find("two").expect("second response delivered");
    assert!(one < two, "responses arrive in request order: {text}");
    let hist = shared.history.snapshot();
    assert_eq!(hist.len(), 2, "one history row per exchange");
    assert_eq!(hist[0].path, "/first");
    assert_eq!(hist[1].path, "/second");
}

/// PIPELINE-FIX: a pipelined request with a Content-Length body ends at the
/// body; the next request coalesced in the same write is the next exchange,
/// not tail bytes of the first one.
#[test]
fn pipelined_post_body_does_not_swallow_next_request() {
    let shared = Shared::new();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let seen = Arc::new(webprobe_support::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_t = seen.clone();
    let t = std::thread::spawn(move || {
        // One connection for both exchanges, as in
        // pipelined_requests_are_separate_exchanges.
        let (mut s, _) = upstream.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for _ in 0..2 {
            let req = read_request(&mut s).unwrap();
            seen_t.lock().push(req);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        }
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let pt = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let first = format!(
        "POST http://127.0.0.1:{upstream_port}/submit HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: 5\r\n\r\nhello"
    );
    let second = format!(
        "GET http://127.0.0.1:{upstream_port}/after HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all([first.as_bytes(), second.as_bytes()].concat().as_slice())
        .unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).unwrap();
    t.join().unwrap();
    pt.join().unwrap();

    let seen = seen.lock();
    assert_eq!(seen.len(), 2, "two exchanges: {seen:?}");
    assert!(
        seen[0].starts_with(b"POST /submit HTTP/1.1\r\n"),
        "origin form: {}",
        String::from_utf8_lossy(&seen[0])
    );
    assert!(
        seen[0].ends_with(b"\r\n\r\nhello"),
        "the first exchange is exactly head + 5 body bytes: {}",
        String::from_utf8_lossy(&seen[0])
    );
    assert!(
        seen[1].starts_with(b"GET /after HTTP/1.1\r\n"),
        "second request forwarded on its own: {}",
        String::from_utf8_lossy(&seen[1])
    );
    assert_eq!(shared.history.snapshot().len(), 2);
}

/// PIPELINE-FIX: the read_request_pending split itself, over an in-memory
/// stream: head-only, Content-Length and chunked boundaries, with leftover
/// bytes carried into the next call.
#[test]
fn read_request_pending_splits_at_exact_boundaries() {
    // Two head-only requests in one buffer.
    let mut pending: Vec<u8> = Vec::new();
    let mut cur = std::io::Cursor::new(
        b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
    );
    let one = read_request_pending(&mut cur, &mut pending).unwrap();
    assert_eq!(one, b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
    let two = read_request_pending(&mut cur, &mut pending).unwrap();
    assert_eq!(two, b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(pending.is_empty());

    // A Content-Length body followed by the next request.
    let mut cur = std::io::Cursor::new(
        b"POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbodyGET /n HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
    );
    let one = read_request_pending(&mut cur, &mut pending).unwrap();
    assert_eq!(
        one,
        b"POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody"
    );
    let two = read_request_pending(&mut cur, &mut pending).unwrap();
    assert_eq!(two, b"GET /n HTTP/1.1\r\nHost: x\r\n\r\n");

    // A chunked body followed by the next request.
    let mut cur = std::io::Cursor::new(
        b"POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /d HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
    );
    let one = read_request_pending(&mut cur, &mut pending).unwrap();
    assert_eq!(
        one,
        b"POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    );
    let two = read_request_pending(&mut cur, &mut pending).unwrap();
    assert_eq!(two, b"GET /d HTTP/1.1\r\nHost: x\r\n\r\n");

    // EOF before a head completes: everything read is the (partial) request.
    let mut cur = std::io::Cursor::new(b"GET /partial HTTP/1.1\r\nHost:".to_vec());
    let partial = read_request_pending(&mut cur, &mut pending).unwrap();
    assert_eq!(partial, b"GET /partial HTTP/1.1\r\nHost:");
    assert!(pending.is_empty());
}

/// PIPELINE-FIX: a second request that arrives in its own packet while the
/// first exchange is still running is served too (the non-blocking peek in
/// handle_conn, with blocking mode restored by the guard afterwards).
#[test]
fn pipelined_request_arriving_in_a_later_packet_is_served() {
    let shared = Shared::new();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        // The first exchange is slow, so the client's second request lands
        // while the proxy is still waiting on this response.
        let (mut s, _) = upstream.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = read_request(&mut s).unwrap();
        assert!(req.starts_with(b"GET /first HTTP/1.1\r\n"));
        std::thread::sleep(Duration::from_millis(300));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .unwrap();
        // The second exchange comes on the same connection: the Proxy's
        // keep-alive is on by default.
        let req = read_request(&mut s).unwrap();
        assert!(req.starts_with(b"GET /second HTTP/1.1\r\n"));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .unwrap();
    });

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let pt = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let first = format!(
        "GET http://127.0.0.1:{upstream_port}/first HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(first.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let second = format!(
        "GET http://127.0.0.1:{upstream_port}/second HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(second.as_bytes()).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).unwrap();
    t.join().unwrap();
    pt.join().unwrap();

    let text = String::from_utf8_lossy(&wire);
    let one = text.find("one").expect("first response delivered");
    let two = text.find("two").expect("second response delivered");
    assert!(one < two, "responses in request order: {text}");
    assert_eq!(shared.history.snapshot().len(), 2);
}

#[test]
fn hardening_host_header_takes_precedence_over_absolute_request_target() {
    let parts = util::parse_http(
        b"GET http://fallback.test:8080/a HTTP/1.1\r\nHost: preferred.test:9090\r\n\r\n",
    );
    assert_eq!(host_of(&parts, 80), ("preferred.test".into(), 9090));
    assert_eq!(path_of(&parts), "/a");
    let fallback = util::parse_http(b"GET http://fallback.test:8080/a?q=1 HTTP/1.0\r\n\r\n");
    assert_eq!(host_of(&fallback, 80), ("fallback.test".into(), 8080));
    assert_eq!(path_of(&fallback), "/a?q=1");
}

#[test]
fn hardening_host_port_invalid_suffix_is_not_silently_removed() {
    for authority in ["h.test:bad", "h.test:65536", "h.test:"] {
        assert_eq!(
            split_host_port(authority, 443),
            (authority.to_string(), 443)
        );
    }
    assert_eq!(split_host_port("h.test:0", 443), ("h.test".into(), 0));
    assert_eq!(
        split_host_port("h.test:65535", 443),
        ("h.test".into(), 65535)
    );
    assert_eq!(
        path_of(&util::parse_http(b"GET http://h.test HTTP/1.0\r\n\r\n")),
        "/"
    );
}

#[test]
fn hardening_append_cookie_preserves_body_and_existing_session() {
    let original =
        b"POST / HTTP/1.1\r\nHost: h.test\r\ncOoKiE: sid=old\r\nContent-Length: 3\r\n\r\na=1";
    let result = append_cookie(original, "csrf", "new");
    let parsed = util::parse_http(&result);
    assert_eq!(
        util::get_header(&parsed.headers, "Cookie").as_deref(),
        Some("sid=old; csrf=new")
    );
    assert_eq!(
        parsed
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Cookie"))
            .count(),
        1
    );
    assert!(result.ends_with(b"\r\n\r\na=1"));
    let fresh = append_cookie(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n", "sid", "first");
    assert_eq!(
        util::get_header(&util::parse_http(&fresh).headers, "Cookie").as_deref(),
        Some("sid=first")
    );
}

#[test]
fn hardening_pattern_matching_keeps_literal_and_regex_semantics_separate() {
    assert!(pattern_matches("", true, "anything"));
    assert!(pattern_matches("a.b", false, "prefix a.b suffix"));
    assert!(!pattern_matches("a.b", false, "aXb"));
    assert!(pattern_matches("^a.b$", true, "aXb"));
    assert!(!pattern_matches("[", true, "["));
    assert!(!pattern_matches("^a$", true, "ba"));
}

/// Two requests to the same h2 origin ride one pooled connection (streams 1
/// and 3), and the counters show a single connection opened with one pool
/// hit. Before h2 pooling, the second request opened a second connection.
#[test]
fn tls_alpn_h2_connections_are_reused_for_the_same_origin() {
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        // Exactly one accept: a second connection would leave the client
        // hanging on accept #2 and fail the join/response assertions.
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let conn = ServerConnection::new(upstream_config).unwrap();
        let mut tls = StreamOwned::new(conn, stream);
        serve_h2_many(&mut tls, &["/first", "/second"]);
        // The client may keep the pooled connection open; do not read on.
    });
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    crate::scan_config::set_keep_alive(&shared, true);
    let before = shared.conn.opened.load(Ordering::SeqCst);
    let r1 = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    let r2 = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /second HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    t.join().unwrap();
    let r1 = r1
        .resp
        .unwrap_or_else(|| panic!("first h2 request failed: {:?}", r1.error));
    let r2 = r2
        .resp
        .unwrap_or_else(|| panic!("second h2 request failed: {:?}", r2.error));
    assert!(
        r1.ends_with(b"served /first"),
        "{}",
        String::from_utf8_lossy(&r1)
    );
    assert!(
        r2.ends_with(b"served /second"),
        "{}",
        String::from_utf8_lossy(&r2)
    );
    let opened = shared.conn.opened.load(Ordering::SeqCst) - before;
    assert_eq!(opened, 1, "two h2 requests must share one connection");
    assert_eq!(shared.conn.pool_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn connect_tunnel_carrying_cleartext_websocket_upgrade_is_served() {
    // A ws:// client tunnelled with CONNECT sends cleartext, not TLS.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n").unwrap();
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("no reply to cleartext request in tunnel");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    server.join().unwrap();
}

#[test]
fn connect_tunnel_websocket_upgrade_with_a_portless_host_goes_to_the_connect_port() {
    // #635: Burp's own extension handshake sends Host without the port; in a
    // cleartext tunnel a portless Host means the CONNECT port, not 80.
    let shared = Shared::in_memory();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n").unwrap();
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("no reply to cleartext request in tunnel");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    server.join().unwrap();
}

#[test]
fn connect_tunnel_carrying_cleartext_get_is_served_and_recorded() {
    // A plain-HTTP client tunnelled with CONNECT gets a normal proxied
    // exchange: intercept, upstream delivery, history.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "GET /plain HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("no reply to cleartext GET in tunnel");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    server.join().unwrap();
    // History is recorded on the proxy thread after the response is sent;
    // the terminal-close exchange ends that thread, so joining it is the
    // deterministic condition (a sleep would race the record).
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 1);
}

#[test]
fn connect_tunnel_serves_read_ahead_bytes_exactly_once() {
    // The request bytes read ahead with the CONNECT head are served once:
    // not dropped, not duplicated.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let req = read_request_head(&mut s);
        assert!(req.starts_with(b"GET /early HTTP/1.1"));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nearly")
            .unwrap();
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        let pending = format!(
            "GET /early HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        handle_connect_pending(sh, s, "127.0.0.1".to_string(), origin_port, pending);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).contains("Connection established"));
    let head = read_response_head(&mut client).expect("read-ahead request was not served");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    let mut body = [0u8; 5];
    client.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"early");
    server.join().unwrap();
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 1);
}

#[test]
fn fragmented_client_hello_prefix_still_selects_tls() {
    // Only the first byte of the ClientHello has arrived: 0x16 selects the
    // TLS path, so the proxy waits for the handshake instead of answering
    // cleartext, and an abandoned tunnel closes without recording anything.
    let shared = Shared::new();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    write!(
        client,
        "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n"
    )
    .unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    client.write_all(&[0x16]).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(700)))
        .unwrap();
    let mut buf = [0u8; 1];
    match client.read(&mut buf) {
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut => {}
        other => panic!("expected silence while the handshake completes, got {other:?}"),
    }
    drop(client);
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 0);
}

#[test]
fn cleartext_tunnel_delayed_request_is_served_and_eof_closes_cleanly() {
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    // The client speaks only after a delay: the peek waits for it.
    std::thread::sleep(Duration::from_millis(300));
    write!(
        client,
        "GET /delayed HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("delayed cleartext request was not served");
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    server.join().unwrap();
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 1);

    // A tunnel whose client closes after the 200 without speaking ends
    // cleanly: no hang, no history.
    let proxy2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy2_port = proxy2.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy2.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy2_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    client.shutdown(std::net::Shutdown::Write).unwrap();
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 1);
}

#[test]
fn ambiguous_framing_in_a_cleartext_tunnel_is_rejected() {
    // The tunnel path refuses TE+CL requests exactly like a direct
    // connection: 400, recorded as rejected, never forwarded.
    let shared = Shared::new();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n5\r\nabcd\r\n0\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("ambiguous request got no 400");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 400"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 1, "the rejection is recorded");
}

#[test]
fn connect_tunnel_two_pipelined_requests_keep_byte_exact_order() {
    // Two cleartext requests over one keep-alive tunnel: both are served in
    // order and recorded exactly once. The proxy chooses the upstream
    // connection topology (pooled or per-request); the origin serves either.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut s, _)) = origin.accept() else {
                break;
            };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                loop {
                    let r = read_request_head(&mut s);
                    if r.starts_with(b"GET /one HTTP/1.1") {
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
                            .unwrap();
                        tx.send(1).unwrap();
                    } else if r.starts_with(b"GET /two HTTP/1.1") {
                        s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo",
                        )
                        .unwrap();
                        tx.send(2).unwrap();
                        break;
                    } else {
                        break;
                    }
                }
            });
        }
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // CONNECT head and the first tunnelled request leave in one write.
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\nGET /one HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).contains("Connection established"));
    let head = read_response_head(&mut client).expect("first pipelined request not served");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    let mut body = [0u8; 3];
    client.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"one");
    write!(
        client,
        "GET /two HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("second pipelined request not served");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    let mut body = [0u8; 3];
    client.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"two");
    proxy_thread.join().unwrap();
    let first = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let second = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!([first, second], [1, 2], "origin saw the requests in order");
    assert_eq!(
        shared.history.len(),
        2,
        "each request recorded exactly once"
    );
}

#[test]
fn connect_tunnel_malformed_chunked_body_is_captured_not_forwarded() {
    // An undelimitable chunked body inside a tunnel is captured with the
    // malformed note and never reaches the origin, like a direct connection.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "POST /up HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"
    )
    .unwrap();
    // The capture path answers nothing and closes.
    let mut sink = Vec::new();
    let _ = client.read_to_end(&mut sink);
    assert!(sink.is_empty(), "a captured request gets no response");
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 1, "the capture is recorded");
    let history = shared.history.snapshot();
    assert_eq!(
        history[0].note.as_deref(),
        Some("Malformed chunked request body")
    );
    origin.set_nonblocking(true).unwrap();
    assert!(
        origin.accept().is_err(),
        "a malformed request is never forwarded"
    );
}

#[test]
fn connect_tunnel_incomplete_request_is_captured_on_client_close() {
    // A client that closes mid-request inside a tunnel leaves a captured
    // entry with the incomplete note; nothing reaches the origin.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "GET /part HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n"
    )
    .unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut sink = Vec::new();
    let _ = client.read_to_end(&mut sink);
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 1, "the partial request is captured");
    let history = shared.history.snapshot();
    assert_eq!(
        history[0].note.as_deref(),
        Some("Incomplete request: the client closed before the message ended")
    );
    origin.set_nonblocking(true).unwrap();
    assert!(
        origin.accept().is_err(),
        "an incomplete request is never forwarded"
    );
}

#[test]
fn connect_tunnel_terminal_close_drains_a_pipelined_follow_up() {
    // A request with Connection: close ends the tunnel exchange: a pipelined
    // follow-up is drained, not served, and records no history.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let served = Arc::new(AtomicUsize::new(0));
    let cnt = served.clone();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        loop {
            let r = read_request_head(&mut s);
            if r.is_empty() {
                break;
            }
            cnt.fetch_add(1, Ordering::SeqCst);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\none")
                .unwrap();
        }
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    // One write call for both requests: `write!` on a socket sends each
    // format piece separately, so the proxy could serve /one and close the
    // tunnel while /two was still being written (EPIPE on a loaded runner).
    let pipelined = format!(
        "GET /one HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\nGET /two HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    );
    client.write_all(pipelined.as_bytes()).unwrap();
    let head = read_response_head(&mut client).expect("terminal request not served");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    let mut body = [0u8; 3];
    client.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"one");
    // After the terminal-close response the tunnel closes: no second response.
    let mut sink = Vec::new();
    let _ = client.read_to_end(&mut sink);
    assert!(sink.is_empty(), "the pipelined follow-up is not answered");
    proxy_thread.join().unwrap();
    server.join().unwrap();
    assert_eq!(
        served.load(Ordering::SeqCst),
        1,
        "the follow-up never reached the origin"
    );
    assert_eq!(
        shared.history.len(),
        1,
        "only the served request is recorded"
    );
}

#[test]
fn connect_tunnel_websocket_refusal_is_relayed_recorded_and_closed() {
    // An origin that refuses the in-tunnel upgrade owns the outcome: the
    // refusal reaches the client, the handshake is recorded, and the proxy
    // does not enter the frame relay.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("refusal not relayed");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 403"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    let mut sink = Vec::new();
    let _ = client.read_to_end(&mut sink);
    proxy_thread.join().unwrap();
    server.join().unwrap();
    assert_eq!(shared.history.len(), 1, "the refused handshake is recorded");
}

#[test]
fn requests_in_a_tunnel_go_to_the_connect_authority() {
    // #2358: neither the Host header nor an address in the request line moves
    // a request out of the tunnel its client asked for. The server they name
    // sees nothing.
    let shared = Shared::new();
    let named_origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let named_port = named_origin.local_addr().unwrap().port();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    // The origin serves every connection the proxy opens: one for both
    // requests with the Proxy's keep-alive (the default), two without.
    // Not joined: it waits in `accept` after the test is done.
    std::thread::spawn(move || {
        loop {
            let Ok((mut s, _)) = origin.accept() else {
                break;
            };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                loop {
                    let r = read_request_head(&mut s);
                    // The proxy converts absolute-form to origin-form upstream.
                    if r.starts_with(b"GET /abs HTTP/1.1") {
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabs")
                            .unwrap();
                    } else if r.starts_with(b"GET /other HTTP/1.1") {
                        s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\norg",
                        )
                        .unwrap();
                        break;
                    } else {
                        break;
                    }
                }
            });
        }
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "GET http://127.0.0.1:{named_port}/abs HTTP/1.1\r\nHost: 127.0.0.1:{named_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("absolute-form request not served");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    let mut body = [0u8; 3];
    client.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"abs");
    write!(
        client,
        "GET /other HTTP/1.1\r\nHost: 127.0.0.1:{named_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("origin-form request not served");
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    let mut body = [0u8; 3];
    client.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"org");
    proxy_thread.join().unwrap();
    assert_eq!(shared.history.len(), 2);
    let history = shared.history.snapshot();
    assert_eq!(history[0].path, "/abs");
    assert_eq!(history[0].port, origin_port);
    assert_eq!(history[1].path, "/other");
    assert_eq!(history[1].port, origin_port);
    named_origin.set_nonblocking(true).unwrap();
    assert!(
        named_origin.accept().is_err(),
        "the named server is not the destination"
    );
}

/// Serve one connection of `shared`'s proxy: the client sends `request`,
/// `meanwhile` runs while it waits, and what it gets is returned.
#[cfg(test)]
fn one_exchange(shared: &Arc<Shared>, request: &str, meanwhile: impl FnOnce()) -> String {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (server_side, _) = proxy.accept().unwrap();
    let sh = shared.clone();
    let served = std::thread::spawn(move || handle_conn(sh, server_side));
    client.write_all(request.as_bytes()).unwrap();
    meanwhile();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    served.join().unwrap();
    answer
}

/// A server for one request. It answers with the Host header it was sent.
#[cfg(test)]
fn says_its_host() -> (u16, std::thread::JoinHandle<()>) {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let served = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let head = read_request_head(&mut s);
        let host = util::get_header(&util::parse_http(&head).headers, "Host").unwrap_or_default();
        write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\nsaw {host}",
            host.len() + 4
        )
        .unwrap();
    });
    (port, served)
}

/// The held request, once there is one.
#[cfg(test)]
fn when_held(shared: &Shared, change: impl FnOnce(&mut InterceptItem)) {
    let t0 = std::time::Instant::now();
    let mut item = loop {
        if let Some(item) = shared.intercept.queue.lock().pop() {
            break item;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "no request held");
        std::thread::yield_now();
    };
    change(&mut item);
    item.tx.send(Some(item.bytes)).unwrap();
}

#[test]
fn the_address_in_the_request_line_wins_over_the_host_header() {
    let shared = Shared::in_memory();
    let (port, served) = says_its_host();
    let request = format!(
        "GET http://127.0.0.1:{port}/a HTTP/1.1\r\nHost: other.invalid\r\nConnection: close\r\n\r\n"
    );
    let answer = one_exchange(&shared, &request, || {});
    assert!(answer.ends_with("saw other.invalid"), "{answer}");
    served.join().unwrap();
    let history = shared.history.snapshot();
    assert_eq!(
        (history[0].host.as_str(), history[0].port),
        ("127.0.0.1", port)
    );
}

/// #2358: how a server treats another Host is tested on that server.
#[test]
fn a_host_header_edited_in_interception_does_not_move_the_request() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let (port, served) = says_its_host();
    let request = format!(
        "GET http://127.0.0.1:{port}/a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    let answer = one_exchange(&shared, &request, || {
        when_held(&shared, |item| {
            let text =
                (item.edited).replace(&format!("Host: 127.0.0.1:{port}"), "Host: evil.invalid");
            item.set_text(text);
        });
    });
    assert!(answer.ends_with("saw evil.invalid"), "{answer}");
    served.join().unwrap();
    let history = shared.history.snapshot();
    assert_eq!(
        (history[0].host.as_str(), history[0].port),
        ("127.0.0.1", port)
    );
}

/// #2360: the user sees what match and replace made of the request, and a
/// rule does not undo the edit. History keeps the request as it came.
#[test]
fn match_and_replace_runs_before_interception() {
    use webprobe_analysis::rules::{CompiledMrRules, MrRule, MrScope};
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let mut rule = MrRule::new(MrScope::RequestHeader);
    rule.enabled = true;
    (rule.match_, rule.replacement) = ("Host: first.invalid".into(), "Host: ruled.invalid".into());
    *shared.mr.request.lock() = Arc::new(CompiledMrRules::new(vec![rule]));
    let (port, served) = says_its_host();
    let request = format!(
        "GET http://127.0.0.1:{port}/a HTTP/1.1\r\nHost: first.invalid\r\nConnection: close\r\n\r\n"
    );
    let answer = one_exchange(&shared, &request, || {
        when_held(&shared, |item| {
            assert!(
                item.edited.contains("Host: ruled.invalid"),
                "{}",
                item.edited
            );
            let text = item.edited.replace("ruled.invalid", "first.invalid");
            item.set_text(text);
        });
    });
    assert!(answer.ends_with("saw first.invalid"), "{answer}");
    served.join().unwrap();
    let history = shared.history.snapshot();
    let original = history[0].orig_req.as_ref().map(|b| b.to_vec());
    // What went out is what came: there is no other original to show.
    assert!(original.is_none(), "{original:?}");
    assert!(history[0].edited);
}

/// "Edit target" moves the request and leaves its bytes alone.
#[test]
fn a_held_request_goes_to_the_target_the_user_gives_it() {
    let shared = Shared::in_memory();
    shared.intercept.on.store(true, Ordering::SeqCst);
    let (port, served) = says_its_host();
    let request =
        "GET http://first.invalid/a HTTP/1.1\r\nHost: first.invalid\r\nConnection: close\r\n\r\n";
    let answer = one_exchange(&shared, request, || {
        when_held(&shared, |item| item.retarget("127.0.0.1", port));
    });
    assert!(answer.ends_with("saw first.invalid"), "{answer}");
    served.join().unwrap();
    let history = shared.history.snapshot();
    assert_eq!(
        (history[0].host.as_str(), history[0].port),
        ("127.0.0.1", port)
    );
}

/// A client that knows of no proxy says where it wants to go in its Host
/// header only.
#[test]
fn without_an_address_in_the_line_the_host_header_is_the_target() {
    let shared = Shared::in_memory();
    let (port, served) = says_its_host();
    let request = format!("GET /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let answer = one_exchange(&shared, &request, || {});
    assert!(
        answer.ends_with(&format!("saw 127.0.0.1:{port}")),
        "{answer}"
    );
    served.join().unwrap();
}

#[test]
fn connect_tunnel_inner_destination_follows_configured_listener_redirect() {
    // The listener's redirect applies in a tunnel as well: the request is
    // delivered to it with its Host header unchanged. History records the
    // origin the client asked for, here the CONNECT authority (#2358), not
    // where the redirect took the bytes.
    let shared = Shared::new();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let head = String::from_utf8_lossy(&read_request_head(&mut s)).into_owned();
        let host = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("host:"))
            .unwrap_or("Host: ?")
            .to_string();
        let body = format!("origin saw [{host}]");
        s.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    shared
        .listen
        .redirects
        .lock()
        .insert(proxy_port, ("127.0.0.1".to_string(), origin_port).into());
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // The CONNECT authority is a dead port: nothing can be dialed there, so
    // any delivered response proves the inner destination was routed.
    write!(
        client,
        "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "GET http://no-such-host.invalid/y HTTP/1.1\r\nHost: no-such-host.invalid\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).expect("redirected request not served");
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "got: {}",
        String::from_utf8_lossy(&head)
    );
    let mut body = String::new();
    client.read_to_string(&mut body).unwrap();
    assert!(
        body.contains("origin saw [Host: no-such-host.invalid]"),
        "the redirect target got the request with its Host unchanged: {body}"
    );
    proxy_thread.join().unwrap();
    server.join().unwrap();
    let history = shared.history.snapshot();
    assert_eq!(history.len(), 1);
    assert_eq!(
        (history[0].host.as_str(), history[0].port),
        ("127.0.0.1", 9)
    );
    assert_eq!(history[0].status, "200");
}

#[test]
fn connect_tunnel_inner_request_dropped_by_extension_has_zero_egress() {
    // A denied inner destination (extension drop) gets the local drop page;
    // no bytes leave toward any destination and history keeps the request
    // without a response, exactly as for a direct request.
    let shared = extension_drop_shared();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    write!(
        client,
        "GET http://127.0.0.1:{origin_port}/admin-drop HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    proxy_thread.join().unwrap();
    assert_extension_drop_page(&response);
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a dropped inner request has zero egress"
    );
    assert_dropped_in_history(&shared, 1);
}

#[test]
fn inherited_net_refused_h2_retry_retains_old_cancelled_context_after_reset() {
    use super::inherited_context_tests::{accept, join, limits};
    use crate::scan_lifecycle::{Coordinator, ExecutionContext};
    let mut shared = Shared::new();
    let ca = shared.mitm.ca_der();
    let config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    let c = Coordinator::new(shared.clone(), limits()).unwrap();
    let old = c.open().unwrap();
    let context = old.context();
    let cancellation = old.cancel_handle();
    let _installed = context.enter(&shared).unwrap();
    assert!(matches!(
        crate::scan_lifecycle::captured(),
        Some(ExecutionContext::Legacy(_))
    ));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let sh = shared.clone();
    let co = c.clone();
    let (returned_tx, returned_rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let stream = accept(&listener);
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), stream);
        let mut preface = [0; 24];
        tls.read_exact(&mut preface).unwrap();
        tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline, "H2 fixture frame deadline");
            let (ty, flags, sid, _) = read_frame(&mut tls);
            if ty == 4 && flags & 1 == 0 {
                tls.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).unwrap();
            }
            if ty == 1 && sid == 1 {
                break;
            }
        }
        cancellation.cancel();
        drop(old);
        let _new = co.open().unwrap();
        sh.scan.run().stop.store(false, Ordering::SeqCst);
        tls.write_all(&[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7])
            .unwrap();
        tls.flush().unwrap();
        // Keep the peer alive until the client has processed the refusal.
        // Closing with unread client frames can RST before refusal delivery.
        returned_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        listener
    });
    let response = send_tls_raw(
        &shared,
        "localhost",
        port,
        b"GET /refused HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    returned_tx.send(()).unwrap();
    assert!(
        response.resp.is_none(),
        "unexpected H2 response: {:?}",
        response.resp
    );
    let protocol = response.protocol;
    let diagnostic = response.error.unwrap_or_default();
    assert!(
        diagnostic.contains("context"),
        "H2 refusal/reset diagnostic={diagnostic:?}; opened={}; protocol={protocol}",
        shared.conn.opened.load(Ordering::SeqCst),
    );
    let listener = join(server);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(shared.conn.opened.load(Ordering::SeqCst), 1);
}

/// A connection pooled while requests went out directly is not reused once
/// an upstream proxy is configured: the next request goes to the proxy.
#[test]
fn a_direct_keep_alive_connection_is_not_reused_after_an_upstream_proxy_is_set() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let (direct_hits, hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let counted = direct_hits.clone();
    let origin_thread = std::thread::spawn(move || {
        // One connection, as many requests as arrive on it.
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_millis(1500)))
            .unwrap();
        loop {
            let req = read_request_head(&mut s);
            if req.is_empty() {
                break;
            }
            counted.fetch_add(1, Ordering::SeqCst);
            if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ndirect")
                .is_err()
            {
                break;
            }
        }
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let via = hits.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (mut s, _) = proxy.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_millis(1500)))
            .unwrap();
        let req = read_request_head(&mut s);
        assert!(
            String::from_utf8_lossy(&req).starts_with("GET http://127.0.0.1:"),
            "the proxy gets an absolute-form request: {}",
            String::from_utf8_lossy(&req)
        );
        via.fetch_add(1, Ordering::SeqCst);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproxy")
            .unwrap();
    });

    let request = b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let first = send_raw(&shared, "127.0.0.1", port, request);
    assert!(first.resp.as_ref().unwrap().ends_with(b"direct"));
    *shared.egress.upstream.lock() = webprobe_upstream::upstream::UpstreamConfig {
        kind: webprobe_upstream::upstream::UpstreamKind::Http,
        host: "127.0.0.1".into(),
        port: proxy_port.to_string(),
        ..Default::default()
    };
    let second = send_raw(&shared, "127.0.0.1", port, request);
    assert!(
        second.resp.as_ref().is_some_and(|r| r.ends_with(b"proxy")),
        "the second request must go through the proxy: {:?} {:?}",
        second.resp.as_deref().map(String::from_utf8_lossy),
        second.error
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        direct_hits.load(Ordering::SeqCst),
        1,
        "the origin saw only the first request directly"
    );
    // Dropping the engine closes the idle direct connection, which ends
    // the origin thread's read.
    drop(shared);
    proxy_thread.join().unwrap();
    origin_thread.join().unwrap();
}

/// Repeater's own "Enable HTTP/1 connection reuse" decides for its sends,
/// whatever the project's keep-alive setting says.
#[test]
fn a_senders_own_reuse_choice_overrides_the_project_keep_alive() {
    let shared = Shared::in_memory();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_srv = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { return };
            let seen = seen_srv.clone();
            std::thread::spawn(move || {
                loop {
                    let mut req = Vec::new();
                    let mut b = [0u8; 1];
                    while !req.ends_with(b"\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(1) => req.push(b[0]),
                            _ => return,
                        }
                    }
                    seen.lock().push(String::from_utf8_lossy(&req).into_owned());
                    if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    let send = |path: &str, choice: Option<Http2Choice>| {
        let up = send_raw_with(
            &shared,
            &SendContext::capture().with_http2(choice),
            "127.0.0.1",
            port,
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes(),
            None,
        );
        assert!(
            up.resp.is_some_and(|r| r.ends_with(b"ok")),
            "{:?}",
            up.error
        );
    };
    let choice = |h1: bool| Http2Choice {
        want_h2: None,
        strip_connection: true,
        force_h2: false,
        force_h3: false,
        reuse: ConnReuse {
            h1: Some(h1),
            h2: None,
            client_header: false,
        },
    };
    // The project says no reuse; the sender asks for it.
    crate::scan_config::set_keep_alive(&shared, false);
    send("/a", Some(choice(true)));
    send("/b", Some(choice(true)));
    assert_eq!(
        (
            shared.conn.opened.load(Ordering::SeqCst),
            shared.conn.pool_hits.load(Ordering::SeqCst)
        ),
        (1, 1),
        "one connection for the two requests"
    );
    // The project says reuse; the sender refuses it.
    crate::scan_config::set_keep_alive(&shared, true);
    send("/c", Some(choice(false)));
    send("/d", Some(choice(false)));
    assert_eq!(
        (
            shared.conn.opened.load(Ordering::SeqCst),
            shared.conn.pool_hits.load(Ordering::SeqCst)
        ),
        (3, 1),
        "a connection of its own for each of the two"
    );
    let seen = seen.lock();
    let connection = |path: &str| {
        let req = seen.iter().find(|r| r.contains(path)).unwrap();
        req.lines()
            .find(|l| l.to_ascii_lowercase().starts_with("connection:"))
            .map(str::to_string)
    };
    assert_eq!(connection("/a").as_deref(), Some("Connection: keep-alive"));
    assert_eq!(connection("/c").as_deref(), Some("Connection: close"));
}

/// A stream with no socket of its own, like an HTTP/2 stream.
struct NoSocket;
impl std::io::Read for NoSocket {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Ok(0)
    }
}
impl std::io::Write for NoSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl webprobe_support::io_traits::ProxyIo for NoSocket {
    fn set_nonblocking_io(&self, _nonblocking: bool) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn listener_name_is_the_listeners_configured_bind() {
    // The name is the listener's configured bind, the way the Proxy
    // Listeners UI shows it. The primary listener binds loopback, so a
    // connection on it is "127.0.0.1:<port>" (#880).
    let shared = Shared::in_memory();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = std::net::TcpStream::connect(addr).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    assert_eq!(engine::listener_name(&accepted, &shared), addr.to_string());
    drop(client);
    // A wildcard listener: the accepted socket's local address is the
    // reached interface (127.0.0.1 here), but the shown name is the
    // configured "0.0.0.0:<port>" (#895 review).
    let wildcard = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = wildcard.local_addr().unwrap().port();
    shared
        .listen
        .all
        .lock()
        .push(Arc::new(ListenerState::new(ListenerSpec::new(
            "0.0.0.0", port,
        ))));
    let client = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    let (accepted, _) = wildcard.accept().unwrap();
    assert_eq!(accepted.local_addr().unwrap().ip().to_string(), "127.0.0.1");
    assert_eq!(
        engine::listener_name(&accepted, &shared),
        format!("0.0.0.0:{port}")
    );
    drop(client);
    // A stream with no socket of its own (an HTTP/2 stream) falls back to
    // this thread's listener port on loopback, where the primary listener
    // binds.
    assert_eq!(
        engine::listener_name(&NoSocket, &shared),
        format!("127.0.0.1:{}", listener_port(&NoSocket, &shared))
    );
}

/// #897: two listeners on one port with different binds: the one bound to
/// the address the connection reached is named, ahead of an earlier
/// wildcard or other bind on that port.
#[test]
fn listener_name_picks_the_bind_the_connection_reached() {
    let shared = Shared::in_memory();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    for bind in ["127.0.0.2", "0.0.0.0", "127.0.0.1"] {
        shared
            .listen
            .all
            .lock()
            .push(Arc::new(ListenerState::new(ListenerSpec::new(bind, port))));
    }
    let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    assert_eq!(
        engine::listener_name(&accepted, &shared),
        format!("127.0.0.1:{port}")
    );
    // #885: the client's address is the connection's peer.
    assert_eq!(engine::client_ip(&accepted), "127.0.0.1");
    assert_eq!(engine::client_ip(&NoSocket), "");
    drop(client);
    // The primary listener (loopback, not in listen.all) is matched too: on
    // its port, a loopback connection names it, not an extra listener.
    shared
        .listen
        .all
        .lock()
        .retain(|l| l.spec.bind != "127.0.0.1");
    shared.listen.proxy_port.store(port, Ordering::SeqCst);
    let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    assert_eq!(
        engine::listener_name(&accepted, &shared),
        format!("127.0.0.1:{port}")
    );
    drop(client);
    shared.listen.proxy_port.store(0, Ordering::SeqCst);
    // Without an exact bind, a wildcard on the port wins over another bind.
    shared
        .listen
        .all
        .lock()
        .retain(|l| l.spec.bind != "127.0.0.1");
    let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    assert_eq!(
        engine::listener_name(&accepted, &shared),
        format!("0.0.0.0:{port}")
    );
    drop(client);
}

/// The listener name an extension sees comes from the real exchange path:
/// upstream_and_deliver fills Annotations.listener from the connection
/// before the hooks run, so a hook that only records what it is given goes
/// red when the engine stops setting it (#895 review).
#[test]
fn upstream_and_deliver_sets_the_listener_on_the_exchange_annotations() {
    struct Rec(std::sync::Mutex<Vec<String>>);
    impl webprobe_support::ext::ProxyHooks for Rec {
        fn extension_name(&self) -> &str {
            "listener-recorder"
        }
        fn handle_request(
            &self,
            _svc: &webprobe_support::ext::HttpService,
            _method: &str,
            _path: &str,
            _req: &mut Vec<u8>,
            ann: &mut webprobe_support::ext::Annotations,
        ) -> webprobe_support::ext::ProxyAction {
            self.0.lock().unwrap().push(ann.listener.clone());
            webprobe_support::ext::ProxyAction::Continue
        }
    }
    struct Src(Vec<Arc<dyn webprobe_support::ext::ProxyHooks>>);
    impl ext_source::ExtHookSource for Src {
        fn active_hooks(&self) -> Vec<Arc<dyn webprobe_support::ext::ProxyHooks>> {
            self.0.clone()
        }
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
    }
    let seen = Arc::new(Rec(std::sync::Mutex::new(Vec::new())));
    let seen_hooks: Arc<dyn webprobe_support::ext::ProxyHooks> = seen.clone();
    let shared = Shared::in_memory();
    *shared.ext_hooks.lock() = Box::new(Src(vec![seen_hooks]));
    // A fake upstream reports what it received and answers 200.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let uport = upstream.local_addr().unwrap().port();
    let (got_tx, got_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = upstream.accept() {
            let mut buf = [0u8; 4096];
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match std::io::Read::read(&mut s, &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let _ = got_tx.send(String::from_utf8_lossy(&got).into_owned());
            let _ = std::io::Write::write_all(
                &mut s,
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    // A client connection; its listener's name must reach the hook.
    let client_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let _client = std::net::TcpStream::connect(client_addr).unwrap();
    let (mut accepted, _) = client_listener.accept().unwrap();
    let req = format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{uport}\r\n\r\n").into_bytes();
    assert!(engine::upstream_and_deliver(
        &shared,
        &mut accepted,
        req,
        uport,
        false,
        ReqState::default(),
        None,
    ));
    let sent = got_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert!(sent.starts_with("GET /x HTTP/1.1"), "{sent}");
    assert_eq!(seen.0.lock().unwrap().as_slice(), [client_addr.to_string()]);
}

/// #650 review: a server's own `X-WebProbe-Error` on a refused handshake is
/// not passed on, so the client never reads the server's answer as the
/// proxy's marker; the rest of the answer arrives as sent.
#[test]
fn a_servers_own_marker_header_is_not_forwarded() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = server.local_addr().unwrap().to_string();
    let upstream = std::thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut byte).unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }
        s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nX-WebProbe-Error: connect\r\nX-Server: own\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let shared = Shared::in_memory();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = proxy.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(shared, stream);
    });
    let mut client = TcpStream::connect(address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(
        client,
        "GET http://{target}/ws HTTP/1.1\r\nHost: {target}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    let _ = client.read_to_end(&mut response);
    worker.join().unwrap();
    upstream.join().unwrap();
    let parsed = util::parse_http(&response);
    assert_eq!(parsed.first, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(util::get_header(&parsed.headers, "X-WebProbe-Error"), None);
    assert_eq!(
        util::get_header(&parsed.headers, "X-Server").as_deref(),
        Some("own")
    );
}
/// #650 item 1: a WebSocket handshake whose server cannot be reached gets
/// the proxy's own 502, marked so a client can tell it from a 502 the
/// server sent, and a name that does not resolve from a refused connection.
#[test]
fn unreachable_websocket_server_gets_a_marked_502() {
    for (target, marker) in [
        // Not a port that was just free: another test's server may take it.
        ("127.0.0.1:1".to_string(), "connect"),
        ("no-such-host.invalid:80".to_string(), "unknown-host"),
    ] {
        let shared = Shared::in_memory();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = proxy.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (stream, _) = proxy.accept().unwrap();
            handle_conn(shared, stream);
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        write!(
            client,
            "GET http://{target}/ws HTTP/1.1\r\nHost: {target}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response);
        worker.join().unwrap();
        let parsed = util::parse_http(&response);
        assert_eq!(
            parsed.first,
            "HTTP/1.1 502 Bad Gateway",
            "{target}: {}",
            String::from_utf8_lossy(&response)
        );
        assert_eq!(
            util::get_header(&parsed.headers, "X-WebProbe-Error").as_deref(),
            Some(marker),
            "{target}"
        );
    }
}

/// #1752: with conversion tags switched on for the request rules, the proxy
/// sends a rule's replacement expanded, and never expands the browser's text.
#[test]
fn the_proxy_expands_the_tags_of_a_request_rule_and_not_those_of_the_request() {
    use webprobe_analysis::rules::{CompiledMrRules, MrRule, MrScope};
    crate::conversion_tags::install();
    let shared = Shared::in_memory();
    let mut rule = MrRule::new(MrScope::RequestHeader);
    rule.match_ = "^X-Probe: (.*)$".into();
    rule.is_regex = true;
    // RFC 4648, section 10: BASE64("foobar") is "Zm9vYmFy".
    rule.replacement = "X-Probe: <@base64-encode>$1</@base64-encode>".into();
    *shared.mr.request.lock() = Arc::new(CompiledMrRules::new(vec![rule]));
    let run = |shared: &Arc<Shared>| {
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uport = upstream.local_addr().unwrap().port();
        let (seen, got) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 4096];
                let mut head = Vec::new();
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match std::io::Read::read(&mut s, &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = seen.send(String::from_utf8_lossy(&head).into_owned());
                let _ = std::io::Write::write_all(
                    &mut s,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let client_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = std::net::TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
        let (mut accepted, _) = client_listener.accept().unwrap();
        let req = format!(
            "GET /x?q=<@base64-encode>foobar</@base64-encode> HTTP/1.1\r\nHost: 127.0.0.1:{uport}\r\nX-Probe: foobar\r\n\r\n"
        )
        .into_bytes();
        engine::upstream_and_deliver(
            shared,
            &mut accepted,
            req,
            uport,
            false,
            ReqState::default(),
            None,
        );
        got.recv_timeout(std::time::Duration::from_secs(10))
            .unwrap()
    };
    // Off: the replacement goes out as it is written.
    let sent = run(&shared);
    assert!(
        sent.contains("X-Probe: <@base64-encode>foobar</@base64-encode>\r\n"),
        "{sent}"
    );
    let mut settings = crate::tool_settings::get(&shared);
    settings.match_replace_expand_tags = true;
    crate::tool_settings::set(&shared, settings);
    let sent = run(&shared);
    assert!(sent.contains("X-Probe: Zm9vYmFy\r\n"), "{sent}");
    assert!(
        sent.starts_with("GET /x?q=<@base64-encode>foobar</@base64-encode> HTTP/1.1\r\n"),
        "{sent}"
    );
}

/// #942: a request and a response that match-and-replace rules changed keep
/// their originals in history, and the item is marked edited; an untouched
/// exchange keeps none.
#[test]
fn match_and_replace_keeps_the_original_messages_in_history() {
    use webprobe_analysis::rules::{CompiledMrRules, MrRule, MrScope};
    let shared = Shared::in_memory();
    let mut req_rule = MrRule::new(MrScope::RequestHeader);
    req_rule.match_ = "X-Probe: before".into();
    req_rule.replacement = "X-Probe: after".into();
    let mut resp_rule = MrRule::new(MrScope::ResponseBody);
    resp_rule.match_ = "server-body".into();
    resp_rule.replacement = "rule-body".into();
    let run = |shared: &Arc<Shared>, probe: &str| {
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uport = upstream.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match std::io::Read::read(&mut s, &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = std::io::Write::write_all(
                    &mut s,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nserver-body",
                );
            }
        });
        let client_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = std::net::TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
        let (mut accepted, _) = client_listener.accept().unwrap();
        let req = format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{uport}\r\nX-Probe: {probe}\r\n\r\n")
            .into_bytes();
        engine::upstream_and_deliver(
            shared,
            &mut accepted,
            req,
            uport,
            false,
            ReqState::default(),
            None,
        );
        shared.history.snapshot().last().cloned().unwrap()
    };

    let plain = run(&shared, "before");
    assert!(plain.orig_req.is_none() && plain.orig_resp.is_none() && !plain.edited);

    *shared.mr.request.lock() = Arc::new(CompiledMrRules::new(vec![req_rule]));
    *shared.mr.response.lock() = Arc::new(CompiledMrRules::new(vec![resp_rule]));
    let edits_before_second = shared.history.edits();
    let e = run(&shared, "before");
    let text = |b: &webprobe_support::body::Body| String::from_utf8_lossy(b).into_owned();
    assert!(
        text(&e.req_raw).contains("X-Probe: after"),
        "{}",
        text(&e.req_raw)
    );
    let orig_req = e.orig_req.as_ref().expect("original request kept");
    assert!(
        text(orig_req).contains("X-Probe: before"),
        "{}",
        text(orig_req)
    );
    assert!(text(e.resp_raw.as_ref().unwrap()).ends_with("rule-body"));
    assert!(text(e.orig_resp.as_ref().expect("original response kept")).ends_with("server-body"));
    assert!(e.edited, "an auto-modified item is marked edited");
    // #942 review: the originals are on the row as it is published, not
    // patched in afterwards; one history edit per exchange.
    assert_eq!(
        shared.history.edits(),
        edits_before_second,
        "no in-place patch after the row was pushed"
    );
}

/// #942: an incomplete response that a rule changed keeps the bytes as
/// received as the row's response (the evidence), with no separate original.
#[test]
fn an_incomplete_changed_response_keeps_the_received_bytes_as_the_evidence() {
    use webprobe_analysis::rules::{CompiledMrRules, MrRule, MrScope};
    let shared = Shared::in_memory();
    let mut rule = MrRule::new(MrScope::ResponseBody);
    rule.match_ = "server".into();
    rule.replacement = "rule".into();
    *shared.mr.response.lock() = Arc::new(CompiledMrRules::new(vec![rule]));
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let uport = upstream.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = upstream.accept() {
            let mut buf = [0u8; 4096];
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match std::io::Read::read(&mut s, &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            // Promises 40 bytes, sends 11 and closes.
            let _ = std::io::Write::write_all(
                &mut s,
                b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\nserver-body",
            );
        }
    });
    let client_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = std::net::TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
    let (mut accepted, _) = client_listener.accept().unwrap();
    let req = format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{uport}\r\n\r\n").into_bytes();
    engine::upstream_and_deliver(
        &shared,
        &mut accepted,
        req,
        uport,
        false,
        ReqState::default(),
        None,
    );
    let e = shared.history.last().unwrap();
    let text = |b: &webprobe_support::body::Body| String::from_utf8_lossy(b).into_owned();
    assert!(e.note.is_some(), "recorded as incomplete");
    assert!(text(e.resp_raw.as_ref().unwrap()).ends_with("server-body"));
    assert!(e.orig_resp.is_none());
    assert!(e.orig_req.is_none());
}

/// A WebSocket origin for the handshake tests: answers the upgrade with
/// `X-Origin: before`, then holds the socket until the proxy closes it.
fn ws_handshake_origin() -> (u16, std::thread::JoinHandle<String>) {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let head = String::from_utf8_lossy(&read_request_head(&mut s)).into_owned();
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\nX-Origin: before\r\n\r\n").unwrap();
        let mut sink = [0u8; 256];
        while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
        head
    });
    (port, t)
}

fn ws_upgrade_request(target: &str, host: &str) -> String {
    format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
}

fn read_head_from(client: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut b = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        match client.read(&mut b) {
            Ok(1) => got.push(b[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// #1101: a WebSocket handshake on a listener with a redirect goes to the
/// redirect target, as HTTP requests on that listener do.
#[test]
fn ws_handshake_follows_the_listener_redirect() {
    let shared = Shared::in_memory();
    let (origin_port, origin) = ws_handshake_origin();
    let spec = ListenerSpec::new("127.0.0.1", free_port());
    let state = Arc::new(ListenerState::new(spec.clone()));
    shared
        .listen
        .redirects
        .lock()
        .insert(spec.port, ("127.0.0.1".to_string(), origin_port).into());
    let r#gen = shared.listen.generation.load(Ordering::SeqCst);
    let (sh, st) = (shared.clone(), state.clone());
    let worker = std::thread::spawn(move || listener_worker(sh, st, r#gen));
    let addr = format!("127.0.0.1:{}", spec.port);
    let mut client = (0..50)
        .find_map(|_| {
            TcpStream::connect(&addr).ok().or_else(|| {
                std::thread::sleep(Duration::from_millis(100));
                None
            })
        })
        .expect("listener should accept connections");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client
        .write_all(
            ws_upgrade_request("http://no-such-host.invalid/ws", "no-such-host.invalid").as_bytes(),
        )
        .unwrap();
    let head = read_head_from(&mut client);
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "the redirect target answered: {head}"
    );
    drop(client);
    let seen = origin.join().unwrap();
    assert!(
        seen.contains("Host: no-such-host.invalid"),
        "Host header kept: {seen}"
    );
    shared.listen.generation.fetch_add(1, Ordering::SeqCst);
    worker.join().unwrap();
}

/// #904: the upgrade response passes the response match-and-replace rules
/// and the extension response hooks before the client sees it; history
/// keeps the server's original.
#[test]
fn ws_handshake_response_passes_response_rules_and_hooks() {
    use webprobe_analysis::rules::{CompiledMrRules, MrRule, MrScope};
    use webprobe_support::ext::{Annotations, HttpService, ProxyAction, ProxyHooks};
    struct Stamp(Arc<std::sync::atomic::AtomicUsize>);
    impl ProxyHooks for Stamp {
        fn extension_name(&self) -> &str {
            "Stamp"
        }
        fn handle_response(
            &self,
            _svc: &HttpService,
            _method: &str,
            _path: &str,
            _req: &[u8],
            resp: &mut Vec<u8>,
            _ann: &mut Annotations,
        ) -> ProxyAction {
            self.0.fetch_add(1, Ordering::SeqCst);
            *resp = webprobe_support::util::replace_or_add_header(resp, "X-Hook", "seen");
            ProxyAction::Continue
        }
    }
    let shared = Shared::in_memory();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    crate::ext_host::with_host(&shared, |h| {
        h.extensions
            .push(crate::ext_host::LoadedExtension::new(Stamp(calls.clone())));
    });
    let mut rule = MrRule::new(MrScope::ResponseHeader);
    rule.match_ = "X-Origin: before".into();
    rule.replacement = "X-Origin: after".into();
    *shared.mr.response.lock() = Arc::new(CompiledMrRules::new(vec![rule]));
    let (origin_port, origin) = ws_handshake_origin();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let host = format!("127.0.0.1:{origin_port}");
    client
        .write_all(ws_upgrade_request(&format!("http://{host}/ws"), &host).as_bytes())
        .unwrap();
    let head = read_head_from(&mut client);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(
        head.contains("X-Origin: after"),
        "the response rule ran: {head}"
    );
    assert!(
        head.contains("X-Hook: seen"),
        "the response hook ran: {head}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "one hook call per handshake"
    );
    drop(client);
    origin.join().unwrap();
    let row = shared
        .history
        .snapshot()
        .last()
        .cloned()
        .expect("handshake recorded");
    let text = |b: &webprobe_support::body::Body| String::from_utf8_lossy(b).into_owned();
    assert!(text(row.resp_raw.as_ref().unwrap()).contains("X-Hook: seen"));
    assert!(
        text(row.orig_resp.as_ref().expect("server's response kept")).contains("X-Origin: before")
    );
}

/// #1752: a WebSocket upgrade passes the same request rules as any request,
/// so with conversion tags on for the rules it gets a rule's replacement
/// expanded: a tag, with the key in it, never goes to the target as written.
#[test]
fn a_websocket_upgrade_gets_the_tags_of_a_request_rule_expanded() {
    use webprobe_analysis::rules::{CompiledMrRules, MrRule, MrScope};
    crate::conversion_tags::install();
    let shared = Shared::in_memory();
    let mut settings = crate::tool_settings::get(&shared);
    settings.match_replace_expand_tags = true;
    crate::tool_settings::set(&shared, settings);
    let mut rule = MrRule::new(MrScope::RequestHeader);
    // RFC 4231, test case 2: HMAC-SHA-256 of this text under "Jefe".
    rule.replacement =
        "X-Signature: <@hmac-sha256('Jefe')>what do ya want for nothing?</@hmac-sha256>".into();
    *shared.mr.request.lock() = Arc::new(CompiledMrRules::new(vec![rule]));
    let (origin_port, origin) = ws_handshake_origin();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let host = format!("127.0.0.1:{origin_port}");
    client
        .write_all(ws_upgrade_request(&format!("http://{host}/ws"), &host).as_bytes())
        .unwrap();
    let head = read_head_from(&mut client);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    drop(client);
    let sent = origin.join().unwrap();
    assert!(
        sent.contains(
            "X-Signature: 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843\r\n"
        ),
        "{sent}"
    );
    assert!(!sent.contains("<@") && !sent.contains("Jefe"), "{sent}");
}

/// AR-06: a non-blocking write larger than the socket buffers, to a peer
/// that reads slowly, waits for the socket to drain (no sleep-and-retry)
/// and delivers every byte in order.
#[test]
fn write_nonblocking_waits_for_a_slow_reader_and_delivers_everything() {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let payload: Vec<u8> = (0..8_000_000u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let reader = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            std::thread::sleep(std::time::Duration::from_millis(1));
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => panic!("{e}"),
            }
        }
        got
    });
    let mut w = std::net::TcpStream::connect(addr).unwrap();
    w.set_nonblocking(true).unwrap();
    super::ws::write_nonblocking(&mut w, &payload).unwrap();
    w.shutdown(std::net::Shutdown::Write).unwrap();
    let got = reader.join().unwrap();
    assert_eq!(got.len(), expected.len());
    assert!(got == expected, "bytes arrive in order");
}

/// Burp's TimingData for an exchange: the first byte of a response whose
/// head comes 60 ms after the request and whose body comes 150 ms later
/// gives a start near 60 ms and an end near 210 ms.
#[test]
fn exchange_times_the_first_and_last_byte_of_the_response() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // The server reports when it actually wrote the head and the body,
    // counted from reading the request: a loaded runner (macOS CI) can
    // oversleep the nominal 60 and 150 ms by a lot.
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_nodelay(true);
        let mut buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut s, &mut buf);
        let read_at = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(60));
        let head_at = read_at.elapsed().as_millis() as u64;
        std::io::Write::write_all(&mut s, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n").unwrap();
        std::io::Write::flush(&mut s).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let body_at = read_at.elapsed().as_millis() as u64;
        std::io::Write::write_all(&mut s, b"ok").unwrap();
        (head_at, body_at)
    });
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let before = webprobe_support::util::now_millis();
    let (resp, _, timing) = crate::net::exchange(
        &mut stream,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        None,
    )
    .unwrap();
    let (head_at, body_at) = server.join().unwrap();
    assert!(resp.ends_with(b"ok"));
    let ms = |n: Option<u64>| n.unwrap() / 1_000_000;
    let (start, end) = (ms(timing.start_nanos), ms(timing.end_nanos));
    // The first byte is timed at the head, not at the body; the last at
    // the body.
    assert!(
        start + 5 >= head_at && start + 50 < body_at,
        "start {start} ms; head written at {head_at} ms, body at {body_at} ms"
    );
    assert!(
        end + 5 >= body_at && end >= start + 140 && end < body_at + 2000,
        "start {start} ms, end {end} ms; head at {head_at} ms, body at {body_at} ms"
    );
    assert!(timing.sent_ms >= before && timing.sent_ms <= before + 1000);
}

/// F-27 slice 2: a GraphQL subscription over graphql-transport-ws, carried
/// by the proxy end to end. Every message lands in WebSockets history
/// unchanged, and each decodes as its envelope, with the subscribe, its
/// result and its completion sharing the operation id.
#[test]
fn a_graphql_subscription_passes_through_the_proxy_and_decodes_from_history() {
    use webprobe_support::graphql_ws::decode;
    let shared = Shared::in_memory();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\nSec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n").unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut got = Vec::new();
        while got.len() < 2 {
            if let Some((_, _, p, used)) = parse_ws_frame(&buf) {
                got.push(String::from_utf8(p).unwrap());
                buf.drain(..used);
                continue;
            }
            let n = s.read(&mut chunk).unwrap();
            assert!(n > 0, "client frames never arrived");
            buf.extend_from_slice(&chunk[..n]);
        }
        for reply in [
            r#"{"type":"connection_ack"}"#,
            r#"{"id":"7","type":"next","payload":{"data":{"onMsg":"hi"}}}"#,
            r#"{"id":"7","type":"complete"}"#,
        ] {
            s.write_all(&build_ws_frame(0x81, reply.as_bytes(), false))
                .unwrap();
        }
        got
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        client,
        "GET http://127.0.0.1:{origin_port}/graphql HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n"
    )
    .unwrap();
    let head = read_response_head(&mut client).unwrap();
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"),
        "{head:?}"
    );
    let init = r#"{"type":"connection_init","payload":{}}"#;
    let subscribe = r#"{"id":"7","type":"subscribe","payload":{"query":"subscription OnMsg { onMsg }","operationName":"OnMsg"}}"#;
    let mut out = build_ws_frame(0x81, init.as_bytes(), true);
    out.extend_from_slice(&build_ws_frame(0x81, subscribe.as_bytes(), true));
    client.write_all(&out).unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut replies = Vec::new();
    while replies.len() < 3 {
        if let Some((_, _, p, used)) = parse_ws_frame(&buf) {
            replies.push(String::from_utf8(p).unwrap());
            buf.drain(..used);
            continue;
        }
        let n = client.read(&mut chunk).unwrap();
        assert!(n > 0, "server messages never arrived");
        buf.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(
        server.join().unwrap(),
        vec![init.to_string(), subscribe.to_string()]
    );
    assert_eq!(
        replies[1],
        r#"{"id":"7","type":"next","payload":{"data":{"onMsg":"hi"}}}"#
    );
    // History is written as frames pass; give the last one a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    let frames = loop {
        let messages = shared.ws.history.select(|e| e.direction != "handshake");
        let f: Vec<String> = messages.iter().map(|e| e.text().into_owned()).collect();
        if f.len() >= 5 || Instant::now() > deadline {
            break f;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(frames.len(), 5, "{frames:?}");
    let decoded: Vec<_> = frames
        .iter()
        .map(|t| decode(t).unwrap_or_else(|| panic!("not a GraphQL envelope: {t}")))
        .collect();
    let kinds: Vec<&str> = decoded.iter().map(|m| m.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "connection_init",
            "subscribe",
            "connection_ack",
            "next",
            "complete"
        ]
    );
    let stream: Vec<&str> = decoded
        .iter()
        .filter(|m| m.id.as_deref() == Some("7"))
        .map(|m| m.kind.as_str())
        .collect();
    assert_eq!(stream, ["subscribe", "next", "complete"]);
    assert_eq!(decoded[1].operation_name.as_deref(), Some("OnMsg"));
}

// ---------- F-27 slice 1b (#1318): gRPC trailers end to end ----------

fn h2_frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, ty, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// The origin of a unary gRPC call over h2 (TLS, ALPN h2): checks the
/// request reached it whole with `te: trailers`, then answers HEADERS,
/// one message (field 1 = 7) and trailers (grpc-status 0, grpc-message ok).
fn grpc_origin(upstream: TcpListener, upstream_config: Arc<rustls::ServerConfig>) {
    use hpack::{Decoder, Encoder};
    let (stream, _) = upstream.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut tls = StreamOwned::new(ServerConnection::new(upstream_config).unwrap(), stream);
    let mut preface = [0u8; 24];
    tls.read_exact(&mut preface).unwrap();
    tls.write_all(&h2_frame(0x4, 0, 0, &[])).unwrap();
    let mut block = Vec::new();
    let mut body = Vec::new();
    let mut sid = 0;
    loop {
        let (ty, flags, stream, payload) = read_frame(&mut tls);
        match ty {
            0x1 => {
                sid = stream;
                block.extend_from_slice(&payload);
                if flags & 0x1 != 0 {
                    break;
                }
            }
            0x0 => {
                body.extend_from_slice(&payload);
                if flags & 0x1 != 0 {
                    break;
                }
            }
            0x4 if flags & 0x1 == 0 => tls.write_all(&h2_frame(0x4, 0x1, 0, &[])).unwrap(),
            _ => {}
        }
    }
    let req: Vec<(String, String)> = Decoder::new()
        .decode(&block)
        .unwrap()
        .into_iter()
        .map(|(k, v)| (String::from_utf8(k).unwrap(), String::from_utf8(v).unwrap()))
        .collect();
    assert!(
        req.iter()
            .any(|(k, v)| k == ":path" && v == "/demo.Echo/Say"),
        "{req:?}"
    );
    assert!(
        req.iter().any(|(k, v)| k == "te" && v == "trailers"),
        "te: trailers is forwarded: {req:?}"
    );
    assert_eq!(body, [0, 0, 0, 0, 3, 0x08, 0x96, 0x01]);
    let mut enc = Encoder::new();
    let head = enc.encode(vec![
        (b":status".as_ref(), b"200".as_ref()),
        (b"content-type".as_ref(), b"application/grpc".as_ref()),
    ]);
    let trailers = enc.encode(vec![
        (b"grpc-status".as_ref(), b"0".as_ref()),
        (b"grpc-message".as_ref(), b"ok".as_ref()),
    ]);
    let mut out = h2_frame(0x1, 0x4, sid, &head);
    out.extend(h2_frame(0x0, 0, sid, &[0, 0, 0, 0, 2, 0x08, 0x07]));
    out.extend(h2_frame(0x1, 0x4 | 0x1, sid, &trailers));
    tls.write_all(&out).unwrap();
    tls.flush().unwrap();
    // Stay open while the proxy reads the response and replenishes its
    // windows: a real server does not close under a WINDOW_UPDATE.
    tls.sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut sink = [0u8; 4096];
    while matches!(tls.read(&mut sink), Ok(n) if n > 0) {}
}

/// A unary gRPC call through the proxy listener with an h2 client: the
/// origin's trailers (grpc-status, grpc-message) reach the client as a
/// trailing HEADERS frame that ends the stream, after the DATA, not merged
/// into the response head. gRPC clients read the call status only there.
#[test]
fn grpc_trailers_reach_an_h2_client_as_trailers() {
    use hpack::{Decoder, Encoder};
    let mut shared = Shared::in_memory();
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca.clone());
    let message: &[u8] = &[0, 0, 0, 0, 3, 0x08, 0x96, 0x01];

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let upstream_thread = std::thread::spawn(move || grpc_origin(upstream, upstream_config));

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    let proxy_thread = std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    write!(
        client,
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    let mut connect_response = Vec::new();
    while !connect_response.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        connect_response.push(byte[0]);
    }
    assert!(connect_response.starts_with(b"HTTP/1.1 200"));
    let mut tls = StreamOwned::new(
        ClientConnection::new(
            client_config(ca),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap(),
        client,
    );
    let mut enc = Encoder::new();
    let authority = format!("localhost:{upstream_port}");
    let req = enc.encode(vec![
        (b":method".as_ref(), b"POST".as_ref()),
        (b":scheme".as_ref(), b"https".as_ref()),
        (b":authority".as_ref(), authority.as_bytes()),
        (b":path".as_ref(), b"/demo.Echo/Say".as_ref()),
        (b"content-type".as_ref(), b"application/grpc".as_ref()),
        (b"te".as_ref(), b"trailers".as_ref()),
    ]);
    let mut out = webprobe_h2::h2::PREFACE.to_vec();
    out.extend(h2_frame(0x4, 0, 0, &[]));
    out.extend(h2_frame(0x1, 0x4, 1, &req));
    out.extend(h2_frame(0x0, 0x1, 1, message));
    tls.write_all(&out).unwrap();
    tls.flush().unwrap();
    assert_eq!(
        tls.conn.alpn_protocol(),
        Some(b"h2".as_slice()),
        "the listener speaks h2 to the client"
    );

    // (kind, end_stream, fields) for each HEADERS block on stream 1, and the DATA.
    let mut dec = Decoder::new();
    let mut blocks: Vec<(bool, Vec<(String, String)>)> = Vec::new();
    let mut data = Vec::new();
    loop {
        let (ty, flags, stream, payload) = read_frame(&mut tls);
        match ty {
            0x1 if stream == 1 => {
                let fields = dec
                    .decode(&payload)
                    .unwrap()
                    .into_iter()
                    .map(|(k, v)| (String::from_utf8(k).unwrap(), String::from_utf8(v).unwrap()))
                    .collect();
                blocks.push((flags & 0x1 != 0, fields));
                if flags & 0x1 != 0 {
                    break;
                }
            }
            0x0 if stream == 1 => {
                data.extend_from_slice(&payload);
                if flags & 0x1 != 0 {
                    break;
                }
            }
            0x4 if flags & 0x1 == 0 => tls.write_all(&h2_frame(0x4, 0x1, 0, &[])).unwrap(),
            0x3 | 0x7 => panic!("stream reset or GOAWAY: {payload:?}"),
            _ => {}
        }
    }
    upstream_thread.join().unwrap();
    drop(tls);
    proxy_thread.join().unwrap();

    assert_eq!(
        data,
        [0, 0, 0, 0, 2, 0x08, 0x07],
        "the gRPC message is relayed as is"
    );
    let has = |b: &[(String, String)], k: &str| b.iter().any(|(n, _)| n == k);
    assert_eq!(
        blocks.len(),
        2,
        "a response head and a trailer block: {blocks:?}"
    );
    assert!(!blocks[0].0 && has(&blocks[0].1, ":status"), "{blocks:?}");
    assert!(
        !has(&blocks[0].1, "grpc-status"),
        "trailers are not merged into the head: {blocks:?}"
    );
    assert!(blocks[1].0, "the trailer block ends the stream");
    assert!(
        blocks[1].1.contains(&("grpc-status".into(), "0".into()))
            && blocks[1].1.contains(&("grpc-message".into(), "ok".into())),
        "{blocks:?}"
    );
    // History keeps the trailers visible on the response.
    let history = shared.history.snapshot();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].path, "/demo.Echo/Say");
}

/// F-27 slice 1 acceptance (#1318): a real gRPC client (grpcio, through
/// `qa/f27-grpc-2026-12-11/grpc_client.py`) makes a unary call through the
/// proxy listener and gets the status from the trailers. Needs python3 with
/// grpcio, so it runs on request:
/// `cargo test -p webprobe-engine-base --lib grpc_client_interop -- --ignored`.
#[test]
#[ignore = "needs python3 with grpcio"]
fn grpc_client_interop_through_the_proxy() {
    use base64::Engine as _;
    let mut shared = Shared::in_memory();
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca.clone());
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let upstream_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let upstream_thread = std::thread::spawn(move || grpc_origin(upstream, upstream_config));
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let proxy_shared = shared.clone();
    std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(proxy_shared, stream);
    });
    let dir = std::env::temp_dir().join(format!("wp-grpc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = dir.join("ca.pem");
    let b64 = base64::engine::general_purpose::STANDARD.encode(ca.as_ref());
    let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).unwrap());
        text.push('\n');
    }
    text.push_str("-----END CERTIFICATE-----\n");
    std::fs::write(&pem, text).unwrap();
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../qa/f27-grpc-2026-12-11/grpc_client.py");
    let out = std::process::Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg(proxy_port.to_string())
        .arg(upstream_port.to_string())
        .arg(&pem)
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("grpc_proxy")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("grpcio: {stdout}{}", String::from_utf8_lossy(&out.stderr));
    upstream_thread.join().unwrap();
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(v["code"], "OK", "{v}");
    assert_eq!(v["response"], "0807", "{v}");
    let history = shared.history.snapshot();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].path, "/demo.Echo/Say");
}

/// F-27 slice 1, replay (#1318): a gRPC request sent the way Repeater sends
/// (an HTTP/1.1 message to an h2 origin) gets the response with its
/// trailers, as a chunked body's trailer section the Pretty view reads.
#[test]
fn a_replayed_grpc_request_keeps_the_trailers() {
    let mut shared = Shared::in_memory();
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = upstream.local_addr().unwrap().port();
    let config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let origin = std::thread::spawn(move || grpc_origin(upstream, config));
    let mut request = format!(
        "POST /demo.Echo/Say HTTP/2\r\nHost: localhost:{port}\r\nContent-Type: application/grpc\r\nTe: trailers\r\nContent-Length: 8\r\n\r\n"
    )
    .into_bytes();
    request.extend([0, 0, 0, 0, 3, 0x08, 0x96, 0x01]);
    let r = send_tls_raw(&shared, "localhost", port, &request);
    origin.join().unwrap();
    let resp = r.resp.unwrap_or_else(|| panic!("{:?}", r.error));
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/2 200"), "{text}");
    assert!(text.contains("Transfer-Encoding: chunked\r\n"), "{text}");
    assert!(
        !text.to_ascii_lowercase().contains("content-length"),
        "{text}"
    );
    let mut expected = b"7\r\n".to_vec();
    expected.extend([0, 0, 0, 0, 2, 0x08, 0x07]);
    expected.extend(b"\r\n0\r\ngrpc-status: 0\r\ngrpc-message: ok\r\n\r\n");
    assert!(resp.ends_with(&expected), "{text}");
    assert_eq!(r.protocol, "HTTP/2", "the exchange used h2");
}

/// Proxy > Response modification rules: the client gets the rewritten
/// page, history keeps the response as the server sent it as the original.
#[test]
fn response_modification_rewrites_what_the_client_gets() {
    use std::io::{Read, Write};
    let shared = Shared::in_memory();
    set_response_modification(
        &shared,
        webprobe_analysis::response_mod::ResponseModification {
            unhide_hidden_form_fields: true,
            remove_secure_flag_from_cookies: true,
            ..Default::default()
        },
    );
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let uport = upstream.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = upstream.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = r#"<form><input type="hidden" name="csrf" value="1"></form>"#;
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: s=1; Secure\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let client_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = std::net::TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
    let (mut accepted, _) = client_listener.accept().unwrap();
    let req = format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{uport}\r\n\r\n").into_bytes();
    engine::upstream_and_deliver(
        &shared,
        &mut accepted,
        req,
        uport,
        false,
        ReqState::default(),
        None,
    );
    drop(accepted);
    let mut got = String::new();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = client.read_to_string(&mut got);
    assert!(
        got.contains(r#"<input type="text" name="csrf" value="1">"#),
        "{got}"
    );
    assert!(got.contains("Set-Cookie: s=1\r\n"), "{got}");
    let (head, body) = got.split_once("\r\n\r\n").unwrap();
    assert!(
        head.contains(&format!("Content-Length: {}", body.len())),
        "{head}"
    );
    let e = shared.history.snapshot().last().cloned().unwrap();
    let text = |b: &webprobe_support::body::Body| String::from_utf8_lossy(b).into_owned();
    assert!(text(e.resp_raw.as_ref().unwrap()).contains(r#"type="text""#));
    let orig = text(e.orig_resp.as_ref().expect("original response kept"));
    assert!(
        orig.contains(r#"type="hidden""#) && orig.contains("s=1; Secure"),
        "{orig}"
    );
}

/// Burp's default: `Proxy-*` headers and encodings the proxy cannot decode
/// are removed from an incoming request before the server or history see it.
#[test]
fn incoming_proxy_headers_and_unsupported_encodings_are_stripped() {
    let shared = Shared::in_memory();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let ot = std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = read_request_head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        req
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let pt = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "GET http://127.0.0.1:{origin_port}/p HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nProxy-Connection: keep-alive\r\nAccept-Encoding: gzip, sdch\r\n\r\n"
    );
    client.write_all(req.as_bytes()).unwrap();
    let mut resp = Vec::new();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    client.read_to_end(&mut resp).unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
    let upstream = String::from_utf8_lossy(&ot.join().unwrap()).into_owned();
    assert!(
        !upstream.to_ascii_lowercase().contains("proxy-connection"),
        "{upstream}"
    );
    assert!(upstream.contains("Accept-Encoding: gzip\r\n"), "{upstream}");
    pt.join().unwrap();
    let e = shared.history.snapshot().last().cloned().unwrap();
    let shown = String::from_utf8_lossy(&e.req_raw).into_owned();
    assert!(
        !shown.contains("Proxy-Connection") && !shown.contains("sdch"),
        "{shown}"
    );
}

/// Proxy > Miscellaneous: with logging off nothing is recorded; with
/// out-of-scope logging off only in-scope exchanges are; and
/// `Connection: close` on responses closes the client's connection.
#[test]
fn proxy_logging_and_connection_close_switches() {
    use std::io::Read;
    // `include`: Some(true) puts the origin in scope, Some(false) another
    // host, None leaves the scope empty.
    let run = |edits: IncomingRequestEdits, include: Option<bool>| -> (usize, String) {
        let shared = Shared::in_memory();
        set_incoming_request_edits(&shared, edits);
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let rule = match include {
            Some(true) => Some(format!("http://127.0.0.1:{origin_port}/")),
            Some(false) => Some("http://elsewhere.example/".to_string()),
            None => None,
        };
        if let Some(rule) = rule {
            let _ = shared.scope.lock().add_url(&rule, true);
        }
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = origin.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                while !read_request_head(&mut s).is_empty() {
                    if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .is_err()
                    {
                        break;
                    }
                }
            }
        });
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let sh = shared.clone();
        let served = std::thread::spawn(move || {
            let (s, _) = proxy.accept().unwrap();
            handle_conn(sh, s);
        });
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            client,
            "GET http://127.0.0.1:{origin_port}/in/page HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut wire = Vec::new();
        let _ = client.read_to_end(&mut wire);
        served.join().unwrap();
        (
            shared.history.len(),
            String::from_utf8_lossy(&wire).to_ascii_lowercase(),
        )
    };
    let (rows, wire) = run(IncomingRequestEdits::default(), None);
    assert_eq!(rows, 1);
    assert!(wire.ends_with("ok"), "{wire}");
    let (rows, wire) = run(
        IncomingRequestEdits {
            disable_logging: true,
            ..Default::default()
        },
        None,
    );
    assert_eq!(rows, 0, "nothing is recorded");
    assert!(
        wire.ends_with("ok"),
        "the response is still delivered: {wire}"
    );
    let out_of_scope_off = IncomingRequestEdits {
        disable_out_of_scope_logging: true,
        ..Default::default()
    };
    let (rows, _) = run(out_of_scope_off, Some(false));
    assert_eq!(rows, 0, "out of scope: not recorded");
    let (rows, _) = run(out_of_scope_off, Some(true));
    assert_eq!(rows, 1, "in scope: recorded");
    let (_, wire) = run(
        IncomingRequestEdits {
            connection_close_on_responses: true,
            ..Default::default()
        },
        None,
    );
    assert!(wire.contains("connection: close"), "{wire}");
}

/// Burp's `proxy.miscellaneous.use_http1_keep_alive` (on by default): two
/// requests on one browser connection use one connection to the server,
/// and the browser's connection stays open between them. With the switch
/// off each request has a connection of its own and the response says
/// `Connection: close`. The project's own HTTP/1 keep-alive (off) is left
/// alone: it is for the other tools.
#[test]
fn the_proxy_keeps_connections_alive_by_default() {
    use std::io::Read;
    let run = |keep: bool| -> (usize, Vec<String>) {
        let shared = Shared::in_memory();
        set_incoming_request_edits(
            &shared,
            IncomingRequestEdits {
                use_http1_keep_alive: keep,
                ..Default::default()
            },
        );
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = connections.clone();
        std::thread::spawn(move || {
            loop {
                let Ok((mut s, _)) = origin.accept() else {
                    break;
                };
                seen.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    loop {
                        let r = read_request_head(&mut s);
                        if r.is_empty() {
                            break;
                        }
                        let close = String::from_utf8_lossy(&r)
                            .to_ascii_lowercase()
                            .contains("connection: close");
                        let head = if close {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        };
                        if s.write_all(head.as_bytes()).is_err() || close {
                            break;
                        }
                    }
                });
            }
        });
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let sh = shared.clone();
        std::thread::spawn(move || {
            while let Ok((s, _)) = proxy.accept() {
                let sh = sh.clone();
                std::thread::spawn(move || handle_conn(sh, s));
            }
        });
        let mut heads = Vec::new();
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        for path in ["/a", "/b"] {
            let request = format!(
                "GET http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
            );
            if client.write_all(request.as_bytes()).is_err() {
                client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
                client.write_all(request.as_bytes()).unwrap();
            }
            let head = match read_response_head(&mut client) {
                Ok(h) if !h.is_empty() => h,
                // The proxy closed the first connection: a browser reconnects.
                _ => {
                    client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
                    client
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    client.write_all(request.as_bytes()).unwrap();
                    read_response_head(&mut client).expect("a response after reconnecting")
                }
            };
            let mut body = [0u8; 2];
            client.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"ok");
            heads.push(String::from_utf8_lossy(&head).to_ascii_lowercase());
        }
        // The row is stored after the response has gone to the client.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while shared.history.len() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(shared.history.len(), 2);
        (connections.load(Ordering::SeqCst), heads)
    };
    let (connections, heads) = run(true);
    assert_eq!(connections, 1, "both requests on one server connection");
    assert!(
        heads.iter().all(|h| !h.contains("connection: close")),
        "the browser's connection stays open: {heads:?}"
    );
    let (connections, heads) = run(false);
    assert_eq!(connections, 2, "a server connection per request");
    assert!(
        heads.iter().all(|h| h.contains("connection: close")),
        "each response closes the browser's connection: {heads:?}"
    );
    assert!(IncomingRequestEdits::default().use_http1_keep_alive);
}

/// proxy.miscellaneous.suppress_burp_error_messages_in_browser: an
/// unreachable server closes the client's connection with no error page;
/// by default the proxy answers 502.
#[test]
fn suppressed_error_messages_close_the_connection_silently() {
    use std::io::Read;
    let run = |suppress: bool| -> Vec<u8> {
        let shared = Shared::in_memory();
        set_incoming_request_edits(
            &shared,
            IncomingRequestEdits {
                suppress_error_messages: suppress,
                ..Default::default()
            },
        );
        // A name that never resolves (RFC 6761). Not a freed port: the OS
        // can hand that to another test's listener.
        let port = 80;
        let client_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client =
            std::net::TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
        let (mut accepted, _) = client_listener.accept().unwrap();
        let req = b"GET /x HTTP/1.1\r\nHost: no-such-host.invalid\r\n\r\n".to_vec();
        engine::upstream_and_deliver(
            &shared,
            &mut accepted,
            req,
            port,
            false,
            ReqState::default(),
            None,
        );
        drop(accepted);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut got = Vec::new();
        let _ = client.read_to_end(&mut got);
        assert_eq!(
            shared.history.len(),
            1,
            "the failed exchange is still recorded"
        );
        got
    };
    let shown = String::from_utf8_lossy(&run(false)).into_owned();
    assert!(shown.starts_with("HTTP/1.1 502"), "{shown:?}");
    assert!(run(true).is_empty());
}

/// #1455: a server that takes the request and closes without a byte. The
/// client is told, and history has the request without a response, not with
/// an empty one.
#[test]
fn a_server_that_closes_without_an_answer_is_reported_to_the_client() {
    use std::io::Read;
    let shared = Shared::in_memory();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = origin.local_addr().unwrap().port();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = origin.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = read_request_head(&mut s);
        }
    });
    let clients = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(clients.local_addr().unwrap()).unwrap();
    let (mut accepted, _) = clients.accept().unwrap();
    let req = format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes();
    engine::upstream_and_deliver(
        &shared,
        &mut accepted,
        req,
        port,
        false,
        ReqState::default(),
        None,
    );
    drop(accepted);
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut got = String::new();
    client.read_to_string(&mut got).unwrap();
    assert!(got.starts_with("HTTP/1.1 502"), "{got:?}");
    assert!(got.contains("without a response"), "{got:?}");
    let rows = shared.history.snapshot();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].resp_raw.is_none());
}

/// Proxy > Miscellaneous: HTTP/1.0 towards the server and towards the
/// client. The server sees an HTTP/1.0 request line; the client gets an
/// HTTP/1.0 status line, the chunked body whole with its length, and a
/// closed connection although it asked to keep it.
#[test]
fn proxy_http10_switches_change_both_wires() {
    use std::io::Read;
    let shared = Shared::in_memory();
    set_incoming_request_edits(
        &shared,
        IncomingRequestEdits {
            http10_to_server: true,
            http10_to_client: true,
            ..Default::default()
        },
    );
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let (seen_tx, seen_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = origin.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let head = read_request_head(&mut s);
            if head.is_empty() {
                continue;
            }
            let _ = seen_tx.send(String::from_utf8_lossy(&head).into_owned());
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            );
        }
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let sh = shared.clone();
    let served = std::thread::spawn(move || {
        let (s, _) = proxy.accept().unwrap();
        handle_conn(sh, s);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "GET http://127.0.0.1:{origin_port}/p HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    )
    .unwrap();
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).expect("the proxy closes");
    served.join().unwrap();
    let wire = String::from_utf8_lossy(&wire).into_owned();
    let sent = seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(sent.starts_with("GET /p HTTP/1.0\r\n"), "{sent}");
    assert!(wire.starts_with("HTTP/1.0 200 OK\r\n"), "{wire}");
    assert!(wire.ends_with("\r\n\r\nabcde"), "{wire}");
    let low = wire.to_ascii_lowercase();
    assert!(low.contains("content-length: 5"), "{wire}");
    assert!(!low.contains("transfer-encoding"), "{wire}");
}

/// `ssl.negotiation`: a custom protocol list decides what the handshake
/// agrees on, and enforced upstream trust refuses a certificate no root
/// vouches for. Burp's defaults accept it.
#[test]
fn tls_negotiation_settings_shape_the_handshake() {
    use webprobe_support::tls::{NamedRow, TlsNegotiation};
    let shared = Shared::in_memory();
    let server_config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"http/1.1".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let conn = ServerConnection::new(server_config.clone()).unwrap();
            let mut tls = StreamOwned::new(conn, stream);
            // A refused handshake ends here.
            let mut head = [0u8; 1024];
            if !matches!(std::io::Read::read(&mut tls, &mut head), Ok(n) if n > 0) {
                continue;
            }
            let version = format!("{:?}", tls.conn.protocol_version().unwrap());
            let _ = tls.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{version}",
                    version.len()
                )
                .as_bytes(),
            );
        }
    });
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let send = || {
        let up = send_tls_raw(&shared, "localhost", port, request);
        up.resp
            .map(|r| String::from_utf8_lossy(&r).to_string())
            .ok_or(up.error.unwrap_or_default())
    };
    let plain = send().expect("Burp's defaults accept the test certificate");
    assert!(plain.ends_with("TLSv1_3"), "{plain}");
    set_tls_negotiation(
        &shared,
        TlsNegotiation {
            tls_negotiation_behavior: "use_custom".into(),
            enabled_protocols: vec![NamedRow {
                enabled: true,
                name: "TLSv1.2".into(),
            }],
            ..Default::default()
        },
    )
    .unwrap();
    let narrowed = send().expect("TLS 1.2 alone still connects");
    assert!(narrowed.ends_with("TLSv1_2"), "{narrowed}");
    set_tls_negotiation(
        &shared,
        TlsNegotiation {
            enforce_upstream_trust: true,
            ..Default::default()
        },
    )
    .unwrap();
    let refused = send();
    assert!(
        refused.is_err(),
        "an unknown issuer must be refused: {refused:?}"
    );
    server.join().unwrap();
    // Settings that leave nothing to negotiate with are refused and the
    // ones in force stay.
    let none = TlsNegotiation {
        tls_negotiation_behavior: "use_custom".into(),
        enabled_protocols: vec![NamedRow {
            enabled: true,
            name: "SSLv3".into(),
        }],
        ..Default::default()
    };
    assert!(set_tls_negotiation(&shared, none.clone()).is_err());
    assert!(tls_negotiation(&shared).enforce_upstream_trust);
    // From a project file the same settings are kept for the next save,
    // and what the file said about trust stays in force.
    let from_file = TlsNegotiation {
        enforce_upstream_trust: true,
        ..none
    };
    assert!(restore_tls_negotiation(&shared, from_file.clone()).is_some());
    assert_eq!(tls_negotiation(&shared), from_file);
    assert!(
        !Arc::ptr_eq(&fallback_tls_config(&shared), &shared.egress.tls_upstream),
        "the accept-anything default must not be what such a project runs on"
    );
    assert!(restore_tls_negotiation(&shared, TlsNegotiation::default()).is_none());
    assert!(Arc::ptr_eq(
        &fallback_tls_config(&shared),
        &shared.egress.tls_upstream
    ));
}

/// TLS pass through, "Automatically add entries on client TLS negotiation
/// failure": a client that refuses the proxy's certificate gets its host
/// added, and only with the switch on.
#[test]
fn a_client_that_refuses_the_certificate_is_passed_through_next_time() {
    let run = |auto_add: bool| -> Vec<String> {
        let shared = Shared::in_memory();
        set_incoming_request_edits(
            &shared,
            IncomingRequestEdits {
                tls_pass_through_auto_add: auto_add,
                ..Default::default()
            },
        );
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let proxy_shared = shared.clone();
        let proxy_thread = std::thread::spawn(move || {
            let (stream, _) = proxy.accept().unwrap();
            handle_conn(proxy_shared, stream);
        });
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(b"CONNECT pinned.test:443 HTTP/1.1\r\nHost: pinned.test:443\r\n\r\n")
            .unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            client.read_exact(&mut byte).unwrap();
            answer.push(byte[0]);
        }
        // Trusts nothing: the proxy's certificate is refused with an alert.
        let config = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth(),
        );
        let conn =
            ClientConnection::new(config, ServerName::try_from("pinned.test").unwrap()).unwrap();
        let mut tls = StreamOwned::new(conn, client);
        assert!(tls.write_all(b"GET / HTTP/1.1\r\n\r\n").is_err());
        drop(tls);
        proxy_thread.join().unwrap();
        shared.egress.tls_bypass.lock().clone()
    };
    // The port of the failed connection is part of the entry: the host's
    // other ports stay read.
    assert_eq!(run(true), ["pinned.test:443"]);
    assert!(tls_pass::passes(&run(true), "pinned.test", 443));
    assert!(!tls_pass::passes(&run(true), "pinned.test", 8443));
    assert!(run(false).is_empty());
}

/// TLS pass through: an entry with a port tunnels that port alone, and an
/// address range tunnels the address the client named, never a name.
#[test]
fn an_entry_with_a_port_or_an_address_range_tunnels_only_what_it_names() {
    let tunnelled = |line: &str, host: &'static str| -> bool {
        let shared = Shared::in_memory();
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let line = line.replace("PORT", &port.to_string()).replace(
            "OTHER",
            &(if port == 65535 { 1 } else { port + 1 }).to_string(),
        );
        shared.egress.tls_bypass.lock().push(line);
        let (client, served) = socket_pair();
        let proxy = std::thread::spawn(move || {
            handle_connect_pending(shared, served, host.into(), port, b"\x16hello".to_vec());
        });
        // Decrypting, the proxy answers the broken handshake itself and
        // connects to nobody.
        client.shutdown(std::net::Shutdown::Write).unwrap();
        server.set_nonblocking(true).unwrap();
        let reached = loop {
            let done = proxy.is_finished();
            if server.accept().is_ok() {
                break true;
            }
            if done {
                break false;
            }
            std::thread::park_timeout(Duration::from_millis(5));
        };
        proxy.join().unwrap();
        reached
    };
    assert!(tunnelled("localhost", "localhost"));
    assert!(tunnelled("localhost:PORT", "localhost"));
    assert!(!tunnelled("localhost:OTHER", "localhost"));
    assert!(tunnelled("*:PORT", "localhost"));
    assert!(tunnelled("127.0.0.0/8", "127.0.0.1"));
    assert!(tunnelled("127.0.0.0/8:PORT", "127.0.0.1"));
    assert!(!tunnelled("127.0.0.0/8:OTHER", "127.0.0.1"));
    assert!(!tunnelled("10.1.0.0/16", "127.0.0.1"));
    // A name is not resolved to compare it with a range.
    assert!(!tunnelled("127.0.0.0/8", "localhost"));
    assert!(!tunnelled("not a line", "localhost"));
}

/// TLS pass through, "Apply to out-of-scope items": a host that can hold
/// nothing in scope is tunnelled as it is, and only while out-of-scope items
/// are not logged and no rule needs to read the request.
#[test]
fn a_host_out_of_scope_is_tunnelled_only_when_nothing_needs_its_requests() {
    type Change<'a> = &'a dyn Fn(&Shared, &mut IncomingRequestEdits);
    let tunnelled_to = |host: &'static str, change: Change<'_>, rule: &str| -> bool {
        let shared = Shared::in_memory();
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        *shared.scope.lock() = ScopeRules::new(vec![ScopeRule::include(
            rule.replace("PORT", &port.to_string()),
            false,
        )]);
        let mut edits = IncomingRequestEdits {
            disable_out_of_scope_logging: true,
            ..Default::default()
        };
        change(&shared, &mut edits);
        set_incoming_request_edits(&shared, edits);
        let (client, served) = socket_pair();
        let proxy = std::thread::spawn(move || {
            handle_connect_pending(shared, served, host.into(), port, b"\x16hello".to_vec());
        });
        // Decrypting, the proxy answers the broken handshake itself and
        // connects to nobody.
        client.shutdown(std::net::Shutdown::Write).unwrap();
        server.set_nonblocking(true).unwrap();
        let reached = loop {
            let done = proxy.is_finished();
            // Dropping the server's side ends the tunnel.
            if server.accept().is_ok() {
                break true;
            }
            if done {
                break false;
            }
            std::thread::park_timeout(Duration::from_millis(5));
        };
        proxy.join().unwrap();
        reached
    };
    let tunnelled = |change: Change<'_>, rule: &str| tunnelled_to("localhost", change, rule);
    let as_is = |_: &Shared, _: &mut IncomingRequestEdits| {};
    assert!(tunnelled(&as_is, "https://app.example/"));
    assert!(!tunnelled(&as_is, "https://localhost:PORT/admin"));
    // The Host header of a request can name a host that is in scope.
    assert!(!tunnelled_to("127.0.0.1", &as_is, "https://app.example/"));
    assert!(!tunnelled_to("[127.0.0.1]", &as_is, "https://app.example/"));
    assert!(!tunnelled(&as_is, "app.example"), "may match any host");
    assert!(!tunnelled(
        &|_, e| e.tls_pass_through_out_of_scope = false,
        "https://app.example/"
    ));
    assert!(!tunnelled(
        &|_, e| e.disable_out_of_scope_logging = false,
        "https://app.example/"
    ));
    let drops = |shared: &Shared, _: &mut IncomingRequestEdits| {
        set_out_of_scope_requests(
            shared,
            OutOfScopeRequests {
                drop_all: true,
                ..Default::default()
            },
        );
    };
    assert!(!tunnelled(&drops, "https://app.example/"));
}

/// The tunnels to one host are named once in the event log, and one that is
/// open when its host comes into scope ends: what the client sends next does
/// not go past the history.
#[test]
fn an_out_of_scope_tunnel_ends_when_its_host_comes_into_scope() {
    const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
    let shared = Shared::in_memory();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let include = |url: String| ScopeRules::new(vec![ScopeRule::include(url, false)]);
    *shared.scope.lock() = include("https://app.example/".to_string());
    set_incoming_request_edits(
        &shared,
        IncomingRequestEdits {
            disable_out_of_scope_logging: true,
            ..Default::default()
        },
    );
    let open = || {
        let (mut client, served) = socket_pair();
        let sh = shared.clone();
        let proxy = std::thread::spawn(move || {
            handle_connect_pending(sh, served, "localhost".into(), port, b"\x16one".to_vec());
        });
        let (mut upstream, _) = server.accept().unwrap();
        for s in [&client, &upstream] {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        }
        let mut head = [0u8; ESTABLISHED.len()];
        client.read_exact(&mut head).unwrap();
        assert_eq!(head, ESTABLISHED);
        let mut first = [0u8; 4];
        upstream.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"\x16one");
        (client, upstream, proxy)
    };
    let (mut client, mut upstream, proxy) = open();
    let (other_client, other_upstream, other_proxy) = open();
    let mut buf = [0u8; 4];
    client.write_all(b"more").unwrap();
    upstream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"more");
    let events = shared.events.lock().clone();
    let named = events.iter().filter(|l| l.contains("pass-through tunnel"));
    assert_eq!(named.count(), 1, "{events:?}");

    *shared.scope.lock() = include(format!("https://localhost:{port}/"));
    client.write_all(b"late").unwrap();
    assert_eq!(client.read(&mut buf).unwrap(), 0, "closed to the client");
    assert_eq!(upstream.read(&mut buf).unwrap(), 0, "not passed on");
    proxy.join().unwrap();
    drop((other_client, other_upstream));
    other_proxy.join().unwrap();
}

/// "Set Connection header on incoming requests": on, the server sees the
/// proxy's header; off, the client's request goes as sent.
#[test]
fn the_connection_header_switch_decides_what_the_server_sees() {
    let run = |set: bool| -> String {
        let shared = Shared::in_memory();
        set_incoming_request_edits(
            &shared,
            IncomingRequestEdits {
                set_connection_header_on_requests: set,
                ..Default::default()
            },
        );
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            let (mut s, _) = origin.accept().unwrap();
            let head = read_request_head(&mut s);
            let _ = seen_tx.send(String::from_utf8_lossy(&head).to_ascii_lowercase());
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let proxy_shared = shared.clone();
        std::thread::spawn(move || {
            let (stream, _) = proxy.accept().unwrap();
            handle_conn(proxy_shared, stream);
        });
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        write!(
            client,
            "GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        )
        .unwrap();
        seen_rx.recv_timeout(Duration::from_secs(5)).unwrap()
    };
    assert!(run(true).contains("connection: keep-alive"));
    assert!(!run(false).contains("connection:"));
}

/// Bytes that are not UTF-8 and other names in `Connection` reach the server
/// as the client sent them (#1821).
#[test]
fn the_proxy_forwards_the_head_byte_for_byte() {
    let shared = Shared::in_memory();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let (seen_tx, seen_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        let _ = seen_tx.send(read_request_head(&mut s));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    });
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (stream, _) = proxy.accept().unwrap();
        handle_conn(shared, stream);
    });
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    let mut request = format!("GET http://127.0.0.1:{origin_port}").into_bytes();
    // The Host header names the target, before the URL does.
    request.extend_from_slice(b"/caf\xE9?x=\xFF HTTP/1.1\r\n");
    request.extend_from_slice(format!("Host: 127.0.0.1:{origin_port}\r\n").as_bytes());
    request.extend_from_slice(b"X-Name: Jos\xE9\r\nConnection: close, X-Real-IP\r\n\r\n");
    client.write_all(&request).unwrap();
    let seen = seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let holds = |part: &[u8]| util::find_sub(&seen, part).is_some();
    let shown = String::from_utf8_lossy(&seen);
    assert!(
        seen.starts_with(b"GET /caf\xE9?x=\xFF HTTP/1.1\r\n"),
        "{shown}"
    );
    assert!(holds(b"\r\nX-Name: Jos\xE9\r\n"), "{shown}");
    assert!(holds(b", X-Real-IP\r\n"), "{shown}");
}

// ---------- #1765: a stop cuts every kind of HTTP/2 send short ----------

/// What the test origin does with one HTTP/2 request.
#[derive(Clone, Copy, PartialEq)]
enum H2Reply {
    /// `200` with no body.
    Ok,
    /// RST_STREAM REFUSED_STREAM: never processed, safe to send again.
    Refuse,
    /// Nothing, with the connection held open.
    Silent,
}

/// An HTTP/2 origin that serves one connection per entry of `script`, each
/// answering its requests in turn. `asked` hears of every request.
fn scripted_h2_origin(
    listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
    script: Vec<Vec<H2Reply>>,
    asked: std::sync::mpsc::Sender<H2Reply>,
) {
    let mut held = Vec::new();
    for replies in script {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), stream);
        let mut preface = [0u8; 24];
        tls.read_exact(&mut preface).unwrap();
        tls.write_all(&h2_frame(0x4, 0, 0, &[])).unwrap();
        let mut enc = hpack::Encoder::new();
        for reply in replies {
            let sid = loop {
                let (ty, _, stream, _) = read_frame(&mut tls);
                if ty == 0x1 {
                    break stream;
                }
            };
            match reply {
                H2Reply::Ok => {
                    let head = enc.encode(vec![(b":status".as_ref(), b"200".as_ref())]);
                    tls.write_all(&h2_frame(0x1, 0x4 | 0x1, sid, &head))
                        .unwrap();
                }
                H2Reply::Refuse => tls
                    .write_all(&h2_frame(0x3, 0, sid, &7u32.to_be_bytes()))
                    .unwrap(),
                H2Reply::Silent => {}
            }
            tls.flush().unwrap();
            asked.send(reply).unwrap();
        }
        held.push(tls);
    }
    // Hold the silent connection until the client gives it up. What still
    // arrives on it, such as the answer to the settings, does not end it.
    if let Some(mut tls) = held.pop() {
        let mut rest = [0u8; 64];
        while tls.read(&mut rest).is_ok_and(|n| n > 0) {}
    }
}

/// Send `sends` requests as the scanner to an origin playing `script`; the
/// last is left without an answer, and an abort must end it.
fn abort_ends_the_last_h2_send(script: Vec<Vec<H2Reply>>, sends: usize) {
    let mut shared = Shared::in_memory();
    let ca = shared.mitm.ca_der();
    Arc::get_mut(&mut shared).unwrap().egress.tls_upstream = client_config(ca);
    shared
        .conn
        .http2
        .store(true, std::sync::atomic::Ordering::SeqCst);
    shared
        .conn
        .keep_alive
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec()])
        .unwrap();
    let (tx, asked) = std::sync::mpsc::channel();
    let origin = std::thread::spawn(move || scripted_h2_origin(listener, config, script, tx));
    let sender = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            let _tool = crate::net::tool_scope("Scanner");
            let ctx = crate::net::SendContext::capture();
            let req = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
            (0..sends)
                .map(|_| {
                    crate::net::conn_reuse::send_tls_inner(
                        &shared,
                        &ctx,
                        "localhost",
                        port,
                        req.as_bytes(),
                        None,
                    )
                    .map(|answered| answered.1)
                })
                .collect::<Vec<_>>()
        })
    };
    while asked.recv_timeout(Duration::from_secs(20)).unwrap() != H2Reply::Silent {}
    let t0 = std::time::Instant::now();
    assert!(
        crate::net::send_abort::abort_scanner_sends(&shared) > 0,
        "the send in flight is registered"
    );
    let results = sender.join().unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "cut short, not left to the read timeout: {:?}",
        t0.elapsed()
    );
    let (last, before) = results.split_last().unwrap();
    assert!(last.is_err(), "{last:?}");
    assert!(
        before.iter().all(|r| r.as_ref() == Ok(&"HTTP/2")),
        "{before:?}"
    );
    assert_eq!(
        crate::net::send_abort::abort_scanner_sends(&shared),
        0,
        "every send deregistered"
    );
    origin.join().unwrap();
}

/// The second request goes out on the pooled connection of the first.
#[test]
fn a_stop_cuts_a_send_on_a_pooled_h2_connection_short() {
    abort_ends_the_last_h2_send(vec![vec![H2Reply::Ok, H2Reply::Silent]], 2);
}

/// The server refuses the first stream, so the request is sent again on a
/// connection of its own, and that one gets no answer.
#[test]
fn a_stop_cuts_the_retry_of_a_refused_h2_send_short() {
    abort_ends_the_last_h2_send(vec![vec![H2Reply::Refuse], vec![H2Reply::Silent]], 1);
}

/// #1770: the listeners of a settings file, on real sockets: the ones that
/// are on accept, the ones that are off keep their row, and switching one
/// takes effect on the running proxy.
#[test]
fn listeners_from_a_file_run_as_the_file_says() {
    let shared = Shared::in_memory();
    let (main, extra, off) = (free_port(), free_port(), free_port());
    let options = crate::burp_config::ProxyListener {
        port: main,
        others: vec![
            ListenerSpec::new("127.0.0.1", extra),
            ListenerSpec {
                enabled: false,
                ..ListenerSpec::new("127.0.0.1", off)
            },
        ],
        ..Default::default()
    };
    options.apply(&shared).unwrap();
    start_proxy(shared.clone());
    let running = |want: [bool; 3]| {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let now: Vec<bool> = listener_status(&shared).iter().map(|s| s.1).collect();
            if now == want {
                break;
            }
            assert!(Instant::now() < end, "{now:?}, not {want:?}");
            std::thread::park_timeout(Duration::from_millis(20));
        }
        for (port, on) in [main, extra, off].into_iter().zip(want) {
            let up = TcpStream::connect(("127.0.0.1", port)).is_ok();
            assert_eq!(up, on, "port {port}");
        }
    };
    running([true, true, false]);
    assert_eq!(crate::burp_config::ProxyListener::of(&shared), options);
    set_listener_enabled(&shared, 2, true).unwrap();
    set_listener_enabled(&shared, 0, false).unwrap();
    running([false, true, true]);
    set_listener_enabled(&shared, 0, true).unwrap();
    set_listener_enabled(&shared, 1, false).unwrap();
    running([true, false, true]);
}
