//! UG-3: the HTTP/2 switch (`http.http2.enable_http2`) governs what the
//! upstream TLS handshake offers, for the proxy and the tools alike.

use super::*;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const H1: &[&str] = &["http/1.1"];
const H2: &[&str] = &["h2"];
const BOTH: &[&str] = &["h2", "http/1.1"];
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

/// The ALPN list of each connection the lab accepted, in order.
type Offers = Arc<Mutex<Vec<Vec<String>>>>;

/// A loopback TLS server that would rather speak h2: it records the ALPN
/// list of every ClientHello, then serves whichever protocol was agreed.
fn alpn_lab(shared: &Shared) -> (u16, Offers) {
    let config = shared
        .mitm
        .server_config_with_alpn("localhost", vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let offers: Offers = Default::default();
    let record = offers.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (config, record) = (config.clone(), record.clone());
            std::thread::spawn(move || serve_one(stream, config, &record));
        }
    });
    (port, offers)
}

fn serve_one(mut stream: TcpStream, config: Arc<rustls::ServerConfig>, record: &Offers) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut acceptor = rustls::server::Acceptor::default();
    let accepted = loop {
        if !matches!(acceptor.read_tls(&mut stream), Ok(n) if n > 0) {
            return;
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => {}
            Err(_) => return,
        }
    };
    let offered: Vec<String> = accepted
        .client_hello()
        .alpn()
        .map(|list| {
            list.map(|p| String::from_utf8_lossy(p).into_owned())
                .collect()
        })
        .unwrap_or_default();
    record.lock().push(offered);
    let Ok(conn) = accepted.into_connection(config) else {
        return;
    };
    let mut tls = StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        if tls.conn.complete_io(&mut tls.sock).is_err() {
            return;
        }
    }
    if tls.conn.alpn_protocol() == Some(b"h2".as_slice()) {
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(50)));
        let handler: webprobe_h2::h2_server::Handler = Arc::new(|_request, mut out| {
            let _ = out.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        webprobe_h2::h2_server::serve(&mut tls, handler);
        return;
    }
    // HTTP/1.1, kept open so a client may pool the connection.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while tls.read_exact(&mut byte).is_ok() {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            head.clear();
            if tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .and_then(|()| tls.flush())
                .is_err()
            {
                return;
            }
        }
    }
}

fn set_http2(shared: &Shared, on: bool) {
    shared.conn.http2.store(on, Ordering::SeqCst);
}

/// A send context pinned to HTTP/2 or HTTP/1.1, as a Repeater tab or an
/// extension's `HttpMode` pins one.
fn pinned(h2: bool) -> SendContext {
    SendContext::capture().with_http2(Some(Http2Choice {
        want_h2: Some(h2),
        strip_connection: true,
        force_h2: false,
        force_h3: false,
        reuse: Default::default(),
    }))
}

/// Send one request and return the protocol it went over.
fn send(shared: &Shared, ctx: &SendContext, port: u16) -> &'static str {
    let up = send_tls_raw_with(shared, ctx, "127.0.0.1", port, REQUEST, None);
    assert!(up.resp.is_some(), "no response: {:?}", up.error);
    up.protocol
}

#[test]
fn a_tool_send_offers_h2_while_the_switch_is_on() {
    let shared = Shared::in_memory();
    let (port, offers) = alpn_lab(&shared);
    assert_eq!(send(&shared, &SendContext::capture(), port), "HTTP/2");
    assert_eq!(*offers.lock(), [BOTH]);
}

#[test]
fn a_tool_send_does_not_offer_h2_while_the_switch_is_off() {
    let shared = Shared::in_memory();
    set_http2(&shared, false);
    let (port, offers) = alpn_lab(&shared);
    assert_eq!(send(&shared, &SendContext::capture(), port), "HTTP/1.1");
    assert_eq!(*offers.lock(), [H1]);
}

#[test]
fn a_send_that_asks_for_http2_still_offers_it_while_the_switch_is_off() {
    let shared = Shared::in_memory();
    set_http2(&shared, false);
    let (port, offers) = alpn_lab(&shared);
    assert_eq!(send(&shared, &pinned(true), port), "HTTP/2");
    assert_eq!(*offers.lock(), [H2]);
}

#[test]
fn pooled_connections_never_cross_between_http1_and_http2_sends() {
    let shared = Shared::in_memory();
    crate::scan_config::set_keep_alive(&shared, true);
    let (port, offers) = alpn_lab(&shared);
    let plain = SendContext::capture();
    assert_eq!(send(&shared, &plain, port), "HTTP/2");
    // The pooled h2 connection is not used once the switch is off.
    set_http2(&shared, false);
    assert_eq!(send(&shared, &plain, port), "HTTP/1.1");
    // Nor is the pooled HTTP/1.1 one for a send that asks for h2.
    assert_eq!(send(&shared, &pinned(true), port), "HTTP/2");
    assert_eq!(*offers.lock(), [BOTH, H1, H2]);
}

/// One wss upgrade through the proxy to a server with `config` that gives
/// `answer` to it: what the client got until the proxy closed, and the
/// protocol the server agreed on.
fn proxied_upgrade(
    shared: &Arc<Shared>,
    config: Arc<rustls::ServerConfig>,
    answer: &'static [u8],
) -> (Vec<u8>, Option<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut tls = StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), stream);
        let request = read_request(&mut tls).unwrap_or_default();
        let agreed = tls.conn.alpn_protocol().map(<[u8]>::to_vec);
        if request.starts_with(b"GET /ws HTTP/1.1\r\n") {
            tls.write_all(answer).unwrap();
            tls.flush().unwrap();
            // A server that did not upgrade keeps the connection open.
            if !answer.starts_with(b"HTTP/1.1 101") {
                let _ = tls.read(&mut [0u8; 1]);
            }
        }
        agreed
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut client, _) = listener.accept().unwrap();
    let proxy = shared.clone();
    let relay = std::thread::spawn(move || {
        let request = b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        handle_tls_websocket(
            &proxy,
            &mut client,
            request.to_vec(),
            "localhost".into(),
            port,
        );
        port
    });
    browser
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut got = Vec::new();
    let _ = browser.read_to_end(&mut got);
    drop(browser);
    let port = relay.join().unwrap();
    // #1823: a Host without a port means the port the tunnel goes to.
    if let Some(row) = shared.history.snapshot().last() {
        assert_eq!(row.port, port);
    }
    (got, server.join().unwrap())
}

const UPGRADED: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n\x81\x02hi\x88\x00";

/// #1823: a server that would rather speak h2 still gets the upgrade in
/// HTTP/1.1, with the HTTP/2 switch on or off.
#[test]
fn a_wss_upgrade_never_offers_h2() {
    for http2 in [true, false] {
        let shared = Shared::in_memory();
        set_http2(&shared, http2);
        let config = shared
            .mitm
            .server_config_with_alpn("localhost", vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .unwrap();
        let (got, agreed) = proxied_upgrade(&shared, config, UPGRADED);
        assert_eq!(agreed.as_deref(), Some(b"http/1.1".as_slice()));
        assert!(got.starts_with(b"HTTP/1.1 101"), "{got:?}");
        assert!(got.ends_with(b"\x81\x02hi\x88\x00"), "{got:?}");
    }
}

/// #1823: the client certificate rule for the host holds for wss as well.
#[test]
fn a_wss_upgrade_presents_the_hosts_client_certificate() {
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
    let config = shared
        .mitm
        .server_config_with_client_auth("localhost", roots)
        .unwrap();
    let (got, _) = proxied_upgrade(&shared, config, UPGRADED);
    assert!(got.starts_with(b"HTTP/1.1 101"), "{got:?}");
}

/// #1823: a refused upgrade reaches the client, and the history, with its
/// body; an interim response before it is no answer.
#[test]
fn a_refused_wss_upgrade_arrives_with_its_body() {
    const REFUSED: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 20\r\n\r\n{\"error\":\"no token\"}";
    let shared = Shared::in_memory();
    let config = shared.mitm.server_config("localhost").unwrap();
    let (got, _) = proxied_upgrade(&shared, config, REFUSED);
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("HTTP/1.1 401"), "{text}");
    assert!(text.ends_with("\r\n\r\n{\"error\":\"no token\"}"), "{text}");
    let row = shared.history.snapshot().last().cloned().unwrap();
    assert_eq!(row.resp_raw.unwrap().to_vec(), got);
}

/// One request through the proxy's intercepted CONNECT tunnel to the lab;
/// the ALPN lists the lab saw.
fn proxied_offers(http2: bool) -> Vec<Vec<String>> {
    let shared = Shared::in_memory();
    set_http2(&shared, http2);
    let (upstream_port, offers) = alpn_lab(&shared);
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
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
        "CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n"
    )
    .unwrap();
    let mut connected = Vec::new();
    while !connected.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).unwrap();
        connected.push(byte[0]);
    }
    let mut roots = RootCertStore::empty();
    roots.add(shared.mitm.ca_der()).unwrap();
    // No ALPN from the browser side, so the listener speaks HTTP/1.1 to it.
    let browser = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(
        Arc::new(browser),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, client);
    write!(
        tls,
        "GET / HTTP/1.1\r\nHost: localhost:{upstream_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response);
    assert!(
        response.ends_with(b"ok"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    drop(tls);
    proxy_thread.join().unwrap();
    offers.lock().clone()
}

#[test]
fn a_proxied_request_offers_h2_only_while_the_switch_is_on() {
    assert_eq!(proxied_offers(true), [BOTH]);
    assert_eq!(proxied_offers(false), [H1]);
}
