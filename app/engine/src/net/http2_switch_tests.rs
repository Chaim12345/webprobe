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

#[test]
fn the_websocket_upgrade_config_follows_the_switch() {
    let shared = Shared::in_memory();
    let offered = |shared: &Shared| upgrade_tls_config(shared).alpn_protocols.clone();
    assert_eq!(offered(&shared), [b"h2".to_vec(), b"http/1.1".to_vec()]);
    set_http2(&shared, false);
    assert_eq!(offered(&shared), [b"http/1.1".to_vec()]);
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
