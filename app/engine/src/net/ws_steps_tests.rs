//! The steps of a proxied WebSocket handshake, over HTTP and over TLS: both
//! kinds have to take the same (docs/SEND-PATH-PLAN.md).

use super::*;
use std::io::{Read, Write};
use webprobe_support::ext::{HttpService, ProxyAction, ProxyHooks};

/// Keeps the handshakes it is shown and marks them.
#[derive(Default)]
struct Marker(Mutex<Vec<String>>);

impl ProxyHooks for Marker {
    fn extension_name(&self) -> &str {
        "Handshake marker"
    }
    fn handle_request_received(
        &self,
        service: &HttpService,
        _: &str,
        _: &str,
        req: &mut Vec<u8>,
    ) -> ProxyAction {
        let shown = String::from_utf8_lossy(req).into_owned();
        self.0.lock().push(format!("{} {shown}", service.origin()));
        let at = req.windows(2).position(|w| w == b"\r\n").unwrap() + 2;
        req.splice(at..at, b"X-Ext: 1\r\n".iter().copied());
        ProxyAction::Continue
    }
}

/// The request heads an origin got.
type Heads = Arc<Mutex<Vec<String>>>;

/// An origin that upgrades one client, sends "hi" and closes.
fn origin(shared: &Shared, tls: bool) -> (u16, Heads) {
    const UPGRADED: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x02hi\x88\x00";
    fn serve(mut client: impl Read + Write, got: &Mutex<Vec<String>>) {
        let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
        while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).is_ok_and(|n| n == 1) {
            head.push(byte[0]);
        }
        got.lock().push(String::from_utf8_lossy(&head).into_owned());
        let _ = client.write_all(UPGRADED);
        let _ = client.flush();
    }
    let config = (shared.mitm)
        .server_config_with_alpn("localhost", vec![b"http/1.1".to_vec()])
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let got = Arc::new(Mutex::new(Vec::new()));
    let log = got.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            if tls {
                let conn = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                serve(&mut tls, &log);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            } else {
                serve(tcp, &log);
            }
        }
    });
    (port, got)
}

/// A client asks for `client.test`, and the listener's redirect sends it to
/// the origin: what the client got.
fn upgrade(shared: &Arc<Shared>, https: bool, force_tls: bool, port: u16) -> Vec<u8> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    shared.listen.redirects.lock().insert(
        address.port(),
        Redirect {
            host: Some("localhost".into()),
            port: Some(port),
            force_tls,
        },
    );
    let mut browser = std::net::TcpStream::connect(address).unwrap();
    let _ = browser.set_read_timeout(Some(Duration::from_secs(10)));
    let (mut client, _) = listener.accept().unwrap();
    let proxy = shared.clone();
    let relay = std::thread::spawn(move || {
        let request = b"GET /ws HTTP/1.1\r\nHost: client.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let to = SendTarget::new("client.test", if https { 443 } else { 80 }, https);
        handle_websocket(&proxy, &mut client, request.to_vec(), to);
    });
    let mut got = Vec::new();
    let _ = browser.read_to_end(&mut got);
    drop(browser);
    relay.join().unwrap();
    got
}

/// Plain, over TLS, and plain with a listener that asks for TLS to the server.
const KINDS: [(bool, bool); 3] = [(false, false), (true, false), (false, true)];

fn lab(https: bool, force_tls: bool) -> (Arc<Shared>, Arc<Marker>, u16, Heads) {
    let shared = Shared::in_memory();
    let marker = Arc::new(Marker::default());
    let hooks: Arc<dyn ProxyHooks> = marker.clone();
    crate::ext_host::with_host(&shared, |host| {
        host.extensions.push(crate::ext_host::LoadedExtension {
            enabled: true,
            hooks,
            source: None,
            launch: Default::default(),
        });
    });
    let (port, got) = origin(&shared, https || force_tls);
    (shared, marker, port, got)
}

/// Session rules, then extensions; the redirect says where the handshake
/// goes, and everything else goes by the server the client asked for.
#[test]
fn plain_and_tls_upgrades_take_the_same_steps() {
    for (https, force_tls) in KINDS {
        let at = format!("https {https}, forced {force_tls}");
        let (shared, marker, port, got) = lab(https, force_tls);
        shared.session.rules.lock().push(SessionRule {
            action: "set header".into(),
            value: "X-Rule: 1".into(),
            tools: vec!["Proxy".into()],
            ..SessionRule::new()
        });
        let answer = upgrade(&shared, https, force_tls, port);
        assert!(answer.starts_with(b"HTTP/1.1 101"), "{at}: {answer:?}");
        assert!(answer.ends_with(b"\x81\x02hi\x88\x00"), "{at}: {answer:?}");

        let shown = marker.0.lock().clone();
        assert_eq!(shown.len(), 1, "{at}");
        assert!(shown[0].contains("://client.test"), "{at}: {}", shown[0]);
        assert!(shown[0].contains("X-Rule: 1\r\n"), "{at}: {}", shown[0]);
        let got = got.lock().clone();
        assert_eq!(got.len(), 1, "{at}");
        for header in ["X-Rule: 1\r\n", "X-Ext: 1\r\n", "Host: client.test\r\n"] {
            assert_eq!(got[0].matches(header).count(), 1, "{at}: {}", got[0]);
        }
        let rows = shared.history.snapshot();
        assert_eq!(rows.len(), 1, "{at}");
        assert_eq!(rows[0].host, "client.test", "{at}");
        assert_eq!(rows[0].https, https || force_tls, "{at}");
    }
}

#[test]
fn an_out_of_scope_upgrade_does_not_reach_the_server() {
    for (https, force_tls) in KINDS {
        let (shared, _, port, got) = lab(https, force_tls);
        set_out_of_scope_requests(
            &shared,
            OutOfScopeRequests {
                drop_all: true,
                ..Default::default()
            },
        );
        let answer = upgrade(&shared, https, force_tls, port);
        assert!(answer.is_empty(), "https {https}, forced {force_tls}");
        assert!(got.lock().is_empty(), "https {https}, forced {force_tls}");
    }
}
