//! #2157: the certificate and the TLS protocols of a listener, through a
//! proxy on the loopback address.

use super::*;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use webprobe_support::tls::ListenerProtocol::Tls13;

/// The password of the PKCS#12 file made for these tests; no real one.
const FIXTURE_PASSWORD: &str = "listener-fixture-password";

/// A proxy on a loopback port of its own that serves `connections` clients.
fn proxy(shared: &Arc<Shared>, connections: usize) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = shared.clone();
    let serving = std::thread::spawn(move || {
        for stream in listener.incoming().take(connections).flatten() {
            handle_conn(shared.clone(), stream);
        }
    });
    (port, serving)
}

fn trusting(
    root: CertificateDer<'static>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root).unwrap();
    let config = ClientConfig::builder_with_protocol_versions(versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// CONNECT through the proxy on `port` and a TLS handshake as `name`. Gives
/// the protocol agreed on, or why there was none: the proxy's answer to
/// CONNECT when it was not 200, else the handshake's error.
fn handshake(port: u16, config: Arc<ClientConfig>, name: &str) -> Result<String, String> {
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let wait = Some(Duration::from_secs(5));
    client.set_read_timeout(wait).unwrap();
    client.set_write_timeout(wait).unwrap();
    // Nothing listens on the port asked for: the handshake comes first.
    write!(
        client,
        "CONNECT {name}:9 HTTP/1.1\r\nHost: {name}:9\r\n\r\n"
    )
    .unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).map_err(|e| e.to_string())?;
        answer.push(byte[0]);
    }
    if !answer.starts_with(b"HTTP/1.1 200") {
        let line = answer.split(|b| *b == b'\r').next().unwrap_or_default();
        return Err(String::from_utf8_lossy(line).into_owned());
    }
    let name = ServerName::try_from(name.to_string()).unwrap();
    let mut conn = ClientConnection::new(config, name).unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut client).map_err(|e| e.to_string())?;
    }
    Ok(format!("{:?}", conn.protocol_version().unwrap()))
}

#[test]
fn a_listener_shows_the_certificate_and_offers_the_protocols_set_for_it() {
    let shared = Shared::in_memory();
    let ca = shared.mitm.ca_der();
    let (old, new) = (&rustls::version::TLS12, &rustls::version::TLS13);
    let (port, serving) = proxy(&shared, 4);
    let settings = ListenerTls {
        certificate: CertificateMode::FixedHost {
            host: " fixed.test ".into(),
        },
        protocols: vec![Tls13, Tls13],
    };
    set_listener_tls(&shared, port, settings, "").unwrap();
    assert_eq!(listener_tls(&shared, port).protocols, [Tls13]);

    // The certificate is for the one name, whatever host is asked for.
    let both = trusting(ca.clone(), &[old, new]);
    assert_eq!(
        handshake(port, both.clone(), "fixed.test").unwrap(),
        "TLSv1_3"
    );
    assert!(handshake(port, both.clone(), "asked.test").is_err());
    // TLS 1.2 is not offered.
    let only_old = trusting(ca.clone(), &[old]);
    assert!(handshake(port, only_old.clone(), "fixed.test").is_err());

    // Back to the usual settings: nothing is kept, and both are as before.
    set_listener_tls(&shared, port, ListenerTls::default(), "").unwrap();
    assert!(listeners_tls(&shared).is_empty());
    assert_eq!(handshake(port, only_old, "asked.test").unwrap(), "TLSv1_2");
    serving.join().unwrap();

    // Another listener is not touched by the first one's settings.
    let (first, _) = proxy(&shared, 0);
    let self_signed = ListenerTls {
        certificate: CertificateMode::SelfSigned,
        protocols: Vec::new(),
    };
    set_listener_tls(&shared, first, self_signed, "").unwrap();
    let (other, serving) = proxy(&shared, 1);
    assert_eq!(handshake(other, both, "asked.test").unwrap(), "TLSv1_3");
    serving.join().unwrap();
}

#[test]
fn a_self_signed_certificate_is_refused_by_a_client_that_checks() {
    let shared = Shared::in_memory();
    let (port, serving) = proxy(&shared, 1);
    let settings = ListenerTls {
        certificate: CertificateMode::SelfSigned,
        protocols: Vec::new(),
    };
    set_listener_tls(&shared, port, settings, "").unwrap();
    let client = trusting(shared.mitm.ca_der(), rustls::DEFAULT_VERSIONS);
    let refused = handshake(port, client, "asked.test").unwrap_err();
    assert!(refused.contains("UnknownIssuer"), "{refused}");
    serving.join().unwrap();
}

#[test]
fn settings_that_cannot_be_used_are_refused_and_change_nothing() {
    let shared = Shared::in_memory();
    let with = |certificate| ListenerTls {
        certificate,
        protocols: Vec::new(),
    };
    let fixed = |host: &str| with(CertificateMode::FixedHost { host: host.into() });
    let file = |file: &str| with(CertificateMode::Custom { file: file.into() });
    // A full path on every system: "/nowhere" is not one on Windows.
    let missing = std::env::temp_dir().join("wp-listener-no-such-folder/all.p12");
    let missing = missing.to_str().unwrap().to_string();
    for (settings, why) in [
        (fixed("  "), ListenerTlsError::NoHost),
        (file(""), ListenerTlsError::NoFile),
        (file("relative.p12"), ListenerTlsError::NoFile),
        (file(&missing), ListenerTlsError::Unreadable),
    ] {
        assert_eq!(set_listener_tls(&shared, 8080, settings, ""), Err(why));
    }
    assert!(listeners_tls(&shared).is_empty());
    // The settings move with a listener that changes its port, and go with
    // one that is removed.
    set_listener_tls(&shared, 8080, fixed("a.test"), "").unwrap();
    move_listener_tls(&shared, 8080, Some(8081));
    assert_eq!(listeners_tls(&shared), [(8081, fixed("a.test"))]);
    move_listener_tls(&shared, 8081, None);
    assert!(listeners_tls(&shared).is_empty());
}

fn openssl(dir: &std::path::Path, args: &[&str]) {
    let bin = if std::path::Path::new("/usr/bin/openssl").exists() {
        "/usr/bin/openssl"
    } else {
        "openssl"
    };
    let out = webprobe_support::program::command(bin)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run openssl");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "openssl {args:?} failed: {said}");
}

/// Removes the folder of a test when the test ends, passed or not.
struct Folder(std::path::PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_certificate_file_is_used_once_its_password_was_given_and_never_replaced() {
    let dir = std::env::temp_dir().join(format!("wp-listener-p12-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _folder = Folder(dir.clone());
    let subject = "/CN=mine.test";
    let san = "subjectAltName=DNS:mine.test";
    let key = ["-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem"];
    let cert = ["-x509", "-out", "cert.pem", "-days", "2", "-subj", subject];
    // Not a CA: a client refuses a CA's certificate as a server's.
    let leaf = [
        "-addext",
        san,
        "-addext",
        "basicConstraints=critical,CA:FALSE",
    ];
    let made = [&["req"][..], &key, &cert, &leaf].concat();
    openssl(&dir, &made);
    let pass = format!("pass:{FIXTURE_PASSWORD}");
    let files = ["-inkey", "key.pem", "-in", "cert.pem", "-out", "mine.p12"];
    let packed = [&["pkcs12", "-export"][..], &files, &["-passout", &pass]].concat();
    openssl(&dir, &packed);
    let file = dir.join("mine.p12").to_str().unwrap().to_string();
    let pem = std::fs::read_to_string(dir.join("cert.pem")).unwrap();
    let key = std::fs::read_to_string(dir.join("key.pem")).unwrap();
    let (chain, _) = webprobe_support::tls::client_identity(&pem, &key).unwrap();
    let own = trusting(chain[0].clone(), rustls::DEFAULT_VERSIONS);

    let shared = Shared::in_memory();
    let (port, serving) = proxy(&shared, 3);
    let settings = ListenerTls {
        certificate: CertificateMode::Custom { file },
        protocols: Vec::new(),
    };
    assert_eq!(
        set_listener_tls(&shared, port, settings.clone(), "wrong"),
        Err(ListenerTlsError::NotOpened)
    );
    set_listener_tls(&shared, port, settings.clone(), FIXTURE_PASSWORD).unwrap();
    assert!(!listener_certificate_waits(&shared, port));
    assert_eq!(
        handshake(port, own.clone(), "mine.test").unwrap(),
        "TLSv1_3"
    );
    // A client that trusts WebProbe's authority does not get one of its
    // certificates from this listener.
    let usual = trusting(shared.mitm.ca_der(), rustls::DEFAULT_VERSIONS);
    assert!(handshake(port, usual, "mine.test").is_err());

    // As a project gives them back, without a password: the listener waits
    // and answers CONNECT with an error. It shows no other certificate.
    let waiting = restore_listeners_tls(&shared, vec![(port, settings.clone())]);
    assert_eq!(waiting, [port]);
    assert!(listener_certificate_waits(&shared, port));
    assert_eq!(listener_tls(&shared, port), settings);
    let refused = handshake(port, own, "mine.test").unwrap_err();
    assert!(refused.starts_with("HTTP/1.1 502"), "{refused}");
    serving.join().unwrap();
    assert!(!format!("{:?}", listeners_tls(&shared)).contains(FIXTURE_PASSWORD));
}

/// A TLS server on a loopback port that answers one request with `answer`
/// and gives the head it got.
fn tls_origin(answer: &'static str) -> (u16, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = (Shared::in_memory().mitm)
        .listener_config_with("127.0.0.1", false, &Default::default(), &[])
        .unwrap();
    let serving = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
        while !head.ends_with(b"\r\n\r\n") && tls.read(&mut byte).is_ok_and(|n| n == 1) {
            head.push(byte[0]);
        }
        let _ = tls.write_all(answer.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
        String::from_utf8_lossy(&head).into_owned()
    });
    (port, serving)
}

/// "Force use of TLS": a plain request, and a plain WebSocket handshake, go
/// to the redirect's server over TLS.
#[test]
fn a_redirect_can_force_tls_to_the_server() {
    for (more, answer) in [
        (
            "Connection: close\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ),
        (
            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        ),
    ] {
        let shared = Shared::in_memory();
        let (to, origin) = tls_origin(answer);
        let (port, serving) = proxy(&shared, 1);
        let redirect = Redirect {
            host: Some("127.0.0.1".into()),
            port: Some(to),
            force_tls: true,
        };
        shared.listen.redirects.lock().insert(port, redirect);
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            client,
            "GET http://plain.test/y HTTP/1.1\r\nHost: plain.test\r\n{more}\r\n"
        )
        .unwrap();
        let mut got = [0u8; 12];
        client.read_exact(&mut got).unwrap();
        assert_eq!(got, answer.as_bytes()[..12]);
        drop(client);
        let head = origin.join().unwrap();
        assert!(head.starts_with("GET /y HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Host: plain.test\r\n"), "{head}");
        serving.join().unwrap();
    }
}

/// Invisible proxying: a client that starts TLS at once is shown the
/// certificate of the server it names, and its request is sent on over TLS.
#[test]
fn a_client_that_knows_of_no_proxy_is_served_over_tls() {
    let shared = Shared::in_memory();
    let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let (to, origin) = tls_origin(answer);
    let (port, serving) = proxy(&shared, 1);
    let to = ("127.0.0.1".to_string(), to).into();
    shared.listen.redirects.lock().insert(port, to);
    let config = trusting(shared.mitm.ca_der(), &[&rustls::version::TLS13]);
    let name = ServerName::try_from("direct.test").unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut client = rustls::StreamOwned::new(conn, tcp);
    write!(
        client,
        "GET /y HTTP/1.1\r\nHost: direct.test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut got = Vec::new();
    let _ = client.read_to_end(&mut got);
    let got = String::from_utf8_lossy(&got);
    assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{got}");
    assert!(got.ends_with("ok"), "{got}");
    let head = origin.join().unwrap();
    assert!(head.starts_with("GET /y HTTP/1.1\r\n"), "{head}");
    serving.join().unwrap();
    let history = shared.history.snapshot();
    let seen = (history[0].host.as_str(), history[0].port, history[0].https);
    assert_eq!(seen, ("direct.test", 443, true));
}

/// A host on the TLS pass-through list is tunnelled for such a client too,
/// and one that is this very listener is not, or it would call itself.
#[test]
fn tls_pass_through_of_a_client_that_knows_of_no_proxy() {
    let shared = Shared::in_memory();
    shared.egress.tls_bypass.lock().push("direct.test".into());
    let (to, origin) = tls_origin("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let (port, serving) = proxy(&shared, 2);
    let ask = || {
        // The server's own certificate is not of WebProbe's authority here.
        let config = trusting(shared.mitm.ca_der(), &[&rustls::version::TLS13]);
        let name = ServerName::try_from("direct.test").unwrap();
        let mut conn = ClientConnection::new(config, name).unwrap();
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        std::io::Result::Ok(())
    };
    let redirect = |to: u16| {
        let to = ("127.0.0.1".to_string(), to).into();
        shared.listen.redirects.lock().insert(port, to);
    };
    redirect(to);
    let refused = ask().unwrap_err();
    assert!(refused.to_string().contains("certificate"), "{refused}");
    let _ = origin.join();
    redirect(port);
    assert!(ask().is_err());
    serving.join().unwrap();
}
