//! #1709: upstream connections to servers that speak only TLS 1.0/1.1 or
//! old cipher suites.
//!
//! The usual connector speaks TLS 1.3 and 1.2 and will not add older
//! protocols, so a host the user lists under Settings > Network > TLS >
//! Legacy TLS hosts is reached through a second connector, a vendored
//! OpenSSL, when the build has the `legacy-tls` feature. It offers TLS 1.0
//! to 1.2 with every cipher suite that library was built with, at security
//! level 0, without ALPN (so HTTP/1.1) and without checking the server's
//! certificate. It is used for those hosts only; the default is unchanged.
//!
//! That library is built with the suites OpenSSL leaves out by default
//! (RC4, 3DES, IDEA, SEED, Camellia; see the build dependency in this
//! crate's manifest), and RC4, IDEA and SEED need its legacy provider at
//! run time, which [`providers`] loads. What it cannot offer at all is in
//! `docs/LEGACY-TLS.md`.

use super::*;

/// Whether this build has the legacy connector.
pub const AVAILABLE: bool = cfg!(feature = "legacy-tls");

/// `host` is one the user listed as a legacy TLS host.
pub fn wanted(shared: &Shared, host: &str) -> bool {
    super::tls_client::legacy_tls_host(shared, host)
}

/// What to add to a failed handshake's error when the server looks like
/// one that needs the legacy connector; empty otherwise.
pub fn hint(error: &str, host: &str) -> String {
    let e = error.to_ascii_lowercase();
    let old_server = [
        "protocolversion",
        "protocol version",
        "handshakefailure",
        "handshake failure",
        "peer is incompatible",
        "peerincompatible",
        "insufficientsecurity",
    ]
    .iter()
    .any(|m| e.contains(m));
    if !old_server {
        return String::new();
    }
    if AVAILABLE {
        format!(
            ". The server may speak only TLS 1.0/1.1 or old cipher suites: add {host} under Settings > Network > TLS > Legacy TLS hosts"
        )
    } else {
        ". The server may speak only TLS 1.0/1.1 or old cipher suites, which this build cannot (it was built without the legacy-tls feature)".to_string()
    }
}

/// The TLS connection to a legacy host over `tcp`; `sni` is the send's own
/// server name, when it has one.
#[cfg(feature = "legacy-tls")]
pub fn connect(
    shared: &Shared,
    tcp: TcpStream,
    host: &str,
    sni: Option<&str>,
) -> Result<UpstreamConn, NetError> {
    use openssl::ssl::{SslConnector, SslMethod, SslOptions, SslVerifyMode, SslVersion};
    let negotiation = super::tls_client::tls_negotiation(shared);
    if negotiation.enforce_upstream_trust {
        return Err(NetError::Upstream(format!(
            "{host} is a legacy TLS host, and legacy TLS connections do not verify the server's certificate: turn off \"Verify upstream server certificates\" or take {host} off the legacy list"
        )));
    }
    let config =
        |e: openssl::error::ErrorStack| NetError::Upstream(format!("configure legacy TLS: {e}"));
    providers().map_err(config)?;
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(config)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1))
        .map_err(config)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .map_err(config)?;
    builder.set_cipher_list(CIPHERS).map_err(config)?;
    builder.set_verify(SslVerifyMode::NONE);
    // Servers this old often predate RFC 5746 (SSL_OP_LEGACY_SERVER_CONNECT,
    // which the binding does not name).
    builder.set_options(SslOptions::from_bits_retain(0x4));
    let mut settings = builder.build().configure().map_err(config)?;
    settings.set_verify_hostname(false);
    let server_name = super::sni::effective_server_name_with(host, sni);
    let is_ip = server_name.parse::<std::net::IpAddr>().is_ok();
    let named = super::sni::names_server(!negotiation.disable_sni_extension, sni);
    settings.set_use_server_name_indication(named && !is_ip);
    let stream = settings.connect(&server_name, tcp).map_err(|e| {
        let e = e.to_string();
        let beyond = beyond_hint(&e);
        NetError::Upstream(format!("legacy TLS handshake with {host}: {e}{beyond}"))
    })?;
    Ok(UpstreamConn::Legacy(Box::new(stream)))
}

/// What the legacy connector offers: every suite of the library but the
/// ones without encryption, strongest first, with no lower limit on key
/// sizes or digests.
#[cfg(feature = "legacy-tls")]
const CIPHERS: &str = "ALL:@SECLEVEL=0";

/// The old cipher families the legacy connector adds to what OpenSSL
/// offers by default, as (name on the settings page, OpenSSL's name).
pub const OLD_FAMILIES: [(&str, &str); 5] = [
    ("RC4", "RC4"),
    ("3DES", "3DES"),
    ("IDEA", "IDEA"),
    ("SEED", "SEED"),
    ("Camellia", "CAMELLIA"),
];

/// OpenSSL's providers, loaded once and kept for the life of the process.
/// The default one has everything TLS 1.0 to 1.2 usually needs; the legacy
/// one has RC4, IDEA and SEED. Naming a provider turns off the automatic
/// loading of the default one, so both are named. Without the legacy
/// provider the connector still works, without those three.
#[cfg(feature = "legacy-tls")]
fn providers() -> Result<(), openssl::error::ErrorStack> {
    use openssl::{error::ErrorStack, provider::Provider};
    static LOADED: std::sync::OnceLock<Result<(Provider, Option<Provider>), ErrorStack>> =
        std::sync::OnceLock::new();
    let loaded = LOADED.get_or_init(|| {
        let default = Provider::load(None, "default")?;
        Ok((default, Provider::load(None, "legacy").ok()))
    });
    loaded.as_ref().map(|_| ()).map_err(Clone::clone)
}

/// The names in [`OLD_FAMILIES`] this build's legacy connector can offer:
/// empty in a build without the connector. A family is missing when the
/// library was built without it or its provider did not load.
pub fn old_families() -> Vec<&'static str> {
    #[cfg(feature = "legacy-tls")]
    {
        static FOUND: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
        FOUND
            .get_or_init(|| {
                if providers().is_err() {
                    return Vec::new();
                }
                let offers = |family: &str| {
                    openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_client())
                        .and_then(|mut b| b.set_cipher_list(&format!("{family}:@SECLEVEL=0")))
                        .is_ok()
                };
                OLD_FAMILIES
                    .iter()
                    .filter(|(_, openssl_name)| offers(openssl_name))
                    .map(|(name, _)| *name)
                    .collect()
            })
            .clone()
    }
    #[cfg(not(feature = "legacy-tls"))]
    Vec::new()
}

/// What to add to a failed legacy handshake's error when the server looks
/// like one that asks for something even the legacy connector cannot
/// offer; empty otherwise.
pub fn beyond_hint(error: &str) -> &'static str {
    let e = error.to_ascii_lowercase();
    let no_common_ground = [
        "alert handshake failure",
        "alert protocol version",
        "alert insufficient security",
        "no protocols available",
        "unsupported protocol",
        "wrong ssl version",
        "no ciphers available",
    ]
    .iter()
    .any(|m| e.contains(m));
    if no_common_ground {
        ". The server and the legacy connector have no protocol or cipher suite in common: it may speak only SSL 3 or SSL 2, or only export or single-DES cipher suites, which this build cannot offer (docs/LEGACY-TLS.md), or only TLS 1.3, which is for hosts off the legacy list"
    } else {
        ""
    }
}

/// Without the feature a listed host cannot be reached at all: say why,
/// and do not fall back to the connector that is known not to work.
#[cfg(not(feature = "legacy-tls"))]
pub fn connect(
    _shared: &Shared,
    _tcp: TcpStream,
    host: &str,
    _sni: Option<&str>,
) -> Result<UpstreamConn, NetError> {
    Err(NetError::Upstream(format!(
        "{host} is listed as a legacy TLS host, but this build has no legacy TLS support (build with --features legacy-tls)"
    )))
}

/// A local HTTPS server that accepts TLS 1.0 only, for this crate's tests
/// and the tests of crates that build on it: it answers `connections`
/// connections with a small page and records the protocol of each. Returns
/// its port and that record.
#[cfg(feature = "legacy-tls")]
#[doc(hidden)]
pub fn tls10_only_server(
    connections: usize,
) -> (
    u16,
    std::sync::Arc<webprobe_support::sync::Mutex<Vec<String>>>,
) {
    tls10_only_server_with(connections, ok_page)
}

/// [`tls10_only_server`] with what each connection does after its
/// handshake.
#[cfg(feature = "legacy-tls")]
#[doc(hidden)]
pub fn tls10_only_server_with(
    connections: usize,
    serve: impl Fn(&mut openssl::ssl::SslStream<TcpStream>) + Send + 'static,
) -> (
    u16,
    std::sync::Arc<webprobe_support::sync::Mutex<Vec<String>>>,
) {
    use openssl::ssl::SslVersion;
    let only = (SslVersion::TLS1, SslVersion::TLS1);
    test_server(connections, only, "ALL:@SECLEVEL=0", serve, |ssl| {
        ssl.version_str().to_string()
    })
}

/// A local HTTPS server that offers TLS 1.0 to 1.2 (to 1.1 for IDEA) with
/// the cipher suites of `ciphers` only (OpenSSL's names, for example `RC4-SHA`), made with
/// the same vendored OpenSSL as the legacy connector. It answers
/// `connections` connections with a small page and records the protocol
/// and suite of each, as "TLSv1.2 RC4-SHA". Returns its port and that
/// record.
#[cfg(feature = "legacy-tls")]
#[doc(hidden)]
pub fn suite_only_server(
    connections: usize,
    ciphers: &str,
) -> (
    u16,
    std::sync::Arc<webprobe_support::sync::Mutex<Vec<String>>>,
) {
    use openssl::ssl::SslVersion;
    // The IDEA suites end with TLS 1.1 (RFC 5469), and a server whose
    // highest protocol has no suite refuses every handshake.
    let highest = if ciphers.contains("IDEA") {
        SslVersion::TLS1_1
    } else {
        SslVersion::TLS1_2
    };
    let range = (SslVersion::TLS1, highest);
    let ciphers = format!("{ciphers}:@SECLEVEL=0");
    test_server(connections, range, &ciphers, ok_page, |ssl| {
        format!(
            "{} {}",
            ssl.version_str(),
            ssl.current_cipher().map_or("", |c| c.name())
        )
    })
}

/// The small page the test servers answer one request with.
#[cfg(feature = "legacy-tls")]
fn ok_page(tls: &mut openssl::ssl::SslStream<TcpStream>) {
    let mut buf = [0u8; 2048];
    let _ = tls.read(&mut buf);
    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
}

/// The test servers: `protocols` is the lowest and the highest protocol
/// accepted, `note` what is recorded of each connection.
#[cfg(feature = "legacy-tls")]
fn test_server(
    connections: usize,
    protocols: (openssl::ssl::SslVersion, openssl::ssl::SslVersion),
    ciphers: &str,
    serve: impl Fn(&mut openssl::ssl::SslStream<TcpStream>) + Send + 'static,
    note: impl Fn(&openssl::ssl::SslRef) -> String + Send + 'static,
) -> (
    u16,
    std::sync::Arc<webprobe_support::sync::Mutex<Vec<String>>>,
) {
    use openssl::ssl::{SslAcceptor, SslMethod};
    // The server needs the legacy provider for the same suites.
    providers().unwrap();
    let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let cert = cert.build();
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls_server()).unwrap();
    acceptor.set_min_proto_version(Some(protocols.0)).unwrap();
    acceptor.set_max_proto_version(Some(protocols.1)).unwrap();
    acceptor.set_cipher_list(ciphers).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert).unwrap();
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let versions = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
    let seen = versions.clone();
    let _ = webprobe_support::util::try_spawn_named("legacy-tls-test-server", move || {
        for tcp in listener.incoming().take(connections).flatten() {
            let Ok(mut tls) = acceptor.accept(tcp) else {
                continue;
            };
            seen.lock().push(note(tls.ssl()));
            serve(&mut tls);
            let _ = tls.shutdown();
        }
    });
    (port, versions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hint_names_the_setting_only_for_old_server_failures() {
        let h = hint("write: received fatal alert: ProtocolVersion", "old.test");
        assert!(h.contains("TLS 1.0/1.1"), "{h}");
        if AVAILABLE {
            assert!(
                h.contains("old.test") && h.contains("Legacy TLS hosts"),
                "{h}"
            );
        }
        assert_eq!(hint("connection refused", "old.test"), "");
    }

    #[test]
    fn only_listed_hosts_are_wanted() {
        let shared = Shared::in_memory();
        assert!(!wanted(&shared, "old.test"));
        let settings = webprobe_support::tls::TlsNegotiation {
            legacy_tls_hosts: vec!["old.test".into(), "*.plant.example".into()],
            ..Default::default()
        };
        set_tls_negotiation(&shared, settings).unwrap();
        assert!(wanted(&shared, "OLD.test"));
        assert!(wanted(&shared, "plc7.plant.example"));
        assert!(!wanted(&shared, "plant.example"));
        assert!(!wanted(&shared, "new.test"));
    }

    /// The suites OpenSSL leaves out of a default build are in this one.
    #[cfg(feature = "legacy-tls")]
    #[test]
    fn the_old_cipher_families_are_in_the_build() {
        assert_eq!(
            old_families(),
            ["RC4", "3DES", "IDEA", "SEED", "Camellia"],
            "a family the vendored OpenSSL was built without, or whose provider did not load"
        );
    }

    #[cfg(not(feature = "legacy-tls"))]
    #[test]
    fn a_build_without_the_connector_names_no_old_family() {
        assert!(old_families().is_empty());
    }

    /// Servers that offer one old suite only, made with the same vendored
    /// OpenSSL: not reachable by default, with an error that names the
    /// setting; reached with that suite once the host is listed.
    #[cfg(feature = "legacy-tls")]
    #[test]
    fn a_server_with_only_an_old_suite_is_reached_once_its_host_is_listed() {
        for suite in [
            "RC4-SHA",
            "RC4-MD5",
            "DES-CBC3-SHA",
            "IDEA-CBC-SHA",
            "SEED-SHA",
            "CAMELLIA256-SHA",
        ] {
            let (port, agreed_by_server) = suite_only_server(2, suite);
            let shared = Shared::in_memory();
            let req = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            let up = send_tls_raw(&shared, "localhost", port, req);
            assert!(up.resp.is_none(), "{suite}: not reachable by default");
            let error = up.error.unwrap_or_default();
            assert!(error.contains("Legacy TLS hosts"), "{suite}: {error}");
            assert!(agreed_by_server.lock().is_empty(), "{suite}: no handshake");
            set_tls_negotiation(
                &shared,
                webprobe_support::tls::TlsNegotiation {
                    legacy_tls_hosts: vec!["localhost".into()],
                    ..Default::default()
                },
            )
            .unwrap();
            let up = send_tls_raw(&shared, "localhost", port, req);
            let resp = up
                .resp
                .unwrap_or_else(|| panic!("{suite}: no response: {:?}", up.error));
            assert!(resp.ends_with(b"ok"), "{suite}");
            let agreed = tls_seen::last(&shared, "localhost", port).unwrap_or_default();
            let (protocol, agreed_suite) = agreed.split_once(", ").unwrap_or_default();
            assert_eq!(agreed_suite, suite, "{agreed}");
            assert!(protocol.starts_with("TLS 1."), "{agreed}");
            let by_server = agreed_by_server.lock().clone();
            assert_eq!(by_server.len(), 1, "{suite}: {by_server:?}");
            assert!(
                by_server[0].ends_with(&format!(" {suite}")),
                "{by_server:?}"
            );
            assert_eq!(
                tls_seen::column(&shared, true, "localhost", port),
                Some((protocol.to_string(), agreed.clone()))
            );
        }
    }

    /// A listed host with which even the legacy connector has nothing in
    /// common (here: a server that speaks TLS 1.3 only) fails with an
    /// error that says what the connector cannot offer.
    #[cfg(feature = "legacy-tls")]
    #[test]
    fn a_legacy_handshake_with_nothing_in_common_says_what_is_missing() {
        use openssl::ssl::SslVersion;
        let only = (SslVersion::TLS1_3, SslVersion::TLS1_3);
        let (port, seen) = test_server(1, only, "ALL", ok_page, |_| String::new());
        let shared = Shared::in_memory();
        set_tls_negotiation(
            &shared,
            webprobe_support::tls::TlsNegotiation {
                legacy_tls_hosts: vec!["localhost".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let req = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let up = send_tls_raw(&shared, "localhost", port, req);
        assert!(up.resp.is_none());
        let error = up.error.unwrap_or_default();
        assert!(error.contains("in common"), "{error}");
        assert!(error.contains("SSL 3"), "{error}");
        assert!(seen.lock().is_empty());
    }

    #[test]
    fn the_legacy_hint_is_only_for_failures_to_agree() {
        assert!(beyond_hint("ssl routines: tlsv1 alert protocol version").contains("SSL 3"));
        assert!(beyond_hint("ssl/tls alert handshake failure").contains("export"));
        assert_eq!(beyond_hint("connection reset by peer"), "");
        assert_eq!(beyond_hint("certificate verify failed"), "");
    }

    /// A WebSocket through the proxy to a listed legacy host: the upgrade
    /// and the server's frame reach the client.
    /// WebSocket Repeater's own connection (and the other callers of
    /// `ws_client_connect`): refused with a pointer to the setting until the
    /// host is listed, then usable both ways.
    #[cfg(feature = "legacy-tls")]
    #[test]
    fn an_own_websocket_to_a_listed_legacy_host_works_both_ways() {
        let (port, versions) = tls10_only_server_with(2, |tls| {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tls.read(&mut byte).unwrap_or(0) == 0 {
                    return;
                }
                head.push(byte[0]);
            }
            let _ = tls.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n");
            let mut frame = [0u8; 8];
            if tls.read_exact(&mut frame).is_ok() {
                let _ = tls.write_all(&frame);
            }
            let _ = tls.read(&mut byte);
        });
        let shared = Shared::in_memory();
        let hs = format!(
            "GET /ws HTTP/1.1\r\nHost: localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        let connect = || ws_client_connect(&shared, "localhost", port, true, hs.as_bytes());
        let error = connect().err().expect("not listed");
        assert!(error.contains("Legacy TLS hosts"), "{error}");
        set_tls_negotiation(
            &shared,
            webprobe_support::tls::TlsNegotiation {
                legacy_tls_hosts: vec!["localhost".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let (mut conn, head) = connect().unwrap();
        assert!(head.starts_with(b"HTTP/1.1 101"));
        conn.set_nonblocking(true).unwrap();
        // A masked text frame, "hi", sent and echoed.
        let frame = ws_frame(0x81, b"hi", true);
        assert_eq!(frame.len(), 8);
        conn.write_frame(&frame).unwrap();
        conn.set_nonblocking(false).unwrap();
        let mut back = [0u8; 8];
        conn.read_exact(&mut back).unwrap();
        assert_eq!(back.as_slice(), frame.as_slice());
        assert_eq!(versions.lock().as_slice(), ["TLSv1"]);
        let agreed = tls_seen::last(&shared, "localhost", port).unwrap_or_default();
        assert!(agreed.starts_with("TLS 1.0, "), "{agreed}");
    }

    #[cfg(feature = "legacy-tls")]
    #[test]
    fn a_websocket_to_a_listed_legacy_host_is_relayed() {
        let (port, versions) = tls10_only_server_with(1, |tls| {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tls.read(&mut byte).unwrap_or(0) == 0 {
                    return;
                }
                head.push(byte[0]);
            }
            let _ = tls.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n\x81\x02hi\x88\x00",
            );
            let _ = tls.flush();
            // Like a real server, stay until the other side goes: the
            // relay has to end the upstream side once the client has left.
            let _ = tls.read(&mut byte);
        });
        let shared = std::sync::Arc::new(Shared::in_memory());
        set_tls_negotiation(
            &shared,
            webprobe_support::tls::TlsNegotiation {
                legacy_tls_hosts: vec!["localhost".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let proxy = shared.clone();
        let relay = webprobe_support::util::try_spawn_named("legacy-ws-test-relay", move || {
            let req = format!(
                "GET /ws HTTP/1.1\r\nHost: localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            let to = crate::net::SendTarget::new("localhost", port, true);
            crate::net::handle_websocket(&proxy, &mut client, req.into_bytes(), to);
        })
        .unwrap();
        browser
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 512];
        while !got.ends_with(b"\x81\x02hi\x88\x00") {
            match browser.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.1 101"), "{text}");
        assert!(got.ends_with(b"\x81\x02hi\x88\x00"), "{text}");
        assert_eq!(versions.lock().as_slice(), ["TLSv1"]);
        // The client leaves; the server is still there. The relay ends
        // and lets go of the upstream connection.
        drop(browser);
        let _ = relay.join();
    }

    /// A server that accepts TLS 1.0 only: unreachable by default with an
    /// error that names the setting, reachable once the host is listed.
    #[cfg(feature = "legacy-tls")]
    #[test]
    fn a_tls_1_0_only_server_is_reached_once_its_host_is_listed() {
        let (port, versions) = tls10_only_server(3);
        let shared = Shared::in_memory();
        let req = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        // Not listed: the usual connector cannot agree a protocol.
        let up = send_tls_raw(&shared, "localhost", port, req);
        assert!(up.resp.is_none(), "TLS 1.0 only: not reachable by default");
        let error = up.error.unwrap_or_default();
        assert!(error.contains("Legacy TLS hosts"), "{error}");
        // Listed: the request goes through, over TLS 1.0.
        set_tls_negotiation(
            &shared,
            webprobe_support::tls::TlsNegotiation {
                legacy_tls_hosts: vec!["localhost".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let up = send_tls_raw(&shared, "localhost", port, req);
        let resp = up
            .resp
            .unwrap_or_else(|| panic!("no response: {:?}", up.error));
        assert!(resp.ends_with(b"ok"), "{}", String::from_utf8_lossy(&resp));
        assert_eq!(up.protocol, "HTTP/1.1");
        let agreed = tls_seen::last(&shared, "LOCALHOST", port).unwrap_or_default();
        assert!(agreed.starts_with("TLS 1.0, "), "{agreed}");
        assert!(agreed.len() > "TLS 1.0, ".len(), "{agreed}");
        assert_eq!(versions.lock().as_slice(), ["TLSv1"]);
        // With certificate checking on, a legacy host is refused, not
        // connected to unchecked.
        let _ = restore_tls_negotiation(
            &shared,
            webprobe_support::tls::TlsNegotiation {
                legacy_tls_hosts: vec!["localhost".into()],
                enforce_upstream_trust: true,
                ..Default::default()
            },
        );
        let up = send_tls_raw(&shared, "localhost", port, req);
        assert!(up.resp.is_none());
        assert!(up.error.unwrap_or_default().contains("do not verify"));
    }
}
