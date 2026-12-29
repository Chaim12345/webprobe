//! Deprecated TLS protocol versions (WebProbe extra; Burp checks only the
//! certificate). TLS 1.0 and 1.1 were deprecated by RFC 8996. rustls
//! cannot speak them, so the probe sends a hand-built ClientHello that
//! offers only the version under test and reads the version of the
//! ServerHello: a server that answers with that version supports it; an
//! alert, a different version or a closed connection means it does not.
//! The connection follows the configured upstream route, as the
//! certificate check's does.

use super::*;
use std::io::{Read, Write};

/// The versions probed, oldest first.
const VERSIONS: &[(u16, &str)] = &[(0x0301, "TLS 1.0"), (0x0302, "TLS 1.1")];

/// A ClientHello record offering exactly `version`, with common pre-TLS 1.2
/// cipher suites, the SNI extension for a host name, and the extensions
/// servers expect for ECDHE suites.
pub fn client_hello(version: u16, sni: Option<&str>, random: [u8; 32]) -> Vec<u8> {
    const SUITES: &[u16] = &[
        0xc014, 0xc013, 0xc00a, 0xc009, 0x0039, 0x0033, 0x0035, 0x002f, 0x000a, 0x0005, 0x0004,
    ];
    let mut ext = Vec::new();
    if let Some(name) = sni.filter(|n| !n.is_empty() && n.len() < 256) {
        let n = name.as_bytes();
        let list_len = n.len() + 3;
        ext.extend_from_slice(&[0x00, 0x00]);
        ext.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(n.len() as u16).to_be_bytes());
        ext.extend_from_slice(n);
    }
    // supported_groups: x25519, secp256r1, secp384r1.
    ext.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
    ]);
    // ec_point_formats: uncompressed.
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // renegotiation_info, empty.
    ext.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    let mut hello = Vec::new();
    hello.extend_from_slice(&version.to_be_bytes());
    hello.extend_from_slice(&random);
    hello.push(0); // session id
    hello.extend_from_slice(&((SUITES.len() * 2) as u16).to_be_bytes());
    for s in SUITES {
        hello.extend_from_slice(&s.to_be_bytes());
    }
    hello.extend_from_slice(&[0x01, 0x00]); // null compression
    hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hello.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&hello);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// What the server's first record says about the offered version: `Some(v)`
/// for a ServerHello carrying version `v`, `None` for anything else (an
/// alert, a malformed or truncated record).
pub fn server_hello_version(first: &[u8]) -> Option<u16> {
    // Record header: type, version, length; then the handshake header:
    // type (2 = ServerHello), 3-byte length, then the server version.
    if first.len() < 11 || first[0] != 0x16 || first[5] != 0x02 {
        return None;
    }
    Some(u16::from_be_bytes([first[9], first[10]]))
}

/// Why a probe concluded nothing.
#[derive(Debug)]
enum ProbeError {
    /// No connection through the route.
    Connect(webprobe_upstream::upstream::UpstreamError),
    /// The ClientHello could not be written.
    Write(std::io::Error),
    /// The server did not answer in time.
    NoAnswer,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Connect(e) => write!(f, "connect: {e}"),
            ProbeError::Write(e) => write!(f, "write: {e}"),
            ProbeError::NoAnswer => f.write_str("no answer"),
        }
    }
}

/// One probe. `Ok(true)` when the server chose `version`, `Ok(false)` when
/// it refused, `Err` when nothing could be concluded (no connection, a
/// timeout).
fn probe(
    route: &webprobe_upstream::upstream::UpstreamConfig,
    host: &str,
    port: u16,
    version: u16,
) -> Result<bool, ProbeError> {
    // scope: asked in `run`
    let mut s = webprobe_upstream::upstream::connect_target_for(route, host, port, (None, None))
        .map_err(ProbeError::Connect)?;
    let wait = Some(std::time::Duration::from_secs(5));
    let _ = s.set_read_timeout(wait);
    let _ = s.set_write_timeout(wait);
    let sni = host.parse::<std::net::IpAddr>().is_err().then_some(host);
    let mut random = [0u8; 32];
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for (i, b) in random.iter_mut().enumerate() {
        *b = (seed >> ((i % 16) * 8)) as u8 ^ (i as u8).wrapping_mul(37);
    }
    s.write_all(&client_hello(version, sni, random))
        .map_err(ProbeError::Write)?;
    let mut buf = [0u8; 16];
    let mut got = 0;
    while got < 11 {
        match s.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) && got == 0 =>
            {
                return Err(ProbeError::NoAnswer);
            }
            Err(_) => break,
        }
    }
    Ok(server_hello_version(&buf[..got]) == Some(version))
}

/// Deprecated TLS protocol versions, once per HTTPS host, with extra checks.
pub struct DeprecatedTlsProtocol;

impl RequestCheck for DeprecatedTlsProtocol {
    fn id(&self) -> &'static str {
        "active.tls-deprecated-protocol"
    }
    fn issue(&self) -> &'static str {
        "Deprecated TLS protocol version supported"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        let (scheme, _) = origin_of(cx);
        if scheme != "https" || cx.stopped() || !crate::scan_config::run_extra_checks(&cx.shared) {
            return;
        }
        // The probe has a connection of its own, past the send path's check.
        let request = cx.req.as_bytes();
        if let Some(why) =
            crate::net::out_of_scope_drop(&cx.shared, true, &cx.host, cx.port, request)
        {
            cx.shared.log(&format!("Deprecated TLS check: {why}"));
            return;
        }
        let key = format!("https://{}:{}|tls-deprecated", cx.host, cx.port);
        if !cx.state().openapi_hosts.lock().insert(key) {
            return;
        }
        let route = cx.shared.upstream_for(&cx.host);
        let mut supported = Vec::new();
        for &(version, name) in VERSIONS {
            if cx.stopped() {
                return;
            }
            match probe(&route, &cx.host, cx.port, version) {
                Ok(true) => supported.push(name),
                Ok(false) => {}
                Err(reason) => {
                    cx.shared.log(&format!(
                        "Deprecated TLS check: no result for {name} on {}:{} - {reason}",
                        cx.host, cx.port
                    ));
                }
            }
        }
        if supported.is_empty() {
            return;
        }
        let desc = format!(
            "The server at {}:{} accepted a handshake offering only {}. These versions were deprecated by RFC 8996: they rely on SHA-1 and MD5 in the handshake, lack modern AEAD cipher suites, and are disabled by current browsers. Disable them on the server and keep TLS 1.2 and TLS 1.3.",
            cx.host,
            cx.port,
            supported.join(" and ")
        );
        let mut i = mk("low", self.issue(), &cx.entry, desc);
        i.confidence = "Certain".into();
        cx.report(vec![i]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #831: this check and the certificate check connect by themselves, so
    /// they ask the drop rule themselves.
    #[test]
    fn a_host_out_of_scope_is_not_probed() {
        use crate::net::{OutOfScopeRequests, set_out_of_scope_requests};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        std::thread::spawn(move || {
            for connection in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                drop(connection);
            }
        });
        for (drop_all, probes) in [(true, 0), (false, VERSIONS.len() + 1)] {
            let shared = crate::net::Shared::in_memory();
            shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
            let rule = OutOfScopeRequests {
                drop_all,
                ..Default::default()
            };
            set_out_of_scope_requests(&shared, rule);
            let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
            cx.entry.https = true;
            DeprecatedTlsProtocol.run(&cx);
            super::super::request_checks::TlsCertificate.run(&cx);
            assert_eq!(accepted.load(Ordering::SeqCst), probes, "drop {drop_all}");
        }
    }

    #[test]
    fn the_client_hello_offers_only_the_version_under_test() {
        let rec = client_hello(0x0301, Some("example.test"), [7; 32]);
        assert_eq!(&rec[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(
            u16::from_be_bytes([rec[3], rec[4]]) as usize,
            rec.len() - 5,
            "record length"
        );
        assert_eq!(rec[5], 0x01, "ClientHello");
        assert_eq!(&rec[9..11], &[0x03, 0x01], "client version");
        let sni = b"example.test";
        assert!(rec.windows(sni.len()).any(|w| w == sni));
        let no_sni = client_hello(0x0302, None, [7; 32]);
        assert!(!no_sni.windows(sni.len()).any(|w| w == sni));
        assert_eq!(&no_sni[9..11], &[0x03, 0x02]);
    }

    #[test]
    fn the_server_hello_version_is_read_and_an_alert_is_not_one() {
        let hello = [
            0x16, 0x03, 0x01, 0x00, 0x4a, 0x02, 0x00, 0x00, 0x46, 0x03, 0x01,
        ];
        assert_eq!(server_hello_version(&hello), Some(0x0301));
        let alert = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];
        assert_eq!(server_hello_version(&alert), None);
        assert_eq!(server_hello_version(&[]), None);
    }
}
