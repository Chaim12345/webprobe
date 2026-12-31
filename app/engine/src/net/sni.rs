//! Custom TLS server-name (SNI) sending (D-12): the Collaborator-everywhere
//! SNI probe connects to the target but names the Collaborator domain in
//! the ClientHello (burp.Zs31.ZG, set by Ze2j.issueRequest). The name
//! travels on the send's explicit context (`SendContext::with_sni`), never
//! in a thread-local. Such connections never come from or go back to the
//! pool: a pooled connection was negotiated under another name.

/// burp.Ze89.Zg: a name Burp puts in the SNI extension: only
/// `[a-zA-Z0-9_.-]`, not starting or ending with `.` or `-`. Burp leaves
/// the socket's default (the connect host) otherwise (Ze89.ZV).
pub fn sni_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !name.starts_with(['.', '-'])
        && !name.ends_with(['.', '-'])
}

/// The TLS server name for `host` under an explicit SNI override
/// (AR-04: the send cores pass their captured context instead of
/// reading the thread-local; a `None` override means the connect host).
pub fn effective_server_name_with(host: &str, sni: Option<&str>) -> String {
    sni.filter(|s| sni_name_ok(s))
        .map(str::to_string)
        .unwrap_or_else(|| host.to_string())
}

/// The override that names no server at all, whatever the settings say.
pub const NO_SERVER_NAME: &str = "";

/// Whether a handshake names its server: `setting`, unless the send has an
/// override of its own.
pub(super) fn names_server(setting: bool, sni: Option<&str>) -> bool {
    match sni {
        Some(NO_SERVER_NAME) => false,
        Some(name) => setting || sni_name_ok(name),
        None => setting,
    }
}

/// `config` for a send with this override. One that differs from the
/// settings resumes no session: the server would leave out its certificate,
/// or go on as the site another send had named.
pub fn config_naming(
    config: std::sync::Arc<rustls::ClientConfig>,
    sni: Option<&str>,
) -> std::sync::Arc<rustls::ClientConfig> {
    let named = names_server(config.enable_sni, sni);
    if named == config.enable_sni {
        return config;
    }
    let mut own = (*config).clone();
    own.enable_sni = named;
    own.resumption = rustls::client::Resumption::disabled();
    std::sync::Arc::new(own)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::tls_sni_lab;
    use crate::net::{SendContext, Shared, send_tls_raw, send_tls_raw_with};

    /// D-12: a send whose context names a server puts the custom name in the
    /// ClientHello while connecting to the host, on a connection of its
    /// own: it neither takes the pooled connection nor leaves one behind.
    #[test]
    fn custom_sni_uses_its_own_unpooled_connection() {
        let shared = Shared::new();
        crate::scan_config::set_keep_alive(&shared, true);
        let (port, log) = tls_sni_lab(&shared);
        let get = |path: &str, host: &str| format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let a = send_tls_raw(
            &shared,
            "localhost",
            port,
            get("/a", &format!("localhost:{port}")).as_bytes(),
        );
        assert!(a.resp.is_some(), "{:?}", a.error);
        let b = send_tls_raw_with(
            &shared,
            &SendContext::capture().with_sni(Some("sni.oast.test".into())),
            "localhost",
            port,
            get("/b", "sni.oast.test").as_bytes(),
            None,
        );
        assert!(b.resp.is_some(), "{:?}", b.error);
        let c = send_tls_raw(
            &shared,
            "localhost",
            port,
            get("/c", &format!("localhost:{port}")).as_bytes(),
        );
        assert!(c.resp.is_some(), "{:?}", c.error);
        let seen: Vec<(usize, Option<String>, String)> = log
            .lock()
            .iter()
            .map(|(i, s, h)| (*i, s.clone(), h.lines().next().unwrap_or("").to_string()))
            .collect();
        let lh = Some("localhost".to_string());
        assert_eq!(
            seen,
            vec![
                (0, lh.clone(), "GET /a HTTP/1.1".to_string()),
                (
                    1,
                    Some("sni.oast.test".to_string()),
                    "GET /b HTTP/1.1".to_string()
                ),
                (0, lh, "GET /c HTTP/1.1".to_string()),
            ],
            "the SNI send opened connection 1; /c reused connection 0"
        );
        // A context captured afterwards carries no name of its own.
        assert_eq!(SendContext::capture().sni, None);
    }

    /// The setting leaves the name out of every handshake but one with a
    /// name of its own, and a send can leave it out by itself. Neither
    /// takes a connection that was made the other way.
    #[test]
    fn a_handshake_can_name_no_server() {
        let shared = Shared::new();
        crate::scan_config::set_keep_alive(&shared, true);
        let (port, log) = tls_sni_lab(&shared);
        let send = |sni: Option<&str>| {
            let ctx = SendContext::capture().with_sni(sni.map(str::to_string));
            let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
            let up = send_tls_raw_with(&shared, &ctx, "localhost", port, request, None);
            assert!(up.resp.is_some(), "{:?}", up.error);
            let seen = log.lock();
            let (connection, name, _) = seen.last().unwrap();
            (*connection, name.clone())
        };
        let host = Some("localhost".to_string());
        assert_eq!(send(None), (0, host.clone()));
        assert_eq!(send(Some(NO_SERVER_NAME)), (1, None));
        assert_eq!(send(None), (0, host));
        let off = |disable_sni_extension| webprobe_support::tls::TlsNegotiation {
            disable_sni_extension,
            ..Default::default()
        };
        crate::net::set_tls_negotiation(&shared, off(true)).unwrap();
        assert_eq!(send(None), (2, None));
        assert_eq!(send(None), (2, None));
        assert_eq!(send(Some("a.test")), (3, Some("a.test".to_string())));
        crate::net::set_tls_negotiation(&shared, off(false)).unwrap();
        assert_ne!(send(None).1, None);
    }

    /// Without a name in the handshake the certificate is still checked
    /// against the host that was asked for.
    #[test]
    fn the_certificate_is_checked_without_a_name_too() {
        let shared = Shared::new();
        let (port, log) = tls_sni_lab(&shared);
        let ca = rustls::pki_types::CertificateDer::from(shared.mitm.ca_der().to_vec());
        shared.egress.tls_roots.lock().add(ca).unwrap();
        let settings = webprobe_support::tls::TlsNegotiation {
            enforce_upstream_trust: true,
            disable_sni_extension: true,
            ..Default::default()
        };
        crate::net::set_tls_negotiation(&shared, settings).unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let up = send_tls_raw(&shared, "localhost", port, request);
        assert!(up.resp.is_some(), "{:?}", up.error);
        assert_eq!(log.lock()[0].1, None);
        // The lab's certificate is for localhost.
        let up = send_tls_raw(&shared, "127.0.0.1", port, request);
        assert!(up.resp.is_none());
        assert_eq!(log.lock().len(), 1);
    }

    #[test]
    fn sni_names_follow_burps_rule() {
        // burp.Ze89.Zg: ^[a-zA-Z0-9_.-]+$, no leading/trailing '.' or '-'.
        assert!(sni_name_ok("abc.oastify.com") && sni_name_ok("a_b-c.d"));
        for bad in ["", ".a.b", "a.b.", "-a", "a-", "a b", "a:443", "ü.test"] {
            assert!(!sni_name_ok(bad), "{bad}");
        }
        // A name Burp would not send falls back to the connect host; a
        // valid explicit override (from a captured context) wins.
        assert_eq!(
            effective_server_name_with("localhost", Some("bad name")),
            "localhost"
        );
        assert_eq!(
            effective_server_name_with("localhost", Some("sni.oast.test")),
            "sni.oast.test"
        );
        assert_eq!(effective_server_name_with("localhost", None), "localhost");
    }
}
