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
