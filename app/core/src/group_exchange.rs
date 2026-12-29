//! What the Repeater group senders share: a group item and its result, the
//! way a sequence ends, opening an upstream connection and finishing an
//! exchange (jar, session rules, tool log). `send_group` and `h2_group`
//! both build on this, so neither depends on the other for it.

use std::sync::atomic::Ordering;

use crate::net::{self, Shared, Upstream, UpstreamConn};

/// One tab of a group as sent: its target and request at send time.
#[derive(Clone, Debug)]
pub struct GroupItem {
    pub tab: u64,
    pub host: String,
    pub port: u16,
    pub https: bool,
    pub request: Vec<u8>,
    /// The tab sends over HTTP/2 (only over TLS).
    pub http2: bool,
    /// A WebSocket Repeater tab.
    pub websocket: bool,
    /// The tab's "Override SNI" server name (#972): the TLS ClientHello
    /// names it instead of `host`.
    pub sni: Option<String>,
    /// Repeater's "Update Content-Length", for a request whose conversion
    /// tags are expanded.
    pub update_content_length: bool,
}

/// Raw upstream exchange for one group item: response bytes and, for a
/// parallel group, the arrival position once all are in.
pub(crate) type ItemOutcome = Result<(Vec<u8>, Option<(usize, usize)>), String>;

/// Per-item result handed to the UI callback.
#[derive(Debug, Clone)]
pub struct GroupResult {
    pub response: Option<Vec<u8>>,
    pub error: Option<String>,
    /// For parallel sends: (arrival position, group size) once all are in.
    pub arrival: Option<(usize, usize)>,
    /// The request as it went out (after jar/session rewriting): what the
    /// tab's history and the tool log show.
    pub sent: Vec<u8>,
    /// "HTTP/2" or "HTTP/1.1", for the result line.
    pub protocol: &'static str,
    /// Send-to-response time; zero where the burst makes it meaningless.
    pub elapsed: std::time::Duration,
}

/// How a sequence ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequenceEnd {
    /// Every tab was sent.
    Completed,
    /// Stopped after tab `n` (0-based) because its host is unknown
    /// (burp.Zrp4.Zh: UnknownHostException returns false and Zx_o stops).
    UnknownHost(usize),
    /// Cancelled before tab `n` was sent (burp.Zx_o.ZN).
    Cancelled(usize),
}

/// The error of a failed name lookup (dns::resolve), Burp's
/// UnknownHostException: the sequence stops on it, other errors do not.
pub(crate) fn unknown_host(error: &str) -> bool {
    error.starts_with("dns ") && !error.contains("timed out")
}

/// Why a group item could not get a connection. The text is what the item's
/// result shows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ConnectError {
    /// No TCP connection to the target (or its upstream proxy).
    #[error(transparent)]
    Upstream(#[from] crate::upstream::UpstreamError),
    #[error("invalid upstream TLS name {host}: {reason}")]
    TlsName { host: String, reason: String },
    #[error("configure upstream TLS: {0}")]
    TlsConfig(String),
    #[error("TLS handshake: {0}")]
    Handshake(String),
    #[error("the server did not agree to HTTP/2 (ALPN); switch the request to HTTP/1")]
    NoHttp2,
    /// A single-connection group's socket after an exchange error.
    #[error("the group's connection is unavailable after an exchange error")]
    Poisoned,
    /// A single-connection group's socket the server closed.
    #[error("the server closed the group's connection")]
    ServerClosed,
}

/// Callers that carry the item's error as text keep working with `?`.
impl From<ConnectError> for String {
    fn from(error: ConnectError) -> String {
        error.to_string()
    }
}

/// Open a fresh connection to the target, TLS with an h2 ALPN offer when
/// the tab spoke HTTP/2 (mirrors the conn_reuse upstream-TLS pattern).
pub(crate) fn open_conn(
    shared: &Shared,
    host: &str,
    port: u16,
    https: bool,
    http2: bool,
    sni: Option<&str>,
) -> Result<UpstreamConn, ConnectError> {
    let config = shared.upstream_for(host);
    shared.conn.opened.fetch_add(1, Ordering::SeqCst);
    let tcp = if https {
        // scope: asked in `hooked`
        crate::upstream::connect_tls_target(&config, host, port)?
    } else {
        // scope: asked in `hooked`
        crate::upstream::connect_target(&config, host, port)?
    };
    tcp.set_read_timeout(webprobe_support::dns::socket_timeout(
        webprobe_support::dns::read_timeout_ms(),
    ))
    .ok();
    tcp.set_nodelay(true).ok();
    if !https {
        return Ok(UpstreamConn::Plain(tcp));
    }
    if net::legacy_tls::wanted(shared, host) {
        // #1709: a host listed as speaking only old TLS has no HTTP/2.
        if http2 {
            return Err(ConnectError::NoHttp2);
        }
        let server = net::effective_server_name_with(host, sni);
        return net::legacy_tls::connect(shared, tcp, host, &server)
            .map_err(|e| ConnectError::Handshake(e.to_string()));
    }
    let mut cfg = (*net::tls_client_config_base(shared, host)).clone();
    cfg.alpn_protocols = vec![if http2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    // #972: the tab's "Override SNI" name when it has one.
    let server = net::effective_server_name_with(host, sni);
    let name =
        rustls::pki_types::ServerName::try_from(server).map_err(|e| ConnectError::TlsName {
            host: host.to_string(),
            reason: e.to_string(),
        })?;
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(cfg), name)
        .map_err(|e| ConnectError::TlsConfig(e.to_string()))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| ConnectError::Handshake(e.to_string()))?;
    }
    if http2 && tls.conn.alpn_protocol() != Some(b"h2".as_slice()) {
        return Err(ConnectError::NoHttp2);
    }
    Ok(UpstreamConn::Tls(Box::new(tls)))
}

/// Finish one exchange: jar + session handling, tool log. The calling
/// thread must hold a `net::tool_scope("Repeater")` guard for the jar,
/// session rules and log to engage (run_sequence/run_parallel set one).
pub(crate) fn finish_item(
    shared: &Shared,
    item: &GroupItem,
    request: &[u8],
    outcome: ItemOutcome,
    hooked: Option<Vec<u8>>,
) -> GroupResult {
    let shown = hooked.unwrap_or_else(|| request.to_vec());
    let tagged = expanded_of(shared, item).is_ok_and(|made| made.is_some());
    let ctx = net::SendContext::capture().with_expanded_tags(tagged);
    let protocol = if item.http2 && item.https {
        "HTTP/2"
    } else {
        "HTTP/1.1"
    };
    match outcome {
        Ok((resp, arrival)) => {
            let up = Upstream {
                resp: Some(resp.clone()),
                error: None,
                protocol,
                timing: None,
                handled: None,
                reusable: false,
                interim: Vec::new(),
            };
            net::jar_response(shared, &ctx, &item.host, request, &up);
            net::session_after(shared, &ctx, (&item.host, item.port, item.https), request);
            net::log_tool_exchange(shared, &ctx, &item.host, item.port, item.https, &shown, &up);
            GroupResult {
                response: Some(resp),
                error: None,
                arrival,
                sent: shown,
                protocol,
                elapsed: std::time::Duration::ZERO,
            }
        }
        Err(e) => {
            let up = Upstream {
                resp: None,
                error: Some(e.clone()),
                ..Upstream::default()
            };
            net::jar_response(shared, &ctx, &item.host, request, &up);
            net::session_after(shared, &ctx, (&item.host, item.port, item.https), request);
            net::log_tool_exchange(shared, &ctx, &item.host, item.port, item.https, &shown, &up);
            GroupResult {
                response: None,
                error: Some(e),
                arrival: None,
                sent: shown,
                protocol,
                elapsed: std::time::Duration::ZERO,
            }
        }
    }
}

/// The item's request with its conversion tags expanded; None when it goes as
/// it is.
fn expanded_of(
    shared: &Shared,
    item: &GroupItem,
) -> Result<Option<Vec<u8>>, crate::conversion_tags::TagError> {
    crate::conversion_tags::traffic::prepare_tab(
        shared,
        Some(item.tab),
        &item.request,
        item.update_content_length,
    )
}

/// Why "Drop all out-of-scope requests" (#831) keeps `request` of this item
/// from being sent, or None to send it.
pub(crate) fn out_of_scope(shared: &Shared, item: &GroupItem, request: &[u8]) -> Option<String> {
    net::out_of_scope_drop(shared, item.https, &item.host, item.port, request)
}

/// Session rules + cookie jar rewrite a request before it goes out;
/// returns what should be shown in the log when it differs.
pub fn hooked(shared: &Shared, item: &GroupItem) -> Result<(Vec<u8>, Option<Vec<u8>>), String> {
    let ctx = net::SendContext::capture();
    // Conversion tags first: the cookie jar and the session rules work on
    // the request that is sent.
    let expanded = expanded_of(shared, item).map_err(|e| e.to_string())?;
    let expanded = expanded.as_deref().unwrap_or(&item.request);
    // Before a session rule or a macro sends anything for this request.
    if let Some(why) = out_of_scope(shared, item, expanded) {
        shared.log(&why);
        return Err(why);
    }
    let req = net::jar_request(shared, &ctx, &item.host, item.https, expanded);
    let req = net::session_request(
        shared,
        &ctx,
        expanded,
        (&item.host, item.port, item.https),
        req,
    )?;
    let hooked = (req.as_ref() != item.request.as_slice()).then(|| req.to_vec());
    Ok((req.into_owned(), hooked))
}

#[cfg(all(test, feature = "legacy-tls"))]
mod legacy_tls_tests {
    use super::*;
    use std::io::{Read, Write};

    /// #1709: a send-in-parallel group reaches a listed legacy TLS host
    /// over HTTP/1.1, and is told there is no HTTP/2 there.
    #[test]
    fn a_group_connection_to_a_legacy_host_uses_the_legacy_connector() {
        let (port, versions) = net::legacy_tls::tls10_only_server(3);
        let shared = Shared::in_memory();
        assert!(matches!(
            open_conn(&shared, "localhost", port, true, false, None),
            Err(ConnectError::Handshake(_))
        ));
        net::set_tls_negotiation(
            &shared,
            webprobe_support::tls::TlsNegotiation {
                legacy_tls_hosts: vec!["localhost".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            open_conn(&shared, "localhost", port, true, true, None),
            Err(ConnectError::NoHttp2)
        ));
        let mut conn = open_conn(&shared, "localhost", port, true, false, None).unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = Vec::new();
        let _ = conn.read_to_end(&mut resp);
        assert!(resp.ends_with(b"ok"), "{}", String::from_utf8_lossy(&resp));
        assert_eq!(versions.lock().last().map(String::as_str), Some("TLSv1"));
    }
}
