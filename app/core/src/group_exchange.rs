//! What the Repeater group senders share: a group item and its result, the
//! way a sequence ends, opening an upstream connection and finishing an
//! exchange (jar, session rules, tool log). `send_group` and `h2_group`
//! both build on this, so neither depends on the other for it.

use std::sync::atomic::Ordering;

use crate::net::{self, Shared, Upstream, UpstreamConn};
use webprobe_support::hist::Timing;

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

/// Raw upstream exchange for one group item: response bytes, when it was and
/// over which connection and, for a parallel group, the arrival position once
/// all are in.
pub(crate) type ItemOutcome = Result<(Answer, Option<(usize, usize)>), String>;
/// A response, and when it was and over which connection.
pub(crate) type Answer = (Vec<u8>, Timing);

/// Per-item result handed to the UI callback.
#[derive(Debug, Clone)]
pub struct GroupResult {
    pub response: Option<Vec<u8>>,
    pub error: Option<String>,
    /// For parallel sends: (arrival position, group size) once all are in.
    pub arrival: Option<(usize, usize)>,
    /// The request as it went out (after the cookie jar, the session rules and
    /// the extensions): what the tab's history and the tool log show.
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
        // scope: asked in `prepare`
        crate::upstream::connect_tls_target(&config, host, port)?
    } else {
        // scope: asked in `prepare`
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
        return net::legacy_tls::connect(shared, tcp, host, sni)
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
    let cfg = net::config_naming(std::sync::Arc::new(cfg), sni);
    let conn = rustls::ClientConnection::new(cfg, name)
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

/// A group item whose request is ready to go out.
pub(crate) struct Ready<'a> {
    ctx: net::SendContext,
    out: net::Outgoing<'a>,
}

impl Ready<'_> {
    pub(crate) fn request(&self) -> &[u8] {
        &self.out.request
    }
}

impl GroupItem {
    fn target(&self) -> net::SendTarget<'_> {
        net::SendTarget::new(&self.host, self.port, self.https)
    }

    fn protocol(&self) -> &'static str {
        if self.http2 && self.https {
            "HTTP/2"
        } else {
            "HTTP/1.1"
        }
    }

    fn result(&self, up: Upstream, sent: Vec<u8>) -> GroupResult {
        GroupResult {
            response: up.resp,
            error: up.error,
            arrival: None,
            sent,
            protocol: self.protocol(),
            elapsed: std::time::Duration::ZERO,
        }
    }
}

/// Make an item's request ready: conversion tags, then the steps every tool's
/// send takes before its exchange. Err: the item is not sent, and this is its
/// result. The calling thread must hold a `net::tool_scope("Repeater")` guard
/// for the steps to know the tool (run_sequence/run_parallel set one).
pub(crate) fn prepare(
    shared: &Shared,
    item: &GroupItem,
) -> Result<Ready<'static>, Box<GroupResult>> {
    // Conversion tags first: the cookie jar and the session rules work on
    // the request that is sent.
    let expanded = expanded_of(shared, item).map_err(|e| {
        let up = Upstream {
            error: Some(e.to_string()),
            ..Upstream::default()
        };
        Box::new(item.result(up, item.request.clone()))
    })?;
    let ctx = net::SendContext::capture().with_expanded_tags(expanded.is_some());
    let built = expanded.as_deref().unwrap_or(&item.request);
    match net::before_send(shared, &ctx, item.target(), built, false) {
        Ok(out) => Ok(Ready {
            out: out.into_owned(),
            ctx,
        }),
        Err(mut up) => {
            let handled = up.handled.take().map(|h| h.request);
            let sent = handled.unwrap_or_else(|| built.to_vec());
            Err(Box::new(item.result(*up, sent)))
        }
    }
}

/// The steps after an item's exchange, and its result. No second request
/// answers a 401: it would spoil the order or the timing of the group.
pub(crate) fn finish_item(
    shared: &Shared,
    item: &GroupItem,
    mut ready: Ready<'_>,
    outcome: ItemOutcome,
) -> GroupResult {
    let (answer, error, arrival) = match outcome {
        Ok((answer, arrival)) => (Some(answer), None, arrival),
        Err(error) => (None, Some(error), None),
    };
    let (resp, timing) = answer.unzip();
    let mut up = Upstream {
        resp,
        error,
        timing,
        protocol: item.protocol(),
        ..Upstream::default()
    };
    net::after_receive(shared, &ready.ctx, item.target(), &mut ready.out, &mut up);
    GroupResult {
        arrival,
        ..item.result(up, ready.out.request.into_owned())
    }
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

#[cfg(test)]
mod server_name_tests {
    use super::*;
    use std::io::Read;

    /// The handshake of a group's connection, over either protocol, names
    /// the host, the tab's own name or none.
    #[test]
    fn a_group_connection_can_name_no_server() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hellos = std::thread::spawn(move || {
            let mut hellos = Vec::new();
            for _ in 0..6 {
                let mut hello = vec![0; 4096];
                let (mut client, _) = listener.accept().unwrap();
                let n = client.read(&mut hello).unwrap();
                hello.truncate(n);
                hellos.push(hello);
            }
            hellos
        });
        let shared = Shared::in_memory();
        for http2 in [false, true] {
            for sni in [None, Some("front.test"), Some(net::NO_SERVER_NAME)] {
                assert!(open_conn(&shared, "localhost", port, true, http2, sni).is_err());
            }
        }
        let names: Vec<Vec<&str>> = (hellos.join().unwrap().iter())
            .map(|hello| {
                let has = |name: &&str| hello.windows(name.len()).any(|w| w == name.as_bytes());
                ["localhost", "front.test"]
                    .into_iter()
                    .filter(has)
                    .collect()
            })
            .collect();
        let once = [vec!["localhost"], vec!["front.test"], vec![]];
        assert_eq!(names, [once.clone(), once].concat());
    }
}
