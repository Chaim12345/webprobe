//! The client side of a connection WebProbe opens for itself: WebSocket
//! Repeater, the agent tools, event streams, and the WebSockets extensions
//! create.

use super::*;
use webprobe_support::dns::{PROJECT, TaskOverrides, connect_timeout_ms_for, read_timeout_ms_for};
use webprobe_upstream::upstream::UpstreamError;

/// A WebSocket connection of WebProbe's own (WebSocket Repeater, the agent
/// tools and the hijacking check).
pub type WsClientConn = UpstreamConn;

/// Why no answer came. The text is the cause's own, so callers that show it
/// need not tell the two apart.
#[derive(Debug, thiserror::Error)]
enum NoAnswer {
    #[error(transparent)]
    Upstream(#[from] UpstreamError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Open a WebSocket for WebSocket Repeater: connect (through the upstream
/// proxy settings, TLS offering HTTP/1.1 only), send the upgrade request as
/// written, and read the response head. Ok only for 101; the connection is
/// returned blocking.
pub fn ws_client_connect(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    handshake: &[u8],
) -> Result<(WsClientConn, Vec<u8>), String> {
    let (conn, resp) =
        stream_client_connect(shared, host, port, tls, handshake).map_err(|e| e.to_string())?;
    let status = util::parse_http(&resp).status;
    if status != "101" {
        return Err(format!(
            "the server answered {status}, not 101 Switching Protocols"
        ));
    }
    Ok((conn, resp))
}

/// Connect, send `request` and read the response head, whatever it says; the
/// connection is left open for what follows (a WebSocket, a stream of
/// server-sent events).
pub fn stream_client_connect(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    handshake: &[u8],
) -> std::io::Result<(WsClientConn, Vec<u8>)> {
    ask(shared, host, port, tls, handshake, PROJECT).map_err(|e| match e {
        NoAnswer::Upstream(e) => std::io::Error::other(e.to_string()),
        NoAnswer::Io(e) => e,
    })
}

/// [`stream_client_connect`] with timeouts of its own and an error that
/// still says what went wrong.
fn ask(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    handshake: &[u8],
    timeouts: TaskOverrides,
) -> Result<(WsClientConn, Vec<u8>), NoAnswer> {
    let other = |why: String| std::io::Error::other(why);
    // "Drop all out-of-scope requests" (#831), before anything connects.
    if let Some(why) = super::out_of_scope_drop(shared, tls, host, port, handshake) {
        shared.log(&why);
        return Err(other(why).into());
    }
    let config = shared.upstream_for(host);
    let read_timeout = webprobe_support::dns::socket_timeout(read_timeout_ms_for(timeouts));
    let mut conn = if tls {
        // scope: asked at the top of `ask`
        let tcp =
            webprobe_upstream::upstream::connect_tls_target_for(&config, host, port, timeouts)?;
        tcp.set_read_timeout(read_timeout).ok();
        if super::legacy_tls::wanted(shared, host) {
            // #1709: a host listed as speaking only old TLS.
            super::legacy_tls::connect(shared, tcp, host, host).map_err(|e| other(e.to_string()))?
        } else {
            let name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| other(format!("invalid TLS name {host}: {e}")))?;
            let mut cfg = (*tls_client_config_base(shared, host)).clone();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let c = rustls::ClientConnection::new(Arc::new(cfg), name)
                .map_err(|e| other(format!("configure TLS: {e}")))?;
            UpstreamConn::Tls(Box::new(rustls::StreamOwned::new(c, tcp)))
        }
    } else {
        // scope: asked at the top of `ask`
        let tcp = webprobe_upstream::upstream::connect_target_for(&config, host, port, timeouts)?;
        tcp.set_read_timeout(read_timeout).ok();
        UpstreamConn::Plain(tcp)
    };
    let req = if tls {
        util::origin_form(handshake).into_owned()
    } else {
        webprobe_upstream::upstream::absolute_form_request(
            &config,
            &util::origin_form(handshake),
            host,
            port,
        )
    };
    // The handshake runs inside the first write, or inside the read when the
    // server's refusal arrives late, so either can carry the hint.
    let failed = |step: &str, e: std::io::Error| {
        other(format!(
            "{step}: {e}{}",
            super::legacy_tls::hint(&e.to_string(), host)
        ))
    };
    conn.write_all(&req).map_err(|e| failed("write", e))?;
    conn.flush().ok();
    let resp = read_response_head(&mut conn).map_err(|e| failed("read", e))?;
    super::tls_seen::record(shared, host, port, &conn);
    Ok((conn, resp))
}

/// How opening a WebSocket for an extension ended.
pub enum ExtWsOpen {
    /// Upgraded: the connection (blocking) and the response head.
    Open(Box<WsClientConn>, Vec<u8>),
    /// The server answered with something else: the response, with its body
    /// when it said how long that is.
    Refused(Vec<u8>),
    UnknownHost,
    /// No connection, or no whole answer. The text is for the log.
    Failed(String),
}

/// The longest an extension's WebSocket may take to connect, and then for
/// each wait during the handshake, in ms; shorter project timeouts hold.
const EXT_WS_CONNECT_MS: u64 = 10_000;
const EXT_WS_ANSWER_MS: u64 = 15_000;
/// The most of a refusal's body that is read.
const EXT_WS_REFUSAL_BODY: usize = 1024 * 1024;

/// Open a WebSocket for an extension (Montoya `createWebSocket`): through
/// the project's upstream proxy and TLS settings, the handshake as given. A
/// 101 with `Upgrade: websocket` opens it; `Sec-WebSocket-Accept` is not
/// checked, as Burp does not (golden montoya-websocket).
pub fn ext_ws_connect(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    handshake: &[u8],
) -> ExtWsOpen {
    // Zero is no timeout.
    let at_most = |ms: u64, most: u64| Some(if ms == 0 { most } else { ms.min(most) });
    let timeouts = (
        at_most(connect_timeout_ms_for(PROJECT), EXT_WS_CONNECT_MS),
        at_most(read_timeout_ms_for(PROJECT), EXT_WS_ANSWER_MS),
    );
    let (mut conn, mut answer) = match ask(shared, host, port, tls, handshake, timeouts) {
        Ok(answered) => answered,
        Err(e) => return not_opened(&e),
    };
    if !answer.ends_with(b"\r\n\r\n") && !answer.ends_with(b"\n\n") {
        return ExtWsOpen::Failed("the server sent no whole response head".into());
    }
    let parts = util::parse_http(&answer);
    let header = |name: &str| {
        util::get_header(&parts.headers, name)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    };
    if parts.status == "101" && header("Upgrade") == "websocket" {
        return ExtWsOpen::Open(Box::new(conn), answer);
    }
    let length = header("Content-Length").parse::<usize>().unwrap_or(0);
    let body = length.min(EXT_WS_REFUSAL_BODY) as u64;
    // A body that breaks off is still what the server answered.
    let _ = (&mut conn).take(body).read_to_end(&mut answer);
    ExtWsOpen::Refused(answer)
}

fn not_opened(e: &NoAnswer) -> ExtWsOpen {
    match e {
        NoAnswer::Upstream(UpstreamError::Resolve(_)) => ExtWsOpen::UnknownHost,
        e => ExtWsOpen::Failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A loopback server that reads one request head and answers with `reply`.
    fn answers(reply: &'static [u8]) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_response_head(&mut s).unwrap();
            s.write_all(reply).unwrap();
        });
        port
    }

    fn open(port: u16) -> ExtWsOpen {
        ext_ws_connect(
            &Shared::in_memory(),
            "127.0.0.1",
            port,
            false,
            b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
    }

    /// #831 for the connections WebProbe opens itself: with the drop rule on
    /// and nothing in scope, the server sees no connection.
    #[test]
    fn an_out_of_scope_websocket_is_not_opened() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Shared::in_memory();
        set_out_of_scope_requests(
            &shared,
            OutOfScopeRequests {
                drop_all: true,
                ..Default::default()
            },
        );
        let handshake = b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n\r\n";
        let ExtWsOpen::Failed(why) = ext_ws_connect(&shared, "127.0.0.1", port, false, handshake)
        else {
            panic!("an out-of-scope WebSocket is not opened");
        };
        assert!(why.contains("out-of-scope"), "{why}");
        let why = ws_client_connect(&shared, "127.0.0.1", port, false, handshake)
            .map(drop)
            .unwrap_err();
        assert!(why.contains("out-of-scope"), "{why}");
        assert!(listener.accept().is_err(), "nothing connected");
    }

    #[test]
    fn a_refused_upgrade_comes_back_with_its_body() {
        let reply = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied";
        let ExtWsOpen::Refused(answer) = open(answers(reply)) else {
            panic!("a 403 is a refusal");
        };
        assert_eq!(answer, reply);
        // A 101 to something else is no WebSocket either.
        let other = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n";
        assert!(matches!(open(answers(other)), ExtWsOpen::Refused(a) if a == other));
    }

    #[test]
    fn a_connection_that_ends_before_the_head_does_is_a_failure() {
        assert!(matches!(open(answers(b"")), ExtWsOpen::Failed(_)));
        assert!(matches!(
            open(answers(b"HTTP/1.1 101 Switch")),
            ExtWsOpen::Failed(_)
        ));
    }

    #[test]
    fn only_a_name_that_does_not_resolve_is_an_unknown_host() {
        let resolve = NoAnswer::Upstream(UpstreamError::Resolve("no address".into()));
        assert!(matches!(not_opened(&resolve), ExtWsOpen::UnknownHost));
        let refused = NoAnswer::Upstream(UpstreamError::Connect("refused".into()));
        assert!(matches!(not_opened(&refused), ExtWsOpen::Failed(why) if why == "refused"));
    }

    /// The callers that show the error keep the text they had.
    #[test]
    fn a_failed_connection_keeps_the_upstream_text() {
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let shared = Shared::in_memory();
        let config = shared.upstream_for("127.0.0.1");
        let want = webprobe_upstream::upstream::connect_target(&config, "127.0.0.1", closed)
            .expect_err("nothing listens")
            .to_string();
        let got = stream_client_connect(
            &shared,
            "127.0.0.1",
            closed,
            false,
            b"GET / HTTP/1.1\r\n\r\n",
        )
        .err()
        .expect("nothing listens");
        assert_eq!(got.to_string(), want);
        assert_eq!(got.kind(), std::io::ErrorKind::Other);
    }
}
