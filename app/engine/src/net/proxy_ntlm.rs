//! NTLM to an upstream proxy for plain `http://` targets (#1805).
//!
//! An `https://` target logs in with its CONNECT (`webprobe_upstream`). A
//! plain request is sent to the proxy itself, so the login is made with it:
//! the first message in the proxy's 407, the answer with the request. NTLM
//! logs a connection in, not a request, so those connections are kept apart
//! from the ordinary ones, whose requests carry a password of their own.

use webprobe_support::streaming::ResponseSink;
use webprobe_support::util;
use webprobe_upstream::ntlm;
use webprobe_upstream::proxy_login;
use webprobe_upstream::upstream::{UpstreamConfig, UpstreamKind, absolute_form_request};

use super::conn_reuse::{Exchanged, SendConn, exchange_noting};
use super::egress_state::{IdleConns, IdleKey};
use super::ntlm_auth::{NtlmSendError, reborrow, without_body};
use super::*;

tool_slot!(
    /// The proxies that asked for NTLM, and the connections logged in to them.
    ProxyLogins(Logins)
);

#[derive(Default)]
struct Logins {
    wanted: Mutex<std::collections::HashSet<IdleKey>>,
    kept: Mutex<IdleConns>,
}

/// The status and the `Proxy-Authenticate` values of a response.
fn asked(resp: &[u8]) -> (String, Vec<String>) {
    let end = util::find_head_end(resp).unwrap_or(resp.len());
    let parts = util::parse_http(&resp[..end]);
    let values = (parts.headers.into_iter())
        .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authenticate"))
        .map(|(_, value)| value)
        .collect();
    (parts.status, values)
}

/// One key for a proxy: a connection to it carries requests for any host.
fn key_of(config: &UpstreamConfig) -> IdleKey {
    (String::new(), 0, config.clone(), 0)
}

/// Whether `resp` is a proxy's 407 that asks for NTLM, and there is a login to
/// answer it with.
pub(super) fn wanted(config: &UpstreamConfig, resp: &[u8]) -> bool {
    if config.kind != UpstreamKind::Http || config.username.is_empty() || !config.login.takes_ntlm()
    {
        return false;
    }
    let (status, values) = asked(resp);
    status == "407" && values.iter().any(|v| ntlm::offered(v))
}

/// Whether `resp` is a proxy's 407 to `request`, as it was sent, that another
/// login answers: the request can be sent again. NTLM is for [`wanted`].
pub(super) fn answers(config: &UpstreamConfig, resp: &[u8], request: &[u8]) -> bool {
    let (status, values) = asked(resp);
    if status != "407" {
        return false;
    }
    let sent = util::get_header(&util::parse_http(request).headers, "Proxy-Authorization");
    proxy_login::answer(config, &values, sent.as_deref())
}

/// Whether the login is NTLM, by the user's choice or because the proxy has
/// asked for it: then it comes first.
pub(super) fn known(shared: &Shared, config: &UpstreamConfig) -> bool {
    if config.kind != UpstreamKind::Http || config.username.is_empty() {
        return false;
    }
    webprobe_upstream::upstream::settle_login(config);
    let logins: ProxyLogins = shared.tool_state.get_or_insert();
    let wanted = logins.wanted.lock();
    proxy_login::is_ntlm(config) || wanted.contains(&key_of(config))
}

/// Send `request` (origin form) for `host:port` on a connection that is logged
/// in to the proxy. A refused login gives the proxy's 407.
pub(super) fn send(
    shared: &Shared,
    ctx: &SendContext,
    config: &UpstreamConfig,
    (host, port): (&str, u16),
    request: &[u8],
    mut sink: Option<&mut (dyn ResponseSink + '_)>,
) -> Result<Answered, NtlmSendError> {
    const PROTOCOL: &str = "HTTP/1.1";
    let logins: ProxyLogins = shared.tool_state.get_or_insert();
    let key = key_of(config);
    logins.wanted.lock().insert(key.clone());
    // Without the name and the password: the connection has the login.
    let anonymous = UpstreamConfig {
        username: String::new(),
        password: String::new(),
        ..config.clone()
    };
    let request = as_http1(&absolute_form_request(&anonymous, request, host, port)).into_owned();
    // Kept whatever the project's keep-alive switch says: without it every
    // request would log in again, at three messages each.
    let keep = ctx_choice(ctx).and_then(|c| c.reuse.h1).unwrap_or(true);
    let last = set_connection(&request, if keep { "keep-alive" } else { "close" });
    let timeout = |e| format!("response timeout not applied: {e}");
    let put_back = |stream: UpstreamConn, resp: &[u8], reusable: bool| {
        if keep && reusable && response_headers_allow_reuse(resp) {
            restore_read_timeout(&stream, ctx);
            logins.kept.lock().put(key.clone(), stream);
        }
    };

    let kept = keep.then(|| logins.kept.lock().take(&key)).flatten();
    if let Some(mut stream) = kept {
        stream.apply_caller_timeouts(ctx.task_timeouts);
        let _in_flight = super::send_abort::register(shared, ctx, &stream);
        let mut conn = SendConn::for_send(&mut stream, ctx).map_err(timeout)?;
        // As in the ordinary pools, a failure is this request's result: it may
        // have reached the server.
        let Exchanged {
            resp,
            interim,
            reusable,
            timing,
        } = exchange_noting(&mut conn, &last, reborrow(&mut sink))?;
        if !wanted(config, &resp) || sink.as_ref().is_some_and(|s| s.streamed()) {
            shared.conn.pool_hits.fetch_add(1, Ordering::SeqCst);
            put_back(stream, &resp, reusable);
            return Ok((resp, PROTOCOL, Some(timing), reusable, interim));
        }
        // The proxy ended the login: make a new one.
    }

    shared.conn.opened.fetch_add(1, Ordering::SeqCst);
    // scope: asked in `send_to`
    let tcp =
        webprobe_upstream::upstream::connect_target_for(config, host, port, ctx.task_timeouts)?;
    let mut stream = UpstreamConn::Plain(tcp);
    let _in_flight = super::send_abort::register(shared, ctx, &stream);
    let mut conn = SendConn::for_send(&mut stream, ctx).map_err(timeout)?;
    let login =
        |request: &[u8], value: &str| util::patch_header(request, "Proxy-Authorization", value);
    // The first message goes without the body, which the proxy would throw
    // away with the request.
    let (hello, has_body) = without_body(&set_connection(&request, "keep-alive"));
    let negotiate = ntlm::negotiate_header().map_err(|e| e.to_string())?;
    let (resp, open, timing) = exchange(&mut conn, &login(&hello, &negotiate), None)?;
    let (status, values) = asked(&resp);
    let challenge = values.iter().find_map(|v| ntlm::challenge_of(v));
    let full = match challenge {
        Some(challenge) if open && status == "407" => {
            let (user, password) = (&config.username, &config.password);
            let version = config.login.ntlm_version();
            let answer = ntlm::authenticate_header(challenge, user, password, version)
                .map_err(|e| e.to_string())?;
            login(&last, &answer)
        }
        // Let in without a login: go on without one.
        _ if open && status != "407" && has_body => last,
        _ if status != "407" && has_body => {
            return Err("the upstream proxy closed the connection during the NTLM login".into());
        }
        // That was the whole request, or there is nothing to answer, or no
        // connection left to answer on: the proxy's own words are the result.
        _ => {
            logins.wanted.lock().remove(&key);
            proxy_login::forget(config);
            return Ok((resp, PROTOCOL, Some(timing), false, Vec::new()));
        }
    };
    let Exchanged {
        resp,
        interim,
        reusable,
        timing,
    } = exchange_noting(&mut conn, &full, reborrow(&mut sink))?;
    // With a wrong name or password the proxy's 407 is the answer.
    if !wanted(config, &resp) {
        put_back(stream, &resp, reusable);
    }
    Ok((resp, PROTOCOL, Some(timing), reusable, interim))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Arc;
    use webprobe_upstream::ntlm::testing;

    const USER: &str = "CORP\\alice";
    const WORD: &str = "s3cret";

    /// The connection's number, the request line, what kind of login came
    /// with it, and the length of its body.
    type Seen = Arc<Mutex<Vec<(usize, String, &'static str, usize)>>>;

    fn read_request(io: &mut std::net::TcpStream) -> Option<(Vec<u8>, usize)> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if io.read(&mut byte).ok()? == 0 {
                return None;
            }
            head.push(byte[0]);
        }
        let headers = util::parse_http(&head).headers;
        let length = util::get_header(&headers, "Content-Length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        io.read_exact(&mut vec![0u8; length]).ok()?;
        Some((head, length))
    }

    /// A proxy that lets only connections with a login through, and answers
    /// for the server itself.
    fn proxy(seen: Seen) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for (n, mut io) in listener.incoming().flatten().enumerate() {
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let mut logged_in = false;
                    while let Some((head, body)) = read_request(&mut io) {
                        let parts = util::parse_http(&head);
                        let auth = util::get_header(&parts.headers, "Proxy-Authorization")
                            .unwrap_or_default();
                        let kind = if auth.is_empty() {
                            "none"
                        } else if auth.starts_with("NTLM TlRMTVNTUAAB") {
                            "negotiate"
                        } else if auth.starts_with("NTLM ") {
                            logged_in = testing::accepts(&auth, USER, WORD);
                            "answer"
                        } else {
                            "basic"
                        };
                        seen.lock().push((n, parts.first.clone(), kind, body));
                        let offer = if kind == "negotiate" {
                            testing::challenge_header()
                        } else {
                            "NTLM".to_string()
                        };
                        let answer = if logged_in {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
                        } else {
                            format!(
                                "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: {offer}\r\nContent-Length: 3\r\n\r\nno!"
                            )
                        };
                        if io.write_all(answer.as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    fn through(port: u16, password: &str) -> Arc<Shared> {
        let shared = Shared::in_memory();
        *shared.egress.upstream.lock() = UpstreamConfig {
            kind: UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            username: USER.into(),
            password: password.into(),
            ..Default::default()
        };
        shared
    }

    fn status(up: &Upstream) -> String {
        util::parse_http(up.resp.as_deref().unwrap_or_default()).status
    }

    #[test]
    fn a_plain_target_is_reached_through_a_proxy_that_wants_ntlm() {
        let seen = Seen::default();
        let port = proxy(seen.clone());
        let shared = through(port, WORD);
        let post = b"POST /up HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(status(&send_raw(&shared, "a.test", 80, post)), "200");
        // Another host over the same login.
        let get = b"GET /b HTTP/1.1\r\nHost: b.test\r\n\r\n";
        assert_eq!(status(&send_raw(&shared, "b.test", 80, get)), "200");
        let up = "POST http://a.test:80/up HTTP/1.1".to_string();
        assert_eq!(
            *seen.lock(),
            [
                // What it wants is asked first, with a page of its own.
                (
                    0,
                    format!("GET http://127.0.0.1:{port}/ HTTP/1.1"),
                    "none",
                    0
                ),
                (1, up.clone(), "negotiate", 0),
                (1, up, "answer", 5),
                (1, "GET http://b.test:80/b HTTP/1.1".into(), "none", 0),
            ]
        );
    }

    #[test]
    fn a_wrong_password_gives_the_proxys_407() {
        let seen = Seen::default();
        let shared = through(proxy(seen.clone()), "another");
        let get = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert_eq!(status(&send_raw(&shared, "a.test", 80, get)), "407");
        let kinds: Vec<_> = seen.lock().iter().map(|s| s.2).collect();
        assert_eq!(kinds, ["none", "negotiate", "answer"]);
    }
}
