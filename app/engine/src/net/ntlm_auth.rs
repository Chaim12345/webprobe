//! NTLM to a destination server with a platform authentication row
//! (#1772): the three messages of the handshake, and the connections that
//! are logged in.
//!
//! NTLM logs a connection in, not a request. So a request to such a server
//! does not go through the ordinary connection pools: it is sent on a
//! connection that finished the handshake, and those are kept here, apart
//! from the ones other requests use. One of them must never carry a
//! request that brought an `Authorization` of its own.
//!
//! The handshake needs HTTP/1.1: HTTP/2 has no per-connection login, and a
//! server that wants NTLM asks for HTTP/1.1.

use webprobe_support::streaming::ResponseSink;
use webprobe_support::util;
use webprobe_upstream::ntlm::{self, Login};

use super::conn_reuse::{Exchanged, SendConn, exchange_noting};
use super::egress_state::IdleKey;
use super::platform_auth::{challenge_at, with_authorization};
use super::*;

/// The host, port and scheme a request goes to.
#[derive(Clone, Copy)]
pub(crate) struct Server<'a> {
    pub host: &'a str,
    pub port: u16,
    pub tls: bool,
}

/// The status and the `WWW-Authenticate` values of a response.
fn asked(resp: &[u8]) -> (String, Vec<String>) {
    let end = util::find_head_end(resp).unwrap_or(resp.len());
    let parts = util::parse_http(&resp[..end]);
    let values = (parts.headers.iter())
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("www-authenticate"))
        .map(|(_, value)| value.trim().to_string())
        .collect();
    (parts.status, values)
}

/// True when `resp` is a 401 that offers NTLM.
pub(crate) fn wanted(resp: &[u8]) -> bool {
    let (status, values) = asked(resp);
    status == "401" && values.iter().any(|v| challenge_at(v, "ntlm").is_some())
}

/// The request that carries the first message: the same line and headers
/// with no body, since the server answers it with its challenge and the
/// body would be sent for nothing.
pub(super) fn without_body(request: &[u8]) -> (Vec<u8>, bool) {
    let end = util::find_head_end(request).unwrap_or(request.len());
    let mut framed = false;
    let mut out = Vec::with_capacity(end);
    for line in request[..end].split_inclusive(|b| *b == b'\n') {
        let name = line.split(|b| *b == b':').next().unwrap_or_default();
        let is = |n: &str| name.eq_ignore_ascii_case(n.as_bytes());
        if is("content-length") || is("transfer-encoding") {
            // Once, whatever the request had.
            if !framed {
                out.extend_from_slice(b"Content-Length: 0\r\n");
            }
            framed = true;
        } else if !is("expect") {
            out.extend_from_slice(line);
        }
    }
    (out, framed || end < request.len())
}

/// Why a send with an NTLM login has no response.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct NtlmSendError(String);

impl<E: Into<String>> From<E> for NtlmSendError {
    fn from(why: E) -> Self {
        Self(why.into())
    }
}

fn connect(
    shared: &Shared,
    ctx: &SendContext,
    policy: Option<&EffectiveTlsPolicy>,
    config: &webprobe_upstream::upstream::UpstreamConfig,
    to: Server<'_>,
) -> Result<UpstreamConn, NtlmSendError> {
    shared.conn.opened.fetch_add(1, Ordering::SeqCst);
    let timeout = webprobe_support::dns::socket_timeout(
        webprobe_support::dns::read_timeout_ms_for(ctx.task_timeouts),
    );
    let Some(policy) = policy else {
        let tcp = webprobe_upstream::upstream::connect_target_for(
            config,
            to.host,
            to.port,
            ctx.task_timeouts,
        )?;
        tcp.set_read_timeout(timeout).ok();
        return Ok(UpstreamConn::Plain(tcp));
    };
    if super::legacy_tls::wanted(shared, to.host) {
        let tcp = webprobe_upstream::upstream::connect_tls_target_for(
            config,
            to.host,
            to.port,
            ctx.task_timeouts,
        )?;
        tcp.set_read_timeout(timeout).ok();
        let name = super::sni::effective_server_name_with(to.host, ctx.sni.as_deref());
        return super::legacy_tls::connect(shared, tcp, to.host, &name)
            .map_err(|e| e.to_string().into());
    }
    let mut http1 = ctx.clone();
    http1.http2 = Some(Http2Choice {
        want_h2: Some(false),
        strip_connection: true,
        force_h2: false,
        force_h3: false,
        reuse: Default::default(),
    });
    new_tls_conn(policy, config, &http1, to.host, to.port).map_err(|e| e.to_string().into())
}

/// Whether this send can use NTLM: not one pinned to a protocol that has
/// no per-connection login.
pub(crate) fn possible(ctx: &SendContext) -> bool {
    !ctx.as_written
        && !ctx_choice(ctx).is_some_and(|c| c.want_h2 == Some(true) || c.force_h2 || c.force_h3)
}

/// Send `request` on a connection logged in with `login`: a kept one when
/// there is one, else a new one. A refused login gives the server's 401.
pub(crate) fn send(
    shared: &Shared,
    ctx: &SendContext,
    to: Server<'_>,
    login: &Login,
    request: &[u8],
    mut sink: Option<&mut (dyn ResponseSink + '_)>,
) -> Result<Answered, NtlmSendError> {
    const PROTOCOL: &str = "HTTP/1.1";
    let config = shared.upstream_for(to.host);
    let request = as_http1(&util::origin_form(request)).into_owned();
    let request = if to.tls {
        request
    } else {
        webprobe_upstream::upstream::absolute_form_request(&config, &request, to.host, to.port)
    };
    // Kept whatever the project's keep-alive switch says: without it every
    // request would log in again, at three messages each. Only a sender
    // that asked for a connection of its own gets one.
    let keep = ctx_choice(ctx).and_then(|c| c.reuse.h1).unwrap_or(true);
    let policy = if to.tls {
        let policy = EffectiveTlsPolicy::capture_for(shared, to.host, ctx);
        Some(policy.map_err(|e| e.to_string())?)
    } else {
        None
    };
    let key: IdleKey = (
        to.host.to_ascii_lowercase(),
        to.port,
        config.clone(),
        policy.as_ref().map_or(0, EffectiveTlsPolicy::key_identity),
    );
    let slot = super::platform_auth::slot(shared);
    // A name set for this send alone is not one the kept connections have.
    let keep = keep && ctx.sni.is_none();
    let last = set_connection(&request, if keep { "keep-alive" } else { "close" });
    let timeout = |e| format!("response timeout not applied: {e}");
    let put_back = |stream: UpstreamConn, resp: &[u8], reusable: bool| {
        if keep && reusable && response_headers_allow_reuse(resp) {
            restore_read_timeout(&stream, ctx);
            slot.logged_in.lock().put(key.clone(), stream);
        }
    };

    let kept = keep.then(|| slot.logged_in.lock().take(&key)).flatten();
    if let Some(mut stream) = kept {
        stream.apply_caller_timeouts(ctx.task_timeouts);
        let _in_flight = super::send_abort::register(shared, ctx, &stream);
        let mut conn = SendConn::for_send(&mut stream, ctx).map_err(timeout)?;
        // As in the ordinary pools, a failure is this request's result: it
        // may have reached the server.
        let Exchanged {
            resp,
            interim,
            reusable,
            timing,
        } = exchange_noting(&mut conn, &last, reborrow(&mut sink))?;
        if !wanted(&resp) || sink.as_ref().is_some_and(|s| s.streamed()) {
            shared.conn.pool_hits.fetch_add(1, Ordering::SeqCst);
            put_back(stream, &resp, reusable);
            return Ok((resp, PROTOCOL, Some(timing), reusable, interim));
        }
        // The server ended the login: log a new connection in.
    }

    let mut stream = connect(shared, ctx, policy.as_ref(), &config, to)?;
    let _in_flight = super::send_abort::register(shared, ctx, &stream);
    let mut conn = SendConn::for_send(&mut stream, ctx).map_err(timeout)?;
    let (hello, has_body) = without_body(&set_connection(&request, "keep-alive"));
    let negotiate = ntlm::negotiate_header().map_err(|e| e.to_string())?;
    let hello = with_authorization(&hello, &negotiate).ok_or("the request has no request line")?;
    let (resp, open, timing) = exchange(&mut conn, &hello, None)?;
    let (status, values) = asked(&resp);
    let answered = Ok((resp, PROTOCOL, Some(timing), false, Vec::new()));
    let full = if status == "401" {
        let challenge = values.iter().find_map(|v| ntlm::challenge_of(v));
        let Some(challenge) = challenge.filter(|_| open) else {
            // Nothing to answer, or no connection left to answer on.
            super::platform_auth::forget(shared, to);
            return answered;
        };
        let value = ntlm::answer(challenge, login).map_err(|e| e.to_string())?;
        with_authorization(&last, &value).ok_or("the request has no request line")?
    } else if !has_body {
        // Let in without a login: this is the answer.
        return answered;
    } else if open {
        last
    } else {
        return Err("the server closed the connection during the NTLM login".into());
    };
    let Exchanged {
        resp,
        interim,
        reusable,
        timing,
    } = exchange_noting(&mut conn, &full, reborrow(&mut sink))?;
    super::tls_seen::record(shared, to.host, to.port, &stream);
    if wanted(&resp) {
        // The name or the password is wrong: say so once, with the server's
        // own 401, and do not start the next request with a login.
        super::platform_auth::forget(shared, to);
    } else {
        put_back(stream, &resp, reusable);
    }
    Ok((resp, PROTOCOL, Some(timing), reusable, interim))
}

/// The sink for one of several exchanges.
pub(super) fn reborrow<'a>(
    sink: &'a mut Option<&mut (dyn ResponseSink + '_)>,
) -> Option<&'a mut (dyn ResponseSink + 'a)> {
    match sink {
        Some(s) => Some(&mut **s),
        None => None,
    }
}

#[cfg(test)]
#[path = "ntlm_auth_tests.rs"]
mod tests;
