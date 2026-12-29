// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::scan_reuse::{self, Patience, ScanConn};
use super::*;

/// Whether the request's `Connection` header asks for the connection to
/// close after it.
fn asks_close(req: &[u8]) -> bool {
    let parts = util::parse_http(req);
    util::get_header(&parts.headers, "Connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("close"))
}

/// Set `close` or `keep-alive` in the `Connection` header and leave every
/// other byte of the message as it is.
///
/// Other names the header lists stay: they ask a front end to drop those
/// headers, and that is something to test. `Upgrade` and `HTTP2-Settings`
/// go, since this connection does not follow an upgrade.
pub fn set_connection(message: &[u8], value: &str) -> Vec<u8> {
    const NAME: &str = "Connection";
    let head = util::RawHead::of(message);
    let ours = |token: &[u8]| token.eq_ignore_ascii_case(value.as_bytes());
    let replaced = |token: &[u8]| {
        ["close", "keep-alive", "upgrade", "http2-settings"]
            .iter()
            .any(|name| token.eq_ignore_ascii_case(name.as_bytes()))
    };
    let mut set = false;
    let mut fields: Vec<std::borrow::Cow<'_, [u8]>> = Vec::with_capacity(head.fields.len() + 1);
    for field in &head.fields {
        if !util::field_is(field, NAME) {
            fields.push((*field).into());
            continue;
        }
        let (name, listed) = field.split_at(NAME.len() + 1);
        let listed: Vec<&[u8]> = listed
            .split(|b| *b == b',')
            .map(<[u8]>::trim_ascii)
            .filter(|token| !token.is_empty())
            .collect();
        let mut tokens: Vec<&[u8]> = listed.iter().copied().filter(|t| !replaced(t)).collect();
        let first = !std::mem::replace(&mut set, true);
        let unchanged = if first {
            tokens.len() + 1 == listed.len() && listed.iter().any(|t| ours(t))
        } else {
            tokens.len() == listed.len()
        };
        if unchanged {
            fields.push((*field).into());
            continue;
        }
        if first {
            tokens.insert(0, value.as_bytes());
        }
        if !tokens.is_empty() {
            fields.push(
                [name, b" ", tokens.join(&b", "[..]).as_slice()]
                    .concat()
                    .into(),
            );
        }
    }
    if !set {
        fields.push(format!("{NAME}: {value}").into_bytes().into());
    }
    head.with_fields(fields)
}

/// Attempt an HTTP/1.1 → h2c upgrade (RFC 7540 §3.2) on a direct plain
/// connection. `Ok(None)` means nothing was written and the caller should send
/// the request normally. `Ok(Some((resp, upgraded)))` is the full response:
/// `upgraded = true` means the socket now speaks HTTP/2 (never pool it);
/// `upgraded = false` means the server declined and `resp` is an ordinary
/// HTTP/1.1 reply whose connection may still be pooled for keep-alive.
pub fn try_h2c_upgrade<S: Read + Write + ResponseRead>(
    stream: &mut S,
    routed: &[u8],
) -> Result<Option<(Vec<u8>, bool)>, String> {
    #[cfg(test)]
    if let Some(crate::scan_lifecycle::ExecutionContext::Budgeted(permit)) =
        crate::scan_lifecycle::captured()
    {
        permit.mark_incomplete();
        return Err("budgeted transport incomplete: unmanaged h2c unsupported".into());
    }
    let parts = util::parse_http(routed);
    if parts.head_len == 0 || parts.head_len > routed.len() {
        return Ok(None);
    }
    // Skip bodyless / body-framing-less requests; the upgrade only makes sense
    // for ordinary requests with a Host header.
    if util::get_header(&parts.headers, "Host").is_none() {
        return Ok(None);
    }
    let mut upgrade = Vec::with_capacity(routed.len() + 128);
    upgrade.extend_from_slice(parts.first.trim_end().as_bytes());
    upgrade.extend_from_slice(b"\r\n");
    for (k, v) in &parts.headers {
        let lower = k.to_ascii_lowercase();
        if lower == "connection" || lower == "http2-settings" || lower == "upgrade" {
            continue;
        }
        upgrade.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    upgrade.extend_from_slice(b"Connection: Upgrade, HTTP2-Settings\r\n");
    upgrade.extend_from_slice(b"Upgrade: h2c\r\n");
    upgrade.extend_from_slice(
        format!(
            "HTTP2-Settings: {}\r\n\r\n",
            webprobe_h2::h2::empty_settings_value()
        )
        .as_bytes(),
    );
    upgrade.extend_from_slice(&routed[parts.head_len..]);
    stream
        .write_all(&upgrade)
        .map_err(|e| format!("h2c upgrade write: {e}"))?;

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .map_err(|e| format!("h2c upgrade read: {e}"))?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 64 * 1024 {
            return Err("h2c upgrade: response head too large".into());
        }
    }
    let status = util::parse_http(&head).status;
    if status == "101" {
        // Stream 1 is the HTTP/1.1 request that was just sent; only the
        // preface and SETTINGS follow (RFC 7540 §3.2).
        let resp = webprobe_h2::h2::exchange_upgraded(stream)?;
        return Ok(Some((resp, true)));
    }
    // The server declined (or ignored) the upgrade: read the rest of the
    // HTTP/1.1 message per its framing and return it unchanged.
    let mut kind = webprobe_codec::codec::response_body_kind(&head, &parts.method);
    if kind == webprobe_codec::codec::BodyKind::UntilEof
        && let Some(n) = webprobe_codec::codec::shortest_length(&head)
    {
        // Lengths that differ: no waiting for the close.
        kind = webprobe_codec::codec::BodyKind::Length(n);
    }
    let mut msg = head;
    let head_len = util::find_head_end(&msg).unwrap_or(msg.len());
    match kind {
        webprobe_codec::codec::BodyKind::None => {}
        webprobe_codec::codec::BodyKind::Length(n) => {
            let end = head_len.saturating_add(n);
            while msg.len() < end && msg.len() - head_len <= webprobe_codec::codec::MAX_BODY {
                let mut chunk = [0u8; 16384];
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(k) => msg.extend_from_slice(&chunk[..k]),
                    Err(_) => break,
                }
            }
            msg.truncate(end.min(msg.len()));
        }
        webprobe_codec::codec::BodyKind::Chunked => {
            let mut cur = webprobe_codec::codec::ChunkCursor::default();
            loop {
                if webprobe_codec::codec::scan_chunked(&msg[head_len..], &mut cur, |_| {})
                    != webprobe_codec::codec::Chunked::Partial
                    || msg.len() - head_len > webprobe_codec::codec::MAX_BODY
                {
                    break;
                }
                let mut chunk = [0u8; 16384];
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(k) => msg.extend_from_slice(&chunk[..k]),
                    Err(_) => break,
                }
            }
        }
        webprobe_codec::codec::BodyKind::UntilEof => {
            stream
                .set_open_ended_timeout()
                .map_err(|e| format!("h2c open-ended timeout: {e}"))?;
            // Bounded like every response body (codec::MAX_BODY).
            let mut rest =
                util::read_capped(stream, webprobe_codec::codec::MAX_BODY, "the response body")
                    .map_err(|e| format!("h2c fallback: {e}"))?;
            msg.append(&mut rest);
        }
    }
    Ok(Some((msg, false)))
}

/// The connection-level headers' say on reuse: an HTTP/1.0 response must
/// explicitly keep the connection alive, and a `Connection: close` response
/// always retires the socket. Body framing is NOT judged here: pooling
/// decisions combine this with the authoritative `read_message` outcome
/// (complete, self-delimited or valid bodyless; UntilEof, truncation, error
/// and head-only streaming reads all retire the connection).
pub fn response_headers_allow_reuse(resp: &[u8]) -> bool {
    let parts = util::parse_http(resp);
    if parts.first.starts_with("HTTP/1.0") {
        return util::get_header(&parts.headers, "Connection")
            .map(|v| v.to_ascii_lowercase().contains("keep-alive"))
            .unwrap_or(false);
    }
    util::get_header(&parts.headers, "Connection")
        .map(|v| !v.to_ascii_lowercase().contains("close"))
        .unwrap_or(true)
}

/// How the error of a failed response read starts. Tests that expect a read
/// timeout match on this, not on a copy of the text (#732 F5).
pub const READ_ERROR_PREFIX: &str = "read: ";

/// A connection for one exchange of a send. When the send carries its own
/// response timeout (`SendContext::response_timeout_ms`, a zero is ignored)
/// every read waits at most that long: it bounds each wait for response
/// data, not the whole response. A close-delimited body then keeps this
/// timeout instead of the open-ended one, and a wait that runs out there is
/// an error (#717).
pub(super) struct SendConn<'a> {
    conn: &'a mut UpstreamConn,
    timeout_ms: Option<u64>,
    /// For the first read of a scan's request on a new connection, and how long
    /// that may take in all.
    patience: Option<(&'a Patience<'a>, u64)>,
}

impl<'a> SendConn<'a> {
    /// Make the send's timeout the socket's read timeout. A timeout the
    /// socket refuses is an error: the request has not been written yet,
    /// and sending it under another deadline would not be what the caller
    /// asked for (#715 item 3).
    pub(super) fn for_send(conn: &'a mut UpstreamConn, ctx: &SendContext) -> std::io::Result<Self> {
        let timeout_ms = ctx.response_timeout_ms.filter(|ms| *ms > 0);
        if let Some(ms) = timeout_ms {
            conn.set_read_timeout_ms(ms)?;
        }
        Ok(Self {
            conn,
            timeout_ms,
            patience: None,
        })
    }

    /// [`Self::for_send`] for a request on a new connection that may wait for
    /// our kept ones to go.
    fn with_patience(mut self, patience: Option<&'a Patience<'a>>, ctx: &SendContext) -> Self {
        let whole = webprobe_support::dns::read_timeout_ms_for(ctx.waits());
        self.patience = patience.map(|patience| (patience, whole));
        self
    }
}

impl Read for SendConn<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some((patience, whole)) = self.patience.take() else {
            return self.conn.read(buf);
        };
        let got = patiently(patience, whole, |ms| {
            self.conn.set_read_timeout_ms(ms)?;
            self.conn.read(buf)
        });
        self.conn.set_read_timeout_ms(whole)?;
        if matches!(&got, Ok(n) if *n > 0) {
            patience.answered();
        }
        got
    }
}

/// `read`, told how many milliseconds it may wait, in the turns of `patience`.
/// It takes no longer than `whole` milliseconds, or as long as it does for
/// zero. The limit has to be set on the socket that is read from: on Windows a
/// clone has a read timeout of its own.
fn patiently<T>(
    patience: &Patience<'_>,
    whole: u64,
    mut read: impl FnMut(u64) -> std::io::Result<T>,
) -> std::io::Result<T> {
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    let started = std::time::Instant::now();
    loop {
        let spent = started.elapsed().as_millis() as u64;
        let left = match whole {
            0 => u64::MAX,
            whole => whole.saturating_sub(spent).max(1),
        };
        let turn = patience.turn().as_millis() as u64;
        let got = read(turn.min(left));
        let late = matches!(&got, Err(e) if matches!(e.kind(), TimedOut | WouldBlock));
        if !late || left <= turn {
            return got;
        }
        patience.next();
    }
}

impl Write for SendConn<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.conn.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.conn.flush()
    }
}

impl ResponseRead for SendConn<'_> {
    fn set_read_timeout_ms(&self, ms: u64) -> std::io::Result<()> {
        self.conn.set_read_timeout_ms(ms)
    }
    fn set_open_ended_timeout(&self) -> std::io::Result<()> {
        match self.timeout_ms {
            // The send's own timeout stays in force.
            Some(_) => Ok(()),
            None => self.conn.set_open_ended_timeout(),
        }
    }
    fn send_timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }
    fn quick_ack(&self) {
        self.conn.quick_ack()
    }
}

/// Put the pool's normal read timeout back before a connection that served a
/// send with its own response timeout goes into the pool.
pub(super) fn restore_read_timeout(stream: &UpstreamConn, ctx: &SendContext) {
    if ctx.response_timeout_ms.is_some_and(|ms| ms > 0) {
        let _ = stream.set_read_timeout_ms(webprobe_support::dns::read_timeout_ms_for(
            ctx.task_timeouts,
        ));
    }
}

pub fn send_inner(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    req: &[u8],
    mut sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Result<Answered, String> {
    #[cfg(test)]
    scanner_send_admission(shared)?;
    #[cfg(test)]
    if let Some(permit) = scanner_io::permit(shared) {
        scanner_io::supported(shared, ctx, host, sink.is_some())
            .inspect_err(|_| permit.mark_incomplete())?;
        let outcome = scanner_io::exchange(shared, ctx, &permit, host, port, req);
        return if outcome.status == scanner_io::ExchangeStatus::Complete {
            Ok((outcome.response, "HTTP/1.1", None, false, Vec::new()))
        } else {
            Err(outcome.diagnostic.unwrap_or_else(|| "incomplete".into()))
        };
    }
    let config = shared.upstream_for(host);
    let req = util::origin_form(req);
    // A proxy known to want NTLM: no request goes there without a login.
    if super::proxy_ntlm::known(shared, &config) {
        return super::proxy_ntlm::send(shared, ctx, &config, (host, port), &req, sink)
            .map_err(|e| e.to_string());
    }
    let routed = webprobe_upstream::upstream::absolute_form_request(&config, &req, host, port);
    let keep_alive = ctx_choice(ctx)
        .and_then(|c| c.reuse.h1)
        .unwrap_or_else(|| scan_reuse::wanted(shared, ctx));
    let client_header = ctx_choice(ctx).is_some_and(|c| c.reuse.client_header);
    // A header left as sent that asks for the close is not pooled.
    let keep_alive = keep_alive && !(client_header && asks_close(&routed));
    let keep_alive = keep_alive && scan_reuse::may_keep(shared, ctx, host, port);
    let routed = if client_header {
        routed.to_vec()
    } else if keep_alive {
        set_connection(&routed, "keep-alive")
    } else {
        set_connection(&routed, "close")
    };
    let key = (host.to_string(), port, config.clone(), 0);
    let fresh = sink.as_ref().is_some_and(|s| s.sends_body()) || ctx.scan_conn == ScanConn::KeptNew;
    let pooled = if keep_alive && !fresh {
        shared.egress.pool.lock().take(&key)
    } else {
        None
    };
    if let Some(conn) = &pooled {
        conn.apply_caller_timeouts(ctx.task_timeouts);
    }
    let reused = pooled.is_some();
    let mut stream = match pooled {
        Some(conn) => conn,
        None => {
            #[cfg(test)]
            scanner_send_admission(shared)?;
            shared.conn.opened.fetch_add(1, Ordering::SeqCst);
            let tcp = webprobe_upstream::upstream::connect_target_for(
                &config,
                host,
                port,
                ctx.task_timeouts,
            )?;
            tcp.set_read_timeout(webprobe_support::dns::socket_timeout(
                webprobe_support::dns::read_timeout_ms_for(ctx.task_timeouts),
            ))
            .ok();
            UpstreamConn::Plain(tcp)
        }
    };
    // A stopped scan can cut this send short (AR-06).
    let _in_flight = super::send_abort::register(shared, ctx, &stream);
    // h2c upgrade (RFC 7540 §3.2) on direct plain connections. Burp never
    // sends one (cleartext traffic stays HTTP/1.1), and servers such as Node's
    // http module drop the socket on an unhandled `Upgrade: h2c`, so it is
    // opt-in (WEBPROBE_H2C=1). Any answer other than 101 is handed back as the
    // ordinary HTTP/1.1 response.
    // The send's own response timeout is in force before anything is
    // written, the opt-in h2c upgrade request included (#715 item 2).
    if let Some(ms) = ctx.response_timeout_ms.filter(|ms| *ms > 0) {
        stream
            .set_read_timeout_ms(ms)
            .map_err(|e| format!("response timeout not applied: {e}"))?;
    }
    // With the HTTP/2 switch off, only a send that asks for HTTP/2 upgrades.
    // One pinned to HTTP/1 never does.
    let h2c = shared.conn.h2c_upgrade.load(Ordering::SeqCst)
        && ctx_choice(ctx).and_then(|c| c.want_h2) != Some(false)
        && (shared.conn.http2.load(Ordering::SeqCst)
            || ctx_choice(ctx).and_then(|c| c.want_h2) == Some(true));
    if h2c && !reused && config.kind == webprobe_upstream::upstream::UpstreamKind::None {
        #[cfg(test)]
        scanner_send_admission(shared)?;
        // Through SendConn, so a declined upgrade whose answer has no
        // length keeps the send's timeout too (#732 F1).
        let upgrade = {
            let mut conn = SendConn::for_send(&mut stream, ctx)
                .map_err(|e| format!("response timeout not applied: {e}"))?;
            try_h2c_upgrade(&mut conn, &routed)
        };
        match upgrade {
            Ok(Some((resp, _upgraded))) => {
                // A real upgrade leaves the socket speaking HTTP/2, so it must
                // never enter the HTTP/1.x pool. A declined upgrade is not
                // pooled either: its reply was read without the authoritative
                // method-aware read_message outcome, so completeness is
                // unproven. A fresh connection costs one handshake.
                return Ok((resp, HTTP2_WITHOUT_ALPN, None, false, Vec::new()));
            }
            Ok(None) => {}
            // The upgrade includes the full request, potentially with effects.
            // A missing reply does not prove that the origin did not process it.
            Err(e) => return Err(e),
        }
    }
    // Cleartext is HTTP/1 here: a request shown as HTTP/2 goes as HTTP/1.1.
    let routed = as_http1(&routed).into_owned();
    // A failed exchange may already have committed the request at the origin.
    // Neither a pooled socket nor an idempotent method proves it was not sent.
    // Retire on error and let the caller decide whether another send is safe.
    #[cfg(test)]
    scanner_send_admission(shared)?;
    let patience = (!reused)
        .then(|| Patience::new(shared, ctx, (host, port)))
        .flatten();
    let mut conn = SendConn::for_send(&mut stream, ctx)
        .map_err(|e| format!("response timeout not applied: {e}"))?
        .with_patience(patience.as_ref(), ctx);
    let exchanged = exchange_noting(&mut conn, &routed, super::ntlm_auth::reborrow(&mut sink));
    // Without a byte of an answer nothing has gone into the sink, and what has
    // a body to pass on is not sent on a kept connection.
    if reused && let Some(again) = scan_reuse::stale(shared, ctx, (host, port), is_cut(&exchanged))
    {
        return send_inner(shared, &again, host, port, &req, sink);
    }
    let Exchanged {
        resp,
        interim,
        reusable,
        timing,
    } = exchanged?;
    if super::proxy_ntlm::wanted(&config, &resp) && !sink.as_ref().is_some_and(|s| s.streamed()) {
        return super::proxy_ntlm::send(shared, ctx, &config, (host, port), &req, sink)
            .map_err(|e| e.to_string());
    }
    if keep_alive
        && reusable
        && response_headers_allow_reuse(&resp)
        && scan_reuse::may_keep(shared, ctx, host, port)
    {
        restore_read_timeout(&stream, ctx);
        shared.egress.pool.lock().put(key, stream);
        scan_reuse::kept(shared, ctx, host, port);
        if reused {
            shared.conn.pool_hits.fetch_add(1, Ordering::SeqCst);
        }
    }
    Ok((resp, "HTTP/1.1", Some(timing), reusable, interim))
}

pub fn send_tls_raw(shared: &Shared, host: &str, port: u16, request: &[u8]) -> Upstream {
    send_tls_raw_with(shared, &SendContext::capture(), host, port, request, None)
}

/// [`send_tls_raw`] with a response sink (see [`send_raw_with`]).
pub fn send_tls_raw_with(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    request: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Upstream {
    // #831: Drop all out-of-scope requests, before anything leaves.
    if let Some(dropped) =
        super::out_of_scope::refuse_out_of_scope(shared, true, host, port, request)
    {
        return dropped;
    }
    #[cfg(test)]
    if let Err(error) = scanner_send_admission(shared) {
        return Upstream {
            resp: None,
            error: Some(error.to_string()),
            ..Upstream::default()
        };
    }
    #[cfg(test)]
    if let Some(permit) = scanner_io::permit(shared) {
        permit.mark_incomplete();
        return Upstream {
            resp: None,
            error: Some("budgeted transport incomplete: TLS unsupported".into()),
            ..Upstream::default()
        };
    }
    let built = request;
    let request = jar_request(shared, ctx, host, true, built);
    let request = match session_request(shared, ctx, built, (host, port, true), request) {
        Ok(request) => request,
        Err(error) => {
            return Upstream {
                resp: None,
                error: Some(error),
                ..Upstream::default()
            };
        }
    };
    // Extension HTTP handlers on tool traffic, after session handling
    // (see `tool_hooks`).
    let mut hook_ann = webprobe_support::ext::Annotations::default();
    let hook_tool = super::tool_hooks::tool_for(ctx, sink.is_some());
    let hook_svc = webprobe_support::ext::HttpService::new(host, port, true);
    let mut request = request;
    if let Some(tool) = hook_tool {
        let mut owned = request.into_owned();
        if let Some(up) =
            super::tool_hooks::before_send(shared, tool, &hook_svc, &mut owned, &mut hook_ann)
        {
            log_tool_exchange(shared, ctx, host, port, true, &owned, &up);
            return Upstream {
                handled: Some(webprobe_support::ext::HandledExchange {
                    request: owned,
                    annotations: hook_ann,
                }),
                ..up
            };
        }
        request = std::borrow::Cow::Owned(owned);
    }
    // Platform authentication, as in `send_raw_with`.
    if let Some(fresh) = super::api_auth::preemptive(shared, ctx, host, &request) {
        request = std::borrow::Cow::Owned(fresh);
    }
    let mut preempted = false;
    if !ctx.as_written
        && let Some(authed) = super::platform_auth::preemptive(shared, host, port, true, &request)
    {
        request = std::borrow::Cow::Owned(authed);
        preempted = true;
    }
    let mut tool_sink = tool_sink(shared, ctx, host, port, true, &request);
    let mut sink = sink;
    let to = super::ntlm_auth::Server {
        host,
        port,
        tls: true,
    };
    let ntlm = super::ntlm_auth::possible(ctx)
        .then(|| super::platform_auth::ntlm_login(shared, to, &request, None))
        .flatten();
    let send_first =
        |sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>| match &ntlm {
            Some(login) => super::ntlm_auth::send(shared, ctx, to, login, &request, sink),
            None => send_tls_inner(shared, ctx, host, port, &request, sink).map_err(Into::into),
        };
    let sent = match (sink.as_mut(), tool_sink.as_mut()) {
        (Some(s), _) => send_first(Some(&mut **s)),
        (None, Some(t)) => send_first(Some(t)),
        (None, None) => send_first(None),
    };
    let mut up = upstream_of(sent);
    if ntlm.is_none()
        && super::ntlm_auth::possible(ctx)
        && let Some(login) = super::platform_auth::ntlm_login(shared, to, &request, Some(&up))
        && !sink.as_ref().is_some_and(|s| s.streamed())
    {
        // The request is recorded as it was, without the login's messages.
        let send = |sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>| {
            super::ntlm_auth::send(shared, ctx, to, &login, &request, sink)
        };
        up = upstream_of(match (sink.as_mut(), tool_sink.as_mut()) {
            (Some(s), _) => send(Some(&mut **s)),
            (None, Some(t)) => send(Some(t)),
            (None, None) => send(None),
        });
    }
    if !ctx.as_written
        && let Some(authed) =
            super::platform_auth::answer(shared, host, port, true, &request, preempted, &up)
        && !sink.as_ref().is_some_and(|s| s.streamed())
    {
        let sent = match (sink.as_mut(), tool_sink.as_mut()) {
            (Some(s), _) => send_tls_inner(shared, ctx, host, port, &authed, Some(&mut **s)),
            (None, Some(t)) => send_tls_inner(shared, ctx, host, port, &authed, Some(t)),
            (None, None) => send_tls_inner(shared, ctx, host, port, &authed, None),
        };
        up = upstream_of(sent);
        request = std::borrow::Cow::Owned(authed);
        super::platform_auth::resent(shared, host, port, true, &up);
        preempted = true;
    }
    if let Some(again) = super::api_auth::answer(shared, ctx, host, &request, &up)
        && !sink.as_ref().is_some_and(|s| s.streamed())
    {
        let sent = match (sink.as_mut(), tool_sink.as_mut()) {
            (Some(s), _) => send_tls_inner(shared, ctx, host, port, &again, Some(&mut **s)),
            (None, Some(t)) => send_tls_inner(shared, ctx, host, port, &again, Some(t)),
            (None, None) => send_tls_inner(shared, ctx, host, port, &again, None),
        };
        up = upstream_of(sent);
        super::api_auth::resent(shared, ctx, host, &again, &up);
        request = std::borrow::Cow::Owned(again);
    }
    if !ctx.as_written {
        super::platform_auth::finished(shared, to, &request, preempted, &up);
    }
    if let Some(tool) = hook_tool {
        super::tool_hooks::after_receive(shared, tool, &hook_svc, &request, &mut up, &mut hook_ann);
        up.handled = Some(webprobe_support::ext::HandledExchange {
            request: request.to_vec(),
            annotations: hook_ann,
        });
    }
    jar_response(shared, ctx, host, &request, &up);
    session_after(shared, ctx, (host, port, true), &request);
    log_tool_exchange(shared, ctx, host, port, true, &request, &up);
    up
}

/// A send's result as an [`Upstream`].
pub(super) fn upstream_of<E: ToString>(sent: Result<Answered, E>) -> Upstream {
    match sent {
        Ok((resp, protocol, timing, reusable, interim)) => Upstream {
            resp: Some(resp),
            error: None,
            protocol,
            timing,
            handled: None,
            reusable,
            interim,
        },
        Err(e) => Upstream {
            resp: None,
            error: Some(e.to_string()),
            ..Upstream::default()
        },
    }
}

/// Pool identity for an HTTP/2 connection: the origin plus everything that
/// shapes the connection, so two requests that would build different
/// connections never share one. The effective route (direct / upstream
/// proxy with its settings), the TLS policy (shared upstream config
/// identity, or the matching client-certificate rule), and the sender's
/// protocol choice (ALPN override) all discriminate. So does the [`Lane`]:
/// which tools share the connection.
pub type H2PoolKey = (String, u16, UpstreamConfig, u64, Option<bool>, Lane);

/// Whose requests share an HTTP/2 connection (#1803). A server, or a
/// firewall before it, may answer one request by closing the connection,
/// and every request on it then fails. The tools that send such requests
/// have connections of their own, so that a scan or an attack does not
/// break the pages a user loads through the proxy, or a Repeater send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lane {
    /// Proxy, Repeater and everything else a person sends.
    Hand,
    /// Scanner and Intruder.
    Attack,
}

impl Lane {
    fn of(ctx: &SendContext) -> Lane {
        match ctx.tool {
            Some("Scanner" | "Intruder") => Lane::Attack,
            _ => Lane::Hand,
        }
    }
}
use webprobe_upstream::upstream::UpstreamConfig;

/// Derive the pool key from one captured effective-policy snapshot: the
/// caller captures the policy once and uses the same snapshot for the TLS
/// connection's construction, so key and construction can never observe
/// two different policy states (see EffectiveTlsPolicy).
pub fn h2_pool_key(
    policy: &EffectiveTlsPolicy,
    host: &str,
    port: u16,
    config: &UpstreamConfig,
    want_h2: Option<bool>,
    lane: Lane,
) -> H2PoolKey {
    (
        host.to_string(),
        port,
        config.clone(),
        policy.key_identity(),
        want_h2,
        lane,
    )
}

/// A streaming sink's idle limit as the HTTP/2 connection's read timeout
/// (Repeater's "Streaming response timeout"), from the moment the sink
/// chose to stream.
fn stream_idle(stream: &mut UpstreamConn, ms: u64) {
    let _ = stream.set_read_timeout_ms(ms);
}

/// Log the response headers that HTTP/1 could not carry: the message shows
/// them escaped, and a server that sends them may let others split responses.
fn report_odd_headers(shared: &Shared, host: &str, conn: &mut webprobe_h2::h2::Conn<UpstreamConn>) {
    let names = conn.take_odd_headers();
    if !names.is_empty() {
        shared.log(&format!(
            "The HTTP/2 response from {host} has a line end or a NUL in the header {}; it is shown escaped",
            names.join(", ")
        ));
    }
}

use super::egress_state::{OpenTurn, SharedH2};

/// The turn to open an HTTP/2 connection that others wait to share. It ends
/// when this is dropped, however the attempt went: the next in line opens
/// one itself.
struct Opening<'a> {
    shared: &'a Shared,
    key: H2PoolKey,
    done: bool,
}

impl Opening<'_> {
    /// The server chose HTTP/1: nobody waits to share a connection to it.
    fn http1(mut self) {
        self.done = true;
        self.shared
            .egress
            .h2_pool
            .lock()
            .opened(&self.key, None, true);
        self.shared.egress.h2_opened.notify_all();
    }

    /// Keep `conn` for the requests to `key`, those that wait for `turn`
    /// first.
    fn share(turn: Option<Self>, shared: &Shared, key: &H2PoolKey, conn: &SharedH2) {
        if let Some(mut turn) = turn {
            turn.done = true;
        }
        let kept = Some(conn.clone());
        shared.egress.h2_pool.lock().opened(key, kept, false);
        shared.egress.h2_opened.notify_all();
    }
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.shared
                .egress
                .h2_pool
                .lock()
                .opened(&self.key, None, false);
            self.shared.egress.h2_opened.notify_all();
        }
    }
}

/// How a send that looked for a shared HTTP/2 connection went on.
enum Shared2<'a> {
    Answered(Vec<u8>, Option<webprobe_support::hist::Timing>),
    /// None carried it: the send opens a connection, with the turn to open
    /// the one others wait for when it has it.
    Open(Option<Opening<'a>>),
    /// The server's connections are not shared for now: the send has one
    /// of its own, which is closed after it.
    Apart,
    /// The connection ended under the request, before an answer.
    Cut(webprobe_h2::h2::StreamError),
}

/// The longest a request waits for a connection another one is opening.
const OPEN_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Send `h2req` as one more stream of a kept connection to `key`, or say
/// that a connection is to be opened. A request that others are opening a
/// connection for waits for it, so that requests sent together to a new
/// server share one, not each its own.
fn send_on_shared<'a>(
    shared: &'a Shared,
    ctx: &SendContext,
    host: &str,
    key: &H2PoolKey,
    h2req: &webprobe_h2::h2::H2Request,
    mut sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Result<Shared2<'a>, webprobe_h2::h2::StreamError> {
    use webprobe_h2::h2::mux::Standing;
    let started = std::time::Instant::now();
    // A request the server certainly did not process is sent again, once.
    let mut replayed = false;
    // A stopped scan ends the wait for a connection too.
    let stop = Arc::new(AtomicBool::new(false));
    let _waiting = {
        let stop = stop.clone();
        super::send_abort::register_stream(shared, ctx, move || stop.store(true, Ordering::SeqCst))
    };
    let mut waited = false;
    loop {
        let kept = shared.egress.h2_pool.lock().sharing(key);
        // The connection this request waited for did not come: the attempt
        // failed, or the server speaks HTTP/1. It opens its own, as do the
        // others that waited, so that an unreachable server fails all of
        // them after one timeout and not one after another.
        if waited && kept.is_empty() {
            return Ok(Shared2::Open(None));
        }
        for conn in &kept {
            match conn.standing() {
                Standing::Open => {}
                Standing::Full => continue,
                Standing::Over => {
                    shared.egress.h2_pool.lock().forget(key, conn);
                    continue;
                }
            }
            #[cfg(test)]
            scanner_send_admission(shared)
                .map_err(|e| webprobe_h2::h2::StreamError::Failed(e.to_string()))?;
            match exchange_shared(shared, ctx, host, (key, conn), h2req, sink.as_deref_mut()) {
                Ok((response, timing)) => return Ok(Shared2::Answered(response, timing)),
                // Nothing was written: the connection filled up or ended
                // between the look and the send.
                Err(failure) if !failure.sent => {}
                Err(failure) if failure.replayable() && !replayed => replayed = true,
                Err(failure) if failure.cut => return Ok(Shared2::Cut(failure.error)),
                Err(failure) => return Err(failure.error),
            }
        }
        if stop.load(Ordering::SeqCst) {
            return Err(webprobe_h2::h2::StreamError::Failed(
                "h2: the request was stopped".into(),
            ));
        }
        let mut pool = shared.egress.h2_pool.lock();
        match pool.open_turn(key, &kept) {
            // Opened by another request since the look above.
            OpenTurn::Look => {}
            OpenTurn::Apart => return Ok(Shared2::Apart),
            OpenTurn::Alone => return Ok(Shared2::Open(None)),
            OpenTurn::Mine => {
                let (key, done) = (key.clone(), false);
                return Ok(Shared2::Open(Some(Opening { shared, key, done })));
            }
            OpenTurn::Wait if started.elapsed() >= OPEN_WAIT => return Ok(Shared2::Open(None)),
            OpenTurn::Wait => {
                waited = true;
                let turn = std::time::Duration::from_millis(100);
                drop(shared.egress.h2_opened.wait_timeout(pool, turn));
            }
        }
    }
}

/// One request on a shared HTTP/2 connection, with the sender's limits: its
/// response timeout for this stream alone, and a stopped scan.
fn exchange_shared(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    (key, conn): (&H2PoolKey, &SharedH2),
    h2req: &webprobe_h2::h2::H2Request,
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Result<(Vec<u8>, Option<webprobe_support::hist::Timing>), webprobe_h2::h2::mux::Failure> {
    let stop = Arc::new(AtomicBool::new(false));
    let _in_flight = {
        let (stop, conn) = (stop.clone(), Arc::downgrade(conn));
        super::send_abort::register_stream(shared, ctx, move || {
            stop.store(true, Ordering::SeqCst);
            if let Some(conn) = conn.upgrade() {
                conn.wake();
            }
        })
    };
    let limits = webprobe_h2::h2::mux::Limits {
        idle: webprobe_support::dns::socket_timeout(webprobe_support::dns::read_timeout_ms_for(
            ctx.waits(),
        )),
        stopped: &|| stop.load(Ordering::SeqCst),
    };
    let answer = conn.exchange(h2req, sink, &limits).inspect_err(|_| {
        // A connection that is over carries no new request. One that was
        // cut with several requests on it is news of its server.
        let mut pool = shared.egress.h2_pool.lock();
        if conn.cut_many() {
            pool.set_apart(key);
        } else if conn.over() {
            pool.forget(key, conn);
        }
    })?;
    if !answer.odd_headers.is_empty() {
        shared.log(&format!(
            "The HTTP/2 response from {host} has a line end or a NUL in the header {}; it is shown escaped",
            answer.odd_headers.join(", ")
        ));
    }
    Ok((answer.response, Some(answer.timing)))
}

pub fn send_tls_inner(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    req: &[u8],
    mut sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Result<Answered, String> {
    #[cfg(test)]
    scanner_send_admission(shared)?;
    #[cfg(test)]
    if let Some(permit) = scanner_io::permit(shared) {
        permit.mark_incomplete();
        return Err("budgeted transport incomplete: TLS unsupported".into());
    }

    let config = shared.upstream_for(host);
    let req = util::origin_form(req);
    let choice = ctx_choice(ctx);
    // The sender's own reuse choice per protocol (Repeater), else the scan's
    // or the project's keep-alive setting for both.
    let project_keep_alive = scan_reuse::wanted(shared, ctx);
    let keep_alive = choice
        .and_then(|c| c.reuse.h1)
        .unwrap_or(project_keep_alive);
    let keep_h2 = choice
        .and_then(|c| c.reuse.h2)
        .unwrap_or(project_keep_alive);
    let client_header = choice.is_some_and(|c| c.reuse.client_header);
    let keep_alive = keep_alive && !(client_header && asks_close(&req));
    let keep_alive = keep_alive && scan_reuse::may_keep(shared, ctx, host, port);
    let keep_h2 = keep_h2 && scan_reuse::may_share(shared, ctx, host, port);
    let req = if client_header {
        req.to_vec()
    } else if keep_alive {
        set_connection(&req, "keep-alive")
    } else {
        set_connection(&req, "close")
    };
    // A forced send speaks HTTP/2 on a connection of its own (Http2Choice).
    let force_h2 = choice.is_some_and(|c| c.force_h2);
    // A custom SNI (D-12) needs its own connection, and that connection is
    // not pooled under the host's key afterwards: a pooled connection was
    // negotiated under another name.
    let custom_sni = ctx.sni.is_some();
    // Capture the effective TLS policy once: the pool key and any fresh
    // connection's TLS config below come from the same snapshot.
    let policy = EffectiveTlsPolicy::capture_for(shared, host, ctx).map_err(|e| e.to_string())?;
    // HTTP/1.1 for a send with no pin while the HTTP/2 switch is off: no
    // `h2` offer, no pooled HTTP/2 connection and no HTTP/3 upgrade.
    let want_h2 = policy.want_h2(choice);
    // #1318: Repeater's HTTP/3 entry. HTTP/3 cannot go through an upstream
    // proxy, and a failure is the send's own result: no TCP fallback.
    if choice.is_some_and(|c| c.force_h3) {
        if !matches!(config.kind, webprobe_upstream::upstream::UpstreamKind::None) {
            return Err("HTTP/3 needs a direct connection: an upstream proxy is configured".into());
        }
        return match send_h3(
            shared,
            &policy,
            (host, port),
            H3Route::Forced,
            (keep_h2, ctx.waits()),
            &req,
            sink.as_deref_mut(),
        ) {
            H3Send::Answered(answered) => Ok(answered),
            H3Send::Failed(error) => Err(error),
            H3Send::Fallback => Err("HTTP/3: the send was not admitted".into()),
        };
    }
    // F-27 slice 3c: HTTP/3 to an origin that advertised it in Alt-Svc,
    // when switched on, on a direct route, with no protocol pinned by the
    // sender and no custom SNI. A failure before the request left falls
    // through to TCP below; one after it is this request's error, since
    // sending it again could repeat a write.
    if shared.conn.http3.load(Ordering::SeqCst)
        && matches!(config.kind, webprobe_upstream::upstream::UpstreamKind::None)
        && want_h2.is_none()
        && !force_h2
        && !custom_sni
    {
        match send_h3(
            shared,
            &policy,
            (host, port),
            H3Route::Advertised,
            (keep_h2, ctx.waits()),
            &req,
            sink.as_deref_mut(),
        ) {
            H3Send::Answered(answered) => return Ok(answered),
            H3Send::Failed(error) => return Err(error),
            H3Send::Fallback => {}
        }
    }
    let h2key = h2_pool_key(&policy, host, port, &config, want_h2, Lane::of(ctx));
    // The HTTP/1 pool discriminates the same way (route and TLS policy).
    let key = (
        host.to_string(),
        port,
        config.clone(),
        policy.key_identity(),
    );
    // HTTP/2 connections are shared: a request goes out as one more stream
    // of a connection to its server, beside those in flight (#1803). Not
    // when keep-alive is off, the sender pinned HTTP/1 or forces HTTP/2 on a
    // connection of its own, or the name in the handshake is another.
    let mut share_h2 = keep_h2 && want_h2 != Some(false) && !custom_sni && !force_h2;
    const NO_HOST: &str = "h2: request without Host header";
    let h2_request = || {
        let mut h2req = webprobe_h2::h2::request_from_raw(&req, "https")?;
        if choice.is_some_and(|c| !c.strip_connection) {
            // Repeater's "Strip Connection header over HTTP/2" off: send it.
            let parts = util::parse_http(&req);
            h2req.connection = util::get_header(&parts.headers, "Connection");
        }
        Some(h2req)
    };
    let mut opening = None;
    if share_h2 {
        let h2req = h2_request().ok_or(NO_HOST)?;
        let sent = send_on_shared(shared, ctx, host, &h2key, &h2req, sink.as_deref_mut());
        match sent.map_err(|e| e.message())? {
            Shared2::Answered(response, timing) => {
                shared.conn.pool_hits.fetch_add(1, Ordering::SeqCst);
                scan_reuse::stale(shared, ctx, (host, port), false);
                return Ok((response, "HTTP/2", timing, true, Vec::new()));
            }
            Shared2::Open(turn) => opening = turn,
            // A connection to this server was cut with several requests on
            // it: for a while each request has its own.
            Shared2::Apart => share_h2 = false,
            Shared2::Cut(error) => {
                return match scan_reuse::stale(shared, ctx, (host, port), true) {
                    Some(again) => send_tls_inner(shared, &again, host, port, &req, sink),
                    None => Err(error.message()),
                };
            }
        }
    }
    // Pooled HTTP/1 connections are HTTP/1.x: an HTTP/2 demand without a
    // pooled h2 connection needs a fresh one.
    let fresh = sink.as_ref().is_some_and(|s| s.sends_body()) || ctx.scan_conn == ScanConn::KeptNew;
    let pooled = if want_h2 == Some(true) || custom_sni || force_h2 || !keep_alive || fresh {
        None
    } else {
        shared.egress.tls_pool.lock().take(&key)
    };
    if let Some(conn) = &pooled {
        conn.apply_caller_timeouts(ctx.task_timeouts);
    }
    let reused = pooled.is_some();
    let mut stream = match pooled {
        Some(conn) => conn,
        None => {
            #[cfg(test)]
            scanner_send_admission(shared)?;
            shared.conn.opened.fetch_add(1, Ordering::SeqCst);
            let tcp = webprobe_upstream::upstream::connect_tls_target_for(
                &config,
                host,
                port,
                ctx.task_timeouts,
            )?;
            tcp.set_read_timeout(webprobe_support::dns::socket_timeout(
                webprobe_support::dns::read_timeout_ms_for(ctx.task_timeouts),
            ))
            .ok();
            let server_name = super::sni::effective_server_name_with(host, ctx.sni.as_deref());
            if super::legacy_tls::wanted(shared, host) {
                // #1709: a host the user listed as speaking only old TLS.
                super::legacy_tls::connect(shared, tcp, host, &server_name)
                    .map_err(|e| e.to_string())?
            } else {
                let name = rustls::pki_types::ServerName::try_from(server_name)
                    .map_err(|e| format!("invalid upstream TLS name {host}: {e}"))?;
                let conn =
                    rustls::ClientConnection::new(policy.config_with_choice(ctx_choice(ctx)), name)
                        .map_err(|e| format!("configure upstream TLS: {e}"))?;
                UpstreamConn::Tls(Box::new(rustls::StreamOwned::new(conn, tcp)))
            }
        }
    };
    // A stopped scan can cut this send short (AR-06).
    let in_flight = super::send_abort::register(shared, ctx, &stream);
    // Fresh connections settle ALPN during the handshake; if the server chose
    // h2, run this request through the HTTP/2 client (pooled connections are
    // always HTTP/1.x — the h2 path returns without pooling).
    let patience = (!reused)
        .then(|| Patience::new(shared, ctx, (host, port)))
        .flatten();
    let alpn_h2 = !reused
        && match &mut stream {
            UpstreamConn::Tls(tls) => {
                match &patience {
                    Some(patience) => {
                        use webprobe_support::dns::{read_timeout_ms_for, socket_timeout};
                        let whole = read_timeout_ms_for(ctx.waits());
                        let shaken = patiently(patience, whole, |ms| {
                            tls.sock.set_read_timeout(socket_timeout(ms))?;
                            tls.conn.complete_io(&mut tls.sock)
                        });
                        if shaken.is_ok() {
                            patience.answered();
                        }
                        let _ = tls.sock.set_read_timeout(socket_timeout(whole));
                    }
                    None => {
                        let _ = tls.conn.complete_io(&mut tls.sock);
                    }
                }
                tls.conn.alpn_protocol() == Some(b"h2".as_slice())
            }
            _ => false,
        };
    if !reused {
        super::tls_seen::record(shared, host, port, &stream);
    }
    let use_h2 = alpn_h2 || force_h2;
    let protocol = match (use_h2, alpn_h2) {
        (true, true) => "HTTP/2",
        (true, false) => HTTP2_WITHOUT_ALPN,
        (false, _) => "HTTP/1.1",
    };
    if want_h2 == Some(true) && !use_h2 {
        return Err(
            "the server did not agree to HTTP/2 (ALPN); switch the request to HTTP/1".into(),
        );
    }
    if let Some(turn) = opening.take_if(|_| !use_h2) {
        // Those that waited to share a connection open their own.
        turn.http1();
    }
    if use_h2 && share_h2 {
        let h2req = h2_request().ok_or(NO_HOST)?;
        // The socket is no longer this send's alone: a stop ends its stream.
        drop(in_flight);
        let conn: SharedH2 = Arc::new(webprobe_h2::h2::mux::Mux::new(stream));
        Opening::share(opening.take(), shared, &h2key, &conn);
        #[cfg(test)]
        scanner_send_admission(shared)?;
        let first = match exchange_shared(
            shared,
            ctx,
            host,
            (&h2key, &conn),
            &h2req,
            sink.as_deref_mut(),
        ) {
            Ok((response, timing)) => return Ok((response, protocol, timing, true, Vec::new())),
            // The server never processed the stream (GOAWAY, REFUSED_STREAM),
            // so one more try on a fresh connection is safe.
            Err(failure) if failure.replayable() => failure,
            Err(failure) => {
                // With others on it already, it may have ended for one of them.
                if failure.cut
                    && conn.cut_many()
                    && let Some(again) = scan_reuse::stale(shared, ctx, (host, port), true)
                {
                    return send_tls_inner(shared, &again, host, port, &req, sink);
                }
                return Err(failure.error.message());
            }
        };
        #[cfg(test)]
        scanner_send_admission(shared)?;
        shared.conn.opened.fetch_add(1, Ordering::SeqCst);
        let again = |second: String| format!("{}; retry: {second}", first.error.message());
        let fresh = new_tls_conn(&policy, &config, ctx, host, port)?;
        let UpstreamConn::Tls(mut tls) = fresh else {
            return Err(first.error.message());
        };
        let _ = tls.conn.complete_io(&mut tls.sock);
        if tls.conn.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err(first.error.message());
        }
        let conn: SharedH2 = Arc::new(webprobe_h2::h2::mux::Mux::new(UpstreamConn::Tls(tls)));
        Opening::share(None, shared, &h2key, &conn);
        #[cfg(test)]
        scanner_send_admission(shared)?;
        return match exchange_shared(
            shared,
            ctx,
            host,
            (&h2key, &conn),
            &h2req,
            sink.as_deref_mut(),
        ) {
            Ok((response, timing)) => Ok((response, protocol, timing, true, Vec::new())),
            Err(failure) => Err(again(failure.error.message())),
        };
    }
    let _in_flight = in_flight;
    if use_h2 {
        let h2req = h2_request().ok_or(NO_HOST)?;
        // A connection of this send's own: its response timeout holds for
        // all of it. (On a shared one it is the stream's, see `Limits`.)
        let own_timeout = |stream: &mut UpstreamConn| {
            if let Some(ms) = ctx.response_timeout_ms.filter(|ms| *ms > 0) {
                stream_idle(stream, ms);
            }
        };
        own_timeout(&mut stream);
        let mut conn = webprobe_h2::h2::Conn::new(stream).on_stream_idle(stream_idle);
        #[cfg(test)]
        scanner_send_admission(shared)?;
        match conn.exchange(&h2req, sink.as_deref_mut()) {
            Ok(resp) => {
                // A connection of the sender's own: closed after its request.
                report_odd_headers(shared, host, &mut conn);
                let timing = conn.last_timing();
                return Ok((resp, protocol, timing, true, Vec::new()));
            }
            Err(e) if e.retryable() => {
                // The server never processed the stream (GOAWAY/
                // REFUSED_STREAM), so one retry on a fresh connection is safe.
                #[cfg(test)]
                scanner_send_admission(shared)?;
                shared.conn.opened.fetch_add(1, Ordering::SeqCst);
                let mut fresh = new_tls_conn(&policy, &config, ctx, host, port)?;
                own_timeout(&mut fresh);
                let _in_flight = super::send_abort::register(shared, ctx, &fresh);
                let retried = match fresh {
                    UpstreamConn::Tls(mut tls) => {
                        let _ = tls.conn.complete_io(&mut tls.sock);
                        if force_h2 || tls.conn.alpn_protocol() == Some(b"h2".as_slice()) {
                            let mut retry_conn = webprobe_h2::h2::Conn::new(UpstreamConn::Tls(tls))
                                .on_stream_idle(stream_idle);
                            #[cfg(test)]
                            scanner_send_admission(shared)?;
                            let r = retry_conn
                                .exchange(&h2req, sink.as_deref_mut())
                                .map(|resp| (resp, retry_conn.last_timing()));
                            report_odd_headers(shared, host, &mut retry_conn);
                            r.map_err(|e2| format!("{}; retry: {}", e.message(), e2.message()))
                        } else {
                            Err(e.message())
                        }
                    }
                    _ => Err(e.message()),
                };
                // A complete h2 exchange is as certain as a self-delimited
                // HTTP/1 response.
                return retried.map(|(r, timing)| (r, protocol, timing, true, Vec::new()));
            }
            Err(e) => return Err(e.message()),
        }
    }
    // HTTP/1 on the wire: a request shown as HTTP/2 goes out as HTTP/1.1.
    let wire = as_http1(&req).into_owned();
    // The same unknown-outcome rule applies to HTTP/1 over TLS: never replay
    // after a write/read error, even when the socket came from the pool.
    #[cfg(test)]
    scanner_send_admission(shared)?;
    let mut conn = SendConn::for_send(&mut stream, ctx)
        .map_err(|e| format!("response timeout not applied: {e}"))?
        .with_patience(patience.as_ref(), ctx);
    let exchanged = exchange_noting(&mut conn, &wire, super::ntlm_auth::reborrow(&mut sink));
    if reused && let Some(again) = scan_reuse::stale(shared, ctx, (host, port), is_cut(&exchanged))
    {
        return send_tls_inner(shared, &again, host, port, &req, sink);
    }
    let Exchanged {
        resp: result,
        interim,
        reusable,
        timing,
    } = exchanged.map_err(|e| {
        // A fresh connection that failed in the handshake may be a server
        // too old for this connector (#1709): say where to list it.
        let hint = if reused {
            String::new()
        } else {
            super::legacy_tls::hint(&e.to_string(), host)
        };
        format!("{e}{hint}")
    })?;
    if keep_alive
        && reusable
        && !custom_sni
        && response_headers_allow_reuse(&result)
        && scan_reuse::may_keep(shared, ctx, host, port)
    {
        restore_read_timeout(&stream, ctx);
        shared.egress.tls_pool.lock().put(key, stream);
        scan_reuse::kept(shared, ctx, host, port);
        if reused {
            shared.conn.pool_hits.fetch_add(1, Ordering::SeqCst);
        }
    }
    Ok((result, protocol, Some(timing), reusable, interim))
}

pub fn new_tls_conn(
    policy: &EffectiveTlsPolicy,
    config: &webprobe_upstream::upstream::UpstreamConfig,
    ctx: &SendContext,
    host: &str,
    port: u16,
) -> Result<UpstreamConn, NetError> {
    #[cfg(test)]
    if let Some(crate::scan_lifecycle::ExecutionContext::Budgeted(permit)) =
        crate::scan_lifecycle::captured()
    {
        permit.mark_incomplete();
        return Err(NetError::Upstream(
            "budgeted transport incomplete: unmanaged TLS unsupported".into(),
        ));
    }
    let tcp =
        webprobe_upstream::upstream::connect_tls_target_for(config, host, port, ctx.task_timeouts)
            .map_err(|e| NetError::Upstream(e.to_string()))?;
    tcp.set_read_timeout(webprobe_support::dns::socket_timeout(
        webprobe_support::dns::read_timeout_ms_for(ctx.task_timeouts),
    ))
    .ok();
    let name = rustls::pki_types::ServerName::try_from(super::sni::effective_server_name_with(
        host,
        ctx.sni.as_deref(),
    ))
    .map_err(|source| NetError::InvalidTlsName {
        host: host.to_string(),
        source,
    })?;
    let conn = rustls::ClientConnection::new(policy.config_with_choice(ctx_choice(ctx)), name)
        .map_err(|source| NetError::TlsConfig { source })?;
    Ok(UpstreamConn::Tls(Box::new(rustls::StreamOwned::new(
        conn, tcp,
    ))))
}

/// Write a request and read exactly one framed response. Returns the response
/// and whether the connection may go back to the pool: not when the body was
/// EOF-delimited, malformed or cut short, and not when the peer sent bytes
/// past it (pipelining stays off, MECHANICS.md A-03; those bytes would
/// otherwise become the next request's response).
pub fn exchange<S: Read + Write + ResponseRead>(
    stream: &mut S,
    req: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Result<(Vec<u8>, bool, Timing), String> {
    let done = exchange_noting(stream, req, sink)?;
    Ok((done.resp, done.reusable, done.timing))
}

/// What [`exchange_noting`] read.
pub(super) struct Exchanged {
    pub resp: Vec<u8>,
    /// The heads of the interim responses that came before `resp`.
    pub interim: Vec<u8>,
    pub reusable: bool,
    pub timing: Timing,
}

/// Whether the connection ended without a byte of an answer.
fn is_cut(exchanged: &Result<Exchanged, ExchangeError>) -> bool {
    match exchanged {
        Ok(done) => done.resp.is_empty() && done.interim.is_empty(),
        Err(ExchangeError::Write(e) | ExchangeError::Unanswered(e)) => scan_reuse::is_cut(e),
        Err(_) => false,
    }
}

/// Why an exchange gave no response. The text is what the send reports.
#[derive(Debug, thiserror::Error)]
pub(super) enum ExchangeError {
    #[error("write: {0}")]
    Write(std::io::Error),
    /// The client's upload ended before its body did.
    #[error("request body: {0}")]
    Body(std::io::Error),
    #[error("{prefix}{0}", prefix = READ_ERROR_PREFIX)]
    Read(std::io::Error),
    /// The same before the first byte.
    #[error("{prefix}{0}", prefix = READ_ERROR_PREFIX)]
    Unanswered(std::io::Error),
    #[cfg(test)]
    #[error("budgeted transport incomplete: unmanaged stream exchange unsupported")]
    Unmanaged,
}

/// Callers that carry a send's error as text keep working with `?`.
impl From<ExchangeError> for String {
    fn from(error: ExchangeError) -> String {
        error.to_string()
    }
}

/// [`exchange`], with the interim responses before the final one. They do
/// not count as its first byte.
pub(super) fn exchange_noting<S: Read + Write + ResponseRead>(
    stream: &mut S,
    req: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Result<Exchanged, ExchangeError> {
    #[cfg(test)]
    if let Some(crate::scan_lifecycle::ExecutionContext::Budgeted(permit)) =
        crate::scan_lifecycle::captured()
    {
        permit.mark_incomplete();
        return Err(ExchangeError::Unmanaged);
    }
    stream.write_all(req).map_err(ExchangeError::Write)?;
    stream.flush().ok();
    // The rest of a large upload (#1826). A server may answer and take no
    // more of it: its answer is read all the same.
    use webprobe_support::streaming::BodyError;
    let mut sink = sink;
    let (body_ends, refused) = match sink.as_deref_mut().map(|s| s.send_body(stream)) {
        None => (true, None),
        Some(Ok(ends)) => (ends, None),
        Some(Err(BodyError::Server(e))) => (false, Some(e)),
        Some(Err(BodyError::Client(e))) => return Err(ExchangeError::Body(e)),
    };
    // Burp's TimingData starts when the request has been sent.
    let sent_ms = webprobe_support::util::now_millis();
    let sent = std::time::Instant::now();
    // A reused connection otherwise delays its ACKs (see `quick_ack`).
    stream.quick_ack();
    let method = req
        .split(|&b| b == b' ')
        .next()
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    let mut buffer = Vec::new();
    let mut timed = FirstByte {
        inner: stream,
        first: None,
    };
    let mut interim = webprobe_codec::codec::Interim::default();
    let read = webprobe_codec::codec::read_message_noting(
        &mut timed,
        &mut buffer,
        &method,
        sink,
        Some(&mut interim),
    );
    let (resp, reusable) = read.map_err(|e| match timed.first {
        None => ExchangeError::Unanswered(e),
        Some(_) => ExchangeError::Read(e),
    })?;
    if resp.is_empty()
        && let Some(why) = refused
    {
        return Err(ExchangeError::Write(why));
    }
    let end = sent.elapsed();
    let reusable = reusable && body_ends && buffer.is_empty();
    let timing = Timing {
        sent_ms,
        start_nanos: interim
            .final_from
            .or(timed.first)
            .map(|t| nanos(t.duration_since(sent))),
        end_nanos: Some(nanos(end)),
    };
    Ok(Exchanged {
        resp,
        interim: interim.heads,
        reusable,
        timing,
    })
}

use webprobe_support::hist::Timing;

/// What [`exchange`] and the HTTP/2 sends return: the response, the
/// protocol the exchange used, and its timing where it was measured.
/// An answered exchange: the response, the protocol used, its timing, and
/// whether it read a complete, self-delimited response with nothing left
/// over (an h2 stream read to its end counts), so the proxy may keep its
/// client's connection open; last the heads of the interim responses before
/// it (HTTP/1 only). Returned, not written to a thread-local (chunk 0 of the
/// tokio estimate).
pub type Answered = (Vec<u8>, &'static str, Option<Timing>, bool, Vec<u8>);

crate::net::tool_slot!(
    /// The open HTTP/3 connections kept between sends (F-27 slice 3).
    H3Pool(webprobe_h3::Pool)
);

/// What [`send_h3`] did with a request.
enum H3Send {
    /// Answered over HTTP/3.
    Answered(Answered),
    /// No advertised endpoint, or the attempt failed before the request
    /// left: the caller goes on over TCP.
    Fallback,
    /// Failed after the request may have reached the origin: this is the
    /// request's result, and the caller must not send it again.
    Failed(String),
}

/// One HTTPS send over HTTP/3 (F-27 slice 3c) to the endpoint `host:port`
/// advertised in Alt-Svc. A failed endpoint is forgotten until the origin
/// advertises it again (RFC 7838 §2.4).
/// Where [`send_h3`] may send.
#[derive(Clone, Copy, PartialEq, Eq)]
enum H3Route {
    /// Only to an endpoint the origin advertised in Alt-Svc.
    Advertised,
    /// The sender asked for HTTP/3 (#1318): the advertised endpoint when
    /// there is one, else the origin's own host and port over UDP. A failed
    /// attempt does not make the caller forget an advertised endpoint it
    /// did not use.
    Forced,
}

fn send_h3(
    shared: &Shared,
    policy: &EffectiveTlsPolicy,
    (host, port): (&str, u16),
    route: H3Route,
    // Whether the connection is pooled, and the task's timeout overrides.
    (reuse, task): (bool, webprobe_support::dns::TaskOverrides),
    req: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> H3Send {
    let origin = format!("https://{host}:{port}");
    let advertised = shared
        .egress
        .alt_svc
        .h3_for(&origin, host, std::time::Instant::now());
    let endpoint = match (advertised, route) {
        (Some(endpoint), _) => endpoint,
        (None, H3Route::Forced) => webprobe_support::alt_svc::H3Endpoint {
            host: host.to_string(),
            port,
        },
        (None, H3Route::Advertised) => return H3Send::Fallback,
    };
    #[cfg(test)]
    if scanner_send_admission(shared).is_err() {
        return H3Send::Fallback;
    }
    let tls = policy.quic_config();
    let deadline = webprobe_support::dns::wait(webprobe_support::dns::read_timeout_ms_for(task));
    // F-27 slice 3: QUIC connections are pooled as HTTP/2 ones are, under
    // the same reuse choice (the project's keep-alive, or the sender's own).
    let sent = if reuse {
        let pool: H3Pool = shared.tool_state.get_or_insert();
        let tls_key = policy.key_identity().to_string();
        let to = webprobe_h3::Target {
            host: &endpoint.host,
            port: endpoint.port,
            server_name: host,
            tls_key: &tls_key,
        };
        pool.send_to(&to, req, &tls, deadline, sink)
    } else {
        webprobe_h3::send_to(
            &endpoint.host,
            endpoint.port,
            host,
            req,
            &tls,
            deadline,
            sink,
        )
    };
    let (resp, timing) = match sent {
        // F-27 slice 3: timings for HTTP/3 sends. As on HTTP/1, they run
        // from the request leaving (after the QUIC handshake), and the send
        // time is when it left: now, less the time to the response's end.
        Ok(t) => (
            t.raw,
            Some(Timing {
                sent_ms: webprobe_support::util::now_millis()
                    .saturating_sub(u64::try_from(t.to_end.as_millis()).unwrap_or(u64::MAX)),
                start_nanos: Some(nanos(t.to_first_byte)),
                end_nanos: Some(nanos(t.to_end)),
            }),
        ),
        Err(e) => {
            shared.egress.alt_svc.forget(&origin);
            // A forced send has nothing to fall back to: its error is the
            // send's result, with what went wrong.
            if e.may_have_reached_origin() || route == H3Route::Forced {
                return H3Send::Failed(e.to_string());
            }
            return H3Send::Fallback;
        }
    };
    // The sink had the response as it arrived; what is here is the whole of
    // it, or its head when the sink took the body or did not want it.
    H3Send::Answered((resp, "HTTP/3", timing, false, Vec::new()))
}

fn nanos(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// A response reader that notes when the first byte arrived (Burp's
/// "time between request sent and start of response").
struct FirstByte<'a, S> {
    inner: &'a mut S,
    first: Option<std::time::Instant>,
}

impl<S: Read> Read for FirstByte<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 && self.first.is_none() {
            self.first = Some(std::time::Instant::now());
        }
        Ok(n)
    }
}

impl<S: ResponseRead> ResponseRead for FirstByte<'_, S> {
    fn set_read_timeout_ms(&self, ms: u64) -> std::io::Result<()> {
        self.inner.set_read_timeout_ms(ms)
    }
    fn set_open_ended_timeout(&self) -> std::io::Result<()> {
        self.inner.set_open_ended_timeout()
    }
    fn send_timeout_ms(&self) -> Option<u64> {
        self.inner.send_timeout_ms()
    }
    fn quick_ack(&self) {
        self.inner.quick_ack()
    }
}

/// A last-byte-synchronised burst (the HTTP/1 form of the single-packet
/// attack): each request on its own new connection with all but its last
/// byte written, then a barrier releases the last bytes together. Answers
/// in request order, `None` where none came back within `wait`. Requests
/// out of scope send nothing. At most 20 requests.
pub fn send_burst(
    shared: &Shared,
    https: bool,
    host: &str,
    port: u16,
    requests: &[Vec<u8>],
    wait: Duration,
) -> Vec<Option<Vec<u8>>> {
    let requests = &requests[..requests.len().min(20)];
    if requests
        .iter()
        .any(|r| super::out_of_scope::refuse_out_of_scope(shared, https, host, port, r).is_some())
    {
        return vec![None; requests.len()];
    }
    #[cfg(test)]
    if scanner_send_admission(shared).is_err() {
        return vec![None; requests.len()];
    }
    let ctx = SendContext {
        http2: Some(Http2Choice {
            want_h2: Some(false),
            strip_connection: false,
            force_h2: false,
            force_h3: false,
            reuse: ConnReuse {
                h1: Some(false),
                h2: None,
                client_header: false,
            },
        }),
        response_timeout_ms: Some((wait.as_millis() as u64).max(1)),
        ..SendContext::capture()
    };
    let config = shared.upstream_for(host);
    let gate = std::sync::Barrier::new(requests.len());
    let (ctx, config, gate) = (&ctx, &config, &gate);
    std::thread::scope(|s| {
        let handles: Vec<_> = requests
            .iter()
            .map(|request| {
                s.spawn(move || -> Option<Vec<u8>> {
                    let request = as_http1(&util::origin_form(request)).into_owned();
                    let wire = if https {
                        request
                    } else {
                        webprobe_upstream::upstream::absolute_form_request(
                            config, &request, host, port,
                        )
                    };
                    shared.conn.opened.fetch_add(1, Ordering::SeqCst);
                    let stream = if https {
                        let policy = EffectiveTlsPolicy::capture(shared, host);
                        new_tls_conn(&policy, config, ctx, host, port).ok()
                    } else {
                        webprobe_upstream::upstream::connect_target_for(
                            config,
                            host,
                            port,
                            ctx.task_timeouts,
                        )
                        .map(UpstreamConn::Plain)
                        .ok()
                    };
                    let Some(mut stream) = stream.filter(|_| wire.len() > 1) else {
                        gate.wait();
                        return None;
                    };
                    let _in_flight = super::send_abort::register(shared, ctx, &stream);
                    let Ok(mut conn) = SendConn::for_send(&mut stream, ctx) else {
                        gate.wait();
                        return None;
                    };
                    let (prefix, last) = wire.split_at(wire.len() - 1);
                    let primed = conn.write_all(prefix).and_then(|()| conn.flush()).is_ok();
                    gate.wait();
                    if !primed || conn.write_all(last).and_then(|()| conn.flush()).is_err() {
                        return None;
                    }
                    let method = String::from_utf8_lossy(&wire)
                        .split(' ')
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    let mut buffer = Vec::new();
                    webprobe_codec::codec::read_message(&mut conn, &mut buffer, &method, None)
                        .ok()
                        .map(|(resp, _)| resp)
                        .filter(|resp| !resp.is_empty())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().ok().flatten())
            .collect()
    })
}

/// Both exchanges of a [`send_pair`]: `None` where no complete response came
/// back within the wait (timed out, closed or failed), the bytes the second
/// request went out as (after routing), and why nothing was sent at all
/// (refused out of scope, budget, or no connection).
#[derive(Clone, Debug, Default)]
pub struct PairExchange {
    pub first: Option<Vec<u8>>,
    pub second: Option<Vec<u8>>,
    pub second_sent: Vec<u8>,
    pub not_sent: Option<String>,
}

/// What [`send_h2_probe`] got.
#[derive(Debug, Default)]
pub struct H2Probe {
    /// The normalized response, or None when none came back in time.
    pub response: Option<Vec<u8>>,
    /// Why nothing was sent (out of scope, no connection).
    pub not_sent: Option<String>,
    /// The server did not agree to HTTP/2 (ALPN), so nothing was sent.
    pub not_h2: bool,
    /// No response came in the whole wait. False when the server ended the
    /// exchange itself: a strict front-end resets a stream whose
    /// content-length is wrong (RFC 9113 8.1.1), which is no hang.
    pub timed_out: bool,
}

/// HTTP request smuggling over HTTP/2 (#1300, Burp `H2_TE`): one request on
/// a new TLS connection that must negotiate `h2`, its headers sent as given
/// (`H2Request::verbatim`), with `timeout` for the response. The connection
/// is never pooled. Out-of-scope requests are refused (#831).
pub fn send_h2_probe(
    shared: &Shared,
    host: &str,
    port: u16,
    req: &webprobe_h2::h2::H2Request,
    timeout: Duration,
) -> H2Probe {
    let not_sent = |why: String| H2Probe {
        not_sent: Some(why),
        ..H2Probe::default()
    };
    let line = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        req.method, req.path, req.authority
    );
    if let Some(dropped) =
        super::out_of_scope::refuse_out_of_scope(shared, true, host, port, line.as_bytes())
    {
        return not_sent(dropped.error.unwrap_or_default());
    }
    #[cfg(test)]
    if let Err(e) = scanner_send_admission(shared) {
        return not_sent(e.to_string());
    }
    let ctx = SendContext {
        http2: Some(Http2Choice {
            want_h2: Some(true),
            strip_connection: false,
            force_h2: false,
            force_h3: false,
            reuse: ConnReuse {
                h1: Some(false),
                h2: Some(false),
                client_header: false,
            },
        }),
        response_timeout_ms: Some((timeout.as_millis() as u64).max(1)),
        ..SendContext::capture()
    };
    let config = shared.upstream_for(host);
    shared.conn.opened.fetch_add(1, Ordering::SeqCst);
    let policy = EffectiveTlsPolicy::capture(shared, host);
    let mut stream = match new_tls_conn(&policy, &config, &ctx, host, port) {
        Ok(stream) => stream,
        Err(e) => return not_sent(e.to_string()),
    };
    let alpn_h2 = match &mut stream {
        UpstreamConn::Tls(tls) => {
            let _ = tls.conn.complete_io(&mut tls.sock);
            tls.conn.alpn_protocol() == Some(b"h2".as_slice())
        }
        _ => false,
    };
    if !alpn_h2 {
        return H2Probe {
            not_h2: true,
            ..H2Probe::default()
        };
    }
    let _in_flight = super::send_abort::register(shared, &ctx, &stream);
    let Ok(io) = SendConn::for_send(&mut stream, &ctx) else {
        return not_sent("response timeout not applied".into());
    };
    let mut conn = webprobe_h2::h2::Conn::new(io);
    let started = std::time::Instant::now();
    let answer = conn.exchange(req, None);
    // The connection goes with `stream` at the end of this function and is
    // never pooled, so nothing the probe left on it meets another request.
    H2Probe {
        timed_out: matches!(&answer, Err(webprobe_h2::h2::StreamError::Failed(_)))
            && started.elapsed() >= timeout.mul_f64(0.9),
        response: answer.ok().filter(|r| !r.is_empty()),
        ..H2Probe::default()
    }
}

/// Client-side desync (#1419, Burp `Zhao`): two HTTP/1.1 requests on one
/// new connection, each answered within `wait` before the next is written.
/// The bytes go as given (no Connection or framing rewrite: the second
/// request's length is the first one's Content-Length by design). The
/// connection is never pooled. Out-of-scope requests are refused (#831).
pub fn send_pair(
    shared: &Shared,
    https: bool,
    host: &str,
    port: u16,
    first: &[u8],
    second: &[u8],
    wait: Duration,
) -> PairExchange {
    let not_sent = |why: String| PairExchange {
        not_sent: Some(why),
        ..PairExchange::default()
    };
    for request in [first, second] {
        if let Some(dropped) =
            super::out_of_scope::refuse_out_of_scope(shared, https, host, port, request)
        {
            return not_sent(dropped.error.unwrap_or_default());
        }
    }
    #[cfg(test)]
    if let Err(e) = scanner_send_admission(shared) {
        return not_sent(e.to_string());
    }
    #[cfg(test)]
    if let Some(permit) = scanner_io::permit(shared) {
        permit.mark_incomplete();
        return not_sent("budgeted transport incomplete: paired sends unsupported".into());
    }
    let ctx = SendContext {
        http2: Some(Http2Choice {
            want_h2: Some(false),
            strip_connection: false,
            force_h2: false,
            force_h3: false,
            reuse: ConnReuse {
                h1: Some(false),
                h2: None,
                client_header: false,
            },
        }),
        response_timeout_ms: Some((wait.as_millis() as u64).max(1)),
        ..SendContext::capture()
    };
    let config = shared.upstream_for(host);
    let route = |request: &[u8]| -> Vec<u8> {
        let request = as_http1(&util::origin_form(request)).into_owned();
        if https {
            request
        } else {
            webprobe_upstream::upstream::absolute_form_request(&config, &request, host, port)
        }
    };
    let (first, second) = (route(first), route(second));
    shared.conn.opened.fetch_add(1, Ordering::SeqCst);
    let stream = if https {
        let policy = EffectiveTlsPolicy::capture(shared, host);
        new_tls_conn(&policy, &config, &ctx, host, port).map_err(|e| e.to_string())
    } else {
        webprobe_upstream::upstream::connect_target_for(&config, host, port, ctx.task_timeouts)
            .map(UpstreamConn::Plain)
            .map_err(|e| e.to_string())
    };
    let mut stream = match stream {
        Ok(stream) => stream,
        Err(e) => return not_sent(e),
    };
    let _in_flight = super::send_abort::register(shared, &ctx, &stream);
    // One read buffer for the connection: a server that answers both
    // requests at once can put both responses in one read, and the bytes
    // past the first response are the second one.
    let mut buffer = Vec::new();
    let mut one = |stream: &mut UpstreamConn, request: &[u8]| -> Option<Vec<u8>> {
        let mut conn = SendConn::for_send(stream, &ctx).ok()?;
        conn.write_all(request).ok()?;
        conn.flush().ok()?;
        let method = request
            .split(|&b| b == b' ')
            .next()
            .map(String::from_utf8_lossy)
            .unwrap_or_default()
            .into_owned();
        // A connection the server closed reads as an empty message: that
        // is no response, not an empty one (#1419; a server that answers
        // with Connection: close must not look desynced).
        webprobe_codec::codec::read_message(&mut conn, &mut buffer, &method, None)
            .ok()
            .map(|(resp, _)| resp)
            .filter(|resp| !resp.is_empty())
    };
    let mut out = PairExchange {
        first: one(&mut stream, &first),
        second_sent: second.clone(),
        ..PairExchange::default()
    };
    if out.first.is_some() {
        out.second = one(&mut stream, &second);
    }
    out
}
