// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Sends a raw HTTP/1.1 request through the configured upstream route and reads
/// the whole response. Framing decides where the response ends, and the
/// connection is pooled per host when keep-alive is enabled
/// (ProjectDefaults.json http.http1.enable_keep_alive, default false).
pub fn send_raw(shared: &Shared, host: &str, port: u16, request: &[u8]) -> Upstream {
    send_raw_with(shared, &SendContext::capture(), host, port, request, None)
}

/// [`send_raw`] with a response sink (streaming responses, R-06); without
/// one, the tool on this thread gets Burp's "other tools" handling: a
/// streaming response is cut after its head.
pub fn send_raw_with(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    request: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Upstream {
    // #831: Drop all out-of-scope requests, before anything leaves.
    if let Some(dropped) =
        super::out_of_scope::refuse_out_of_scope(shared, false, host, port, request)
    {
        return dropped;
    }
    // #1318: HTTP/3 runs over QUIC with TLS; a plain-HTTP target has none.
    if ctx.http2.is_some_and(|c| c.force_h3) {
        return Upstream {
            resp: None,
            error: Some("HTTP/3 needs HTTPS: the target is plain HTTP".into()),
            ..Upstream::default()
        };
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
        if let Err(error) = scanner_io::supported(shared, ctx, host, sink.is_some()) {
            permit.mark_incomplete();
            return Upstream {
                resp: None,
                error: Some(error.to_string()),
                ..Upstream::default()
            };
        }
        let outcome =
            scanner_io::send_budgeted_with(shared, ctx, &permit, false, host, port, request);
        return Upstream {
            resp: (outcome.status == scanner_io::ExchangeStatus::Complete)
                .then_some(outcome.response),
            error: outcome.diagnostic,
            ..Upstream::default()
        };
    }
    let built = request;
    let request = jar_request(shared, ctx, host, false, built);
    let request = match session_request(shared, ctx, built, (host, port, false), request) {
        Ok(request) => request,
        Err(error) => {
            return Upstream {
                resp: None,
                error: Some(error.to_string()),
                ..Upstream::default()
            };
        }
    };
    // Extension HTTP handlers on tool traffic, after session handling
    // (see `tool_hooks`).
    let mut hook_ann = webprobe_support::ext::Annotations::default();
    let hook_tool = super::tool_hooks::tool_for(ctx, sink.is_some());
    let hook_svc = webprobe_support::ext::HttpService::new(host, port, false);
    let mut request = request;
    if let Some(tool) = hook_tool {
        let mut owned = request.into_owned();
        if let Some(up) =
            super::tool_hooks::before_send(shared, tool, &hook_svc, &mut owned, &mut hook_ann)
        {
            log_tool_exchange(shared, ctx, host, port, false, &owned, &up);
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
    // Platform authentication: a server that asked for Basic before gets
    // the credential from the start.
    if let Some(fresh) = super::api_auth::preemptive(shared, ctx, host, &request) {
        request = std::borrow::Cow::Owned(fresh);
    }
    let mut preempted = false;
    if !ctx.as_written
        && let Some(authed) = super::platform_auth::preemptive(shared, host, port, false, &request)
    {
        request = std::borrow::Cow::Owned(authed);
        preempted = true;
    }
    let mut tool_sink = tool_sink(shared, ctx, host, port, false, &request);
    let mut sink = sink;
    // NTLM logs a connection in, so its requests are sent on connections of
    // their own: at once to a server that asked for it before, and after
    // the 401 of one that asks now.
    let to = super::ntlm_auth::Server {
        host,
        port,
        tls: false,
    };
    let ntlm = super::ntlm_auth::possible(ctx)
        .then(|| super::platform_auth::ntlm_login(shared, to, &request, None))
        .flatten();
    let send_first =
        |sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>| match &ntlm {
            Some(login) => upstream_of(super::ntlm_auth::send(
                shared, ctx, to, login, &request, sink,
            )),
            None => send_from(shared, ctx, host, port, &request, sink),
        };
    let mut up = match (sink.as_mut(), tool_sink.as_mut()) {
        (Some(s), _) => send_first(Some(&mut **s)),
        (None, Some(t)) => send_first(Some(t)),
        (None, None) => send_first(None),
    };
    if ntlm.is_none()
        && super::ntlm_auth::possible(ctx)
        && let Some(login) = super::platform_auth::ntlm_login(shared, to, &request, Some(&up))
        && !sink.as_ref().is_some_and(|s| s.streamed())
    {
        // The request is recorded as it was, without the login's messages.
        let send = |sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>| {
            upstream_of(super::ntlm_auth::send(
                shared, ctx, to, &login, &request, sink,
            ))
        };
        up = match (sink.as_mut(), tool_sink.as_mut()) {
            (Some(s), _) => send(Some(&mut **s)),
            (None, Some(t)) => send(Some(t)),
            (None, None) => send(None),
        };
    }
    // And one that asks now is answered, once. A response a sink already
    // passed on as a streaming one stays as it is; the server is
    // remembered for the next send either way.
    if !ctx.as_written
        && let Some(authed) =
            super::platform_auth::answer(shared, host, port, false, &request, preempted, &up)
        && !sink.as_ref().is_some_and(|s| s.streamed())
    {
        up = match (sink.as_mut(), tool_sink.as_mut()) {
            (Some(s), _) => send_from(shared, ctx, host, port, &authed, Some(&mut **s)),
            (None, Some(t)) => send_from(shared, ctx, host, port, &authed, Some(t)),
            (None, None) => send_from(shared, ctx, host, port, &authed, None),
        };
        request = std::borrow::Cow::Owned(authed);
        super::platform_auth::resent(shared, host, port, false, &up);
        preempted = true;
    }
    if let Some(again) = super::api_auth::answer(shared, ctx, host, &request, &up)
        && !sink.as_ref().is_some_and(|s| s.streamed())
    {
        up = match (sink.as_mut(), tool_sink.as_mut()) {
            (Some(s), _) => send_from(shared, ctx, host, port, &again, Some(&mut **s)),
            (None, Some(t)) => send_from(shared, ctx, host, port, &again, Some(t)),
            (None, None) => send_from(shared, ctx, host, port, &again, None),
        };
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
    session_after(shared, ctx, (host, port, false), &request);
    log_tool_exchange(shared, ctx, host, port, false, &request, &up);
    up
}

/// The full URL of a request sent to host:port (for the streaming rule).
pub fn request_url(host: &str, port: u16, https: bool, request: &[u8]) -> String {
    let parts = util::parse_http(request);
    history_host(&HistEntry {
        host: host.to_string(),
        port,
        https,
        ..Default::default()
    }) + &path_of(&parts)
}

pub fn send_from(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    req: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Upstream {
    let t0 = std::time::Instant::now();
    let r = send_inner(shared, ctx, host, port, req, sink);
    // Opt-in timing diagnostics, never raw request lines or error strings.
    if std::env::var_os("WB_TRACE").is_some() && t0.elapsed().as_millis() > 2000 {
        tracing::debug!(target: "webprobe", event_code = "net.upstream.slow",
            elapsed_ms = t0.elapsed().as_millis() as u64, failed = r.is_err(),
            "Slow upstream exchange (request and error text omitted)");
    }
    match r {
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
            error: Some(e),
            ..Upstream::default()
        },
    }
}

// Resolve a host with the suite's DNS timeout (ProjectDefaults.json: domain_name_resolution_timeout).
pub use webprobe_support::dns::resolve;
