// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Where a request goes, whatever its Host header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendTarget<'a> {
    pub host: &'a str,
    pub port: u16,
    pub https: bool,
}

impl<'a> SendTarget<'a> {
    pub const fn new(host: &'a str, port: u16, https: bool) -> Self {
        Self { host, port, https }
    }
}

type Sink<'a> = Option<&'a mut (dyn webprobe_support::streaming::ResponseSink + 'a)>;

/// [`send_to`] over plain HTTP with the thread's own context.
pub fn send_raw(shared: &Shared, host: &str, port: u16, request: &[u8]) -> Upstream {
    let to = SendTarget::new(host, port, false);
    send_to(shared, &SendContext::capture(), to, request, None)
}

/// [`send_to`] over plain HTTP.
pub fn send_raw_with(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    request: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Upstream {
    let to = SendTarget::new(host, port, false);
    send_to(shared, ctx, to, request, sink)
}

/// [`send_to`] over TLS with the thread's own context.
pub fn send_tls_raw(shared: &Shared, host: &str, port: u16, request: &[u8]) -> Upstream {
    let to = SendTarget::new(host, port, true);
    send_to(shared, &SendContext::capture(), to, request, None)
}

/// [`send_to`] over TLS.
pub fn send_tls_raw_with(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    port: u16,
    request: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Upstream {
    let to = SendTarget::new(host, port, true);
    send_to(shared, ctx, to, request, sink)
}

/// Sends a raw HTTP/1.1 request through the configured upstream route and reads
/// the whole response: the one way out for every tool, over HTTP and TLS. What
/// comes before and after the exchange is in `send_stages`. Framing decides
/// where the response ends, and the connection is pooled per host when
/// keep-alive is enabled (ProjectDefaults.json http.http1.enable_keep_alive,
/// default false).
///
/// `sink` takes a streaming response (R-06); without one, the tool on this
/// thread gets Burp's "other tools" handling: a streaming response is cut
/// after its head.
pub fn send_to(
    shared: &Shared,
    ctx: &SendContext,
    to: SendTarget<'_>,
    request: &[u8],
    mut sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Upstream {
    let SendTarget { host, port, https } = to;
    let mut out = match before_send(shared, ctx, to, request, sink.is_some()) {
        Ok(out) => out,
        Err(outcome) => return *outcome,
    };
    let mut tool_sink = tool_sink(shared, ctx, host, port, https, &out.request);
    // NTLM logs a connection in, so its requests are sent on connections of
    // their own: at once to a server that asked for it before, and after
    // the 401 of one that asks now.
    let ntlm = super::ntlm_auth::possible(ctx)
        .then(|| super::platform_auth::ntlm_login(shared, to, &out.request, None))
        .flatten();
    let first = sink_of(&mut sink, &mut tool_sink);
    let mut up = match &ntlm {
        Some(login) => upstream_of(super::ntlm_auth::send(
            shared,
            ctx,
            to,
            login,
            &out.request,
            first,
        )),
        None => one_exchange(shared, ctx, to, &out.request, first),
    };
    // A response a sink already passed on as a streaming one stays as it is:
    // no second request is made for it. The server is remembered for the
    // next send either way.
    if ntlm.is_none()
        && super::ntlm_auth::possible(ctx)
        && let Some(login) = super::platform_auth::ntlm_login(shared, to, &out.request, Some(&up))
        && !passed_on(&sink)
    {
        // The request is recorded as it was, without the login's messages.
        let again = sink_of(&mut sink, &mut tool_sink);
        up = upstream_of(super::ntlm_auth::send(
            shared,
            ctx,
            to,
            &login,
            &out.request,
            again,
        ));
    }
    // And one that asks now is answered, once.
    if !ctx.as_written
        && let Some(authed) = super::platform_auth::answer(
            shared,
            host,
            port,
            https,
            &out.request,
            out.preempted,
            &up,
        )
        && !passed_on(&sink)
    {
        let again = sink_of(&mut sink, &mut tool_sink);
        up = one_exchange(shared, ctx, to, &authed, again);
        out.add_credentials(authed);
        super::platform_auth::resent(shared, host, port, https, &up);
        out.preempted = true;
    }
    if let Some(authed) = super::api_auth::answer(shared, ctx, host, &out.request, &up)
        && !passed_on(&sink)
    {
        let again = sink_of(&mut sink, &mut tool_sink);
        up = one_exchange(shared, ctx, to, &authed, again);
        super::api_auth::resent(shared, ctx, host, &authed, &up);
        out.add_credentials(authed);
    }
    // What follows gets a streamed response as a whole, when the sink kept it.
    if let Some(whole) = sink.as_mut().and_then(|s| s.take_whole()) {
        up.resp = Some(whole);
        up.error = None;
    }
    after_receive(shared, ctx, to, &mut out, &mut up);
    up
}

/// The sink of one exchange: the caller's, else the tool's own.
fn sink_of<'s>(
    caller: &'s mut Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
    tool: &'s mut Option<ToolSink<'_>>,
) -> Sink<'s> {
    match (caller, tool) {
        (Some(s), _) => Some(&mut **s),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    }
}

/// Whether the caller has had the response, or part of it, already.
fn passed_on(sink: &Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>) -> bool {
    sink.as_ref().is_some_and(|s| s.streamed())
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

/// One request and its response, with none of the steps around them.
pub(super) fn one_exchange(
    shared: &Shared,
    ctx: &SendContext,
    to: SendTarget<'_>,
    req: &[u8],
    sink: Option<&mut (dyn webprobe_support::streaming::ResponseSink + '_)>,
) -> Upstream {
    let t0 = std::time::Instant::now();
    let sent = if to.https {
        send_tls_inner(shared, ctx, to.host, to.port, req, sink)
    } else {
        send_inner(shared, ctx, to.host, to.port, req, sink)
    };
    // Opt-in timing diagnostics, never raw request lines or error strings.
    if std::env::var_os("WB_TRACE").is_some() && t0.elapsed().as_millis() > 2000 {
        tracing::debug!(target: "webprobe", event_code = "net.upstream.slow",
            elapsed_ms = t0.elapsed().as_millis() as u64, failed = sent.is_err(),
            "Slow upstream exchange (request and error text omitted)");
    }
    upstream_of(sent)
}

// Resolve a host with the suite's DNS timeout (ProjectDefaults.json: domain_name_resolution_timeout).
pub use webprobe_support::dns::resolve;
