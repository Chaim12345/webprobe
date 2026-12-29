//! The steps on either side of an exchange, each written once and in their
//! order (docs/SEND-PATH-PLAN.md). [`send_to`] calls them, and so does a
//! sender with a transport of its own (Repeater's groups).

use super::*;
use std::borrow::Cow;
use webprobe_support::ext::{Annotations, HandledExchange, HttpService};

/// A request that has been through [`before_send`]: what goes on the wire,
/// and what [`after_receive`] needs to know of it.
pub struct Outgoing<'a> {
    pub request: Cow<'a, [u8]>,
    /// The tool the extension handlers saw it under; None when they did not.
    tool: Option<&'static str>,
    annotations: Annotations,
    /// Its credentials come from the settings.
    pub(super) preempted: bool,
    /// The request before the settings' credentials were added to it.
    without_credentials: Option<Cow<'a, [u8]>>,
}

impl Outgoing<'_> {
    /// The same, not tied to the request it was made from.
    pub fn into_owned(self) -> Outgoing<'static> {
        Outgoing {
            request: Cow::Owned(self.request.into_owned()),
            tool: self.tool,
            annotations: self.annotations,
            preempted: self.preempted,
            without_credentials: (self.without_credentials)
                .map(|request| Cow::Owned(request.into_owned())),
        }
    }

    /// Send `authed` from here on: the request with credentials that the user
    /// did not write into it.
    pub(super) fn add_credentials(&mut self, authed: Vec<u8>) {
        let before = std::mem::replace(&mut self.request, Cow::Owned(authed));
        self.without_credentials.get_or_insert(before);
    }
}

fn not_sent(why: String) -> Upstream {
    Upstream {
        resp: None,
        error: Some(why),
        ..Upstream::default()
    }
}

/// Scope, cookie jar, session rules, extension request handlers, and the
/// credentials a server is known to want. Err: the request must not be sent,
/// and this is its outcome, logged where it belongs in the Logger.
///
/// `caller_sink`: the caller reads the response as it arrives.
pub fn before_send<'a>(
    shared: &Shared,
    ctx: &SendContext,
    to: SendTarget<'_>,
    built: &'a [u8],
    caller_sink: bool,
) -> Result<Outgoing<'a>, Box<Upstream>> {
    let SendTarget { host, port, https } = to;
    // #831: Drop all out-of-scope requests, before anything leaves.
    if let Some(dropped) =
        super::out_of_scope::refuse_out_of_scope(shared, https, host, port, built)
    {
        return Err(dropped.into());
    }
    // #1318: HTTP/3 runs over QUIC with TLS; a plain-HTTP target has none.
    if !https && ctx.http2.is_some_and(|c| c.force_h3) {
        let why = "HTTP/3 needs HTTPS: the target is plain HTTP";
        return Err(not_sent(why.into()).into());
    }
    #[cfg(test)]
    if let Err(error) = scanner_send_admission(shared) {
        return Err(not_sent(error.to_string()).into());
    }
    #[cfg(test)]
    if let Some(permit) = scanner_io::permit(shared) {
        return Err(budgeted(shared, ctx, &permit, to, built, caller_sink).into());
    }
    let request = jar_request(shared, ctx, host, https, built);
    let mut request = session_request(shared, ctx, built, (host, port, https), request)
        .map_err(|error| Box::new(not_sent(error)))?;
    // Extension HTTP handlers on tool traffic, after session handling
    // (see `tool_hooks`).
    let mut annotations = Annotations::default();
    let tool = super::tool_hooks::tool_for(ctx, caller_sink);
    if let Some(tool) = tool {
        let service = HttpService::new(host, port, https);
        let mut owned = request.into_owned();
        if let Some(up) =
            super::tool_hooks::before_send(shared, tool, &service, &mut owned, &mut annotations)
        {
            log_tool_exchange(shared, ctx, host, port, https, &owned, &up);
            let handled = Some(HandledExchange {
                request: owned,
                annotations,
                without_credentials: None,
            });
            return Err(Upstream { handled, ..up }.into());
        }
        request = Cow::Owned(owned);
    }
    let mut out = Outgoing {
        request,
        tool,
        annotations,
        preempted: false,
        without_credentials: None,
    };
    // Platform authentication: a server that asked for Basic before gets
    // the credential from the start.
    if let Some(fresh) = super::api_auth::preemptive(shared, ctx, host, &out.request) {
        out.add_credentials(fresh);
    }
    if !ctx.as_written
        && let Some(authed) =
            super::platform_auth::preemptive(shared, host, port, https, &out.request)
    {
        out.add_credentials(authed);
        out.preempted = true;
    }
    Ok(out)
}

/// What follows the last response to `out`, or its failure: the question for
/// credentials, extension response handlers, cookie jar, the session rules'
/// macros, the Logger. The handlers may change `up`.
pub fn after_receive(
    shared: &Shared,
    ctx: &SendContext,
    to: SendTarget<'_>,
    out: &mut Outgoing<'_>,
    up: &mut Upstream,
) {
    let SendTarget { host, port, https } = to;
    let request = &out.request;
    if !ctx.as_written {
        super::platform_auth::finished(shared, to, request, out.preempted, up);
    }
    if let Some(tool) = out.tool {
        let service = HttpService::new(host, port, https);
        let annotations = &mut out.annotations;
        super::tool_hooks::after_receive(shared, tool, &service, request, up, annotations);
        up.handled = Some(HandledExchange {
            request: request.to_vec(),
            annotations: std::mem::take(annotations),
            without_credentials: (out.without_credentials.take()).map(Cow::into_owned),
        });
    }
    jar_response(shared, ctx, host, request, up);
    session_after(shared, ctx, (host, port, https), request);
    log_tool_exchange(shared, ctx, host, port, https, request, up);
}

/// A send within a test's scanner budget, which knows plain HTTP only.
#[cfg(test)]
fn budgeted(
    shared: &Shared,
    ctx: &SendContext,
    permit: &crate::scan_lifecycle::BudgetedExecution,
    to: SendTarget<'_>,
    request: &[u8],
    sink: bool,
) -> Upstream {
    if to.https {
        permit.mark_incomplete();
        return not_sent("budgeted transport incomplete: TLS unsupported".into());
    }
    if let Err(error) = scanner_io::supported(shared, ctx, to.host, sink) {
        permit.mark_incomplete();
        return not_sent(error.to_string());
    }
    let outcome =
        scanner_io::send_budgeted_with(shared, ctx, permit, false, to.host, to.port, request);
    Upstream {
        resp: (outcome.status == scanner_io::ExchangeStatus::Complete).then_some(outcome.response),
        error: outcome.diagnostic,
        ..Upstream::default()
    }
}
