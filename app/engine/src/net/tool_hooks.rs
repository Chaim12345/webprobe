//! Extension HTTP handlers on tool traffic. Burp runs a Montoya
//! `HttpHandler` on the requests of every tool, not only the Proxy's
//! (Burp 2026.7: Intruder, Scanner, Sequencer, Target, Repeater and the
//! extensions' own sends all reach it, each with its tool source). The Proxy
//! runs its handlers at the listener, so this covers the rest: after session
//! handling and before the request goes out, and on the response before the
//! tool sees it.
//!
//! A handler can answer instead of sending (`RequestToBeSentAction.spoof`):
//! then nothing goes out, no later handler and no response handler runs, and
//! the tool gets the spoofed response, as Burp does
//! (`qa/burp-captures-2026-12-09/spoof/`).

use super::{SendContext, Shared, Upstream};
use webprobe_support::ext::{Annotations, HttpService};

/// The tool name the handlers see for this send, or None when this send's
/// handlers run elsewhere (the Proxy listener, a caller with its own sink)
/// or not at all (session-handling macros).
pub(crate) fn tool_for(ctx: &SendContext, caller_sink: bool) -> Option<&'static str> {
    // Of the callers with a sink, only Repeater keeps the whole response.
    if ctx.in_session || caller_sink && ctx.tool != Some("Repeater") {
        return None;
    }
    match ctx.tool {
        Some("Proxy") | Some("Session") => None,
        Some(tool) => Some(tool),
        None if ctx.extension_send => Some("Extensions"),
        None => None,
    }
}

/// Run the request handlers on a request about to be sent. None: send
/// `request` (the handlers may have changed it). Some: do not send, answer
/// the tool with this outcome (a spoofed response, or the error of a
/// dropped request).
pub(crate) fn before_send(
    shared: &Shared,
    tool: &str,
    svc: &HttpService,
    request: &mut Vec<u8>,
    ann: &mut Annotations,
) -> Option<Upstream> {
    let exts = shared.ext_hooks.lock().active_hooks();
    if exts.is_empty() {
        return None;
    }
    if webprobe_support::ext::run_http_request_hooks(&exts, tool, svc, request, ann) {
        return None;
    }
    if let Some(resp) = ann.spoofed_response.take() {
        return Some(Upstream {
            resp: Some(resp),
            error: None,
            ..Upstream::default()
        });
    }
    Some(Upstream {
        resp: None,
        error: Some("request dropped by extension".into()),
        ..Upstream::default()
    })
}

/// Run the response handlers on what came back.
pub(crate) fn after_receive(
    shared: &Shared,
    tool: &str,
    svc: &HttpService,
    request: &[u8],
    up: &mut Upstream,
    ann: &mut Annotations,
) {
    let exts = shared.ext_hooks.lock().active_hooks();
    if exts.is_empty() {
        return;
    }
    if let Some(resp) = up.resp.as_mut()
        && !webprobe_support::ext::run_http_response_hooks(&exts, tool, svc, request, resp, ann)
    {
        up.resp = None;
        up.error = Some("response dropped by extension".into());
    }
}
