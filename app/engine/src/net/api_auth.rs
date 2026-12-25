//! A refreshed credential for the scanner's requests (an API scan's
//! workspace login). An API scan seeds the audit with requests that carry
//! the token its login gave; a token that expires mid-audit would turn
//! every later request into a 401. The API scan installs a refresher here
//! for the length of the audit: each scanner request that carries a
//! credential the refresher issued gets the current one, and a request
//! refused with the refresher's status (401 by default) makes it log in
//! again and is sent once more with the new credential.
//!
//! The trait lives here so the network layer does not depend on the API
//! workbench; the workbench implements it.

use super::{SendContext, Shared, Upstream, tool_slot};
use std::sync::Arc;
use webprobe_support::sync::Mutex;

/// What an API scan's session does to the scanner's requests.
pub trait AuthRefresher: Send + Sync {
    /// Whether requests to this host are this session's.
    fn covers(&self, host: &str) -> bool;
    /// The request with the current credential, when it carries an older
    /// one this session issued. None leaves it as it is (a check that
    /// removed or forged the credential keeps its own).
    fn current(&self, request: &[u8]) -> Option<Vec<u8>>;
    /// After a response with `status`: log in again when the status shows
    /// the credential this request carried is no longer good, and return
    /// the request with the new credential to send once more.
    fn refreshed(&self, request: &[u8], status: u16) -> Option<Vec<u8>>;
    /// The status the request sent once more after a refresh got.
    fn resent(&self, request: &[u8], status: u16);
}

tool_slot!(
    /// The API scan sessions the scanner's requests use, newest last.
    pub ApiAuthSession(Mutex<Vec<Arc<dyn AuthRefresher>>>)
);

/// Sessions kept: an older API scan's is dropped past this many.
const KEEP: usize = 8;

/// Add an API scan's session. A newer session wins for a host both cover.
pub fn add_api_session(shared: &Shared, session: Arc<dyn AuthRefresher>) {
    let slot = shared.tool_state.get_or_insert::<ApiAuthSession>();
    let mut all = slot.lock();
    all.push(session);
    if all.len() > KEEP {
        let extra = all.len() - KEEP;
        all.drain(..extra);
    }
}

/// Remove every API scan session.
pub fn clear_api_sessions(shared: &Shared) {
    shared
        .tool_state
        .get_or_insert::<ApiAuthSession>()
        .lock()
        .clear();
}

fn session_for(shared: &Shared, ctx: &SendContext, host: &str) -> Option<Arc<dyn AuthRefresher>> {
    // A refresher's own login runs under the "Session" tool, so it passes.
    if ctx.tool != Some("Scanner") || ctx.in_session {
        return None;
    }
    let slot = shared.tool_state.get::<ApiAuthSession>()?;
    let all = slot.lock();
    all.iter().rev().find(|s| s.covers(host)).cloned()
}

/// The request with the session's current credential, before it is sent.
pub(crate) fn preemptive(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    request: &[u8],
) -> Option<Vec<u8>> {
    let s = session_for(shared, ctx, host)?;
    s.current(request)
}

/// The request to send once more after the session logged in again.
pub(crate) fn answer(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    request: &[u8],
    up: &Upstream,
) -> Option<Vec<u8>> {
    let resp = up.resp.as_deref()?;
    let status = webprobe_support::util::parse_http(resp)
        .status
        .parse::<u16>()
        .ok()?;
    let Some(s) = session_for(shared, ctx, host) else {
        return super::rule_auth::answer(shared, ctx, host, request, up);
    };
    let again = s.refreshed(request, status)?;
    shared.log(&format!(
        "API session: {host} answered {status}; logged in again and resent the request"
    ));
    Some(again)
}

/// Tell the session how the request it had sent once more fared.
pub(crate) fn resent(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    request: &[u8],
    up: &Upstream,
) {
    let Some(status) = up.resp.as_deref().and_then(|r| {
        webprobe_support::util::parse_http(r)
            .status
            .parse::<u16>()
            .ok()
    }) else {
        return;
    };
    if let Some(s) = session_for(shared, ctx, host) {
        s.resent(request, status);
    } else {
        super::rule_auth::resent(shared, host, request, up);
    }
}
