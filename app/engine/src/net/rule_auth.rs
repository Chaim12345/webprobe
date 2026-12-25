//! #2098: the session rule action "apply authentication". The credential
//! ([`crate::authn`]) is written into the request in the rule's turn. An
//! OAuth 2.0 or fetched token is asked for once and kept; when a server answers 401 to
//! a request that carries it, a new one is asked for and the request is sent
//! once more, as the API client and an API scan's login do.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::*;
use crate::authn::oauth2::{Ask, TokenAnswer, TokenRequest, Tokens};
use crate::authn::{AuthError, Carried, Credential, OAuthError, Place, TokenSource};

/// The action's name in the rule editor and in project files.
pub const AUTH_ACTION: &str = "apply authentication";

tool_slot!(
    /// The OAuth 2.0 tokens held in memory, those of the API client too.
    pub OAuthTokens(Tokens)
);

/// The OAuth 2.0 tokens of `shared`.
pub fn oauth_tokens(shared: &Shared) -> OAuthTokens {
    shared.tool_state.get_or_insert()
}

/// The tokens the rules have put into requests.
#[derive(Default)]
struct Issued {
    /// Where each one is from and what carries it, by token: a request that
    /// comes back refused may carry one that has been renewed since.
    tokens: Mutex<BTreeMap<String, (TokenSource, Carried)>>,
    /// Where a new token was refused too: there the token is not what is
    /// wrong. Method, host and path.
    refused: Mutex<BTreeSet<String>>,
}

tool_slot!(IssuedTokens(Issued));

/// No new token for a refused one that is younger than this.
const MIN_AGE: Duration = Duration::from_secs(10);
/// Tokens and addresses remembered.
const MAX_ISSUED: usize = 64;
const MAX_REFUSED: usize = 10_000;

/// Send a token request and read the answer. Not through the session rules:
/// the rule that waits for the token may be for this very host. The calling
/// thread's tool, task and timeouts hold for it.
pub fn send_token_request(
    shared: &Shared,
    request: &TokenRequest,
) -> Result<TokenAnswer, OAuthError> {
    let ctx = SendContext::capture().for_session();
    let (host, port, raw) = (&request.host, request.port, &request.raw);
    let up = if request.https {
        send_tls_raw_with(shared, &ctx, host, port, raw, None)
    } else {
        send_raw_with(shared, &ctx, host, port, raw, None)
    };
    let Some(resp) = up.resp.filter(|r| !r.is_empty()) else {
        return Err(OAuthError::NoResponse(up.error.unwrap_or_default()));
    };
    let plain = crate::macros::plain(&resp);
    let parts = util::parse_http(&plain);
    Ok(TokenAnswer {
        status: parts.status.parse().unwrap_or(0),
        headers: parts.headers,
        body: plain[parts.head_len.min(plain.len())..].to_vec(),
    })
}

fn token(
    shared: &Shared,
    source: &TokenSource,
    carried: &Carried,
    refused: Option<&str>,
) -> Result<String, OAuthError> {
    let how = Ask {
        refused,
        patient: true,
    };
    let got = oauth_tokens(shared).access(source, "", how, &|r| send_token_request(shared, r))?;
    let issued: IssuedTokens = shared.tool_state.get_or_insert();
    let mut tokens = issued.tokens.lock();
    if !tokens.contains_key(&got) {
        if tokens.len() >= MAX_ISSUED {
            tokens.clear();
        }
        let carried = Carried {
            value: got.clone(),
            ..carried.clone()
        };
        tokens.insert(got.clone(), (source.clone(), carried));
    }
    Ok(got)
}

/// What a rule's credential did to a request.
pub(super) enum Applied {
    Put(Vec<u8>),
    /// The place holds what an audit put there, which stays.
    Payload,
    /// There is no place for it: not a SOAP message.
    NoPlace,
}

/// `request` with `credential`, whose settings are filled in.
pub(super) fn apply(
    shared: &Shared,
    ctx: &SendContext,
    credential: &Credential,
    request: &[u8],
) -> Result<Applied, AuthError> {
    let ours = match credential.place() {
        Some(Place::Header(name)) => ctx.sets_header(request, &name),
        Some(Place::Query(name)) => ctx.sets_param(request, &name),
        None => true,
    };
    if !ours {
        return Ok(Applied::Payload);
    }
    let fresh = crate::signing::Fresh::new();
    let put = credential.put(request, &fresh, &|source, carried| {
        token(shared, source, carried, None)
    })?;
    Ok(put.map_or(Applied::NoPlace, Applied::Put))
}

/// The token `request` carries, when a rule put it there.
fn carried(shared: &Shared, request: &[u8]) -> Option<(TokenSource, Carried)> {
    let issued: IssuedTokens = shared.tool_state.get()?;
    let tokens = issued.tokens.lock();
    tokens.values().find(|(_, c)| c.is_in(request)).cloned()
}

fn address(host: &str, request: &[u8]) -> String {
    let parts = util::parse_http(request);
    let path = parts.path.split('?').next().unwrap_or_default();
    format!("{} {} {path}", parts.method, host.to_ascii_lowercase())
}

fn status_of(up: &Upstream) -> Option<u16> {
    util::parse_http(up.resp.as_deref()?).status.parse().ok()
}

/// The request to send once more, with a new token, after a 401 to one that
/// carried a rule's token.
pub(super) fn answer(
    shared: &Shared,
    ctx: &SendContext,
    host: &str,
    request: &[u8],
    up: &Upstream,
) -> Option<Vec<u8>> {
    if ctx.tool.is_none() || ctx.in_session || ctx.as_written || status_of(up) != Some(401) {
        return None;
    }
    let (source, old) = carried(shared, request)?;
    let issued: IssuedTokens = shared.tool_state.get_or_insert();
    if issued.refused.lock().contains(&address(host, request)) {
        return None;
    }
    let tokens = oauth_tokens(shared);
    let new = match tokens.cached(&source, "") {
        // Another request has got a new one since.
        Some(now) if now != old.value => now,
        _ if tokens.age(&source, "").is_some_and(|age| age < MIN_AGE) => return None,
        _ => match token(shared, &source, &old, Some(&old.value)) {
            Ok(new) if new != old.value => new,
            Ok(_) => return None,
            Err(why) => {
                shared.log(&format!(
                    "{host} refused the access token, and there is no new one: {why}"
                ));
                return None;
            }
        },
    };
    shared.log(&format!(
        "{host} refused the access token; sent the request again with a new one"
    ));
    Carried { value: new, ..old }.put(request).ok()
}

/// How the request that was sent once more fared.
pub(super) fn resent(shared: &Shared, host: &str, request: &[u8], up: &Upstream) {
    if status_of(up) == Some(401) && carried(shared, request).is_some() {
        let issued: IssuedTokens = shared.tool_state.get_or_insert();
        let mut refused = issued.refused.lock();
        if refused.len() < MAX_REFUSED {
            refused.insert(address(host, request));
        }
    }
}

/// A 401 to a proxied request that carried a rule's token. The client gets
/// it, since its request may have a body that went by; the next request
/// gets a new token.
pub(super) fn proxied(shared: &Shared, request: &[u8], response: &[u8]) {
    let line = &response[..response.len().min(32)];
    if line.split(|b| *b == b' ').nth(1) != Some(b"401") {
        return;
    }
    if let Some((source, old)) = carried(shared, request) {
        oauth_tokens(shared).expire(&source, "", &old.value, MIN_AGE);
    }
}
