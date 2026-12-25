//! OAuth 2.0 access tokens: what is asked of the token endpoint, what its
//! answer says, and the tokens held in memory. A token is asked for once
//! however many requests need it, and an endpoint that refuses is not asked
//! again for every request of a scan: that locks accounts.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::fetch::Fetch;
use crate::signing::masked;

/// A token is renewed this long before the server says it ends.
const SKEW: Duration = Duration::from_secs(30);
/// More clients than this are not remembered at once: settings filled from
/// a macro can name a new one for every request.
const MAX_CLIENTS: usize = 256;

/// How an OAuth 2.0 access token is obtained.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    #[default]
    ClientCredentials,
    Password,
    /// With PKCE, through the system browser and a loopback redirect.
    AuthorizationCode,
    /// From a refresh token the user already has.
    RefreshToken,
}

impl Grant {
    pub const ALL: [Grant; 4] = [
        Grant::ClientCredentials,
        Grant::Password,
        Grant::AuthorizationCode,
        Grant::RefreshToken,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Grant::ClientCredentials => "Client credentials",
            Grant::Password => "Password",
            Grant::AuthorizationCode => "Authorization code (PKCE)",
            Grant::RefreshToken => "Refresh token",
        }
    }
}

/// An OAuth 2.0 client. The tokens it gets are kept in memory only. Its
/// `Debug` shows no secret.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuth2 {
    pub grant: Grant,
    pub token_url: String,
    /// The authorization endpoint, for the authorization code grant.
    pub auth_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub username: String,
    pub password: String,
    pub scope: String,
    pub refresh_token: String,
    /// Send the client's id and secret in the body, not as Basic auth.
    pub client_in_body: bool,
    /// Sent with the token request beside the scope (`audience`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<(String, String)>,
    /// Ask again after this many seconds, however long the token is good;
    /// 0: when it ends.
    #[serde(skip_serializing_if = "is_zero")]
    pub refresh_secs: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl std::fmt::Debug for OAuth2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown: [(&str, &dyn std::fmt::Debug); 6] = [
            ("grant", &self.grant),
            ("token_url", &super::fetch::shown_url(&self.token_url)),
            ("auth_url", &super::fetch::shown_url(&self.auth_url)),
            ("client_id", &self.client_id),
            ("username", &self.username),
            ("scope", &self.scope),
        ];
        let secret = [
            ("client_secret", self.client_secret.as_str()),
            ("password", self.password.as_str()),
            ("refresh_token", self.refresh_token.as_str()),
        ];
        masked(f, "OAuth2", &shown, &secret)
    }
}

impl OAuth2 {
    /// Every text field run through `r`.
    pub fn resolved_with(&self, r: &dyn Fn(&str) -> String) -> OAuth2 {
        OAuth2 {
            grant: self.grant,
            token_url: r(&self.token_url),
            auth_url: r(&self.auth_url),
            client_id: r(&self.client_id),
            client_secret: r(&self.client_secret),
            username: r(&self.username),
            password: r(&self.password),
            scope: r(&self.scope),
            refresh_token: r(&self.refresh_token),
            client_in_body: self.client_in_body,
            parameters: (self.parameters.iter())
                .map(|(name, value)| (name.clone(), r(value)))
                .collect(),
            refresh_secs: self.refresh_secs,
        }
    }

    fn refresh_pairs(&self, refresh: &str) -> Pairs {
        let mut pairs = vec![
            pair("grant_type", "refresh_token"),
            pair("refresh_token", refresh),
        ];
        if !self.scope.is_empty() {
            pairs.push(pair("scope", &self.scope));
        }
        pairs
    }

    fn grant_pairs(&self) -> Result<Pairs, OAuthError> {
        let mut pairs = match self.grant {
            Grant::ClientCredentials => vec![pair("grant_type", "client_credentials")],
            Grant::Password => vec![
                pair("grant_type", "password"),
                pair("username", &self.username),
                pair("password", &self.password),
            ],
            Grant::RefreshToken => {
                if self.refresh_token.is_empty() {
                    return Err(OAuthError::Missing("a refresh token"));
                }
                return Ok(self.refresh_pairs(&self.refresh_token));
            }
            Grant::AuthorizationCode => return Err(OAuthError::SignIn),
        };
        if !self.scope.is_empty() {
            pairs.push(pair("scope", &self.scope));
        }
        pairs.extend(self.parameters.iter().cloned());
        Ok(pairs)
    }

    /// The token request: a form POST to the token endpoint.
    fn request(&self, mut pairs: Pairs) -> Result<TokenRequest, OAuthError> {
        if self.token_url.is_empty() {
            return Err(OAuthError::Missing("a token URL"));
        }
        let to = endpoint(&self.token_url)?;
        let mut auth = String::new();
        if self.client_in_body || self.client_secret.is_empty() {
            if !self.client_id.is_empty() {
                pairs.push(pair("client_id", &self.client_id));
            }
            if !self.client_secret.is_empty() {
                pairs.push(pair("client_secret", &self.client_secret));
            }
        } else {
            // RFC 6749 2.3.1: each half is form-encoded first.
            let pair = format!(
                "{}:{}",
                util::encode_url_param(&self.client_id),
                util::encode_url_param(&self.client_secret)
            );
            auth = format!(
                "Authorization: Basic {}\r\n",
                util::b64_encode(pair.as_bytes())
            );
        }
        let form: Vec<String> = pairs
            .iter()
            .map(|(name, value)| {
                format!(
                    "{}={}",
                    util::encode_url_param(name),
                    util::encode_url_param(value)
                )
            })
            .collect();
        let form = form.join("&");
        let raw = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\n{auth}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
            to.target,
            to.authority,
            form.len()
        )
        .into_bytes();
        Ok(TokenRequest {
            https: to.https,
            host: to.host,
            port: to.port,
            raw,
        })
    }
}

type Pairs = Vec<(String, String)>;

pub(crate) fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

/// Where a token comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenSource {
    OAuth2(OAuth2),
    Fetched(Fetch),
}

impl TokenSource {
    /// Where the token is asked for.
    pub fn url(&self) -> &str {
        match self {
            TokenSource::OAuth2(c) => &c.token_url,
            TokenSource::Fetched(f) => &f.url,
        }
    }

    /// What a token belongs to: the environment and every setting that
    /// went into asking for it.
    fn key(&self, environment: &str) -> String {
        let mut parts = vec![environment];
        let refresh;
        match self {
            TokenSource::OAuth2(c) => {
                refresh = c.refresh_secs.to_string();
                parts.extend([
                    "oauth2",
                    c.grant.label(),
                    &c.token_url,
                    &c.auth_url,
                    &c.client_id,
                    &c.client_secret,
                    &c.username,
                    &c.password,
                    &c.scope,
                    &c.refresh_token,
                    if c.client_in_body { "body" } else { "" },
                ]);
                parts.extend(c.parameters.iter().flat_map(|(n, v)| [n.as_str(), v]));
            }
            TokenSource::Fetched(f) => {
                refresh = f.refresh_secs.to_string();
                parts.extend(["fetched", &f.url, &f.method, &f.body, &f.path]);
                parts.extend(f.headers.iter().flat_map(|(n, v)| [n.as_str(), v]));
            }
        }
        parts.push(&refresh);
        let mut hash = Sha256::new();
        for p in parts {
            hash.update((p.len() as u64).to_be_bytes());
            hash.update(p.as_bytes());
        }
        util::hex_encode(&hash.finalize())
    }

    fn renewed(&self, old: Option<Token>, send: &Send<'_>) -> Result<Token, OAuthError> {
        let (token, every) = match self {
            TokenSource::OAuth2(c) => (renewed(c, old, send), c.refresh_secs),
            TokenSource::Fetched(f) => (fetched(f, send), f.refresh_secs),
        };
        let mut token = token?;
        if every > 0 {
            let again = token.got + Duration::from_secs(every.min(365 * 24 * 3600));
            token.until = Some(token.until.map_or(again, |until| until.min(again)));
        }
        Ok(token)
    }
}

/// A token from a request that is not OAuth 2.0's. It ends when it says so
/// itself, as a JWT does, or when the answer does.
fn fetched(f: &Fetch, send: &Send<'_>) -> Result<Token, OAuthError> {
    let answer = send(&f.request()?)?;
    if !(200..300).contains(&answer.status) {
        return Err(OAuthError::Status {
            status: answer.status,
            why: "no token".into(),
        });
    }
    let access = f.token_in(&answer)?;
    let ends = |token: &str| {
        let claims = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
        let claims: Value = serde_json::from_slice(&claims).ok()?;
        claims.get("exp")?.as_u64()
    };
    let left = ends(&access).map(|exp| exp.saturating_sub(util::now_secs()));
    let said = || {
        let doc: Value = serde_json::from_slice(&answer.body).ok()?;
        doc.get("expires_in")?.as_u64()
    };
    Ok(Token::new(access, String::new(), left.or_else(said)))
}

/// Why there is no token.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum OAuthError {
    #[error("OAuth 2.0 needs {0}")]
    Missing(&'static str),
    #[error("the token URL is not an http or https address")]
    BadUrl,
    #[error("the token request was not sent: {0}")]
    Refused(String),
    #[error("the token endpoint gave no response: {0}")]
    NoResponse(String),
    #[error("the token endpoint answered {status}: {why}")]
    Status { status: u16, why: String },
    #[error("the token endpoint's answer has no access_token")]
    NoToken,
    #[error("the answer to the token request has no token at {0:?}")]
    NotFound(String),
    #[error("sign in first: Auth, Get new access token")]
    SignIn,
    #[error("the sign-in listener failed: {0}")]
    Listener(String),
    #[error("the authorization server refused: {0}")]
    Denied(String),
    #[error("the sign-in was cancelled")]
    Cancelled,
    #[error("no answer from the browser in time")]
    TimedOut,
    /// Not asked: the endpoint refused a moment ago.
    #[error("{0} (asked again after {1} seconds)")]
    Held(Box<OAuthError>, u64),
}

/// The token endpoint, taken apart.
pub(super) struct Endpoint {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// As the Host header names it.
    pub authority: String,
    pub target: String,
}

pub(super) fn endpoint(url: &str) -> Result<Endpoint, OAuthError> {
    let url = url.trim();
    // What would end the request line or the Host header.
    if url.chars().any(|c| c.is_control() || c == ' ') {
        return Err(OAuthError::BadUrl);
    }
    let (scheme, rest) = url.split_once("://").ok_or(OAuthError::BadUrl)?;
    let https = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => return Err(OAuthError::BadUrl),
    };
    let rest = rest.split('#').next().unwrap_or_default();
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, target) = rest.split_at(at);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let default = if https { 443 } else { 80 };
    let (host, port) = match authority.rsplit_once(':') {
        // An IPv6 address without a port ends in "]".
        Some((h, p)) if !p.ends_with(']') => (h, p.parse().map_err(|_| OAuthError::BadUrl)?),
        _ => (authority, default),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(OAuthError::BadUrl);
    }
    Ok(Endpoint {
        https,
        host: host.to_string(),
        port,
        authority: authority.to_string(),
        target: if target.starts_with('/') {
            target.to_string()
        } else {
            format!("/{target}")
        },
    })
}

/// A request to the token endpoint, for the caller to send.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenRequest {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Holds secrets.
    pub raw: Vec<u8>,
}

/// Sends a token request and gives the whole response, its body decoded
/// ([`answered`] reads it).
pub type Send<'a> = dyn Fn(&TokenRequest) -> Result<TokenAnswer, OAuthError> + 'a;

/// The token endpoint's response.
#[derive(Clone, Default)]
pub struct TokenAnswer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
struct Token {
    access: String,
    refresh: String,
    got: Instant,
    until: Option<Instant>,
}

impl Token {
    /// `life` is how many seconds the server says it is good for.
    fn new(access: String, refresh: String, life: Option<u64>) -> Token {
        let got = Instant::now();
        Token {
            access,
            refresh,
            got,
            until: life.map(|s| {
                let life = Duration::from_secs(s.min(365 * 24 * 3600));
                // A token that lives for less than that is used for half of it.
                got + life.saturating_sub(SKEW).max(life / 2)
            }),
        }
    }

    fn fresh(&self) -> bool {
        self.until.is_none_or(|u| Instant::now() < u)
    }
}

fn answered(answer: &TokenAnswer) -> Result<Token, OAuthError> {
    let doc: Value = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
    let text = |name: &str| doc.get(name).and_then(Value::as_str).unwrap_or_default();
    if !(200..300).contains(&answer.status) {
        let mut why = text("error").to_string();
        let more = text("error_description");
        if !more.is_empty() {
            why = format!("{why} {more}");
        }
        return Err(OAuthError::Status {
            status: answer.status,
            why,
        });
    }
    let access = text("access_token");
    // It goes into a header line.
    if access.is_empty() || access.chars().any(char::is_control) {
        return Err(OAuthError::NoToken);
    }
    let seconds = doc.get("expires_in").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    });
    Ok(Token::new(
        access.to_string(),
        text("refresh_token").to_string(),
        seconds,
    ))
}

/// What asking for a token needs to know.
#[derive(Clone, Copy, Default)]
pub struct Ask<'a> {
    /// The token the server refused: not good enough any more, but one
    /// that another request got since is.
    pub refused: Option<&'a str>,
    /// Do not ask again for a while after the endpoint refused. For
    /// requests that nobody sends by hand.
    pub patient: bool,
}

/// How long a refusal, or an endpoint that does not answer, is held against
/// a patient caller.
const REFUSED_FOR: Duration = Duration::from_secs(60);
const SILENT_FOR: Duration = Duration::from_secs(5);

/// One client: its token, and the last failure.
#[derive(Default)]
struct Client {
    token: Mutex<Option<Token>>,
    /// Locked while the token endpoint is asked: the others wait for the
    /// answer instead of asking too.
    asking: Mutex<Option<(Instant, OAuthError)>>,
}

/// The tokens held in memory: never in a project file or an export.
#[derive(Default)]
pub struct Tokens {
    clients: Mutex<BTreeMap<String, Arc<Client>>>,
}

impl Tokens {
    fn client(&self, key: String) -> Arc<Client> {
        let mut clients = self.clients.lock();
        if clients.len() >= MAX_CLIENTS && !clients.contains_key(&key) {
            // Those nobody waits for.
            clients.retain(|_, c| Arc::strong_count(c) > 1);
        }
        clients.entry(key).or_default().clone()
    }

    /// The token in memory for these settings, while it is good.
    pub fn cached(&self, source: &TokenSource, environment: &str) -> Option<String> {
        let client = self.clients.lock().get(&source.key(environment)).cloned()?;
        let token = client.token.lock();
        token
            .as_ref()
            .filter(|t| t.fresh())
            .map(|t| t.access.clone())
    }

    /// How long ago the token in memory came, whether it is still good or
    /// not.
    pub fn age(&self, source: &TokenSource, environment: &str) -> Option<Duration> {
        let client = self.clients.lock().get(&source.key(environment)).cloned()?;
        let token = client.token.lock();
        token.as_ref().map(|t| t.got.elapsed())
    }

    /// The token `refused` is not good any more, if it is the one in memory
    /// and came at least `min_age` ago: the next request gets a new one.
    pub fn expire(
        &self,
        source: &TokenSource,
        environment: &str,
        refused: &str,
        min_age: Duration,
    ) {
        let client = self.clients.lock().get(&source.key(environment)).cloned();
        if let Some(client) = client
            && let Some(token) = client.token.lock().as_mut()
            && token.access == refused
            && token.got.elapsed() >= min_age
        {
            token.until = Some(Instant::now());
        }
    }

    /// Every token came this much earlier.
    #[cfg(test)]
    pub fn backdate(&self, by: Duration) {
        for client in self.clients.lock().values() {
            if let Some(token) = client.token.lock().as_mut() {
                token.got = token.got.checked_sub(by).unwrap();
            }
        }
    }

    /// Forget every token.
    pub fn forget(&self) {
        self.clients.lock().clear();
    }

    /// The access token of `source`, whose settings are filled in: the one in
    /// memory while it is good, else a refreshed or new one.
    pub fn access(
        &self,
        source: &TokenSource,
        environment: &str,
        ask: Ask<'_>,
        send: &Send<'_>,
    ) -> Result<String, OAuthError> {
        let client = self.client(source.key(environment));
        let good = || {
            let held = client.token.lock();
            held.as_ref()
                .filter(|t| t.fresh() && ask.refused != Some(t.access.as_str()))
                .map(|t| t.access.clone())
        };
        if let Some(token) = good() {
            return Ok(token);
        }
        let came = Instant::now();
        let mut failed = client.asking.lock();
        // Another request may have got one meanwhile.
        if let Some(token) = good() {
            return Ok(token);
        }
        if let Some((at, why)) = failed.as_ref() {
            // It failed while this request waited for it.
            if *at >= came {
                return Err(why.clone());
            }
            let hold = match why {
                OAuthError::Status { .. } | OAuthError::NoToken | OAuthError::NotFound(_) => {
                    REFUSED_FOR
                }
                OAuthError::NoResponse(_) => SILENT_FOR,
                _ => Duration::ZERO,
            };
            let left = hold.saturating_sub(at.elapsed());
            if ask.patient && !left.is_zero() {
                return Err(OAuthError::Held(Box::new(why.clone()), left.as_secs() + 1));
            }
        }
        let old = client.token.lock().clone();
        let got = source.renewed(old, send);
        *failed = got.as_ref().err().map(|why| (Instant::now(), why.clone()));
        let token = got?;
        let access = token.access.clone();
        *client.token.lock() = Some(token);
        Ok(access)
    }

    /// Exchange the code of a sign-in in the browser for a token, and keep
    /// it.
    pub fn exchange_code(
        &self,
        cfg: &OAuth2,
        environment: &str,
        pairs: Pairs,
        send: &Send<'_>,
    ) -> Result<(), OAuthError> {
        let token = answered(&send(&cfg.request(pairs)?)?)?;
        let source = TokenSource::OAuth2(cfg.clone());
        *self.client(source.key(environment)).token.lock() = Some(token);
        Ok(())
    }
}

/// A new token, with the old one's refresh token when it has one.
fn renewed(cfg: &OAuth2, old: Option<Token>, send: &Send<'_>) -> Result<Token, OAuthError> {
    let ask = |pairs: Pairs| answered(&send(&cfg.request(pairs)?)?);
    if let Some(old) = old.filter(|t| !t.refresh.is_empty()) {
        match ask(cfg.refresh_pairs(&old.refresh)) {
            Ok(mut new) => {
                if new.refresh.is_empty() {
                    new.refresh = old.refresh;
                }
                return Ok(new);
            }
            // A dead refresh token: start over with the grant.
            Err(OAuthError::Status { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    ask(cfg.grant_pairs()?)
}

#[cfg(test)]
mod tests;
