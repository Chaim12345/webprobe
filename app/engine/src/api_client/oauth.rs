//! OAuth 2.0: getting an access token and keeping it. The token request is
//! sent through the same path as any other request, after the caller's scope
//! check, and what comes back is held in memory only: never in the project
//! file or an export. The authorization code grant opens the system browser
//! and takes the code on a loopback listener.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use webprobe_support::cancel::CancelToken;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::send::wire;
use super::{Auth, Body, Grant, OAuth2, Param, Prepared, SavedRequest, prepare, set_url};
use crate::api_workbench::Vars;
use crate::net::{Shared, tool_slot};

/// A token is renewed this long before the server says it ends.
const SKEW: Duration = Duration::from_secs(30);
/// The most bytes of the redirect request read.
const REDIRECT_CAP: usize = 16 * 1024;

/// Why there is no token.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OAuthError {
    #[error("OAuth 2.0 needs {0}")]
    Missing(&'static str),
    #[error("the token request was not sent: {0}")]
    Refused(String),
    #[error("the token endpoint gave no response: {0}")]
    NoResponse(String),
    #[error("the token endpoint answered {status}: {why}")]
    Status { status: u16, why: String },
    #[error("the token endpoint's answer has no access_token")]
    NoToken,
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
}

#[derive(Clone)]
struct Token {
    access: String,
    refresh: String,
    until: Option<Instant>,
}

impl Token {
    fn fresh(&self) -> bool {
        self.until.is_none_or(|u| Instant::now() < u)
    }
}

#[derive(Default)]
struct Tokens {
    held: Mutex<BTreeMap<String, Token>>,
}

tool_slot!(
    /// The OAuth 2.0 tokens held in memory, as a tool-state slot of `Shared`.
    TokenSlot(Tokens)
);

fn slot(shared: &Shared) -> TokenSlot {
    shared.tool_state.get_or_insert()
}

/// What a token belongs to: the environment and every setting that went
/// into asking for it.
fn key(cfg: &OAuth2, environment: &str) -> String {
    let parts = [
        environment,
        cfg.grant.label(),
        &cfg.token_url,
        &cfg.auth_url,
        &cfg.client_id,
        &cfg.client_secret,
        &cfg.username,
        &cfg.password,
        &cfg.scope,
        &cfg.refresh_token,
    ];
    let mut hash = Sha256::new();
    for p in parts {
        hash.update((p.len() as u64).to_be_bytes());
        hash.update(p.as_bytes());
    }
    util::hex_encode(&hash.finalize())
}

fn held(shared: &Shared, key: &str) -> Option<Token> {
    slot(shared).held.lock().get(key).cloned()
}

/// The token in memory for these settings, while it is good.
pub fn cached_token(shared: &Shared, cfg: &OAuth2, environment: &str) -> Option<String> {
    held(shared, &key(cfg, environment))
        .filter(Token::fresh)
        .map(|t| t.access)
}

/// Forget every token.
pub fn forget_tokens(shared: &Shared) {
    slot(shared).held.lock().clear();
}

/// The token request: a form POST to the token endpoint.
pub(super) fn token_request(cfg: &OAuth2, mut pairs: Vec<Param>) -> Result<Prepared, OAuthError> {
    if cfg.token_url.is_empty() {
        return Err(OAuthError::Missing("a token URL"));
    }
    let mut r = SavedRequest {
        method: "POST".into(),
        auth: Auth::None,
        headers: vec![Param::new("Accept", "application/json")],
        ..SavedRequest::default()
    };
    set_url(&mut r, &cfg.token_url);
    if cfg.client_in_body || cfg.client_secret.is_empty() {
        pairs.push(Param::new("client_id", cfg.client_id.clone()));
        if !cfg.client_secret.is_empty() {
            pairs.push(Param::new("client_secret", cfg.client_secret.clone()));
        }
    } else {
        // RFC 6749 2.3.1: each half is form-encoded first.
        let pair = format!(
            "{}:{}",
            util::encode_url_param(&cfg.client_id),
            util::encode_url_param(&cfg.client_secret)
        );
        r.headers.push(Param::new(
            "Authorization",
            format!("Basic {}", util::b64_encode(pair.as_bytes())),
        ));
    }
    r.body = Body::Form { pairs };
    // The values are resolved already: nothing is substituted again.
    let no_files = |_: &str| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    prepare(&r, &Auth::None, &Vars::default(), &no_files)
        .map_err(|e| OAuthError::Refused(e.to_string()))
}

fn exchange(
    shared: &Shared,
    cfg: &OAuth2,
    pairs: Vec<Param>,
    allow: &dyn Fn(&Prepared) -> Option<String>,
) -> Result<Token, OAuthError> {
    let p = token_request(cfg, pairs)?;
    if let Some(why) = allow(&p) {
        return Err(OAuthError::Refused(why));
    }
    let up = wire(shared, &p);
    let Some(resp) = up.resp.filter(|r| !r.is_empty()) else {
        return Err(OAuthError::NoResponse(up.error.unwrap_or_default()));
    };
    let status: u16 = util::parse_http(&resp).status.parse().unwrap_or(0);
    let body = super::decoded_body(&resp);
    let doc: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let text = |name: &str| doc.get(name).and_then(Value::as_str).unwrap_or_default();
    if !(200..300).contains(&status) {
        let mut why = text("error").to_string();
        let more = text("error_description");
        if !more.is_empty() {
            why = format!("{why} {more}");
        }
        return Err(OAuthError::Status { status, why });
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
    Ok(Token {
        access: access.to_string(),
        refresh: text("refresh_token").to_string(),
        until: seconds.map(|s| {
            let life = Duration::from_secs(s.min(365 * 24 * 3600));
            Instant::now() + life.saturating_sub(SKEW)
        }),
    })
}

fn refresh_pairs(cfg: &OAuth2, refresh: &str) -> Vec<Param> {
    let mut pairs = vec![
        Param::new("grant_type", "refresh_token"),
        Param::new("refresh_token", refresh),
    ];
    if !cfg.scope.is_empty() {
        pairs.push(Param::new("scope", cfg.scope.clone()));
    }
    pairs
}

fn grant_pairs(cfg: &OAuth2) -> Result<Vec<Param>, OAuthError> {
    let mut pairs = match cfg.grant {
        Grant::ClientCredentials => vec![Param::new("grant_type", "client_credentials")],
        Grant::Password => vec![
            Param::new("grant_type", "password"),
            Param::new("username", cfg.username.clone()),
            Param::new("password", cfg.password.clone()),
        ],
        Grant::RefreshToken => {
            if cfg.refresh_token.is_empty() {
                return Err(OAuthError::Missing("a refresh token"));
            }
            return Ok(refresh_pairs(cfg, &cfg.refresh_token));
        }
        Grant::AuthorizationCode => return Err(OAuthError::SignIn),
    };
    if !cfg.scope.is_empty() {
        pairs.push(Param::new("scope", cfg.scope.clone()));
    }
    Ok(pairs)
}

/// The access token for `cfg`: the one in memory while it is good, else a
/// refreshed or new one. `renew` skips the one in memory (the server
/// refused it). `cfg` has its variables resolved.
pub fn access_token(
    shared: &Shared,
    cfg: &OAuth2,
    environment: &str,
    renew: bool,
    allow: &dyn Fn(&Prepared) -> Option<String>,
) -> Result<String, OAuthError> {
    let key = key(cfg, environment);
    let old = held(shared, &key);
    if let Some(t) = &old
        && !renew
        && t.fresh()
    {
        return Ok(t.access.clone());
    }
    let mut got = None;
    if let Some(t) = old.filter(|t| !t.refresh.is_empty()) {
        match exchange(shared, cfg, refresh_pairs(cfg, &t.refresh), allow) {
            Ok(mut new) => {
                if new.refresh.is_empty() {
                    new.refresh = t.refresh;
                }
                got = Some(new);
            }
            // A dead refresh token: start over with the grant.
            Err(OAuthError::Status { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    let token = match got {
        Some(t) => t,
        None => exchange(shared, cfg, grant_pairs(cfg)?, allow)?,
    };
    let access = token.access.clone();
    slot(shared).held.lock().insert(key, token);
    Ok(access)
}

// -------------------------------------------- the authorization code grant

fn random_text() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

/// The S256 code challenge of a PKCE verifier (RFC 7636).
pub(super) fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// A sign-in waiting for the browser to come back.
pub struct SignIn {
    listener: TcpListener,
    cfg: OAuth2,
    environment: String,
    state: String,
    verifier: String,
    redirect_uri: String,
    /// The address to open in the system browser.
    pub url: String,
}

/// Listen on a random loopback port and make the address that starts the
/// sign-in. `cfg` has its variables resolved.
pub fn start_sign_in(cfg: &OAuth2, environment: &str) -> Result<SignIn, OAuthError> {
    let lower = cfg.auth_url.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return Err(OAuthError::Missing("an http or https authorization URL"));
    }
    if cfg.token_url.is_empty() {
        return Err(OAuthError::Missing("a token URL"));
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.set_nonblocking(true).map(|()| l))
        .map_err(|e| OAuthError::Listener(e.to_string()))?;
    let port = listener
        .local_addr()
        .map_err(|e| OAuthError::Listener(e.to_string()))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let (state, verifier) = (random_text(), random_text());
    let mut query = vec![
        ("response_type", "code".to_string()),
        ("client_id", cfg.client_id.clone()),
        ("redirect_uri", redirect_uri.clone()),
        ("state", state.clone()),
        ("code_challenge", challenge(&verifier)),
        ("code_challenge_method", "S256".to_string()),
    ];
    if !cfg.scope.is_empty() {
        query.push(("scope", cfg.scope.clone()));
    }
    let query: Vec<String> = query
        .iter()
        .map(|(k, v)| format!("{k}={}", util::encode_url_param(v).replace('+', "%20")))
        .collect();
    let join = if cfg.auth_url.contains('?') { '&' } else { '?' };
    Ok(SignIn {
        url: format!("{}{join}{}", cfg.auth_url, query.join("&")),
        listener,
        cfg: cfg.clone(),
        environment: environment.to_string(),
        state,
        verifier,
        redirect_uri,
    })
}

/// What the redirect brought back.
#[derive(Debug, PartialEq, Eq)]
enum Redirect {
    Code(String),
    Error(String),
}

/// What a request line carries; None when it is not the redirect, or not
/// ours.
fn redirected(head: &str, state: &str) -> Option<Redirect> {
    let target = head.split_whitespace().nth(1)?;
    let query = target.strip_prefix("/callback?")?;
    let value = |name: &str| {
        query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == name).then(|| util::url_decode(&v.replace('+', " ")))
        })
    };
    // Without the state this request did not come from our sign-in.
    if value("state").as_deref() != Some(state) {
        return None;
    }
    if let Some(error) = value("error") {
        return Some(Redirect::Error(error));
    }
    value("code").map(Redirect::Code)
}

fn answer(stream: &mut TcpStream, status: &str, text: &str) {
    let page = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    // The browser may be gone: nothing to do about it.
    let _ = stream.write_all(page.as_bytes());
}

fn read_head(stream: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    while util::find_sub(&got, b"\r\n\r\n").is_none() && got.len() < REDIRECT_CAP {
        match stream.read(&mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

impl SignIn {
    /// Wait for the browser to bring the code back. Blocks: not for a UI
    /// thread.
    pub fn wait(&self, cancel: &CancelToken, at_most: Duration) -> Result<String, OAuthError> {
        let until = Instant::now() + at_most;
        loop {
            if let Ok((mut stream, _)) = self.listener.accept() {
                let ready = stream
                    .set_nonblocking(false)
                    .and_then(|()| stream.set_read_timeout(Some(Duration::from_secs(2))));
                if ready.is_err() {
                    continue;
                }
                match redirected(&read_head(&mut stream), &self.state) {
                    Some(Redirect::Code(code)) => {
                        answer(
                            &mut stream,
                            "200 OK",
                            "Signed in. You can close this window.",
                        );
                        return Ok(code);
                    }
                    Some(Redirect::Error(why)) => {
                        answer(&mut stream, "200 OK", "The sign-in was refused.");
                        return Err(OAuthError::Denied(why));
                    }
                    None => answer(&mut stream, "400 Bad Request", "Not this sign-in."),
                }
                continue;
            }
            if cancel.sleep(Duration::from_millis(50)) {
                return Err(OAuthError::Cancelled);
            }
            if Instant::now() >= until {
                return Err(OAuthError::TimedOut);
            }
        }
    }

    /// Exchange the code for a token and keep it.
    pub fn finish(
        &self,
        shared: &Shared,
        code: &str,
        allow: &dyn Fn(&Prepared) -> Option<String>,
    ) -> Result<(), OAuthError> {
        let pairs = vec![
            Param::new("grant_type", "authorization_code"),
            Param::new("code", code),
            Param::new("redirect_uri", self.redirect_uri.clone()),
            Param::new("code_verifier", self.verifier.clone()),
        ];
        let token = exchange(shared, &self.cfg, pairs, allow)?;
        let key = key(&self.cfg, &self.environment);
        slot(shared).held.lock().insert(key, token);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_challenge_is_the_one_of_rfc_7636() {
        // The verifier and challenge of the RFC's appendix B.
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn only_a_redirect_with_the_right_state_is_taken() {
        let take = |line: &str| redirected(line, "s1");
        assert_eq!(
            take("GET /callback?code=a%2Bb&state=s1 HTTP/1.1"),
            Some(Redirect::Code("a+b".to_string()))
        );
        assert_eq!(
            take("GET /callback?error=access_denied&state=s1 HTTP/1.1"),
            Some(Redirect::Error("access_denied".to_string()))
        );
        assert_eq!(take("GET /callback?code=a&state=other HTTP/1.1"), None);
        assert_eq!(take("GET /callback?code=a HTTP/1.1"), None);
        assert_eq!(take("GET /favicon.ico HTTP/1.1"), None);
    }

    #[test]
    fn the_browser_address_names_a_loopback_redirect_and_the_challenge() {
        let cfg = OAuth2 {
            grant: Grant::AuthorizationCode,
            auth_url: "https://id.test/authorize?tenant=1".into(),
            token_url: "https://id.test/token".into(),
            client_id: "app".into(),
            scope: "read write".into(),
            ..OAuth2::default()
        };
        let s = start_sign_in(&cfg, "").unwrap();
        assert!(
            s.url
                .starts_with("https://id.test/authorize?tenant=1&response_type=code"),
            "{}",
            s.url
        );
        assert!(s.url.contains("code_challenge_method=S256"), "{}", s.url);
        assert!(s.url.contains(&format!("state={}", s.state)), "{}", s.url);
        assert!(
            s.redirect_uri.starts_with("http://127.0.0.1:"),
            "{}",
            s.redirect_uri
        );
    }

    #[test]
    fn a_client_is_named_in_a_header_or_in_the_body() {
        let mut cfg = OAuth2 {
            token_url: "https://id.test/token".into(),
            client_id: "app".into(),
            client_secret: "client-value".into(),
            ..OAuth2::default()
        };
        let pairs = grant_pairs(&cfg).unwrap();
        let sent = String::from_utf8(token_request(&cfg, pairs.clone()).unwrap().raw).unwrap();
        assert!(sent.starts_with("POST /token HTTP/1.1\r\n"), "{sent}");
        assert!(sent.contains("Authorization: Basic "), "{sent}");
        assert!(sent.ends_with("grant_type=client_credentials"), "{sent}");
        cfg.client_in_body = true;
        let sent = String::from_utf8(token_request(&cfg, pairs).unwrap().raw).unwrap();
        assert!(!sent.contains("Authorization"), "{sent}");
        assert!(sent.ends_with("client_secret=client-value"), "{sent}");
    }
}
