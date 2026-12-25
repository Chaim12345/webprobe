//! OAuth 2.0: getting an access token and keeping it. The token request is
//! sent through the same path as any other request, after the caller's scope
//! check, but not through the session rules: one of them may need the very
//! token. What comes back is held in memory only (`crate::authn::oauth2`):
//! never in the project file or an export. The authorization code grant opens
//! the system browser and takes the code on a loopback listener.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};
use webprobe_support::cancel::CancelToken;
use webprobe_support::util;

use super::send::TOOL;
use super::{OAuth2, Prepared};
pub use crate::authn::OAuthError;
use crate::authn::oauth2::{Ask, TokenAnswer, TokenRequest, TokenSource, pair};
use crate::net::{Shared, oauth_tokens};

/// The most bytes of the redirect request read.
const REDIRECT_CAP: usize = 16 * 1024;

/// The token in memory for these settings, while it is good.
pub fn cached_token(shared: &Shared, cfg: &OAuth2, environment: &str) -> Option<String> {
    oauth_tokens(shared).cached(&TokenSource::OAuth2(cfg.clone()), environment)
}

/// Forget every token.
pub fn forget_tokens(shared: &Shared) {
    oauth_tokens(shared).forget();
}

/// Send a token request as any other request of the API client, when
/// `allow` has nothing against it.
fn ask(
    shared: &Shared,
    request: &TokenRequest,
    allow: &dyn Fn(&Prepared) -> Option<String>,
) -> Result<TokenAnswer, OAuthError> {
    let p = Prepared {
        https: request.https,
        host: request.host.clone(),
        port: request.port,
        raw: request.raw.clone(),
        ..Prepared::default()
    };
    if let Some(why) = allow(&p) {
        return Err(OAuthError::Refused(why));
    }
    let _tool = crate::net::tool_scope(TOOL);
    crate::net::send_token_request(shared, request)
}

/// The access token for `cfg`: the one in memory while it is good, else a
/// refreshed or new one. `refused` is the token the server refused, which is
/// not good any more. `cfg` has its variables resolved.
pub fn access_token(
    shared: &Shared,
    cfg: &OAuth2,
    environment: &str,
    refused: Option<&str>,
    allow: &dyn Fn(&Prepared) -> Option<String>,
) -> Result<String, OAuthError> {
    let how = Ask {
        refused,
        patient: false,
    };
    let source = TokenSource::OAuth2(cfg.clone());
    oauth_tokens(shared).access(&source, environment, how, &|request| {
        ask(shared, request, allow)
    })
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
            pair("grant_type", "authorization_code"),
            pair("code", code),
            pair("redirect_uri", &self.redirect_uri),
            pair("code_verifier", &self.verifier),
        ];
        oauth_tokens(shared).exchange_code(&self.cfg, &self.environment, pairs, &|request| {
            ask(shared, request, allow)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::Grant;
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
}
