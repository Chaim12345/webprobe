//! #2098: credentials put into a request, the eight kinds of Burp's session
//! handling action "Apply authentication": a bearer token and an API key
//! (given, or fetched with a request of their own), Basic, OAuth 2.0 with
//! client credentials or a password, WS-Security, a JWT and an ASAP token.
//! The OAuth 2.0 part is the API client's too ([`oauth2`]). [`file`] has the
//! form they have in a settings file, which is Burp's.
//!
//! Nothing here sends anything, and nothing here knows `net`: whoever needs
//! a token says how the token request goes out.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use webprobe_support::{jwt, util};

use crate::signing::{Fresh, Head, hide, masked, pairs, percent_decode, uri_encode};

pub mod fetch;
mod file;
pub mod oauth2;
mod wsse;

pub use fetch::Fetch;
pub use oauth2::{Grant, OAuth2, OAuthError, TokenSource};
pub use wsse::WsSecurity;

/// Why a request got no credential. Never holds a secret.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("{0} is empty")]
    Missing(&'static str),
    #[error("{0} has a line end or another control character")]
    Control(&'static str),
    #[error("{0:?} is not a header name")]
    HeaderName(String),
    #[error("the {0} are not a JSON object")]
    NotAnObject(&'static str),
    #[error("the JWT was not signed: {0}")]
    Jwt(String),
    #[error("no access token: {0}")]
    OAuth(#[from] OAuthError),
    #[error("a body with Transfer-Encoding cannot be changed: send it with a Content-Length")]
    Framing,
}

/// A user name and a password.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Basic {
    pub username: String,
    pub password: String,
}

/// A token the user has, or one that is fetched.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Bearer {
    pub token: String,
    /// Get the token with a request; `token` is not used then.
    pub fetch: Option<Fetch>,
}

/// A key in a header or in the query.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey {
    pub name: String,
    pub value: String,
    pub in_query: bool,
    /// As [`Bearer::fetch`].
    pub fetch: Option<Fetch>,
}

impl Default for ApiKey {
    fn default() -> ApiKey {
        ApiKey {
            name: "X-API-Key".into(),
            value: String::new(),
            in_query: false,
            fetch: None,
        }
    }
}

/// A JWT signed for each request.
#[derive(Clone, PartialEq, Eq)]
pub struct JwtBearer {
    /// One of [`JWT_ALGORITHMS`].
    pub algorithm: String,
    /// The secret for HS*, a PEM private key for the others.
    pub key: String,
    /// The secret is written in base64.
    pub key_base64: bool,
    /// The claims, a JSON object.
    pub claims: String,
    /// More header fields (`kid`), a JSON object or empty.
    pub headers: String,
    /// `iat` is the time of the request and `exp` this many seconds after
    /// it, where the claims do not have them; 0 adds neither.
    pub lifetime_secs: u64,
    /// Written before the token in the header; empty: nothing.
    pub prefix: String,
    /// The parameter for the token when it goes into the query.
    pub query_name: String,
    pub in_query: bool,
}

/// An ASAP token (Atlassian's service authentication): a JWT signed with a
/// private key for each request, with an id of its own.
#[derive(Clone, PartialEq, Eq)]
pub struct Asap {
    /// An RS, PS or ES one of [`JWT_ALGORITHMS`].
    pub algorithm: String,
    /// A PEM private key.
    pub private_key: String,
    pub key_id: String,
    pub issuer: String,
    /// Empty: the issuer.
    pub subject: String,
    pub audience: String,
    /// More claims, a JSON object.
    pub claims: String,
    /// At most [`ASAP_MAX_SECS`].
    pub expiry_secs: u64,
}

/// The specification's longest lifetime.
pub const ASAP_MAX_SECS: u64 = 3600;

impl Default for Asap {
    fn default() -> Asap {
        Asap {
            algorithm: "RS256".into(),
            private_key: String::new(),
            key_id: String::new(),
            issuer: String::new(),
            subject: String::new(),
            audience: String::new(),
            claims: "{}".into(),
            expiry_secs: 60,
        }
    }
}

impl Default for JwtBearer {
    fn default() -> JwtBearer {
        JwtBearer {
            algorithm: "HS256".into(),
            key: String::new(),
            key_base64: false,
            claims: "{}".into(),
            headers: String::new(),
            lifetime_secs: 300,
            prefix: "Bearer".into(),
            query_name: "token".into(),
            in_query: false,
        }
    }
}

pub const JWT_ALGORITHMS: [&str; 11] = [
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256",
    "ES384",
];

impl std::fmt::Debug for Basic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secret = [("password", self.password.as_str())];
        masked(f, "Basic", &[("username", &self.username)], &secret)
    }
}

impl std::fmt::Debug for Bearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown: [(&str, &dyn std::fmt::Debug); 1] = [("fetch", &self.fetch)];
        masked(f, "Bearer", &shown, &[("token", &self.token)])
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown: [(&str, &dyn std::fmt::Debug); 3] = [
            ("name", &self.name),
            ("in_query", &self.in_query),
            ("fetch", &self.fetch),
        ];
        masked(f, "ApiKey", &shown, &[("value", &self.value)])
    }
}

impl std::fmt::Debug for JwtBearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown: [(&str, &dyn std::fmt::Debug); 3] = [
            ("algorithm", &self.algorithm),
            ("claims", &self.claims),
            ("lifetime_secs", &self.lifetime_secs),
        ];
        masked(f, "JwtBearer", &shown, &[("key", &self.key)])
    }
}

impl std::fmt::Debug for Asap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown: [(&str, &dyn std::fmt::Debug); 5] = [
            ("algorithm", &self.algorithm),
            ("key_id", &self.key_id),
            ("issuer", &self.issuer),
            ("subject", &self.subject),
            ("audience", &self.audience),
        ];
        masked(f, "Asap", &shown, &[("private_key", &self.private_key)])
    }
}

/// A JSON object written as text; empty text is an empty one.
fn object(text: &str, what: &'static str) -> Result<Map<String, Value>, AuthError> {
    match text.trim() {
        "" => Ok(Map::new()),
        text => serde_json::from_str(text).map_err(|_| AuthError::NotAnObject(what)),
    }
}

/// Signs a JWT's header and claims.
type Signer<'a> = dyn Fn(&[u8]) -> Result<Vec<u8>, AuthError> + 'a;

/// A JWT over `claims`, signed by `sign`.
fn signed_jwt(
    alg: &str,
    more: Map<String, Value>,
    claims: Map<String, Value>,
    sign: &Signer<'_>,
) -> Result<String, AuthError> {
    let mut header = Map::new();
    header.insert("alg".into(), alg.into());
    header.insert("typ".into(), "JWT".into());
    // The signature is what the settings say it is.
    header.extend(more.into_iter().filter(|(name, _)| name != "alg"));
    let part = |map: Map<String, Value>| B64.encode(Value::Object(map).to_string());
    let input = format!("{}.{}", part(header), part(claims));
    let signature = sign(input.as_bytes())?;
    Ok(format!("{input}.{}", B64.encode(signature)))
}

fn sign_with_key(alg: &str, pem: &str, input: &[u8]) -> Result<Vec<u8>, AuthError> {
    jwt::sign_asymmetric(alg, pem, input).map_err(|e| AuthError::Jwt(e.to_string()))
}

impl JwtBearer {
    /// The token for a request sent at `now`, in Unix seconds.
    pub fn token(&self, now: u64) -> Result<String, AuthError> {
        if self.key.is_empty() {
            return Err(AuthError::Missing("the key"));
        }
        let alg = self.algorithm.to_ascii_uppercase();
        let mut claims = object(&self.claims, "claims")?;
        if self.lifetime_secs > 0 {
            claims.entry("iat").or_insert_with(|| now.into());
            claims
                .entry("exp")
                .or_insert_with(|| now.saturating_add(self.lifetime_secs).into());
        }
        let secret = if self.key_base64 && alg.starts_with("HS") {
            util::b64_decode(self.key.trim())
                .map_err(|_| AuthError::Jwt("the secret is not base64".into()))?
        } else {
            self.key.as_bytes().to_vec()
        };
        signed_jwt(
            &alg,
            object(&self.headers, "header fields")?,
            claims,
            &|input| {
                if !alg.starts_with("HS") {
                    return sign_with_key(&alg, &self.key, input);
                }
                jwt::hmac_for(&alg, &secret, input)
                    .ok_or_else(|| AuthError::Jwt(format!("{alg} is not a supported algorithm")))
            },
        )
    }
}

impl Asap {
    /// The token for a request sent at `now`, in Unix seconds, with the id
    /// `id`, which no other token has.
    pub fn token(&self, now: u64, id: &str) -> Result<String, AuthError> {
        for (value, what) in [
            (&self.private_key, "the private key"),
            (&self.issuer, "the issuer"),
            (&self.audience, "the audience"),
        ] {
            if value.is_empty() {
                return Err(AuthError::Missing(what));
            }
        }
        let alg = self.algorithm.to_ascii_uppercase();
        let subject = match self.subject.as_str() {
            "" => &self.issuer,
            subject => subject,
        };
        let mut claims = object(&self.claims, "claims")?;
        let life = self.expiry_secs.clamp(1, ASAP_MAX_SECS);
        for (name, value) in [
            ("iss", Value::from(self.issuer.as_str())),
            ("sub", subject.into()),
            ("aud", self.audience.as_str().into()),
            ("jti", id.into()),
            ("iat", now.into()),
            ("exp", now.saturating_add(life).into()),
        ] {
            claims.insert(name.into(), value);
        }
        let mut header = Map::new();
        if !self.key_id.is_empty() {
            header.insert("kid".into(), self.key_id.as_str().into());
        }
        signed_jwt(&alg, header, claims, &|input| {
            sign_with_key(&alg, &self.private_key, input)
        })
    }
}

/// A way of authenticating with its settings. Its `Debug` shows no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credential {
    Bearer(Bearer),
    Basic(Basic),
    ApiKey(ApiKey),
    OAuth2(Box<OAuth2>),
    WsSecurity(WsSecurity),
    Jwt(JwtBearer),
    Asap(Asap),
}

/// A session rule's authentication: Burp's label of the action, and the way
/// to authenticate. Written as Burp writes it ([`file`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "file::Action", try_from = "file::Action")]
pub struct Authentication {
    pub label: String,
    pub method: Credential,
}

impl From<Credential> for Authentication {
    fn from(method: Credential) -> Authentication {
        Authentication {
            label: String::new(),
            method,
        }
    }
}

/// Where a request carries a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Header(String),
    Query(String),
}

/// A credential for one request: where it goes and what is written there.
#[derive(Clone, PartialEq, Eq)]
pub struct Carried {
    pub place: Place,
    /// Written before the value, with a space; empty: nothing.
    pub scheme: String,
    pub value: String,
}

const AUTHORIZATION: &str = "Authorization";

impl Carried {
    pub fn bearer(token: &str) -> Carried {
        Carried {
            place: Place::Header(AUTHORIZATION.into()),
            scheme: "Bearer".into(),
            value: token.into(),
        }
    }

    fn written(&self) -> String {
        match (&self.place, self.scheme.as_str()) {
            (Place::Header(_), scheme) if !scheme.is_empty() => format!("{scheme} {}", self.value),
            _ => self.value.clone(),
        }
    }

    /// Whether `raw` carries exactly this.
    pub fn is_in(&self, raw: &[u8]) -> bool {
        let head = Head::parse(raw);
        match &self.place {
            Place::Header(name) => head.get(name).is_some_and(|v| v == self.written()),
            Place::Query(name) => pairs(head.path_query().1).any(|(n, v)| {
                percent_decode(n) == name.as_bytes() && percent_decode(v) == self.value.as_bytes()
            }),
        }
    }

    /// `raw` with this credential in the place of the one it has there.
    /// Nothing else of the request changes, whatever is odd about it.
    pub fn put(&self, raw: &[u8]) -> Result<Vec<u8>, AuthError> {
        if self.written().chars().any(char::is_control) {
            return Err(AuthError::Control("the credential"));
        }
        let mut head = Head::parse(raw);
        match &self.place {
            Place::Header(name) => {
                let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
                if name.is_empty() || !name.bytes().all(token) {
                    return Err(AuthError::HeaderName(name.clone()));
                }
                head.set(name, self.written());
            }
            Place::Query(name) => {
                if name.is_empty() {
                    return Err(AuthError::Missing("the parameter's name"));
                }
                let new = format!(
                    "{}={}",
                    uri_encode(name.as_bytes(), false),
                    uri_encode(self.value.as_bytes(), false)
                );
                let mut out: Vec<Vec<u8>> = Vec::new();
                let mut done = false;
                let (_, query) = head.path_query();
                for part in query.split(|b| *b == b'&') {
                    let ours = (pairs(part).next())
                        .is_some_and(|(n, _)| percent_decode(n) == name.as_bytes());
                    if !ours {
                        out.push(part.to_vec());
                    } else if !done {
                        out.push(new.clone().into_bytes());
                        done = true;
                    }
                }
                if !done {
                    out.retain(|part| !(part.is_empty() && query.is_empty()));
                    out.push(new.into_bytes());
                }
                head.set_query(&out.join(&b'&'));
            }
        }
        Ok(head.into_bytes())
    }
}

impl Credential {
    /// Every kind with its default settings, in the order of Burp's menu.
    pub fn kinds() -> [Credential; 7] {
        [
            Credential::Bearer(Bearer::default()),
            Credential::Basic(Basic::default()),
            Credential::ApiKey(ApiKey::default()),
            Credential::OAuth2(Box::default()),
            Credential::WsSecurity(WsSecurity::default()),
            Credential::Jwt(JwtBearer::default()),
            Credential::Asap(Asap::default()),
        ]
    }

    /// The kind's name as the user reads it.
    pub fn label(&self) -> &'static str {
        match self {
            Credential::Bearer(_) => "Bearer token",
            Credential::Basic(_) => "Basic auth",
            Credential::ApiKey(_) => "API key / Custom token",
            Credential::OAuth2(_) => "OAuth 2.0",
            Credential::WsSecurity(_) => "WS-Security UsernameToken",
            Credential::Jwt(_) => "JWT",
            Credential::Asap(_) => "ASAP",
        }
    }

    /// Where the credential goes; None for the one that goes into the body.
    pub fn place(&self) -> Option<Place> {
        Some(match self {
            Credential::ApiKey(c) if c.in_query => Place::Query(c.name.clone()),
            Credential::ApiKey(c) => Place::Header(c.name.clone()),
            Credential::Jwt(c) if c.in_query => Place::Query(c.query_name.clone()),
            Credential::WsSecurity(_) => return None,
            _ => Place::Header(AUTHORIZATION.into()),
        })
    }

    /// Where its token is asked for, for a kind whose token is.
    pub fn token_source(&self) -> Option<TokenSource> {
        match self {
            Credential::Bearer(Bearer { fetch, .. }) | Credential::ApiKey(ApiKey { fetch, .. }) => {
                fetch.clone().map(TokenSource::Fetched)
            }
            Credential::OAuth2(c) => Some(TokenSource::OAuth2((**c).clone())),
            _ => None,
        }
    }

    /// `raw` with this credential. `token` gets the token of a
    /// [`TokenSource`] for what will carry it. None when there is no place
    /// for it: WS-Security and a request that is not SOAP.
    pub fn put(
        &self,
        raw: &[u8],
        fresh: &Fresh,
        token: &dyn Fn(&TokenSource, &Carried) -> Result<String, OAuthError>,
    ) -> Result<Option<Vec<u8>>, AuthError> {
        if let Credential::WsSecurity(c) = self {
            return c.put(raw, fresh);
        }
        let now = u64::try_from(fresh.now.unix_timestamp()).unwrap_or(0);
        let set = |value: &str, what| {
            if value.is_empty() {
                Err(AuthError::Missing(what))
            } else {
                Ok(value.to_string())
            }
        };
        let mut carried = Carried::bearer("");
        if let Some(place) = self.place() {
            carried.place = place;
        }
        match self {
            Credential::ApiKey(_) => carried.scheme.clear(),
            Credential::Jwt(c) => carried.scheme.clone_from(&c.prefix),
            _ => {}
        }
        carried.value = match (self, self.token_source()) {
            (_, Some(source)) => token(&source, &carried)?,
            (Credential::Basic(c), _) => {
                if c.username.is_empty() && c.password.is_empty() {
                    return Err(AuthError::Missing("the user name"));
                }
                carried.scheme = "Basic".into();
                util::b64_encode(format!("{}:{}", c.username, c.password).as_bytes())
            }
            (Credential::Bearer(c), _) => set(c.token.trim(), "the token")?,
            (Credential::ApiKey(c), _) => set(&c.value, "the key's value")?,
            (Credential::Jwt(c), _) => c.token(now)?,
            (Credential::Asap(c), _) => c.token(now, &fresh.nonce)?,
            (Credential::OAuth2(_) | Credential::WsSecurity(_), _) => return Ok(None),
        };
        carried.put(raw).map(Some)
    }

    fn secret_fields(&mut self) -> Vec<&mut String> {
        fn with<'a>(token: &'a mut String, fetch: &'a mut Option<Fetch>) -> Vec<&'a mut String> {
            let mut out = vec![token];
            out.extend(fetch.iter_mut().flat_map(Fetch::secret_fields));
            out
        }
        match self {
            Credential::Basic(c) => vec![&mut c.password],
            Credential::Bearer(c) => with(&mut c.token, &mut c.fetch),
            Credential::ApiKey(c) => with(&mut c.value, &mut c.fetch),
            Credential::OAuth2(c) => {
                let mut out = vec![&mut c.client_secret, &mut c.password, &mut c.refresh_token];
                // `audience` and the like are not secret, but an assertion is.
                out.extend(c.parameters.iter_mut().map(|(_, value)| value));
                out
            }
            Credential::WsSecurity(c) => vec![&mut c.password],
            Credential::Jwt(c) => vec![&mut c.key],
            Credential::Asap(c) => vec![&mut c.private_key],
        }
    }

    /// The URL a token is asked at, whose query may have a key.
    fn token_url(&mut self) -> Option<&mut String> {
        match self {
            Credential::Bearer(Bearer { fetch, .. }) | Credential::ApiKey(ApiKey { fetch, .. }) => {
                fetch.as_mut().map(|f| &mut f.url)
            }
            Credential::OAuth2(c) => Some(&mut c.token_url),
            _ => None,
        }
    }

    /// Give each setting that is a secret to `each`, which may change it:
    /// the fields, then the values in the query of the token URL.
    fn for_each_secret(&mut self, each: &mut dyn FnMut(&mut String)) {
        self.secret_fields().into_iter().for_each(&mut *each);
        if let Some(url) = self.token_url() {
            fetch::for_each_query_secret(url, each);
        }
    }

    fn secrets(&self) -> Vec<String> {
        let mut out = Vec::new();
        (self.clone()).for_each_secret(&mut |secret| out.push(secret.clone()));
        out
    }

    /// Whether any of the settings that are secrets is set.
    pub fn has_secrets(&self) -> bool {
        self.secrets().iter().any(|s| !s.is_empty())
    }

    /// Hide the secrets, for an export or an answer to a tool. A
    /// `{{variable}}` reference stays.
    pub fn hide_secrets(&mut self, mask: &str) {
        self.for_each_secret(&mut |secret| hide(secret, mask));
    }

    /// Whether a secret given to `old` would go to the same place, for the
    /// same purpose, here: everything but the secrets is the same.
    fn same_but_for_secrets(&self, old: &Credential) -> bool {
        let bare = |credential: &Credential| {
            let mut bare = credential.clone();
            bare.for_each_secret(&mut String::clear);
            bare
        };
        bare(self) == bare(old)
    }

    /// Whether replacing `old` with this would lose a secret: one that
    /// `old` has and that is empty here, or, for another method, whether
    /// this one has none.
    pub fn would_lose(&self, old: &Credential) -> bool {
        if std::mem::discriminant(self) != std::mem::discriminant(old) {
            return !self.has_secrets();
        }
        (self.secrets().iter().zip(old.secrets()))
            .any(|(new, old)| new.is_empty() && !old.is_empty())
    }

    /// Take from `old` each secret that is empty here, so that a file
    /// written without the secrets changes a rule without taking them
    /// away. Only when nothing but secrets differs: a file with another
    /// token URL, header name or set of claims must not get the secrets
    /// it did not bring. False when nothing was taken for that reason.
    pub fn keep_secrets_of(&mut self, old: &Credential) -> bool {
        if !self.same_but_for_secrets(old) {
            return false;
        }
        let mut old = old.secrets().into_iter();
        self.for_each_secret(&mut |new| {
            let old = old.next().unwrap_or_default();
            if new.is_empty() {
                *new = old;
            }
        });
        true
    }

    /// The settings with every text run through `r`, but not JSON, whose
    /// braces are not placeholders.
    pub fn resolved(&self, r: &dyn Fn(&str) -> String) -> Credential {
        let fetch = |f: &Option<Fetch>| f.as_ref().map(|f| f.resolved_with(r));
        match self {
            Credential::Basic(c) => Credential::Basic(Basic {
                username: r(&c.username),
                password: r(&c.password),
            }),
            Credential::Bearer(c) => Credential::Bearer(Bearer {
                token: r(&c.token),
                fetch: fetch(&c.fetch),
            }),
            Credential::ApiKey(c) => Credential::ApiKey(ApiKey {
                name: r(&c.name),
                value: r(&c.value),
                in_query: c.in_query,
                fetch: fetch(&c.fetch),
            }),
            Credential::OAuth2(c) => Credential::OAuth2(Box::new(c.resolved_with(r))),
            Credential::WsSecurity(c) => Credential::WsSecurity(WsSecurity {
                username: r(&c.username),
                password: r(&c.password),
                ..c.clone()
            }),
            Credential::Jwt(c) => Credential::Jwt(JwtBearer {
                key: r(&c.key),
                ..c.clone()
            }),
            Credential::Asap(c) => Credential::Asap(Asap {
                private_key: r(&c.private_key),
                key_id: r(&c.key_id),
                issuer: r(&c.issuer),
                subject: r(&c.subject),
                audience: r(&c.audience),
                ..c.clone()
            }),
        }
    }
}

#[cfg(test)]
mod tests;
