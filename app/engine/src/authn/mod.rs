//! #2098: credentials put into a request: Basic, a bearer token, an API key,
//! OAuth 2.0 and a JWT made for each request. The session rule action
//! "apply authentication" uses them; the OAuth 2.0 part is the API client's
//! too ([`oauth2`]).
//!
//! Nothing here sends anything, and nothing here knows `net`: whoever needs
//! a token says how the token request goes out.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use webprobe_support::{jwt, util};

use crate::signing::{Head, hide, masked, pairs, percent_decode, uri_encode};

pub mod oauth2;

pub use oauth2::{Grant, OAuth2, OAuthError};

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
}

/// A user name and a password.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Basic {
    pub username: String,
    pub password: String,
}

/// A token the user has.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Bearer {
    pub token: String,
}

/// A key in a header or in the query.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiKey {
    pub name: String,
    pub value: String,
    pub in_query: bool,
}

impl Default for ApiKey {
    fn default() -> ApiKey {
        ApiKey {
            name: "X-API-Key".into(),
            value: String::new(),
            in_query: false,
        }
    }
}

/// A JWT signed for each request, as a bearer token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
        masked(f, "Bearer", &[], &[("token", &self.token)])
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown: [(&str, &dyn std::fmt::Debug); 2] =
            [("name", &self.name), ("in_query", &self.in_query)];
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

impl JwtBearer {
    /// The token for a request sent at `now`, in Unix seconds.
    pub fn token(&self, now: u64) -> Result<String, AuthError> {
        let object = |text: &str, what| match text.trim() {
            "" => Ok(Map::new()),
            text => serde_json::from_str(text).map_err(|_| AuthError::NotAnObject(what)),
        };
        if self.key.is_empty() {
            return Err(AuthError::Missing("the key"));
        }
        let alg = self.algorithm.to_ascii_uppercase();
        let mut header = Map::new();
        header.insert("alg".into(), alg.as_str().into());
        header.insert("typ".into(), "JWT".into());
        for (name, value) in object(&self.headers, "header fields")? {
            if name != "alg" {
                header.insert(name, value);
            }
        }
        let mut claims = object(&self.claims, "claims")?;
        if self.lifetime_secs > 0 {
            claims.entry("iat").or_insert_with(|| now.into());
            claims
                .entry("exp")
                .or_insert_with(|| now.saturating_add(self.lifetime_secs).into());
        }
        let part = |map: Map<String, Value>| B64.encode(Value::Object(map).to_string().as_bytes());
        let input = format!("{}.{}", part(header), part(claims));
        let signature = if alg.starts_with("HS") {
            let secret = if self.key_base64 {
                util::b64_decode(self.key.trim())
                    .map_err(|_| AuthError::Jwt("the secret is not base64".into()))?
            } else {
                self.key.as_bytes().to_vec()
            };
            jwt::hmac_for(&alg, &secret, input.as_bytes())
                .ok_or_else(|| AuthError::Jwt(format!("{alg} is not a supported algorithm")))?
        } else {
            jwt::sign_asymmetric(&alg, &self.key, input.as_bytes())
                .map_err(|e| AuthError::Jwt(e.to_string()))?
        };
        Ok(format!("{input}.{}", B64.encode(&signature)))
    }
}

/// A way of authenticating with its settings. Its `Debug` shows no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Credential {
    Basic(Basic),
    Bearer(Bearer),
    ApiKey(ApiKey),
    #[serde(rename = "oauth2")]
    OAuth2(Box<OAuth2>),
    Jwt(JwtBearer),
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
    pub value: String,
}

const AUTHORIZATION: &str = "Authorization";

impl Carried {
    pub fn bearer(token: &str) -> Carried {
        Carried {
            place: Place::Header(AUTHORIZATION.into()),
            value: format!("Bearer {token}"),
        }
    }

    /// `raw` with this credential in the place of the one it has there.
    /// Nothing else of the request changes, whatever is odd about it.
    pub fn put(&self, raw: &[u8]) -> Result<Vec<u8>, AuthError> {
        if self.value.chars().any(char::is_control) {
            return Err(AuthError::Control("the credential"));
        }
        let mut head = Head::parse(raw);
        match &self.place {
            Place::Header(name) => {
                let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
                if name.is_empty() || !name.bytes().all(token) {
                    return Err(AuthError::HeaderName(name.clone()));
                }
                head.set(name, self.value.clone());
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
    /// The methods' names in files and tool arguments, in display order.
    pub const KEYS: [&'static str; 5] = ["basic", "bearer", "api_key", "oauth2", "jwt"];

    /// The method `key` names, with its default settings.
    pub fn of_key(key: &str) -> Option<Credential> {
        Some(match key {
            "basic" => Credential::Basic(Basic::default()),
            "bearer" => Credential::Bearer(Bearer::default()),
            "api_key" => Credential::ApiKey(ApiKey::default()),
            "oauth2" => Credential::OAuth2(Box::default()),
            "jwt" => Credential::Jwt(JwtBearer::default()),
            _ => return None,
        })
    }

    pub fn key(&self) -> &'static str {
        match self {
            Credential::Basic(_) => "basic",
            Credential::Bearer(_) => "bearer",
            Credential::ApiKey(_) => "api_key",
            Credential::OAuth2(_) => "oauth2",
            Credential::Jwt(_) => "jwt",
        }
    }

    /// The method's name as the user reads it.
    pub fn label(&self) -> &'static str {
        match self {
            Credential::Basic(_) => "Basic",
            Credential::Bearer(_) => "Bearer token",
            Credential::ApiKey(_) => "API key",
            Credential::OAuth2(_) => "OAuth 2.0",
            Credential::Jwt(_) => "JWT",
        }
    }

    /// Where the credential goes.
    pub fn place(&self) -> Place {
        match self {
            Credential::ApiKey(c) if c.in_query => Place::Query(c.name.clone()),
            Credential::ApiKey(c) => Place::Header(c.name.clone()),
            _ => Place::Header(AUTHORIZATION.into()),
        }
    }

    /// What a request sent at `now` (Unix seconds) carries. `token` gets
    /// the access token of an OAuth 2.0 client.
    pub fn carried(
        &self,
        now: u64,
        token: &dyn Fn(&OAuth2) -> Result<String, OAuthError>,
    ) -> Result<Carried, AuthError> {
        let set = |value: &str, what| {
            if value.is_empty() {
                Err(AuthError::Missing(what))
            } else {
                Ok(value.to_string())
            }
        };
        Ok(match self {
            Credential::Basic(c) => {
                if c.username.is_empty() && c.password.is_empty() {
                    return Err(AuthError::Missing("the user name"));
                }
                let pair = format!("{}:{}", c.username, c.password);
                Carried {
                    place: self.place(),
                    value: format!("Basic {}", util::b64_encode(pair.as_bytes())),
                }
            }
            Credential::Bearer(c) => Carried::bearer(&set(c.token.trim(), "the token")?),
            Credential::ApiKey(c) => Carried {
                place: self.place(),
                value: set(&c.value, "the key's value")?,
            },
            Credential::OAuth2(c) => Carried::bearer(&token(c)?),
            Credential::Jwt(c) => Carried::bearer(&c.token(now)?),
        })
    }

    fn secret_fields(&mut self) -> Vec<&mut String> {
        match self {
            Credential::Basic(c) => vec![&mut c.password],
            Credential::Bearer(c) => vec![&mut c.token],
            Credential::ApiKey(c) => vec![&mut c.value],
            Credential::OAuth2(c) => {
                vec![&mut c.client_secret, &mut c.password, &mut c.refresh_token]
            }
            Credential::Jwt(c) => vec![&mut c.key],
        }
    }

    /// Whether any of the settings that are secrets is set.
    pub fn has_secrets(&self) -> bool {
        (self.clone().secret_fields().iter()).any(|s| !s.is_empty())
    }

    /// Hide the secrets, for an export or an answer to a tool. A
    /// `{{variable}}` reference stays.
    pub fn hide_secrets(&mut self, mask: &str) {
        for secret in self.secret_fields() {
            hide(secret, mask);
        }
    }

    /// Whether a secret given to `old` would go to the same place, for the
    /// same purpose, here: everything but the secrets is the same.
    fn same_but_for_secrets(&self, old: &Credential) -> bool {
        let bare = |credential: &Credential| {
            let mut bare = credential.clone();
            bare.secret_fields().into_iter().for_each(String::clear);
            bare
        };
        bare(self) == bare(old)
    }

    /// Whether replacing `old` with this would lose a secret: one that
    /// `old` has and that is empty here, or, for another method, whether
    /// this one has none.
    pub fn would_lose(&self, old: &Credential) -> bool {
        if self.key() != old.key() {
            return !self.has_secrets();
        }
        let (mut new, mut old) = (self.clone(), old.clone());
        (new.secret_fields().iter().zip(old.secret_fields()))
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
        let mut old = old.clone();
        for (new, old) in self.secret_fields().into_iter().zip(old.secret_fields()) {
            if new.is_empty() {
                new.clone_from(old);
            }
        }
        true
    }

    /// The settings with every text run through `r`.
    pub fn resolved(&self, r: &dyn Fn(&str) -> String) -> Credential {
        match self {
            Credential::Basic(c) => Credential::Basic(Basic {
                username: r(&c.username),
                password: r(&c.password),
            }),
            Credential::Bearer(c) => Credential::Bearer(Bearer { token: r(&c.token) }),
            Credential::ApiKey(c) => Credential::ApiKey(ApiKey {
                name: r(&c.name),
                value: r(&c.value),
                in_query: c.in_query,
            }),
            Credential::OAuth2(c) => Credential::OAuth2(Box::new(c.resolved_with(r))),
            // The claims are JSON, whose braces are not placeholders.
            Credential::Jwt(c) => Credential::Jwt(JwtBearer {
                key: r(&c.key),
                ..c.clone()
            }),
        }
    }
}

#[cfg(test)]
mod tests;
