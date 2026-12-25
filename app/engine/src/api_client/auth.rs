//! The auth kinds beyond a fixed header: what HMAC signing computes over a
//! request, and what OAuth 2.0 and Digest need from the send. The schemes
//! with a published specification (AWS Signature Version 4, OAuth 1.0a,
//! Hawk, Akamai EdgeGrid) are in `crate::signing`, which the session rules
//! use too; here they are read from and written to Postman's form.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use webprobe_support::{jwt, util};

use super::{Auth, Collection, Folder, Item};
use crate::api_defs::scalar as scalar_text;
use crate::api_workbench::{Vars, resolve};
pub use crate::signing::{AwsSigV4, aws_sign};
use crate::signing::{EdgeGrid, Hawk, Head, OAuth1, Signing, hmac_sha256, sha256_hex};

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

/// An OAuth 2.0 client. The tokens it gets are kept in memory only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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
}

impl OAuth2 {
    /// Every text field with `{{variables}}` replaced.
    pub fn resolved(&self, vars: &Vars) -> OAuth2 {
        let r = |s: &str| resolve(s, vars);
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
        }
    }
}

/// An HMAC over a message made from the request, for the schemes APIs make
/// up for themselves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HmacAuth {
    pub key: String,
    /// SHA1, SHA256 or SHA512.
    pub algorithm: String,
    /// The header the signature goes into.
    pub header: String,
    /// Written before the signature.
    pub prefix: String,
    /// What is signed: `{method}`, `{path}`, `{query}`, `{host}`,
    /// `{timestamp}`, `{body}` and `{body_sha256}` are replaced.
    pub message: String,
    /// Base64 rather than hex.
    pub base64: bool,
    /// The header the Unix time is sent in; empty: none.
    pub timestamp_header: String,
}

impl Default for HmacAuth {
    fn default() -> HmacAuth {
        HmacAuth {
            key: String::new(),
            algorithm: "SHA256".into(),
            header: "Authorization".into(),
            prefix: "HMAC ".into(),
            message: "{method}\n{path}\n{query}\n{timestamp}\n{body_sha256}".into(),
            base64: false,
            timestamp_header: "X-Timestamp".into(),
        }
    }
}

pub const HMAC_ALGORITHMS: [&str; 3] = ["SHA1", "SHA256", "SHA512"];

impl HmacAuth {
    /// The message template keeps its `{placeholders}`; a `{{variable}}`
    /// in it is replaced.
    pub fn resolved(&self, vars: &Vars) -> HmacAuth {
        let r = |s: &str| resolve(s, vars);
        HmacAuth {
            key: r(&self.key),
            algorithm: r(&self.algorithm),
            header: r(&self.header),
            prefix: r(&self.prefix),
            message: r(&self.message),
            base64: self.base64,
            timestamp_header: r(&self.timestamp_header),
        }
    }
}

impl Auth {
    /// An auth kept as Postman wrote it, read as one of this model's own
    /// kinds where it is one.
    pub fn structured(&self) -> Cow<'_, Auth> {
        match self {
            Auth::Other { postman } => match from_postman(postman) {
                Some((auth, _)) => Cow::Owned(auth),
                None => Cow::Borrowed(self),
            },
            _ => Cow::Borrowed(self),
        }
    }

    /// The auth kind of a signing scheme.
    pub fn of_signing(signing: Signing) -> Auth {
        match signing {
            Signing::AwsSigV4(c) => Auth::AwsSigV4(Box::new(c)),
            Signing::OAuth1(c) => Auth::OAuth1(Box::new(c)),
            Signing::Hawk(c) => Auth::Hawk(Box::new(c)),
            Signing::EdgeGrid(c) => Auth::EdgeGrid(Box::new(c)),
        }
    }

    /// The scheme of `crate::signing` this auth signs requests with; None
    /// for the kinds that are not such a signature.
    pub fn signing(&self) -> Option<Signing> {
        Some(match self {
            Auth::AwsSigV4(c) => Signing::AwsSigV4((**c).clone()),
            Auth::OAuth1(c) => Signing::OAuth1((**c).clone()),
            Auth::Hawk(c) => Signing::Hawk((**c).clone()),
            Auth::EdgeGrid(c) => Signing::EdgeGrid((**c).clone()),
            _ => return None,
        })
    }
}

// ------------------------------------------------------------- signing

/// `template` with each placeholder replaced once, so that what a value
/// holds is not replaced again.
fn fill(template: &str, values: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.extend_from_slice(&rest.as_bytes()[..i]);
        rest = &rest[i..];
        match values.iter().find(|(name, _)| rest.starts_with(name)) {
            Some((name, value)) => {
                out.extend_from_slice(value);
                rest = &rest[name.len()..];
            }
            None => {
                out.push(b'{');
                rest = &rest[1..];
            }
        }
    }
    out.extend_from_slice(rest.as_bytes());
    out
}

/// `raw` with the HMAC signature (and the timestamp header) added.
pub fn hmac_sign(raw: &[u8], cfg: &HmacAuth, now: u64) -> Vec<u8> {
    let mut head = Head::parse(raw);
    head.remove(&cfg.header);
    let stamp = now.to_string();
    let host = head.get("host").unwrap_or_default();
    let (path, query) = head.path_query();
    let body_hash = sha256_hex(&head.body);
    let message = fill(
        &cfg.message,
        &[
            ("{method}", head.method.as_bytes()),
            ("{path}", path.as_bytes()),
            ("{query}", query.as_bytes()),
            ("{host}", host.as_bytes()),
            ("{timestamp}", stamp.as_bytes()),
            ("{body_sha256}", body_hash.as_bytes()),
            ("{body}", &head.body),
        ],
    );
    let key = cfg.key.as_bytes();
    let mac = match cfg.algorithm.to_ascii_uppercase().as_str() {
        "SHA1" => jwt::hmac_sha1(key, &message),
        "SHA512" => jwt::hmac_for("HS512", key, &message).unwrap_or_default(),
        _ => hmac_sha256(key, &message),
    };
    let signature = if cfg.base64 {
        util::b64_encode(&mac)
    } else {
        util::hex_encode(&mac)
    };
    if !cfg.timestamp_header.is_empty() {
        head.set(&cfg.timestamp_header, stamp);
    }
    if !cfg.header.is_empty() {
        head.set(&cfg.header, format!("{}{signature}", cfg.prefix));
    }
    head.into_bytes()
}

// ------------------------------------------------------------- Postman

/// The fields of one Postman auth: v2.1 writes a list of `{key, value}`,
/// v2.0 an object.
fn postman_fields(auth: &Value, kind: &str) -> Vec<(String, String)> {
    match auth.get(kind) {
        Some(Value::Array(rows)) => rows
            .iter()
            .filter_map(|p| {
                Some((
                    p.get("key")?.as_str()?.to_string(),
                    p.get("value").map(scalar_text).unwrap_or_default(),
                ))
            })
            .collect(),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(k, v)| (k.clone(), scalar_text(v)))
            .collect(),
        _ => Vec::new(),
    }
}

/// A Postman `oauth2`, `digest`, `awsv4`, `oauth1`, `hawk`, `edgegrid` or
/// `webprobe-hmac` auth as this model's own, and whether every field it has is one the model keeps.
pub(super) fn from_postman(auth: &Value) -> Option<(Auth, bool)> {
    let kind = auth.get("type")?.as_str()?;
    let fields = postman_fields(auth, kind);
    let get = |name: &str| {
        fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let (out, known): (Auth, &[&str]) = match kind {
        "digest" => (
            Auth::Digest {
                username: get("username"),
                password: get("password"),
            },
            &["username", "password"],
        ),
        "awsv4" => (
            Auth::AwsSigV4(Box::new(AwsSigV4 {
                access_key: get("accessKey"),
                secret_key: get("secretKey"),
                session_token: get("sessionToken"),
                region: get("region"),
                service: get("service"),
            })),
            &[
                "accessKey",
                "secretKey",
                "sessionToken",
                "region",
                "service",
            ],
        ),
        "webprobe-hmac" => (
            Auth::Hmac(Box::new(HmacAuth {
                key: get("key"),
                algorithm: get("algorithm"),
                header: get("header"),
                prefix: get("prefix"),
                message: get("message"),
                base64: get("encoding") == "base64",
                timestamp_header: get("timestampHeader"),
            })),
            &[
                "key",
                "algorithm",
                "header",
                "prefix",
                "message",
                "encoding",
                "timestampHeader",
            ],
        ),
        "oauth1" => {
            let method = get("signatureMethod");
            (
                Auth::OAuth1(Box::new(OAuth1 {
                    consumer_key: get("consumerKey"),
                    consumer_secret: get("consumerSecret"),
                    token: get("token"),
                    token_secret: get("tokenSecret"),
                    signature_method: if method.is_empty() {
                        "HMAC-SHA1".into()
                    } else {
                        method
                    },
                    private_key: get("privateKey"),
                    realm: get("realm"),
                    version: !get("version").is_empty(),
                    body_hash: get("includeBodyHash") == "true",
                    in_query: get("addParamsToHeader") == "false",
                    callback: get("callback"),
                    verifier: get("verifier"),
                })),
                &[
                    "consumerKey",
                    "consumerSecret",
                    "token",
                    "tokenSecret",
                    "signatureMethod",
                    "privateKey",
                    "realm",
                    "version",
                    "includeBodyHash",
                    "addParamsToHeader",
                    "callback",
                    "verifier",
                ],
            )
        }
        "hawk" => {
            let algorithm = get("algorithm");
            (
                Auth::Hawk(Box::new(Hawk {
                    id: get("authId"),
                    key: get("authKey"),
                    algorithm: if algorithm.is_empty() {
                        "sha256".into()
                    } else {
                        algorithm
                    },
                    payload_hash: get("includePayloadHash") == "true",
                    ext: get("extraData"),
                    app: get("app"),
                    dlg: get("delegation"),
                })),
                &[
                    "authId",
                    "authKey",
                    "algorithm",
                    "includePayloadHash",
                    "extraData",
                    "app",
                    "delegation",
                ],
            )
        }
        "edgegrid" => {
            let headers = get("headersToSign");
            (
                Auth::EdgeGrid(Box::new(EdgeGrid {
                    client_token: get("clientToken"),
                    client_secret: get("clientSecret"),
                    access_token: get("accessToken"),
                    headers_to_sign: headers
                        .split(',')
                        .map(str::trim)
                        .filter(|h| !h.is_empty())
                        .map(str::to_string)
                        .collect(),
                    ..EdgeGrid::default()
                })),
                &[
                    "clientToken",
                    "clientSecret",
                    "accessToken",
                    "headersToSign",
                ],
            )
        }
        "oauth2" => {
            let token_url = get("accessTokenUrl");
            if token_url.is_empty() {
                return None;
            }
            let grant = match get("grant_type").as_str() {
                "client_credentials" => Grant::ClientCredentials,
                "password_credentials" => Grant::Password,
                "refresh_token" => Grant::RefreshToken,
                "authorization_code" | "authorization_code_with_pkce" | "" => {
                    Grant::AuthorizationCode
                }
                _ => return None,
            };
            (
                Auth::OAuth2(Box::new(OAuth2 {
                    grant,
                    token_url,
                    auth_url: get("authUrl"),
                    client_id: get("clientId"),
                    client_secret: get("clientSecret"),
                    username: get("username"),
                    password: get("password"),
                    scope: get("scope"),
                    refresh_token: get("refreshToken"),
                    client_in_body: get("client_authentication") == "body",
                })),
                &[
                    "grant_type",
                    "accessTokenUrl",
                    "authUrl",
                    "clientId",
                    "clientSecret",
                    "username",
                    "password",
                    "scope",
                    "refreshToken",
                    "client_authentication",
                ],
            )
        }
        _ => return None,
    };
    let complete = fields.iter().all(|(k, _)| known.contains(&k.as_str()));
    Some((out, complete))
}

/// This model's own kinds as Postman writes an auth; None for the others.
pub(super) fn to_postman(auth: &Auth) -> Option<Value> {
    let of = |kind: &str, fields: &[(&str, &str)]| {
        let list: Vec<Value> = fields
            .iter()
            .map(|(k, v)| json!({"key": k, "value": v, "type": "string"}))
            .collect();
        let mut o = Map::new();
        o.insert("type".into(), json!(kind));
        o.insert(kind.into(), Value::Array(list));
        Value::Object(o)
    };
    Some(match auth {
        Auth::Digest { username, password } => {
            of("digest", &[("username", username), ("password", password)])
        }
        Auth::AwsSigV4(c) => of(
            "awsv4",
            &[
                ("accessKey", &c.access_key),
                ("secretKey", &c.secret_key),
                ("sessionToken", &c.session_token),
                ("region", &c.region),
                ("service", &c.service),
            ],
        ),
        Auth::Hmac(c) => of(
            "webprobe-hmac",
            &[
                ("key", &c.key),
                ("algorithm", &c.algorithm),
                ("header", &c.header),
                ("prefix", &c.prefix),
                ("message", &c.message),
                ("encoding", if c.base64 { "base64" } else { "hex" }),
                ("timestampHeader", &c.timestamp_header),
            ],
        ),
        Auth::OAuth1(c) => of(
            "oauth1",
            &[
                ("consumerKey", &c.consumer_key),
                ("consumerSecret", &c.consumer_secret),
                ("token", &c.token),
                ("tokenSecret", &c.token_secret),
                ("signatureMethod", &c.signature_method),
                ("privateKey", &c.private_key),
                ("realm", &c.realm),
                ("version", if c.version { "1.0" } else { "" }),
                (
                    "includeBodyHash",
                    if c.body_hash { "true" } else { "false" },
                ),
                (
                    "addParamsToHeader",
                    if c.in_query { "false" } else { "true" },
                ),
                ("callback", &c.callback),
                ("verifier", &c.verifier),
            ],
        ),
        Auth::Hawk(c) => of(
            "hawk",
            &[
                ("authId", &c.id),
                ("authKey", &c.key),
                ("algorithm", &c.algorithm),
                (
                    "includePayloadHash",
                    if c.payload_hash { "true" } else { "false" },
                ),
                ("extraData", &c.ext),
                ("app", &c.app),
                ("delegation", &c.dlg),
            ],
        ),
        Auth::EdgeGrid(c) => of(
            "edgegrid",
            &[
                ("clientToken", &c.client_token),
                ("clientSecret", &c.client_secret),
                ("accessToken", &c.access_token),
                ("headersToSign", &c.headers_to_sign.join(",")),
            ],
        ),
        Auth::OAuth2(c) => of(
            "oauth2",
            &[
                (
                    "grant_type",
                    match c.grant {
                        Grant::ClientCredentials => "client_credentials",
                        Grant::Password => "password_credentials",
                        Grant::AuthorizationCode => "authorization_code_with_pkce",
                        Grant::RefreshToken => "refresh_token",
                    },
                ),
                ("accessTokenUrl", &c.token_url),
                ("authUrl", &c.auth_url),
                ("clientId", &c.client_id),
                ("clientSecret", &c.client_secret),
                ("username", &c.username),
                ("password", &c.password),
                ("scope", &c.scope),
                ("refreshToken", &c.refresh_token),
                (
                    "client_authentication",
                    if c.client_in_body { "body" } else { "header" },
                ),
            ],
        ),
        _ => return None,
    })
}

// ------------------------------------------------------------- secrets

use crate::signing::hide;

/// Names of the secret fields in the Postman form of these kinds.
const SECRET_FIELDS: [&str; 12] = [
    "password",
    "clientSecret",
    "refreshToken",
    "accessToken",
    "accessKey",
    "secretKey",
    "sessionToken",
    "consumerSecret",
    "tokenSecret",
    "privateKey",
    "authKey",
    "clientToken",
];

/// The Postman auth types whose secrets [`Auth::hide_secrets`] knows.
const OWN_KINDS: [&str; 7] = [
    "oauth2",
    "digest",
    "awsv4",
    "webprobe-hmac",
    "oauth1",
    "hawk",
    "edgegrid",
];

impl Auth {
    /// Hide the secrets of the OAuth 2.0, Digest, AWS and HMAC kinds, for an
    /// export or an answer to a tool.
    pub fn hide_secrets(&mut self, mask: &str) {
        match self {
            Auth::Digest { password, .. } => hide(password, mask),
            Auth::AwsSigV4(_) | Auth::OAuth1(_) | Auth::Hawk(_) | Auth::EdgeGrid(_) => {
                if let Some(mut signing) = self.signing() {
                    signing.hide_secrets(mask);
                    *self = Auth::of_signing(signing);
                }
            }
            Auth::Hmac(c) => hide(&mut c.key, mask),
            Auth::OAuth2(c) => {
                hide(&mut c.client_secret, mask);
                hide(&mut c.password, mask);
                hide(&mut c.refresh_token, mask);
            }
            Auth::Other { postman } => {
                let kind = postman
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if !OWN_KINDS.contains(&kind.as_str()) {
                    return;
                }
                let secret = |name: &str| {
                    SECRET_FIELDS.contains(&name) || (kind == "webprobe-hmac" && name == "key")
                };
                let hide_value = |v: &mut Value| {
                    if let Value::String(s) = v {
                        hide(s, mask);
                    }
                };
                match postman.get_mut(kind.as_str()) {
                    Some(Value::Array(rows)) => {
                        for row in rows {
                            if row.get("key").and_then(Value::as_str).is_some_and(secret)
                                && let Some(v) = row.get_mut("value")
                            {
                                hide_value(v);
                            }
                        }
                    }
                    Some(Value::Object(map)) => {
                        for (_, v) in map.iter_mut().filter(|(k, _)| secret(k)) {
                            hide_value(v);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn hide_items(items: &mut [Item], mask: &str) {
    for item in items {
        match item {
            Item::Request(r) => r.auth.hide_secrets(mask),
            Item::Folder(f) => {
                let f: &mut Folder = f;
                f.auth.hide_secrets(mask);
                hide_items(&mut f.items, mask);
            }
        }
    }
}

/// [`Auth::hide_secrets`] on every auth of a collection.
pub fn hide_collection_secrets(c: &mut Collection, mask: &str) {
    c.auth.hide_secrets(mask);
    hide_items(&mut c.items, mask);
}
