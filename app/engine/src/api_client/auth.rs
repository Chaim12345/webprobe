//! The auth kinds beyond a fixed header: what AWS Signature Version 4 and
//! HMAC signing compute over a request, and what OAuth 2.0 and Digest need
//! from the send. The signing is a pure function of the request and the
//! time, so it can be checked against fixed vectors.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use webprobe_support::{jwt, util};

use super::{Auth, Collection, Folder, Item};
use crate::api_defs::scalar as scalar_text;
use crate::api_workbench::{Vars, resolve};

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

/// AWS Signature Version 4 credentials.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AwsSigV4 {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: String,
    pub region: String,
    pub service: String,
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

impl AwsSigV4 {
    pub fn resolved(&self, vars: &Vars) -> AwsSigV4 {
        let r = |s: &str| resolve(s, vars);
        AwsSigV4 {
            access_key: r(&self.access_key),
            secret_key: r(&self.secret_key),
            session_token: r(&self.session_token),
            region: r(&self.region),
            service: r(&self.service),
        }
    }
}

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
}

// ------------------------------------------------------------- signing

/// A request taken apart for signing. Header order and the body are kept.
struct Head {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Head {
    fn parse(raw: &[u8]) -> Head {
        let parts = util::parse_http(raw);
        let mut first = parts.first.split(' ');
        Head {
            method: first.next().unwrap_or("GET").to_string(),
            target: first.next().unwrap_or("/").to_string(),
            version: first.next().unwrap_or("HTTP/1.1").to_string(),
            headers: parts.headers,
            body: raw[parts.head_len.min(raw.len())..].to_vec(),
        }
    }

    fn set(&mut self, name: &str, value: String) {
        self.remove(name);
        self.headers.push((name.to_string(), value));
    }

    fn remove(&mut self, name: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    fn get(&self, name: &str) -> Option<String> {
        util::get_header(&self.headers, name)
    }

    /// The path and the query of the request target.
    fn path_query(&self) -> (&str, &str) {
        let target = match self.target.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
            None => self.target.as_str(),
        };
        target.split_once('?').unwrap_or((target, ""))
    }

    fn into_bytes(self) -> Vec<u8> {
        let mut head = format!("{} {} {}\r\n", self.method, self.target, self.version);
        for (k, v) in &self.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn sha256_hex(data: &[u8]) -> String {
    util::hex_encode(&Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    jwt::hmac_for("HS256", key, data).unwrap_or_default()
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// RFC 3986 encoding of everything but the unreserved characters, and
/// `/` when `keep_slash`.
fn uri_encode(data: &[u8], keep_slash: bool) -> String {
    let mut out = String::with_capacity(data.len());
    for &b in data {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (keep_slash && b == b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (n, v) = p.split_once('=').unwrap_or((p, ""));
            (
                uri_encode(&percent_decode(n), false),
                uri_encode(&percent_decode(v), false),
            )
        })
        .collect();
    pairs.sort();
    let joined: Vec<String> = pairs.iter().map(|(n, v)| format!("{n}={v}")).collect();
    joined.join("&")
}

/// `raw` signed with Signature Version 4 as of `now`. The path is signed as
/// written (encoded once more for every service but S3); dot segments are
/// not removed.
pub fn aws_sign(raw: &[u8], cfg: &AwsSigV4, now: OffsetDateTime) -> Vec<u8> {
    let date = format!(
        "{:04}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    let stamp = format!(
        "{date}T{:02}{:02}{:02}Z",
        now.hour(),
        now.minute(),
        now.second()
    );
    let s3 = cfg.service.eq_ignore_ascii_case("s3");
    let mut head = Head::parse(raw);
    head.remove("authorization");
    head.remove("x-amz-security-token");
    head.remove("x-amz-content-sha256");
    head.set("X-Amz-Date", stamp.clone());
    if !cfg.session_token.is_empty() {
        head.set("X-Amz-Security-Token", cfg.session_token.clone());
    }
    let payload = sha256_hex(&head.body);
    if s3 {
        head.set("X-Amz-Content-Sha256", payload.clone());
    }
    let (path, query) = head.path_query();
    let uri = if s3 {
        uri_encode(&percent_decode(path), true)
    } else {
        uri_encode(path.as_bytes(), true)
    };
    let mut signed: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for (k, v) in &head.headers {
        let name = k.to_ascii_lowercase();
        if name == "host" || name == "content-type" || name.starts_with("x-amz-") {
            let value = v.split_whitespace().collect::<Vec<_>>().join(" ");
            signed.entry(name).or_default().push(value);
        }
    }
    let canonical_headers: String = signed
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.join(",")))
        .collect();
    let names: Vec<&str> = signed.keys().map(String::as_str).collect();
    let names = names.join(";");
    let canonical = format!(
        "{}\n{uri}\n{}\n{canonical_headers}\n{names}\n{payload}",
        head.method,
        canonical_query(query)
    );
    let scope = format!("{date}/{}/{}/aws4_request", cfg.region, cfg.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let mut key = hmac_sha256(
        format!("AWS4{}", cfg.secret_key).as_bytes(),
        date.as_bytes(),
    );
    for part in [cfg.region.as_str(), cfg.service.as_str(), "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    let signature = util::hex_encode(&hmac_sha256(&key, to_sign.as_bytes()));
    head.set(
        "Authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
            cfg.access_key
        ),
    );
    head.into_bytes()
}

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

/// A Postman `oauth2`, `digest`, `awsv4` or `webprobe-hmac` auth as this
/// model's own, and whether every field it has is one the model keeps.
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

/// A secret written into the auth itself becomes `mask`; a `{{variable}}`
/// reference stays, and the variable's own secrecy covers its value.
fn hide(value: &mut String, mask: &str) {
    if !value.is_empty() && !value.contains("{{") {
        *value = mask.to_string();
    }
}

/// Names of the secret fields in the Postman form of these kinds.
const SECRET_FIELDS: [&str; 7] = [
    "password",
    "clientSecret",
    "refreshToken",
    "accessToken",
    "accessKey",
    "secretKey",
    "sessionToken",
];

impl Auth {
    /// Hide the secrets of the OAuth 2.0, Digest, AWS and HMAC kinds, for an
    /// export or an answer to a tool.
    pub fn hide_secrets(&mut self, mask: &str) {
        match self {
            Auth::Digest { password, .. } => hide(password, mask),
            Auth::AwsSigV4(c) => {
                hide(&mut c.access_key, mask);
                hide(&mut c.secret_key, mask);
                hide(&mut c.session_token, mask);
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
                if !["oauth2", "digest", "awsv4", "webprobe-hmac"].contains(&kind.as_str()) {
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
