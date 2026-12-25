//! The form of an authentication in a settings file, which is Burp's
//! (`qa/burp-captures-2026-12-25/burp-2026.12.4/apply-authentication.json`):
//! an action of a session handling rule with the `type` "authentication".
//! The caller adds `type` and `enabled`.
//!
//! Not seen in Burp's export, so WebProbe's own reading: the words for a
//! place in the query, for the client in a header, and the form of a
//! request header. More than one word is read for the first two. The two
//! grants Burp does not have are written under names of WebProbe's own.

use serde::{Deserialize, Serialize};

use super::{
    ApiKey, Asap, Authentication, Basic, Bearer, Credential, Fetch, Grant, JwtBearer, OAuth2,
    WsSecurity,
};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Pair {
    name: String,
    value: String,
}

impl Pair {
    fn list(pairs: Vec<(String, String)>) -> Vec<Pair> {
        (pairs.into_iter())
            .map(|(name, value)| Pair { name, value })
            .collect()
    }

    fn taken(pairs: Vec<Pair>) -> Vec<(String, String)> {
        pairs.into_iter().map(|p| (p.name, p.value)).collect()
    }
}

/// A token that is given or fetched.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Token {
    token_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_request_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_request_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_request_headers: Option<Vec<Pair>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_request_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_extract_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_interval_seconds: Option<u64>,
}

impl Token {
    fn of(token: String, fetch: Option<Fetch>) -> Token {
        match fetch {
            None => Token {
                token_source: "static".into(),
                token: Some(token),
                ..Token::default()
            },
            Some(f) => Token {
                token_source: "fetched".into(),
                token: None,
                token_request_url: Some(f.url),
                token_request_method: Some(f.method),
                token_request_headers: Some(Pair::list(f.headers)),
                token_request_body: Some(f.body),
                token_extract_path: Some(f.path),
                refresh_interval_seconds: (f.refresh_secs > 0).then_some(f.refresh_secs),
            },
        }
    }

    fn taken(self) -> Result<(String, Option<Fetch>), FileError> {
        let fetch = match self.token_source.as_str() {
            "static" | "" => None,
            "fetched" => Some(Fetch {
                url: self.token_request_url.unwrap_or_default(),
                method: self.token_request_method.unwrap_or_else(|| "POST".into()),
                headers: Pair::taken(self.token_request_headers.unwrap_or_default()),
                body: self.token_request_body.unwrap_or_default(),
                path: self.token_extract_path.unwrap_or_default(),
                refresh_secs: self.refresh_interval_seconds.unwrap_or(0),
            }),
            _ => return Err(FileError("token_source")),
        };
        Ok((self.token.unwrap_or_default(), fetch))
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Client {
    client_authentication: String,
    client_id: String,
    client_secret: String,
    parameters: Vec<Pair>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_interval_seconds: Option<u64>,
    token_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_url: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Key {
    location: String,
    name: String,
    #[serde(flatten)]
    token: Token,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct UserToken {
    username: String,
    password: String,
    password_digest: bool,
    timestamp_required: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct User {
    username: String,
    password: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Jwt {
    algorithm: String,
    destination: String,
    header_prefix: String,
    jwt_headers: String,
    lifetime_seconds: u64,
    payload: String,
    query_parameter_name: String,
    #[serde(alias = "private_key")]
    secret: String,
    secret_base64_encoded: bool,
}

impl Default for Jwt {
    fn default() -> Jwt {
        Jwt::from(JwtBearer::default())
    }
}

impl From<JwtBearer> for Jwt {
    fn from(c: JwtBearer) -> Jwt {
        Jwt {
            algorithm: c.algorithm,
            destination: place(c.in_query),
            header_prefix: c.prefix,
            jwt_headers: c.headers,
            lifetime_seconds: c.lifetime_secs,
            payload: c.claims,
            query_parameter_name: c.query_name,
            secret: c.key,
            secret_base64_encoded: c.key_base64,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Service {
    additional_claims: String,
    algorithm: String,
    audience: String,
    expiry_seconds: u64,
    issuer: String,
    key_id: String,
    private_key: String,
    subject: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "authentication_type", rename_all = "snake_case")]
pub(super) enum Method {
    Bearer(Token),
    ApiKey(Key),
    Basic(User),
    #[serde(rename = "oauth2_client_credentials")]
    ClientCredentials(Client),
    #[serde(rename = "oauth2_password")]
    Password(Client),
    #[serde(rename = "oauth2_refresh_token")]
    RefreshToken(Client),
    #[serde(rename = "oauth2_authorization_code")]
    AuthorizationCode(Client),
    WsSecurityUsernameToken(UserToken),
    Jwt(Jwt),
    Asap(Service),
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Action {
    #[serde(default)]
    label: String,
    #[serde(flatten)]
    method: Method,
}

/// A setting with a value that is not known.
#[derive(Debug, thiserror::Error)]
#[error("`{0}` has a value that is not known")]
pub(super) struct FileError(&'static str);

fn place(in_query: bool) -> String {
    if in_query { "query" } else { "header" }.into()
}

fn in_query(place: &str, key: &'static str) -> Result<bool, FileError> {
    match place {
        "header" | "" => Ok(false),
        "query" | "query_parameter" | "query_string" | "url" | "url_parameter" => Ok(true),
        _ => Err(FileError(key)),
    }
}

impl From<Authentication> for Action {
    fn from(a: Authentication) -> Action {
        let method = match a.method {
            Credential::Bearer(c) => Method::Bearer(Token::of(c.token, c.fetch)),
            Credential::ApiKey(c) => Method::ApiKey(Key {
                location: place(c.in_query),
                name: c.name,
                token: Token::of(c.value, c.fetch),
            }),
            Credential::Basic(c) => Method::Basic(User {
                username: c.username,
                password: c.password,
            }),
            Credential::OAuth2(c) => {
                let some = |text: String, wanted: bool| wanted.then_some(text);
                let mut parameters = Vec::new();
                if !c.scope.is_empty() {
                    parameters.push(("scope".to_string(), c.scope));
                }
                parameters.extend(c.parameters);
                let client = Client {
                    client_authentication: if c.client_in_body {
                        "request_body"
                    } else {
                        "basic_auth_header"
                    }
                    .into(),
                    client_id: c.client_id,
                    client_secret: c.client_secret,
                    parameters: Pair::list(parameters),
                    refresh_interval_seconds: (c.refresh_secs > 0).then_some(c.refresh_secs),
                    token_url: c.token_url,
                    username: some(c.username, c.grant == Grant::Password),
                    password: some(c.password, c.grant == Grant::Password),
                    refresh_token: some(c.refresh_token, c.grant == Grant::RefreshToken),
                    auth_url: some(c.auth_url, c.grant == Grant::AuthorizationCode),
                };
                match c.grant {
                    Grant::ClientCredentials => Method::ClientCredentials(client),
                    Grant::Password => Method::Password(client),
                    Grant::RefreshToken => Method::RefreshToken(client),
                    Grant::AuthorizationCode => Method::AuthorizationCode(client),
                }
            }
            Credential::WsSecurity(c) => Method::WsSecurityUsernameToken(UserToken {
                username: c.username,
                password: c.password,
                password_digest: c.digest,
                timestamp_required: c.timestamp,
            }),
            Credential::Jwt(c) => Method::Jwt(c.into()),
            Credential::Asap(c) => Method::Asap(Service {
                additional_claims: c.claims,
                algorithm: c.algorithm,
                audience: c.audience,
                expiry_seconds: c.expiry_secs,
                issuer: c.issuer,
                key_id: c.key_id,
                private_key: c.private_key,
                subject: c.subject,
            }),
        };
        Action {
            label: a.label,
            method,
        }
    }
}

fn client(c: Client, grant: Grant) -> Result<Credential, FileError> {
    let client_in_body = match c.client_authentication.as_str() {
        "request_body" | "" => true,
        "basic_auth_header" | "basic_auth" | "basic" | "header" | "authorization_header" => false,
        _ => return Err(FileError("client_authentication")),
    };
    let mut parameters = Pair::taken(c.parameters);
    let scope = (parameters.iter().position(|(name, _)| name == "scope"))
        .map(|at| parameters.remove(at).1)
        .unwrap_or_default();
    Ok(Credential::OAuth2(Box::new(OAuth2 {
        grant,
        token_url: c.token_url,
        auth_url: c.auth_url.unwrap_or_default(),
        client_id: c.client_id,
        client_secret: c.client_secret,
        username: c.username.unwrap_or_default(),
        password: c.password.unwrap_or_default(),
        scope,
        refresh_token: c.refresh_token.unwrap_or_default(),
        client_in_body,
        parameters,
        refresh_secs: c.refresh_interval_seconds.unwrap_or(0),
    })))
}

impl TryFrom<Action> for Authentication {
    type Error = FileError;

    fn try_from(a: Action) -> Result<Authentication, FileError> {
        let method = match a.method {
            Method::Bearer(t) => {
                let (token, fetch) = t.taken()?;
                Credential::Bearer(Bearer { token, fetch })
            }
            Method::ApiKey(k) => {
                let (value, fetch) = k.token.taken()?;
                Credential::ApiKey(ApiKey {
                    name: k.name,
                    value,
                    in_query: in_query(&k.location, "location")?,
                    fetch,
                })
            }
            Method::Basic(u) => Credential::Basic(Basic {
                username: u.username,
                password: u.password,
            }),
            Method::ClientCredentials(c) => client(c, Grant::ClientCredentials)?,
            Method::Password(c) => client(c, Grant::Password)?,
            Method::RefreshToken(c) => client(c, Grant::RefreshToken)?,
            Method::AuthorizationCode(c) => client(c, Grant::AuthorizationCode)?,
            Method::WsSecurityUsernameToken(u) => Credential::WsSecurity(WsSecurity {
                username: u.username,
                password: u.password,
                digest: u.password_digest,
                timestamp: u.timestamp_required,
            }),
            Method::Jwt(j) => Credential::Jwt(JwtBearer {
                in_query: in_query(&j.destination, "destination")?,
                algorithm: j.algorithm,
                key: j.secret,
                key_base64: j.secret_base64_encoded,
                claims: j.payload,
                headers: j.jwt_headers,
                lifetime_secs: j.lifetime_seconds,
                prefix: j.header_prefix,
                query_name: j.query_parameter_name,
            }),
            Method::Asap(s) => Credential::Asap(Asap {
                algorithm: s.algorithm,
                private_key: s.private_key,
                key_id: s.key_id,
                issuer: s.issuer,
                subject: s.subject,
                audience: s.audience,
                claims: s.additional_claims,
                expiry_secs: s.expiry_seconds,
            }),
        };
        Ok(Authentication {
            label: a.label,
            method,
        })
    }
}
