//! The API scan workbench: what a tester sets up around an API definition
//! before it is scanned, in the manner of Postman.
//!
//! - **Variables**: `{{name}}` anywhere in a request is replaced when the
//!   request is sent. The values come from the collection, an environment
//!   file, the user, and scripts. Postman's dynamic variables are also
//!   understood: `{{$guid}}`, `{{$randomUUID}}`, `{{$timestamp}}`,
//!   `{{$isoTimestamp}}`, `{{$randomInt}}`, `{{$randomAlphaNumeric}}` and
//!   `{{$randomEmail}}`.
//! - **Auth**: Bearer token, Basic, an API key in a header or the query
//!   string, or none. The values may hold variables.
//! - **Bulk parameters**: `name=value` (or Postman's bulk-edit `name:value`)
//!   lines. Each sets the value of that parameter wherever it appears in a
//!   request: the query string, a form body, or a JSON body at any depth.
//!   Bulk headers (`Name: value` lines) are added to or replace headers.
//! - **Pre-request and post-response scripts**, in a subset of Postman's
//!   `pm` API: see [`run_script`]. They run in the order Postman runs them
//!   (workspace, then the request's own), and the variables they set carry
//!   on to the requests after them, so a login request's post-response
//!   script can hand its token to every request that follows.
//!
//! Requests run in definition order, like Postman's collection runner.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use webprobe_support::util;

pub mod session;

/// One user variable. A disabled one is kept but not used.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiVar {
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

/// How each request authenticates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApiAuth {
    /// The requests' own headers are left as they are.
    #[default]
    None,
    /// `Authorization: Bearer <token>`.
    Bearer { token: String },
    /// `Authorization: Basic base64(username:password)`.
    Basic {
        username: String,
        #[serde(default)]
        password: String,
    },
    /// A key in a header (`X-Api-Key: ...`) or, with `in_query`, the query
    /// string (`?api_key=...`).
    ApiKey {
        name: String,
        value: String,
        #[serde(default)]
        in_query: bool,
    },
    /// A JWT signed on each request (Postman's "JWT Bearer"): the payload
    /// is JSON whose variables are resolved first, so `"iat":
    /// {{$timestamp}}` gives a fresh token each time.
    Jwt {
        /// HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512,
        /// ES256 or ES384.
        #[serde(default = "hs256")]
        algorithm: String,
        /// The HMAC secret, or for RS/PS/ES the PEM private key (PKCS#8,
        /// or PKCS#1 for RSA).
        secret: String,
        #[serde(default)]
        secret_base64: bool,
        #[serde(default)]
        payload: String,
        /// Put before the token in the Authorization header.
        #[serde(default = "bearer")]
        prefix: String,
    },
    /// `name=value; name2=value2`, merged into the Cookie header.
    Cookie { cookies: String },
}

fn hs256() -> String {
    "HS256".into()
}

fn bearer() -> String {
    "Bearer".into()
}

fn b64url(data: &[u8]) -> String {
    util::b64_encode(data)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// A signed JWT; an error names what is wrong with the settings.
pub fn sign_jwt(algorithm: &str, secret: &[u8], payload: &str) -> Result<String, ScriptErr> {
    let claims: Value = if payload.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str(payload)
            .map_err(|e| ScriptErr(format!("the JWT payload is not JSON: {e}")))?
    };
    let alg = algorithm.trim().to_ascii_uppercase();
    let header = serde_json::json!({"alg": alg, "typ": "JWT"});
    let signing_input = format!(
        "{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    );
    let sig = if alg.starts_with("HS") {
        webprobe_support::jwt::hmac_for(&alg, secret, signing_input.as_bytes()).ok_or_else(
            || {
                ScriptErr(format!(
                    "{alg} is not a supported HMAC algorithm (HS256, HS384, HS512)"
                ))
            },
        )?
    } else {
        webprobe_support::jwt::sign_asymmetric(
            &alg,
            &String::from_utf8_lossy(secret),
            signing_input.as_bytes(),
        )
        .map_err(|e| ScriptErr(e.0))?
    };
    Ok(format!("{signing_input}.{}", b64url(&sig)))
}

/// `raw` with `cookies` merged into its Cookie header (a cookie of the same
/// name is replaced).
fn merge_cookies(raw: &[u8], cookies: &str) -> Vec<u8> {
    let p = util::parse_http(raw);
    let mut jar: Vec<(String, String)> = util::get_header(&p.headers, "cookie")
        .unwrap_or_default()
        .split(';')
        .filter_map(|c| {
            let (k, v) = c.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    for c in cookies.split(';') {
        if let Some((k, v)) = c.split_once('=') {
            let k = k.trim().to_string();
            jar.retain(|(o, _)| *o != k);
            jar.push((k, v.trim().to_string()));
        }
    }
    if jar.is_empty() {
        return raw.to_vec();
    }
    let header = jar
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    util::replace_or_add_header(raw, "Cookie", &header)
}

impl ApiAuth {
    /// The auth's kind, as the UI and CLI name it.
    pub fn kind(&self) -> &'static str {
        match self {
            ApiAuth::None => "none",
            ApiAuth::Bearer { .. } => "bearer",
            ApiAuth::Basic { .. } => "basic",
            ApiAuth::ApiKey { .. } => "api_key",
            ApiAuth::Jwt { .. } => "jwt",
            ApiAuth::Cookie { .. } => "cookie",
        }
    }
}

/// Everything set up around an API definition. Saved and loaded as JSON
/// (`--api-workspace FILE`); every field may be left out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiWorkspace {
    #[serde(default)]
    pub variables: Vec<ApiVar>,
    #[serde(default)]
    pub auth: ApiAuth,
    /// `name=value` lines: see [`parse_bulk`].
    #[serde(default)]
    pub params: String,
    /// `Name: value` lines, added to or replacing each request's headers.
    #[serde(default)]
    pub headers: String,
    #[serde(default)]
    pub pre_request_script: String,
    #[serde(default)]
    pub post_response_script: String,
    /// Names of the operations left out of the scan ("GET /pets/{id}").
    #[serde(default)]
    pub disabled: BTreeSet<String>,
    /// Keeping the credential fresh during the audit: see [`session`].
    #[serde(default, skip_serializing_if = "SessionRefresh::is_default")]
    pub session: SessionRefresh,
}

/// How an API scan keeps its credential fresh while the audit runs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRefresh {
    /// The operations that log in again, by name. Empty: the operations
    /// whose own post-response script sets a variable the auth uses.
    #[serde(default)]
    pub operations: Vec<String>,
    /// The statuses that mean the credential has expired. Empty: 401.
    #[serde(default)]
    pub on_status: Vec<u16>,
    /// Also log in again (or re-sign a JWT) this often, in seconds; 0: only
    /// on those statuses.
    #[serde(default)]
    pub every_secs: u64,
    /// Turn the refresh off.
    #[serde(default)]
    pub off: bool,
}

impl SessionRefresh {
    fn is_default(&self) -> bool {
        *self == SessionRefresh::default()
    }
}

/// The variables in force while requests run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vars(pub BTreeMap<String, String>);

impl Vars {
    /// The workspace's enabled variables.
    pub fn from_workspace(ws: &ApiWorkspace) -> Vars {
        let mut v = Vars::default();
        for var in ws.variables.iter().filter(|v| v.enabled) {
            v.set(&var.name, &var.value);
        }
        v
    }
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
    pub fn set(&mut self, name: &str, value: &str) {
        if !name.is_empty() {
            self.0.insert(name.to_string(), value.to_string());
        }
    }
    pub fn unset(&mut self, name: &str) {
        self.0.remove(name);
    }
}

/// A Postman environment file (`{"values": [{"key", "value", "enabled"}]}`)
/// or a plain JSON object of names to values, as variables.
pub fn environment_vars(text: &str) -> Result<Vec<ApiVar>, serde_json::Error> {
    let doc: Value = serde_json::from_str(text)?;
    let rows = doc.get("values").and_then(Value::as_array);
    Ok(match rows {
        Some(rows) => rows
            .iter()
            .filter_map(|r| {
                Some(ApiVar {
                    name: r.get("key")?.as_str()?.to_string(),
                    value: scalar(r.get("value").unwrap_or(&Value::Null)),
                    enabled: r.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                })
            })
            .collect(),
        None => doc
            .as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, v)| ApiVar {
                        name: k.clone(),
                        value: scalar(v),
                        enabled: true,
                    })
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// A JSON value as text: strings without quotes, null as empty.
fn scalar(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The workspace a Postman collection carries: its variables, its auth,
/// and its collection-level scripts. None for any other document.
pub fn postman_workspace(text: &str) -> Option<ApiWorkspace> {
    let doc: Value = serde_json::from_str(text).ok()?;
    let schema = doc.pointer("/info/schema").and_then(Value::as_str)?;
    if !schema.contains("getpostman.com") && !schema.contains("postman") {
        return None;
    }
    let variables = doc
        .get("variable")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| {
                    Some(ApiVar {
                        name: v.get("key")?.as_str()?.to_string(),
                        value: scalar(v.get("value").unwrap_or(&Value::Null)),
                        enabled: v.get("disabled").and_then(Value::as_bool) != Some(true),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(ApiWorkspace {
        variables,
        auth: doc.get("auth").map(postman_auth).unwrap_or_default(),
        pre_request_script: postman_script(&doc, "prerequest"),
        post_response_script: postman_script(&doc, "test"),
        ..ApiWorkspace::default()
    })
}

/// The type of a Postman auth that a scan cannot apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownAuth(pub String);

/// A Postman `auth` object (`{"type": "bearer", "bearer": [{key, value}]}`),
/// `None` for one that cannot be applied.
pub fn postman_auth(auth: &Value) -> ApiAuth {
    read_postman_auth(auth).unwrap_or_default()
}

/// [`postman_auth`], naming the type that cannot be applied.
pub fn read_postman_auth(auth: &Value) -> Result<ApiAuth, UnknownAuth> {
    let kind = auth.get("type").and_then(Value::as_str).unwrap_or("noauth");
    let field = |name: &str| crate::api_defs::auth_field(auth, kind, name);
    Ok(match kind {
        "bearer" => ApiAuth::Bearer {
            token: field("token"),
        },
        "basic" => ApiAuth::Basic {
            username: field("username"),
            password: field("password"),
        },
        "jwt" => ApiAuth::Jwt {
            algorithm: Some(field("algorithm"))
                .filter(|a| !a.is_empty())
                .unwrap_or_else(hs256),
            secret: field("secret"),
            secret_base64: field("isSecretBase64Encoded") == "true",
            payload: field("payload"),
            prefix: Some(field("headerPrefix"))
                .filter(|a| !a.is_empty())
                .unwrap_or_else(bearer),
        },
        "apikey" => ApiAuth::ApiKey {
            name: field("key"),
            value: field("value"),
            in_query: field("in") == "query",
        },
        // The token Postman saved with the request. Getting a new one is a
        // login of its own.
        "oauth2" if !field("accessToken").is_empty() => {
            let token = field("accessToken");
            let prefix = field("headerPrefix");
            if field("addTokenTo") == "queryParams" {
                ApiAuth::ApiKey {
                    name: "access_token".into(),
                    value: token,
                    in_query: true,
                }
            } else if prefix.trim().is_empty() || prefix.trim() == "Bearer" {
                ApiAuth::Bearer { token }
            } else {
                ApiAuth::ApiKey {
                    name: "Authorization".into(),
                    value: format!("{} {token}", prefix.trim()),
                    in_query: false,
                }
            }
        }
        "noauth" => ApiAuth::None,
        "oauth2" => return Err(UnknownAuth("oauth2 without a saved token".into())),
        other => return Err(UnknownAuth(other.to_string())),
    })
}

pub use crate::api_defs::postman_script;

// ------------------------------------------------------------- variables

fn guid() -> String {
    let b: [u8; 16] = rand::random();
    let h = util::hex_encode(&b);
    format!(
        "{}-{}-4{}-{}{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        ["8", "9", "a", "b"][usize::from(b[8] % 4)],
        &h[17..20],
        &h[20..32]
    )
}

fn iso_now() -> String {
    let t = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

fn alnum(n: usize) -> String {
    const SET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..n)
        .map(|_| char::from(SET[usize::from(rand::random::<u8>()) % SET.len()]))
        .collect()
}

/// A Postman dynamic variable's value, if `name` is one.
fn dynamic(name: &str) -> Option<String> {
    Some(match name {
        "$guid" | "$randomUUID" => guid(),
        "$timestamp" => util::now_secs().to_string(),
        "$isoTimestamp" => iso_now(),
        "$randomInt" => (rand::random::<u16>() % 1001).to_string(),
        "$randomAlphaNumeric" => alnum(1),
        "$randomEmail" => format!("{}@example.com", alnum(10)),
        "$randomUserName" => format!("user{}", alnum(6)),
        "$randomPassword" => alnum(15),
        _ => return None,
    })
}

/// `text` with each `{{name}}` replaced by its value. Unknown names are left
/// as they are, so a mistake shows in the request rather than vanishing.
pub fn resolve(text: &str, vars: &Vars) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        match after.find("}}") {
            Some(j) if !after[..j].contains('{') && !after[..j].contains('\n') => {
                let name = after[..j].trim();
                match vars.get(name).map(str::to_string).or_else(|| dynamic(name)) {
                    Some(v) => out.push_str(&v),
                    None => out.push_str(&rest[i..i + 4 + j]),
                }
                rest = &after[j + 2..];
            }
            _ => {
                out.push_str("{{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The `{{name}}` references in `text` that no variable answers.
pub fn unresolved(text: &str, vars: &Vars) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        let after = &rest[i + 2..];
        let Some(j) = after.find("}}") else { break };
        let name = after[..j].trim();
        if !name.is_empty()
            && !name.contains('{')
            && vars.get(name).is_none()
            && dynamic(name).is_none()
            && !out.iter().any(|n| n == name)
        {
            out.push(name.to_string());
        }
        rest = &after[j + 2..];
    }
    out
}

// ---------------------------------------------------- bulk parameters

/// `name=value` or `name:value` lines. Blank lines and lines starting with
/// `//` or `#` are skipped (Postman's bulk edit marks a disabled row `//`).
pub fn parse_bulk(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with('#'))
        .filter_map(|l| {
            let at = match (l.find('='), l.find(':')) {
                (Some(a), Some(b)) => a.min(b),
                (a, b) => a.or(b)?,
            };
            let name = l[..at].trim();
            (!name.is_empty()).then(|| (name.to_string(), l[at + 1..].trim().to_string()))
        })
        .collect()
}

/// `Name: value` lines as headers.
pub fn parse_headers(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with('#'))
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            let k = k.trim();
            (!k.is_empty() && !k.contains(' ')).then(|| (k.to_string(), v.trim().to_string()))
        })
        .collect()
}

fn set_pairs(pairs: &str, params: &[(String, String)]) -> (String, bool) {
    let mut changed = false;
    let out = pairs
        .split('&')
        .map(|p| {
            let (k, _) = p.split_once('=').unwrap_or((p, ""));
            match params.iter().find(|(n, _)| *n == util::url_decode(k)) {
                Some((_, v)) => {
                    changed = true;
                    format!("{k}={}", util::encode_url_param(v))
                }
                None => p.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    (out, changed)
}

fn set_json(v: &mut Value, params: &[(String, String)]) -> bool {
    let mut changed = false;
    match v {
        Value::Object(map) => {
            for (k, child) in map.iter_mut() {
                if let Some((_, new)) = params.iter().find(|(n, _)| n == k)
                    && !child.is_object()
                    && !child.is_array()
                {
                    *child = match child {
                        Value::Number(_) => new
                            .parse::<serde_json::Number>()
                            .map(Value::Number)
                            .unwrap_or_else(|_| Value::String(new.clone())),
                        Value::Bool(_) if new == "true" || new == "false" => {
                            Value::Bool(new == "true")
                        }
                        _ => Value::String(new.clone()),
                    };
                    changed = true;
                } else {
                    changed |= set_json(child, params);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                changed |= set_json(item, params);
            }
        }
        _ => {}
    }
    changed
}

/// `raw` with each named parameter's value set wherever it appears.
pub fn apply_params(raw: &[u8], params: &[(String, String)]) -> Vec<u8> {
    if params.is_empty() {
        return raw.to_vec();
    }
    let Some(head_end) = util::find_head_end(raw) else {
        return raw.to_vec();
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut body = raw[head_end..].to_vec();
    let (first, rest) = head.split_once("\r\n").unwrap_or((head.as_str(), ""));
    let mut parts = first.splitn(3, ' ');
    let (method, target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    let target = match target.split_once('?') {
        Some((path, query)) => {
            let (fragment_free, frag) = query.split_once('#').unwrap_or((query, ""));
            let (q, _) = set_pairs(fragment_free, params);
            if frag.is_empty() {
                format!("{path}?{q}")
            } else {
                format!("{path}?{q}#{frag}")
            }
        }
        None => target.to_string(),
    };
    let ct = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))
        .map(|l| l.to_ascii_lowercase())
        .unwrap_or_default();
    if ct.contains("json") {
        if let Ok(mut doc) = serde_json::from_slice::<Value>(&body)
            && set_json(&mut doc, params)
        {
            body = serde_json::to_vec(&doc).unwrap_or(body);
        }
    } else if ct.contains("x-www-form-urlencoded") {
        let (b, changed) = set_pairs(&String::from_utf8_lossy(&body), params);
        if changed {
            body = b.into_bytes();
        }
    }
    let mut out = format!("{method} {target} {version}\r\n{rest}").into_bytes();
    out.extend_from_slice(&body);
    util::update_content_length(&out)
}

/// `raw` with a query parameter set (added when missing).
fn set_query(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let Some(line_end) = util::find_sub(raw, b"\r\n") else {
        return raw.to_vec();
    };
    let first = String::from_utf8_lossy(&raw[..line_end]).into_owned();
    let mut parts = first.splitn(3, ' ');
    let (method, target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    let pair = format!(
        "{}={}",
        util::encode_url_param(name),
        util::encode_url_param(value)
    );
    let target = match target.split_once('?') {
        Some((path, q)) => {
            let (q, changed) = set_pairs(q, &[(name.to_string(), value.to_string())]);
            if changed {
                format!("{path}?{q}")
            } else {
                format!("{path}?{q}&{pair}")
            }
        }
        None => format!("{target}?{pair}"),
    };
    let mut out = format!("{method} {target} {version}").into_bytes();
    out.extend_from_slice(&raw[line_end..]);
    out
}

/// `raw` with the auth applied, its values resolved. A JWT that cannot be
/// signed leaves the request as it is and says why in `notes`.
pub fn apply_auth_noted(
    raw: &[u8],
    auth: &ApiAuth,
    vars: &Vars,
    notes: &mut Vec<String>,
) -> Vec<u8> {
    match auth {
        ApiAuth::Jwt {
            algorithm,
            secret,
            secret_base64,
            payload,
            prefix,
        } => {
            let secret = resolve(secret, vars);
            let key = if *secret_base64 {
                match util::b64_decode(secret.trim()) {
                    Ok(k) => k,
                    Err(_) => {
                        notes.push("the JWT secret is not base64".into());
                        return raw.to_vec();
                    }
                }
            } else {
                secret.into_bytes()
            };
            match sign_jwt(algorithm, &key, &resolve(payload, vars)) {
                Ok(token) => {
                    let value = if prefix.trim().is_empty() {
                        token
                    } else {
                        format!("{} {token}", prefix.trim())
                    };
                    util::replace_or_add_header(raw, "Authorization", &value)
                }
                Err(e) => {
                    notes.push(e.0);
                    raw.to_vec()
                }
            }
        }
        other => apply_auth(raw, other, vars),
    }
}

/// `raw` with the auth applied, its values resolved (a JWT that cannot be
/// signed leaves it as it is; [`apply_auth_noted`] says why).
pub fn apply_auth(raw: &[u8], auth: &ApiAuth, vars: &Vars) -> Vec<u8> {
    match auth {
        ApiAuth::Jwt { .. } => apply_auth_noted(raw, auth, vars, &mut Vec::new()),
        ApiAuth::Cookie { cookies } => merge_cookies(raw, &resolve(cookies, vars)),
        ApiAuth::None => raw.to_vec(),
        ApiAuth::Bearer { token } => util::replace_or_add_header(
            raw,
            "Authorization",
            &format!("Bearer {}", resolve(token, vars)),
        ),
        ApiAuth::Basic { username, password } => util::replace_or_add_header(
            raw,
            "Authorization",
            &format!(
                "Basic {}",
                util::b64_encode(
                    format!("{}:{}", resolve(username, vars), resolve(password, vars)).as_bytes()
                )
            ),
        ),
        ApiAuth::ApiKey {
            name,
            value,
            in_query,
        } => {
            let (name, value) = (resolve(name, vars), resolve(value, vars));
            if name.is_empty() {
                raw.to_vec()
            } else if *in_query {
                set_query(raw, &name, &value)
            } else {
                util::replace_or_add_header(raw, &name, &value)
            }
        }
    }
}

// --------------------------------------------------------------- running

/// One operation as the workbench runs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Operation {
    pub name: String,
    pub https: bool,
    pub raw: Vec<u8>,
    /// The operation's own scripts (a Postman item's and its folders').
    pub pre_request_script: String,
    pub post_response_script: String,
    /// The operation's own auth, which wins over the workspace's; Some(None)
    /// is a Postman request's explicit `noauth`.
    pub auth: Option<ApiAuth>,
    /// What the import left out of the request and why; reported with the
    /// operation's other notes each time it is prepared.
    pub notes: Vec<String>,
}

impl From<crate::api_defs::ApiRequest> for Operation {
    fn from(r: crate::api_defs::ApiRequest) -> Operation {
        let mut notes = r.notes;
        let auth = r.auth.as_ref().and_then(|auth| {
            read_postman_auth(auth)
                .map_err(|UnknownAuth(kind)| {
                    notes.push(format!(
                        "its {kind} auth is not supported: it is sent with the auth set for the scan, or with none"
                    ));
                })
                .ok()
        });
        Operation {
            auth,
            name: r.name,
            https: r.https,
            raw: r.raw,
            pre_request_script: r.pre_request_script,
            post_response_script: r.post_response_script,
            notes,
        }
    }
}

/// The request to send for `op`: pre-request scripts run (they may set
/// variables and edit the request), then variables are resolved, then
/// auth, bulk headers and bulk parameters are applied. Script notes are
/// added to `notes`.
pub fn prepare(
    op: &Operation,
    ws: &ApiWorkspace,
    vars: &mut Vars,
    notes: &mut Vec<String>,
) -> Vec<u8> {
    let mut raw = op.raw.clone();
    notes.extend(op.notes.iter().map(|n| format!("{}: {n}", op.name)));
    for script in [&ws.pre_request_script, &op.pre_request_script] {
        if script.trim().is_empty() {
            continue;
        }
        let mut run = ScriptRun {
            vars: &mut *vars,
            tests: Vec::new(),
            request: Some(&mut raw),
            response: None,
        };
        let said = run_script(script, &mut run);
        let tests = std::mem::take(&mut run.tests);
        notes.extend(said.into_iter().map(|n| format!("{}: {n}", op.name)));
        notes.extend(tests.into_iter().map(|(name, outcome)| {
            TestResult {
                operation: op.name.clone(),
                name,
                outcome,
            }
            .line()
        }));
    }
    let mut raw = resolve(&String::from_utf8_lossy(&raw), vars).into_bytes();
    // A request's own auth wins, a Postman `noauth` (None) included.
    let auth = op.auth.as_ref().unwrap_or(&ws.auth);
    let mut auth_notes = Vec::new();
    raw = apply_auth_noted(&raw, auth, vars, &mut auth_notes);
    notes.extend(auth_notes.into_iter().map(|n| format!("{}: {n}", op.name)));
    for (k, v) in parse_headers(&ws.headers) {
        raw = util::replace_or_add_header(&raw, &k, &resolve(&v, vars));
    }
    let params: Vec<(String, String)> = parse_bulk(&ws.params)
        .into_iter()
        .map(|(k, v)| (k, resolve(&v, vars)))
        .collect();
    raw = apply_params(&raw, &params);
    util::update_content_length(&raw)
}

/// Run the post-response scripts of `op` on `response`. Their `pm.test`
/// results are returned.
pub fn after(
    op: &Operation,
    ws: &ApiWorkspace,
    vars: &mut Vars,
    request: &[u8],
    response: &[u8],
    notes: &mut Vec<String>,
) -> Vec<TestResult> {
    let mut results = Vec::new();
    for script in [&ws.post_response_script, &op.post_response_script] {
        if script.trim().is_empty() {
            continue;
        }
        let mut req = request.to_vec();
        let mut run = ScriptRun {
            vars: &mut *vars,
            tests: Vec::new(),
            request: Some(&mut req),
            response: Some(response),
        };
        let said = run_script(script, &mut run);
        results.extend(run.tests.drain(..).map(|(name, outcome)| TestResult {
            operation: op.name.clone(),
            name,
            outcome,
        }));
        notes.extend(said.into_iter().map(|n| format!("{}: {n}", op.name)));
    }
    results
}

/// What [`run_operations`] did.
#[derive(Default)]
pub struct ApiRun {
    /// The operations' baselines, ready to audit.
    pub entries: Vec<crate::net::HistEntry>,
    /// Every post-response `pm.test`, in order.
    pub tests: Vec<TestResult>,
    /// The variables as the last operation left them.
    pub vars: Vars,
}

impl ApiRun {
    pub fn failed(&self) -> usize {
        self.tests
            .iter()
            .filter(|t| matches!(t.outcome, TestOutcome::Failed(_)))
            .count()
    }
    pub fn passed(&self) -> usize {
        self.tests
            .iter()
            .filter(|t| t.outcome == TestOutcome::Passed)
            .count()
    }
}

/// The operations the workspace leaves in.
pub fn enabled<'a>(
    ops: &'a [Operation],
    ws: &'a ApiWorkspace,
) -> impl Iterator<Item = &'a Operation> + 'a {
    ops.iter().filter(|o| !ws.disabled.contains(&o.name))
}

/// Send each enabled operation in order for its baseline, running its
/// scripts around it, and return what was recorded, ready to audit. Each
/// operation that could not be sent, each script note and each variable
/// still unresolved goes to `log`.
pub fn run_operations(
    shared: &std::sync::Arc<crate::net::Shared>,
    ops: &[Operation],
    ws: &ApiWorkspace,
    log: &mut dyn FnMut(String),
) -> ApiRun {
    let mut vars = Vars::from_workspace(ws);
    let mut out = ApiRun::default();
    for op in enabled(ops, ws) {
        let mut notes = Vec::new();
        let raw = prepare(op, ws, &mut vars, &mut notes);
        let missing = unresolved(&String::from_utf8_lossy(&raw), &vars);
        if !missing.is_empty() {
            log(format!(
                "{}: no value for {}",
                op.name,
                missing
                    .iter()
                    .map(|m| format!("{{{{{m}}}}}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        match crate::crawl::fetch_request(shared, op.https, &raw) {
            Ok(entry) => {
                if let Some(resp) = entry.resp_raw.as_deref() {
                    let sent = entry.req_raw.to_vec();
                    let results = after(op, ws, &mut vars, &sent, resp, &mut notes);
                    notes.extend(results.iter().map(TestResult::line));
                    out.tests.extend(results);
                }
                out.entries.push(entry);
            }
            Err(why) => log(format!("{}: {why}", op.name)),
        }
        notes.into_iter().for_each(&mut *log);
    }
    out.vars = vars;
    out
}

/// The operations of an API definition, with the workspace a Postman
/// collection carries merged under `ws` (the caller's variables, auth and
/// scripts win; a collection's scripts run before the caller's).
pub fn load_definition(
    text: &str,
    base: Option<&str>,
    ws: &ApiWorkspace,
) -> Result<(Vec<Operation>, ApiWorkspace), crate::api_defs::ApiDefError> {
    let mut merged = postman_workspace(text).unwrap_or_default();
    let collection_auth = serde_json::from_str::<Value>(text)
        .ok()
        .filter(|doc| doc.get("item").is_some())
        .and_then(|doc| read_postman_auth(doc.get("auth")?).err());
    for v in &ws.variables {
        merged.variables.retain(|m| m.name != v.name);
        merged.variables.push(v.clone());
    }
    if ws.auth != ApiAuth::None {
        merged.auth = ws.auth.clone();
    }
    let join = |a: &str, b: &str| {
        [a, b]
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    };
    merged.pre_request_script = join(&merged.pre_request_script, &ws.pre_request_script);
    merged.post_response_script = join(&merged.post_response_script, &ws.post_response_script);
    merged.params = ws.params.clone();
    merged.headers = ws.headers.clone();
    merged.disabled = ws.disabled.clone();
    merged.session = ws.session.clone();
    let url_vars: Vec<(String, String)> = merged
        .variables
        .iter()
        .filter(|v| v.enabled)
        .map(|v| (v.name.clone(), v.value.clone()))
        .collect();
    let mut ops: Vec<Operation> = crate::api_defs::requests_with(text, base, &url_vars)?
        .into_iter()
        .map(Operation::from)
        .collect();
    if let (Some(UnknownAuth(kind)), Some(first)) = (collection_auth, ops.first_mut())
        && merged.auth == ApiAuth::None
    {
        first.notes.push(format!(
            "the collection's {kind} auth is not supported, and no auth is set for the scan: requests without their own are sent signed out"
        ));
    }
    Ok((ops, merged))
}

// --------------------------------------------------------------- scripts

/// Why a script statement was skipped.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ScriptErr(pub String);

impl From<String> for ScriptErr {
    fn from(s: String) -> ScriptErr {
        ScriptErr(s)
    }
}

impl From<&str> for ScriptErr {
    fn from(s: &str) -> ScriptErr {
        ScriptErr(s.to_string())
    }
}

type Res<T> = std::result::Result<T, ScriptErr>;

/// What a script can see and change.
pub struct ScriptRun<'a> {
    pub vars: &'a mut Vars,
    /// The `pm.test`s run, with how each ended.
    pub tests: Vec<(String, TestOutcome)>,
    /// The request: editable before it is sent, read-only after.
    pub request: Option<&'a mut Vec<u8>>,
    /// The response, for a post-response script.
    pub response: Option<&'a [u8]>,
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Template(String),
    Num(f64),
    P(char),
    /// `===`, `==`, `!==`, `!=`, `=>`, `&&`, `||`.
    Op(&'static str),
}

fn lex(src: &str) -> Res<Vec<Tok>> {
    let c: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch.is_ascii_alphabetic() || ch == '_' || ch == '$' {
            let s = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_' || c[i] == '$') {
                i += 1;
            }
            out.push(Tok::Ident(c[s..i].iter().collect()));
        } else if ch.is_ascii_digit() {
            let s = i;
            while i < c.len() && (c[i].is_ascii_digit() || c[i] == '.') {
                i += 1;
            }
            let t: String = c[s..i].iter().collect();
            out.push(Tok::Num(t.parse().map_err(|_| format!("bad number {t}"))?));
        } else if ch == '"' || ch == '\'' || ch == '`' {
            let q = ch;
            i += 1;
            let mut s = String::new();
            loop {
                let Some(&d) = c.get(i) else {
                    return Err("unterminated string".into());
                };
                i += 1;
                if d == q {
                    break;
                }
                if d == '\\' {
                    let e = c.get(i).copied().unwrap_or('\\');
                    i += 1;
                    s.push(match e {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        other => other,
                    });
                } else {
                    s.push(d);
                }
            }
            out.push(if q == '`' {
                Tok::Template(s)
            } else {
                Tok::Str(s)
            });
        } else {
            let rest: String = c[i..c.len().min(i + 3)].iter().collect();
            let op = ["===", "!==", "==", "!=", "=>", "&&", "||"]
                .into_iter()
                .find(|o| rest.starts_with(o));
            match op {
                Some(o) => {
                    i += o.len();
                    out.push(Tok::Op(o));
                }
                None => {
                    i += 1;
                    out.push(Tok::P(ch));
                }
            }
        }
    }
    Ok(out)
}

/// Script source without comments, split into statements at top-level
/// `;` and line ends.
fn statements(src: &str) -> Vec<String> {
    let c: Vec<char> = src.chars().collect();
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut depth, mut i) = (0i32, 0);
    let mut quote: Option<char> = None;
    while i < c.len() {
        let ch = c[i];
        if let Some(q) = quote {
            cur.push(ch);
            if ch == '\\' {
                if let Some(&n) = c.get(i + 1) {
                    cur.push(n);
                    i += 1;
                }
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < c.len() && !(c[i] == '*' && c[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        if depth <= 0 && (ch == ';' || ch == '\n') {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// A value while a script runs: data, or one of the built-in objects
/// (`pm`, `pm.environment`, `JSON`, ...) named by its path.
#[derive(Clone, Debug, PartialEq)]
enum V {
    Data(Value),
    Obj(String),
    /// `pm.expect(value)` and the chain after it; `neg` after `.not`.
    Expect(Value, bool),
    /// `pm.response.to` and the chain after it.
    RespExpect(bool),
}

/// Words of a chai chain that change nothing.
const CHAIN_WORDS: &[&str] = &[
    "to", "be", "been", "is", "that", "which", "and", "has", "have", "with", "at", "of", "same",
    "but", "does", "still", "deep", "nested", "own", "itself",
];

fn assert_err(neg: bool, what: String) -> ScriptErr {
    ScriptErr(format!(
        "AssertionError: expected {}{what}",
        if neg { "not " } else { "" }
    ))
}

fn show(v: &Value) -> String {
    let t = v.to_string();
    if t.chars().count() > 60 {
        format!("{}...", t.chars().take(60).collect::<String>())
    } else {
        t
    }
}

fn as_f64(v: &Value) -> f64 {
    v.as_f64()
        .unwrap_or_else(|| to_text(v).trim().parse().unwrap_or(f64::NAN))
}

fn includes(hay: &Value, needle: &Value) -> bool {
    match (hay, needle) {
        (Value::Array(a), n) => a.contains(n),
        (Value::Object(o), Value::Object(n)) => n.iter().all(|(k, v)| o.get(k) == Some(v)),
        (Value::Object(o), n) => o.contains_key(&to_text(n)),
        (h, n) => to_text(h).contains(&to_text(n)),
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

const OBJECTS: &[&str] = &[
    "pm",
    "pm.environment",
    "pm.variables",
    "pm.collectionVariables",
    "pm.globals",
    "pm.response",
    "pm.response.headers",
    "pm.request",
    "pm.request.headers",
    "postman",
    "JSON",
    "Date",
    "Math",
    "console",
    "crypto",
];

const SCOPES: &[&str] = &[
    "pm.environment",
    "pm.variables",
    "pm.collectionVariables",
    "pm.globals",
];

struct Interp<'r, 'a> {
    run: &'r mut ScriptRun<'a>,
    locals: BTreeMap<String, Value>,
}

struct Parser<'t> {
    t: &'t [Tok],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn eat_p(&mut self, ch: char) -> bool {
        if self.peek() == Some(&Tok::P(ch)) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect_p(&mut self, ch: char) -> Res<()> {
        if self.eat_p(ch) {
            Ok(())
        } else {
            Err(format!("expected '{ch}'").into())
        }
    }
}

fn to_text(v: &Value) -> String {
    scalar(v)
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

fn num(f: f64) -> Value {
    if f.fract() == 0.0 && f.abs() < 9e15 {
        // Whole numbers print without ".0", as JavaScript prints them.
        format!("{f:.0}")
            .parse::<i64>()
            .map_or(Value::Null, Value::from)
    } else {
        serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)
    }
}

impl Interp<'_, '_> {
    fn response_body(&self) -> Vec<u8> {
        self.run
            .response
            .map(crate::subdomains::body_of)
            .unwrap_or_default()
    }

    fn headers_of(raw: &[u8]) -> Vec<(String, String)> {
        util::parse_http(raw).headers
    }

    fn expr(&mut self, p: &mut Parser) -> Res<V> {
        let left = self.cmp(p)?;
        if p.peek() == Some(&Tok::Op("&&")) || p.peek() == Some(&Tok::Op("||")) {
            let and = p.peek() == Some(&Tok::Op("&&"));
            p.i += 1;
            let right = self.expr(p)?;
            let (l, r) = (self.data(left)?, self.data(right)?);
            return Ok(V::Data(if and == truthy(&l) { r } else { l }));
        }
        if p.eat_p('?') {
            let cond = truthy(&self.data(left)?);
            let a = self.expr(p)?;
            p.expect_p(':')?;
            let b = self.expr(p)?;
            return Ok(if cond { a } else { b });
        }
        Ok(left)
    }

    fn cmp(&mut self, p: &mut Parser) -> Res<V> {
        let left = self.sum(p)?;
        let op = match p.peek() {
            Some(Tok::Op(o @ ("===" | "==" | "!==" | "!="))) => *o,
            _ => return Ok(left),
        };
        p.i += 1;
        let right = self.sum(p)?;
        let (l, r) = (self.data(left)?, self.data(right)?);
        let same = l == r || (op.len() == 2 && to_text(&l) == to_text(&r));
        Ok(V::Data(Value::Bool(same == op.starts_with('='))))
    }

    fn sum(&mut self, p: &mut Parser) -> Res<V> {
        let mut acc = self.postfix(p)?;
        while matches!(p.peek(), Some(Tok::P('+' | '-' | '*'))) {
            let Some(Tok::P(op)) = p.peek().cloned() else {
                break;
            };
            p.i += 1;
            let right = self.postfix(p)?;
            let (l, r) = (self.data(acc)?, self.data(right)?);
            acc = V::Data(match (op, &l, &r) {
                ('+', Value::Number(a), Value::Number(b)) => {
                    num(a.as_f64().unwrap_or(0.0) + b.as_f64().unwrap_or(0.0))
                }
                ('+', _, _) => Value::String(to_text(&l) + &to_text(&r)),
                (_, _, _) => {
                    let a = to_text(&l).parse::<f64>().unwrap_or(f64::NAN);
                    let b = to_text(&r).parse::<f64>().unwrap_or(f64::NAN);
                    num(if op == '-' { a - b } else { a * b })
                }
            });
        }
        Ok(acc)
    }

    fn data(&mut self, v: V) -> Res<Value> {
        match v {
            V::Data(d) => Ok(d),
            V::Obj(path) => match path.as_str() {
                "responseBody" => Ok(Value::String(
                    String::from_utf8_lossy(&self.response_body()).into_owned(),
                )),
                other => Err(format!("{other} is not a value").into()),
            },
            V::Expect(..) | V::RespExpect(_) => Ok(Value::Null),
        }
    }

    fn expect_prop(&mut self, val: Value, neg: bool, name: &str) -> Res<V> {
        if CHAIN_WORDS.contains(&name) {
            return Ok(V::Expect(val, neg));
        }
        let (pass, what) = match name {
            "not" => return Ok(V::Expect(val, !neg)),
            "true" => (val == Value::Bool(true), "true".to_string()),
            "false" => (val == Value::Bool(false), "false".to_string()),
            "null" | "undefined" => (val.is_null(), name.to_string()),
            "exist" | "exists" => (!val.is_null(), "to exist".to_string()),
            "ok" => (truthy(&val), "a truthy value".to_string()),
            "empty" => (
                match &val {
                    Value::String(s) => s.is_empty(),
                    Value::Array(a) => a.is_empty(),
                    Value::Object(o) => o.is_empty(),
                    Value::Null => true,
                    _ => false,
                },
                "empty".to_string(),
            ),
            "NaN" => (as_f64(&val).is_nan(), "NaN".to_string()),
            _ => return Err(format!("the assertion .{name} is not supported").into()),
        };
        if pass == neg {
            return Err(assert_err(neg, format!("{} to be {what}", show(&val))));
        }
        Ok(V::Expect(val, neg))
    }

    fn expect_call(&mut self, val: Value, neg: bool, name: &str, args: &[Value]) -> Res<V> {
        let arg = args.first().cloned().unwrap_or(Value::Null);
        let (pass, what) = match name {
            "eql" | "equal" | "equals" | "eq" => (val == arg, format!("to equal {}", show(&arg))),
            "include" | "includes" | "contain" | "contains" => {
                (includes(&val, &arg), format!("to include {}", show(&arg)))
            }
            "above" | "gt" | "greaterThan" => (
                as_f64(&val) > as_f64(&arg),
                format!("to be above {}", show(&arg)),
            ),
            "below" | "lt" | "lessThan" => (
                as_f64(&val) < as_f64(&arg),
                format!("to be below {}", show(&arg)),
            ),
            "least" | "gte" => (
                as_f64(&val) >= as_f64(&arg),
                format!("to be at least {}", show(&arg)),
            ),
            "most" | "lte" => (
                as_f64(&val) <= as_f64(&arg),
                format!("to be at most {}", show(&arg)),
            ),
            "oneOf" => (
                arg.as_array().is_some_and(|a| a.contains(&val)),
                format!("to be one of {}", show(&arg)),
            ),
            "property" => {
                let key = to_text(&arg);
                let got = val.get(&key);
                let pass = match args.get(1) {
                    Some(want) => got == Some(want),
                    None => got.is_some(),
                };
                (pass, format!("to have property {key}"))
            }
            "a" | "an" => {
                let want = to_text(&arg).to_ascii_lowercase();
                (type_name(&val) == want, format!("to be a {want}"))
            }
            "lengthOf" | "length" => {
                let n = match &val {
                    Value::String(s) => s.chars().count(),
                    Value::Array(a) => a.len(),
                    Value::Object(o) => o.len(),
                    _ => 0,
                };
                (
                    serde_json::Number::from(n).as_f64() == Some(as_f64(&arg)),
                    format!("to have length {}", show(&arg)),
                )
            }
            "match" => {
                let pattern = to_text(&arg);
                let pattern = pattern.trim_start_matches('/');
                let pattern = pattern.rsplit_once('/').map_or(pattern, |(p, _)| p);
                let re = regex::Regex::new(pattern)
                    .map_err(|e| ScriptErr(format!("bad pattern: {e}")))?;
                (re.is_match(&to_text(&val)), format!("to match {pattern}"))
            }
            _ => return Err(format!("the assertion .{name}() is not supported").into()),
        };
        if pass == neg {
            return Err(assert_err(neg, format!("{} {what}", show(&val))));
        }
        Ok(V::Expect(val, neg))
    }

    fn resp_prop(&mut self, neg: bool, name: &str) -> Res<V> {
        if CHAIN_WORDS.contains(&name) {
            return Ok(V::RespExpect(neg));
        }
        let code = self.status();
        let (pass, what) = match name {
            "not" => return Ok(V::RespExpect(!neg)),
            "ok" | "success" => ((200..300).contains(&code), "a 2xx status"),
            "error" => (code >= 400, "an error status"),
            "clientError" => ((400..500).contains(&code), "a 4xx status"),
            "serverError" => (code >= 500, "a 5xx status"),
            "info" => ((100..200).contains(&code), "a 1xx status"),
            "redirection" => ((300..400).contains(&code), "a 3xx status"),
            "badRequest" => (code == 400, "status 400"),
            "unauthorized" => (code == 401, "status 401"),
            "forbidden" => (code == 403, "status 403"),
            "notFound" => (code == 404, "status 404"),
            "rateLimited" => (code == 429, "status 429"),
            "json" => (
                serde_json::from_slice::<Value>(&self.response_body()).is_ok(),
                "a JSON body",
            ),
            _ => {
                return Err(format!("the assertion pm.response.to.{name} is not supported").into());
            }
        };
        if pass == neg {
            return Err(assert_err(
                neg,
                format!("the response ({code}) to be {what}"),
            ));
        }
        Ok(V::RespExpect(neg))
    }

    fn resp_call(&mut self, neg: bool, name: &str, args: &[Value]) -> Res<V> {
        let arg = args.first().cloned().unwrap_or(Value::Null);
        let code = self.status();
        let resp = self.run.response.unwrap_or_default().to_vec();
        let (pass, what) = match name {
            "status" => match &arg {
                Value::Number(_) => (
                    as_f64(&arg) == f64::from(code),
                    format!("status {}", show(&arg)),
                ),
                other => {
                    let first = util::parse_http(&resp).first;
                    let reason = first.splitn(3, ' ').nth(2).unwrap_or("").to_string();
                    (
                        reason.eq_ignore_ascii_case(&to_text(other)),
                        format!("status {}", show(other)),
                    )
                }
            },
            "header" => {
                let got = util::get_header(&util::parse_http(&resp).headers, &to_text(&arg));
                let pass = match args.get(1) {
                    Some(want) => got.as_deref() == Some(to_text(want).as_str()),
                    None => got.is_some(),
                };
                (pass, format!("header {}", show(&arg)))
            }
            "body" => {
                let body = String::from_utf8_lossy(&self.response_body()).into_owned();
                let pass = if arg.is_null() {
                    !body.is_empty()
                } else {
                    body == to_text(&arg)
                };
                (pass, "the body".to_string())
            }
            "jsonBody" => {
                let doc = serde_json::from_slice::<Value>(&self.response_body()).ok();
                let pass = match (&doc, args.first()) {
                    (None, _) => false,
                    (Some(_), None) => true,
                    (Some(d), Some(Value::String(path))) => {
                        let found = path.split('.').try_fold(d, |cur, k| match cur {
                            Value::Array(a) => k.parse::<usize>().ok().and_then(|i| a.get(i)),
                            _ => cur.get(k),
                        });
                        match args.get(1) {
                            Some(want) => found == Some(want),
                            None => found.is_some(),
                        }
                    }
                    (Some(d), Some(want)) => includes(d, want),
                };
                (pass, format!("a JSON body with {}", show(&arg)))
            }
            _ => {
                return Err(
                    format!("the assertion pm.response.to.{name}() is not supported").into(),
                );
            }
        };
        if pass == neg {
            return Err(assert_err(
                neg,
                format!("the response ({code}) to have {what}"),
            ));
        }
        Ok(V::RespExpect(neg))
    }

    fn args(&mut self, p: &mut Parser) -> Res<Vec<Value>> {
        let mut out = Vec::new();
        if p.eat_p(')') {
            return Ok(out);
        }
        loop {
            let v = self.expr(p)?;
            out.push(self.data(v)?);
            if p.eat_p(')') {
                return Ok(out);
            }
            p.expect_p(',')?;
        }
    }

    fn primary(&mut self, p: &mut Parser) -> Res<V> {
        let tok = p.peek().cloned().ok_or("unexpected end")?;
        p.i += 1;
        Ok(match tok {
            Tok::Str(s) => V::Data(Value::String(s)),
            Tok::Num(n) => V::Data(num(n)),
            Tok::Template(s) => V::Data(Value::String(self.template(&s)?)),
            Tok::P('(') => {
                let v = self.expr(p)?;
                p.expect_p(')')?;
                v
            }
            Tok::P('!') => {
                let v = self.postfix(p)?;
                V::Data(Value::Bool(!truthy(&self.data(v)?)))
            }
            Tok::P('-') => {
                let v = self.postfix(p)?;
                let d = self.data(v)?;
                V::Data(num(-to_text(&d).parse::<f64>().unwrap_or(f64::NAN)))
            }
            Tok::P('[') => {
                let mut items = Vec::new();
                while !p.eat_p(']') {
                    let v = self.expr(p)?;
                    items.push(self.data(v)?);
                    p.eat_p(',');
                }
                V::Data(Value::Array(items))
            }
            Tok::P('{') => {
                let mut map = Map::new();
                while !p.eat_p('}') {
                    let key = match p.peek().cloned() {
                        Some(Tok::Ident(k) | Tok::Str(k)) => k,
                        _ => return Err("expected an object key".into()),
                    };
                    p.i += 1;
                    p.expect_p(':')?;
                    let v = self.expr(p)?;
                    map.insert(key, self.data(v)?);
                    p.eat_p(',');
                }
                V::Data(Value::Object(map))
            }
            Tok::Ident(id) => match id.as_str() {
                "true" => V::Data(Value::Bool(true)),
                "false" => V::Data(Value::Bool(false)),
                "null" | "undefined" => V::Data(Value::Null),
                "new" => {
                    let Some(Tok::Ident(class)) = p.peek().cloned() else {
                        return Err("expected a class after new".into());
                    };
                    p.i += 1;
                    p.expect_p('(')?;
                    let args = self.args(p)?;
                    match class.as_str() {
                        "Date" if args.is_empty() => V::Obj("new Date".into()),
                        _ => return Err(format!("new {class} is not supported").into()),
                    }
                }
                "responseBody" => V::Obj("responseBody".into()),
                "responseCode" => V::Data(serde_json::json!({ "code": self.status() })),
                "function" => return Err("functions are not supported".into()),
                other if p.peek() == Some(&Tok::P('(')) && !self.locals.contains_key(other) => {
                    p.i += 1;
                    let args = self.args(p)?;
                    V::Data(
                        self.bare_call(other, &args)
                            .ok_or_else(|| format!("{other}() is not defined"))?,
                    )
                }
                other => {
                    if let Some(v) = self.locals.get(other) {
                        V::Data(v.clone())
                    } else if OBJECTS.contains(&other) {
                        V::Obj(other.to_string())
                    } else {
                        return Err(format!("{other} is not defined").into());
                    }
                }
            },
            other => return Err(format!("unexpected {other:?}").into()),
        })
    }

    fn status(&self) -> u16 {
        self.run
            .response
            .and_then(|r| {
                util::parse_http(r)
                    .first
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(0)
    }

    fn template(&mut self, s: &str) -> Res<String> {
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find("${") {
            out.push_str(&rest[..i]);
            let after = &rest[i + 2..];
            let j = after.find('}').ok_or("unterminated ${ in a template")?;
            let toks = lex(&after[..j])?;
            let mut p = Parser { t: &toks, i: 0 };
            let v = self.expr(&mut p)?;
            out.push_str(&to_text(&self.data(v)?));
            rest = &after[j + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn postfix(&mut self, p: &mut Parser) -> Res<V> {
        let mut v = self.primary(p)?;
        loop {
            if p.eat_p('.') {
                let Some(Tok::Ident(name)) = p.peek().cloned() else {
                    return Err("expected a name after '.'".into());
                };
                p.i += 1;
                if p.eat_p('(') {
                    let args = self.args(p)?;
                    v = self.call(v, &name, args)?;
                } else {
                    v = self.prop(v, &name)?;
                }
            } else if p.eat_p('[') {
                let key = self.expr(p)?;
                let key = self.data(key)?;
                p.expect_p(']')?;
                let d = self.data(v)?;
                v = V::Data(match (&d, &key) {
                    (Value::Array(a), Value::Number(n)) => n
                        .as_u64()
                        .and_then(|i| a.get(usize::try_from(i).ok()?))
                        .cloned()
                        .unwrap_or(Value::Null),
                    _ => d.get(to_text(&key)).cloned().unwrap_or(Value::Null),
                });
            } else {
                return Ok(v);
            }
        }
    }

    fn prop(&mut self, v: V, name: &str) -> Res<V> {
        match v {
            V::Expect(val, neg) => self.expect_prop(val, neg, name),
            V::RespExpect(neg) => self.resp_prop(neg, name),
            V::Obj(path) if path == "pm.response" && name == "to" => Ok(V::RespExpect(false)),
            V::Obj(path) => {
                let full = format!("{path}.{name}");
                if OBJECTS.contains(&full.as_str()) {
                    return Ok(V::Obj(full));
                }
                Ok(V::Data(match full.as_str() {
                    "pm.response.code" => Value::from(self.status()),
                    "pm.response.status" => {
                        let first = self
                            .run
                            .response
                            .map(|r| util::parse_http(r).first)
                            .unwrap_or_default();
                        Value::String(first.splitn(3, ' ').nth(2).unwrap_or("").to_string())
                    }
                    "pm.response.responseSize" => Value::from(self.response_body().len()),
                    "pm.request.method" | "pm.request.url" => {
                        let first = self
                            .run
                            .request
                            .as_deref()
                            .map(|r| util::parse_http(r).first)
                            .unwrap_or_default();
                        let mut it = first.split_whitespace();
                        let m = it.next().unwrap_or("").to_string();
                        Value::String(if name == "method" {
                            m
                        } else {
                            it.next().unwrap_or("").to_string()
                        })
                    }
                    "pm.request.body" => {
                        let raw = self.run.request.as_deref().cloned().unwrap_or_default();
                        let at = util::find_head_end(&raw).unwrap_or(raw.len());
                        Value::String(String::from_utf8_lossy(&raw[at..]).into_owned())
                    }
                    "responseBody.length" => Value::from(self.response_body().len()),
                    _ => return Err(format!("{full} is not supported").into()),
                }))
            }
            V::Data(d) => Ok(V::Data(match (name, &d) {
                ("length", Value::String(s)) => Value::from(s.chars().count()),
                ("length", Value::Array(a)) => Value::from(a.len()),
                _ => d.get(name).cloned().unwrap_or(Value::Null),
            })),
        }
    }

    fn arg(args: &[Value], i: usize) -> String {
        args.get(i).map(to_text).unwrap_or_default()
    }

    fn call(&mut self, v: V, name: &str, args: Vec<Value>) -> Res<V> {
        let path = match v {
            V::Expect(val, neg) => return self.expect_call(val, neg, name, &args),
            V::RespExpect(neg) => return self.resp_call(neg, name, &args),
            V::Obj(path) if path == "pm" && name == "expect" => {
                return Ok(V::Expect(
                    args.into_iter().next().unwrap_or(Value::Null),
                    false,
                ));
            }
            V::Obj(path) => path,
            V::Data(d) => {
                return Ok(V::Data(match name {
                    "toString" => Value::String(to_text(&d)),
                    "trim" => Value::String(to_text(&d).trim().to_string()),
                    "toUpperCase" => Value::String(to_text(&d).to_uppercase()),
                    "toLowerCase" => Value::String(to_text(&d).to_lowercase()),
                    "includes" => Value::Bool(match &d {
                        Value::Array(a) => a.contains(args.first().unwrap_or(&Value::Null)),
                        _ => to_text(&d).contains(&Self::arg(&args, 0)),
                    }),
                    "split" => Value::Array(
                        to_text(&d)
                            .split(&Self::arg(&args, 0))
                            .map(|s| Value::String(s.to_string()))
                            .collect(),
                    ),
                    "replace" => Value::String(to_text(&d).replacen(
                        &Self::arg(&args, 0),
                        &Self::arg(&args, 1),
                        1,
                    )),
                    _ => return Err(format!("the method {name}() is not supported").into()),
                }));
            }
        };
        let full = format!("{path}.{name}");
        if let Some(scope) = SCOPES.iter().find(|s| **s == path) {
            let _ = scope;
            return Ok(V::Data(match name {
                "get" => self
                    .run
                    .vars
                    .get(&Self::arg(&args, 0))
                    .map_or(Value::Null, |s| Value::String(s.to_string())),
                "set" => {
                    self.run
                        .vars
                        .set(&Self::arg(&args, 0), &Self::arg(&args, 1));
                    Value::Null
                }
                "unset" => {
                    self.run.vars.unset(&Self::arg(&args, 0));
                    Value::Null
                }
                "has" => Value::Bool(self.run.vars.get(&Self::arg(&args, 0)).is_some()),
                "replaceIn" => Value::String(resolve(&Self::arg(&args, 0), self.run.vars)),
                _ => return Err(format!("{full}() is not supported").into()),
            }));
        }
        Ok(V::Data(match full.as_str() {
            "postman.setEnvironmentVariable" | "postman.setGlobalVariable" => {
                self.run
                    .vars
                    .set(&Self::arg(&args, 0), &Self::arg(&args, 1));
                Value::Null
            }
            "postman.getEnvironmentVariable" | "postman.getGlobalVariable" => self
                .run
                .vars
                .get(&Self::arg(&args, 0))
                .map_or(Value::Null, |s| Value::String(s.to_string())),
            "postman.clearEnvironmentVariable" | "postman.clearGlobalVariable" => {
                self.run.vars.unset(&Self::arg(&args, 0));
                Value::Null
            }
            "pm.response.json" => {
                if self.run.response.is_none() {
                    return Err("pm.response is only there after the request".into());
                }
                serde_json::from_slice(&self.response_body())
                    .map_err(|e| format!("the response is not JSON: {e}"))?
            }
            "pm.response.text" => {
                Value::String(String::from_utf8_lossy(&self.response_body()).into_owned())
            }
            "pm.response.headers.get" => {
                let want = Self::arg(&args, 0);
                let hs = Self::headers_of(self.run.response.unwrap_or_default());
                util::get_header(&hs, &want).map_or(Value::Null, Value::String)
            }
            "pm.response.headers.has" => {
                let hs = Self::headers_of(self.run.response.unwrap_or_default());
                Value::Bool(util::get_header(&hs, &Self::arg(&args, 0)).is_some())
            }
            "pm.request.headers.get" => {
                let hs = Self::headers_of(
                    self.run
                        .request
                        .as_deref()
                        .map_or(&[][..], |r| r.as_slice()),
                );
                util::get_header(&hs, &Self::arg(&args, 0)).map_or(Value::Null, Value::String)
            }
            "pm.request.headers.add" | "pm.request.headers.upsert" | "pm.request.addHeader" => {
                let (k, val) = match args.first() {
                    Some(Value::Object(o)) => (
                        o.get("key").map(to_text).unwrap_or_default(),
                        o.get("value").map(to_text).unwrap_or_default(),
                    ),
                    Some(Value::String(s)) if args.len() == 1 => {
                        let (k, v) = s.split_once(':').unwrap_or((s, ""));
                        (k.trim().to_string(), v.trim().to_string())
                    }
                    _ => (Self::arg(&args, 0), Self::arg(&args, 1)),
                };
                let Some(req) = self
                    .run
                    .request
                    .as_deref_mut()
                    .filter(|_| self.run.response.is_none())
                else {
                    return Err("the request can only be changed before it is sent".into());
                };
                if !k.is_empty() {
                    *req = util::replace_or_add_header(req, &k, &val);
                }
                Value::Null
            }
            "pm.request.headers.remove" | "pm.request.removeHeader" => {
                let Some(req) = self
                    .run
                    .request
                    .as_deref_mut()
                    .filter(|_| self.run.response.is_none())
                else {
                    return Err("the request can only be changed before it is sent".into());
                };
                *req = util::remove_header(req, &Self::arg(&args, 0));
                Value::Null
            }
            "JSON.parse" => serde_json::from_str(&Self::arg(&args, 0))
                .map_err(|e| format!("JSON.parse: {e}"))?,
            "JSON.stringify" => {
                Value::String(args.first().map(Value::to_string).unwrap_or_default())
            }
            "Date.now" => Value::from(util::now_millis()),
            "new Date.toISOString" | "new Date.toJSON" => Value::String(iso_now()),
            "new Date.getTime" | "new Date.valueOf" => Value::from(util::now_millis()),
            "Math.floor" | "Math.round" | "Math.ceil" => {
                let f = Self::arg(&args, 0).parse::<f64>().unwrap_or(f64::NAN);
                num(match name {
                    "floor" => f.floor(),
                    "ceil" => f.ceil(),
                    _ => f.round(),
                })
            }
            "Math.random" => num(f64::from(rand::random::<u32>()) / f64::from(u32::MAX)),
            "crypto.randomUUID" => Value::String(guid()),
            "console.log" | "console.info" | "console.warn" | "console.error" => Value::Null,
            _ => return Err(format!("{full}() is not supported").into()),
        }))
    }

    fn bare_call(&mut self, name: &str, args: &[Value]) -> Option<Value> {
        Some(match name {
            "btoa" => Value::String(util::b64_encode(Self::arg(args, 0).as_bytes())),
            "atob" => Value::String(
                String::from_utf8_lossy(&util::b64_decode(&Self::arg(args, 0)).unwrap_or_default())
                    .into_owned(),
            ),
            "encodeURIComponent" => Value::String(util::encode_url_param(&Self::arg(args, 0))),
            "decodeURIComponent" => Value::String(util::url_decode(&Self::arg(args, 0))),
            "String" => Value::String(Self::arg(args, 0)),
            "Number" | "parseInt" | "parseFloat" => {
                let f = Self::arg(args, 0).trim().parse::<f64>().unwrap_or(f64::NAN);
                num(if name == "parseInt" { f.trunc() } else { f })
            }
            _ => return None,
        })
    }

    fn statement(&mut self, s: &str) -> Res<()> {
        let toks = lex(s)?;
        // `name(...)` for the global functions.
        let mut p = Parser { t: &toks, i: 0 };
        let decl =
            matches!(p.peek(), Some(Tok::Ident(k)) if k == "const" || k == "let" || k == "var");
        if decl {
            p.i += 1;
            let Some(Tok::Ident(name)) = p.peek().cloned() else {
                return Err("expected a name".into());
            };
            p.i += 1;
            p.expect_p('=')?;
            let v = self.value_expr(&mut p)?;
            self.locals.insert(name, v);
        } else if let (Some(Tok::Ident(name)), Some(Tok::P('='))) = (toks.first(), toks.get(1)) {
            if !self.locals.contains_key(name) {
                return Err(format!("{name} is not defined").into());
            }
            let name = name.clone();
            p.i = 2;
            let v = self.value_expr(&mut p)?;
            self.locals.insert(name, v);
        } else {
            self.value_expr(&mut p)?;
        }
        if p.i < toks.len() {
            return Err(format!("unexpected {:?}", toks[p.i]).into());
        }
        Ok(())
    }

    /// An expression whose value is wanted (a built-in object is none).
    fn value_expr(&mut self, p: &mut Parser) -> Res<Value> {
        let v = self.expr(p)?;
        self.data(v).or_else(|e| {
            if e.0.ends_with("is not a value") {
                Ok(Value::Null)
            } else {
                Err(e)
            }
        })
    }
}

/// Run a script in Postman's `pm` dialect. Returns a note for each
/// statement that was skipped (not understood, or failed).
///
/// Understood, one statement per line or `;`:
/// - `const|let|var name = expr` and `name = expr`;
/// - `pm.environment|variables|collectionVariables|globals .get/.set/
///   .unset/.has/.replaceIn`, and the old `postman.setEnvironmentVariable`
///   family;
/// - `pm.response.json()` with `.field`, `["field"]` and `[0]` after it,
///   `.text()`, `.code`, `.status`, `.headers.get(name)`;
///   `responseBody` and `JSON.parse(responseBody)`;
/// - `pm.request.headers.add/upsert({key, value})`, `.remove(name)`,
///   `.get(name)`, `pm.request.method`, `.url`, `.body`;
/// - strings, template strings with `${...}`, numbers, `+`, `-`, `*`,
///   `===`, `!==`, `&&`, `||`, `? :`;
/// - `btoa`, `atob`, `encodeURIComponent`, `decodeURIComponent`,
///   `JSON.stringify`, `Date.now()`, `new Date().toISOString()`,
///   `Math.floor/round/ceil/random`, `crypto.randomUUID()`, `String`,
///   `Number`, `parseInt`, `parseFloat`, and `.toString()`, `.trim()`,
///   `.split()`, `.replace()`, `.includes()`, `.length`.
///
/// Not run: `pm.test`/`pm.expect` (assertions; noted once),
/// `pm.sendRequest`, `if`/loops, functions, `require`.
pub fn run_script(src: &str, run: &mut ScriptRun) -> Vec<String> {
    let mut it = Interp {
        run,
        locals: BTreeMap::new(),
    };
    let mut notes = Vec::new();
    for s in statements(src) {
        if s == "}" || s == "{" || s.starts_with("});") || s == "})" {
            continue;
        }
        if let Some((name, body)) = split_test(&s) {
            let mut outcome = TestOutcome::Passed;
            for st in statements(&body) {
                if let Err(why) = it.statement(&st) {
                    outcome = if why.0.starts_with("AssertionError") {
                        TestOutcome::Failed(why.0)
                    } else {
                        TestOutcome::NotRun(why.0)
                    };
                    break;
                }
            }
            it.run.tests.push((name, outcome));
            continue;
        }
        if s.starts_with("pm.test") || s.starts_with("tests[") {
            it.run.tests.push((
                s.chars().take(40).collect(),
                TestOutcome::NotRun("not understood".into()),
            ));
            continue;
        }
        if let Err(why) = it.statement(&s) {
            if why.0.starts_with("AssertionError") {
                it.run
                    .tests
                    .push((s.chars().take(60).collect(), TestOutcome::Failed(why.0)));
            } else {
                let short: String = s.chars().take(80).collect();
                notes.push(format!("skipped `{short}`: {why}"));
            }
        }
    }
    notes
}

/// How a `pm.test` ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestOutcome {
    Passed,
    /// An assertion failed, with its message.
    Failed(String),
    /// A statement in it was not understood, so it could not be judged.
    NotRun(String),
}

/// One `pm.test` of one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestResult {
    pub operation: String,
    pub name: String,
    pub outcome: TestOutcome,
}

impl TestResult {
    /// One line for a log: `PASS`, `FAIL` or `NOT RUN`, the operation and
    /// the test's name.
    pub fn line(&self) -> String {
        match &self.outcome {
            TestOutcome::Passed => format!("PASS {}: {}", self.operation, self.name),
            TestOutcome::Failed(why) => format!("FAIL {}: {}: {why}", self.operation, self.name),
            TestOutcome::NotRun(why) => format!("NOT RUN {}: {}: {why}", self.operation, self.name),
        }
    }
}

/// `pm.test("name", function () { body })` (or an arrow function): the
/// name and the body.
fn split_test(s: &str) -> Option<(String, String)> {
    let rest = s.strip_prefix("pm.test")?.trim_start().strip_prefix('(')?;
    let toks = lex(rest.split_once(',')?.0).ok()?;
    let name = match toks.as_slice() {
        [Tok::Str(n)] | [Tok::Template(n)] => n.clone(),
        _ => return None,
    };
    let open = s.find('{')?;
    let close = s.rfind('}')?;
    (close > open).then(|| (name, s[open + 1..close].to_string()))
}

#[cfg(test)]
mod tests;
