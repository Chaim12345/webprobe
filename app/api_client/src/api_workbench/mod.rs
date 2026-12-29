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
//! - **Pre-request and post-response scripts**, in JavaScript with
//!   Postman's `pm` API: see [`scripts`]. They run from the outside in
//!   (collection, workspace, folders, then the request's own), and the variables they set carry
//!   on to the requests after them, so a login request's post-response
//!   script can hand its token to every request that follows.
//!
//! Requests run in definition order, like Postman's collection runner.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use webprobe_support::util;

pub mod scripts;
mod sending;
pub mod session;

use scripts::{Answer, NoSending, ScriptPort, ScriptRules};
pub use scripts::{ScriptErr, TestOutcome, TestResult};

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
        /// ES256, ES384, ES512 or EdDSA.
        #[serde(default = "hs256")]
        algorithm: String,
        /// The HMAC secret, or for RS/PS/ES the PEM private key (PKCS#8,
        /// or PKCS#1 for RSA). ES512 and EdDSA take a P-521 or Ed25519 key
        /// as PEM or JWK.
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
    // The names are upper case but for EdDSA (RFC 8037).
    let alg = match algorithm.trim() {
        a if a.eq_ignore_ascii_case("EdDSA") => "EdDSA".to_string(),
        a => a.to_ascii_uppercase(),
    };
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
    } else if matches!(alg.as_str(), "ES512" | "EdDSA") {
        // ring, which signs the others, has no P-521; these two go through
        // the JWT editor's key code.
        webprobe_support::jose::parse_key(&String::from_utf8_lossy(secret))
            .and_then(|key| key.sign(&alg, signing_input.as_bytes()))
            .map_err(|e| ScriptErr(e.0))?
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
    /// The scripts of the collection being run, which run before the
    /// workspace's own: see [`load_definition`].
    #[serde(skip)]
    pub collection_scripts: CollectionScripts,
    /// Hosts a script may send to (`pm.sendRequest`) beside those of the
    /// operations. A project's scope decides instead, if it has one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_hosts: Vec<String>,
    /// Hold scripts to those hosts whatever the project's scope: for a caller
    /// with a narrower scope of its own.
    #[serde(skip)]
    pub only_script_hosts: bool,
    /// Names of the operations left out of the scan ("GET /pets/{id}").
    #[serde(default)]
    pub disabled: BTreeSet<String>,
    /// Keeping the credential fresh during the audit: see [`session`].
    #[serde(default, skip_serializing_if = "SessionRefresh::is_default")]
    pub session: SessionRefresh,
}

/// Collection-level scripts, each a program of its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectionScripts {
    pub pre_request: Vec<String>,
    pub post_response: Vec<String>,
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
    /// The operation's own scripts (a Postman item's folders', then its own).
    pub pre_request_scripts: Vec<String>,
    pub post_response_scripts: Vec<String>,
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
            pre_request_scripts: r.pre_request_scripts,
            post_response_scripts: r.post_response_scripts,
            notes,
        }
    }
}

/// The scripts to run: the collection's, the workspace's, the operation's.
fn in_order<'a>(
    collection: &'a [String],
    workspace: &'a str,
    operation: &'a [String],
) -> impl Iterator<Item = &'a str> {
    collection
        .iter()
        .map(String::as_str)
        .chain([workspace])
        .chain(operation.iter().map(String::as_str))
        .filter(|s| !s.trim().is_empty())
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
    let rules = ScriptRules::default();
    prepare_within(op, ws, vars, &rules, &mut NoSending, notes)
}

/// [`prepare`], its scripts held to `rules` and sending through `port`.
fn prepare_within(
    op: &Operation,
    ws: &ApiWorkspace,
    vars: &mut Vars,
    rules: &ScriptRules,
    port: &mut dyn ScriptPort,
    notes: &mut Vec<String>,
) -> Vec<u8> {
    let mut raw = op.raw.clone();
    notes.extend(op.notes.iter().map(|n| format!("{}: {n}", op.name)));
    let list = in_order(
        &ws.collection_scripts.pre_request,
        &ws.pre_request_script,
        &op.pre_request_scripts,
    );
    for script in list {
        let mut out = scripts::run_script(script, vars, &mut raw, None, rules, port);
        notes.extend(
            out.take_remarks()
                .into_iter()
                .chain(out.ended.map(|why| format!("pre-request script: {why}")))
                .map(|n| format!("{}: {n}", op.name)),
        );
        notes.extend(out.tests.into_iter().map(|(name, outcome)| {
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
    let answer = Answer::from(response);
    after_within(
        op,
        ws,
        vars,
        (request, &answer),
        &ScriptRules::default(),
        &mut NoSending,
        notes,
    )
}

/// [`after`], its scripts held to `rules` and sending through `port`.
fn after_within(
    op: &Operation,
    ws: &ApiWorkspace,
    vars: &mut Vars,
    (request, answer): (&[u8], &Answer),
    rules: &ScriptRules,
    port: &mut dyn ScriptPort,
    notes: &mut Vec<String>,
) -> Vec<TestResult> {
    let mut results = Vec::new();
    let mut request = request.to_vec();
    let list = in_order(
        &ws.collection_scripts.post_response,
        &ws.post_response_script,
        &op.post_response_scripts,
    );
    for script in list {
        let mut out = scripts::run_script(script, vars, &mut request, Some(answer), rules, port);
        results.extend(
            out.take_results()
                .into_iter()
                .map(|(name, outcome)| TestResult {
                    operation: op.name.clone(),
                    name,
                    outcome,
                }),
        );
        let remarks = out.take_remarks();
        notes.extend(remarks.into_iter().map(|n| format!("{}: {n}", op.name)));
    }
    results
}

/// The Logger's name for what the scripts of an API scan send.
const TOOL: &str = "API";

/// What [`run_operations`] did.
#[derive(Default)]
pub struct ApiRun {
    /// The operations' baselines, ready to audit.
    pub entries: Vec<crate::net::HistEntry>,
    /// Every post-response `pm.test`, in order.
    pub tests: Vec<TestResult>,
    /// The variables as the last operation left them.
    pub vars: Vars,
    /// Operations not sent because the scope excludes them.
    pub left_out: usize,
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

/// The log's line for an operation that is not sent.
fn left_out(op: &Operation) -> String {
    format!("{}: left out, the scope excludes it", op.name)
}

/// Whether an exclude rule names what `raw` asks for.
fn excluded(shared: &crate::net::Shared, https: bool, raw: &[u8]) -> bool {
    let host = util::get_header(&util::parse_http(raw).headers, "Host").unwrap_or_default();
    let (host, port) = crate::net::split_h_p(&host, if https { 443 } else { 80 });
    crate::crawl::excluded(shared, &crate::net::request_url(&host, port, https, raw))
}

/// Send each enabled operation in order for its baseline, running its
/// scripts around it, and return what was recorded, ready to audit. Each
/// operation that could not be sent, each script note and each variable
/// still unresolved goes to `log`. An operation that an exclude rule of the
/// scope names is not sent, nor returned. Before each operation `go_on` says
/// whether to send it and the ones after it.
pub fn run_operations(
    shared: &std::sync::Arc<crate::net::Shared>,
    ops: &[Operation],
    ws: &ApiWorkspace,
    go_on: &dyn Fn() -> bool,
    log: &mut dyn FnMut(String),
) -> ApiRun {
    let mut vars = Vars::from_workspace(ws);
    let hosts = sending::script_hosts(shared, ops, ws, &vars);
    let mut out = ApiRun::default();
    for op in enabled(ops, ws) {
        if !go_on() {
            break;
        }
        let mut notes = Vec::new();
        let rules = ScriptRules::default().named(&op.name);
        let raw = sending::with_port(shared, &hosts, TOOL, |port| {
            prepare_within(op, ws, &mut vars, &rules, port, &mut notes)
        });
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
        if excluded(shared, op.https, &raw) {
            out.left_out += 1;
            // What its scripts said is told as for the others.
            notes.push(left_out(op));
            notes.into_iter().for_each(&mut *log);
            continue;
        }
        match crate::crawl::fetch_request(shared, op.https, &raw) {
            Ok(entry) => {
                if let Some(resp) = entry.resp_raw.as_deref() {
                    let sent = entry.req_raw.to_vec();
                    let answer = Answer {
                        raw: resp.into(),
                        time_ms: entry
                            .timing
                            .and_then(|t| t.end_nanos)
                            .map(|n| n / 1_000_000),
                    };
                    let results = sending::with_port(shared, &hosts, TOOL, |port| {
                        let exchange = (sent.as_slice(), &answer);
                        after_within(op, ws, &mut vars, exchange, &rules, port, &mut notes)
                    });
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
    // Read as the definition itself is: past a byte order mark.
    let text = text.trim_start_matches('\u{feff}');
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
    merged.collection_scripts = CollectionScripts {
        pre_request: vec![std::mem::replace(
            &mut merged.pre_request_script,
            ws.pre_request_script.clone(),
        )],
        post_response: vec![std::mem::replace(
            &mut merged.post_response_script,
            ws.post_response_script.clone(),
        )],
    };
    merged.params = ws.params.clone();
    merged.headers = ws.headers.clone();
    merged.disabled = ws.disabled.clone();
    merged.session = ws.session.clone();
    merged.script_hosts = ws.script_hosts.clone();
    merged.only_script_hosts = ws.only_script_hosts;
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

#[cfg(test)]
mod tests;
