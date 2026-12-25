//! What it takes to send a saved request: which variables and auth are in
//! force, the bytes and the target, the send itself, and an export that
//! carries no secret. The tools and the desktop's API tab both use these, so
//! that a request goes out the same from either.

use serde_json::Value;
use webprobe_support::digest_auth::Challenge;
use webprobe_support::util;

use super::oauth::{OAuthError, access_token, cached_token};
use super::{
    ApiClientError, Auth, Collection, Environment, Folder, Item, OAuth2, ProjectApiClient,
    ReadFile, SavedRequest, export_postman, hide_collection_secrets, scope_refusal,
};
use crate::api_workbench::{Vars, resolve, unresolved};
use crate::net::{Shared, Upstream};

/// The Logger's name for the API client's sends.
pub const TOOL: &str = "API";

/// A request and the folders above it, outermost first.
pub fn find_request<'a>(
    items: &'a [Item],
    id: &str,
    above: &mut Vec<&'a Folder>,
) -> Option<&'a SavedRequest> {
    for item in items {
        match item {
            Item::Request(r) if r.id == id => return Some(r),
            Item::Request(_) => {}
            Item::Folder(f) => {
                above.push(f);
                if let Some(found) = find_request(&f.items, id, above) {
                    return Some(found);
                }
                above.pop();
            }
        }
    }
    None
}

/// Folders and requests under `items`, at any depth.
pub fn counts(items: &[Item]) -> (usize, usize) {
    items
        .iter()
        .fold((0, 0), |(folders, requests), item| match item {
            Item::Request(_) => (folders, requests + 1),
            Item::Folder(f) => {
                let (inner_folders, inner_requests) = counts(&f.items);
                (folders + 1 + inner_folders, requests + inner_requests)
            }
        })
}

/// The environment with this id, or else this name.
pub fn find_environment<'a>(
    section: &'a ProjectApiClient,
    wanted: &str,
) -> Option<&'a Environment> {
    section
        .environments
        .iter()
        .find(|e| e.id == wanted)
        .or_else(|| section.environments.iter().find(|e| e.name == wanted))
}

pub fn active_environment(section: &ProjectApiClient) -> Option<&Environment> {
    let id = section.active_environment_id.as_ref()?;
    section.environments.iter().find(|e| e.id == *id)
}

/// The collection's variables with the environment's over them.
pub fn variables(c: &Collection, env: Option<&Environment>) -> Vars {
    let mut vars = Vars::default();
    for v in c.variables.iter().filter(|v| v.enabled) {
        vars.set(&v.name, &v.value);
    }
    for v in env
        .into_iter()
        .flat_map(|e| &e.variables)
        .filter(|v| v.enabled)
    {
        vars.set(&v.name, &v.value);
    }
    vars
}

/// What a request that inherits gets: the nearest folder that says
/// something, else the collection.
pub fn inherited_auth<'a>(c: &'a Collection, above: &[&'a Folder]) -> &'a Auth {
    above
        .iter()
        .rev()
        .map(|f| &f.auth)
        .find(|a| **a != Auth::Inherit)
        .unwrap_or(&c.auth)
}

/// Auth that cannot be written into the request before it is sent: it takes
/// a token from a server or an answer to its challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendAuth {
    Digest {
        username: String,
        password: String,
    },
    /// With its variables resolved.
    OAuth2(Box<OAuth2>),
}

/// A saved request made ready for the wire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prepared {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub raw: Vec<u8>,
    /// The `{{names}}` nothing answers.
    pub missing: Vec<String>,
    /// What the send still has to do about auth.
    pub signing: Option<SendAuth>,
    /// The environment's id: OAuth 2.0 tokens are kept per environment.
    pub environment: String,
    /// Secrets of the auth, to mask in anything a tool answers.
    pub hidden: Vec<String>,
}

impl Prepared {
    pub fn in_environment(mut self, env: Option<&Environment>) -> Prepared {
        self.environment = env.map(|e| e.id.clone()).unwrap_or_default();
        self
    }
}

/// The secrets the auth in force holds, resolved.
fn auth_secrets(auth: &Auth, vars: &Vars) -> Vec<String> {
    let signing = auth.signing();
    let held: Vec<&str> = match auth {
        Auth::Digest { password, .. } => vec![password],
        Auth::Hmac(c) => vec![&c.key],
        Auth::OAuth2(c) => vec![&c.client_secret, &c.password, &c.refresh_token],
        _ => signing.as_ref().map(|s| s.secrets()).unwrap_or_default(),
    };
    held.into_iter()
        .map(|s| resolve(s, vars))
        .filter(|s| !s.is_empty())
        .collect()
}

/// The bytes and the target of `r`, with `vars` resolved and `inherited`
/// applied where the request inherits.
pub fn prepare(
    r: &SavedRequest,
    inherited: &Auth,
    vars: &Vars,
    read_file: ReadFile<'_>,
) -> Result<Prepared, ApiClientError> {
    let raw = r.to_raw_with(vars, inherited, read_file)?;
    let (https, host, port) = r.destination(vars)?;
    let missing = unresolved(&String::from_utf8_lossy(&raw), vars);
    let auth = match &r.auth {
        Auth::Inherit => inherited,
        own => own,
    }
    .structured();
    let signing = match auth.as_ref() {
        Auth::Digest { username, password } => Some(SendAuth::Digest {
            username: resolve(username, vars),
            password: resolve(password, vars),
        }),
        Auth::OAuth2(c) => Some(SendAuth::OAuth2(Box::new(c.resolved(vars)))),
        _ => None,
    };
    Ok(Prepared {
        https,
        host,
        port,
        raw,
        missing,
        signing,
        environment: String::new(),
        hidden: auth_secrets(&auth, vars),
    })
}

/// One exchange of the bytes as they are.
pub(super) fn wire(shared: &Shared, p: &Prepared) -> Upstream {
    let _tool = crate::net::tool_scope(TOOL);
    if p.https {
        crate::net::send_tls_raw(shared, &p.host, p.port, &p.raw)
    } else {
        crate::net::send_raw(shared, &p.host, p.port, &p.raw)
    }
}

fn status_of(up: &Upstream) -> u16 {
    up.resp
        .as_deref()
        .and_then(|r| util::parse_http(r).status.parse().ok())
        .unwrap_or(0)
}

fn with_header(p: &Prepared, name: &str, value: &str) -> Prepared {
    Prepared {
        raw: util::replace_or_add_header(&p.raw, name, value),
        ..p.clone()
    }
}

fn bearer(p: &Prepared, token: &str) -> Prepared {
    with_header(p, "Authorization", &format!("Bearer {token}"))
}

/// The request again with the answer to the Digest challenge of `up`.
fn digest_answer(p: &Prepared, up: &Upstream, username: &str, password: &str) -> Option<Prepared> {
    if status_of(up) != 401 {
        return None;
    }
    let parts = util::parse_http(up.resp.as_deref()?);
    let challenge = parts
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
        .find_map(|(_, v)| Challenge::parse(v))?;
    let line = util::parse_http(&p.raw).first;
    let mut words = line.split_whitespace();
    let (method, target) = (words.next()?, words.next()?);
    let cnonce = util::hex_encode(&rand::random::<[u8; 8]>());
    let value = challenge.authorization(username, password, method, target, 1, &cnonce);
    Some(with_header(p, "Authorization", &value))
}

/// Send through the same path as the other tools (upstream proxy, session
/// rules, TLS settings, scope), listed in the Logger as [`TOOL`]. Returns
/// what came back and the milliseconds it took. Blocks: not for a UI thread.
/// A token request and a Digest answer are held to the project's scope.
pub fn send(shared: &Shared, p: &Prepared) -> (Upstream, u64) {
    send_with(shared, p, &|next| scope_refusal(shared, next))
}

/// [`send`], with `allow` saying why a further request the auth needs (a
/// token request, a second attempt) is not sent. `p` itself is the
/// caller's to check.
pub fn send_with(
    shared: &Shared,
    p: &Prepared,
    allow: &dyn Fn(&Prepared) -> Option<String>,
) -> (Upstream, u64) {
    let started = std::time::Instant::now();
    let up = match &p.signing {
        None => wire(shared, p),
        Some(SendAuth::Digest { username, password }) => {
            let first = wire(shared, p);
            match digest_answer(p, &first, username, password) {
                Some(again) if allow(&again).is_none() => wire(shared, &again),
                _ => first,
            }
        }
        Some(SendAuth::OAuth2(cfg)) => {
            match access_token(shared, cfg, &p.environment, None, allow) {
                Err(e) => Upstream {
                    error: Some(e.to_string()),
                    ..Upstream::default()
                },
                Ok(token) => {
                    let first = wire(shared, &bearer(p, &token));
                    let renewed = (status_of(&first) == 401)
                        .then(|| {
                            access_token(shared, cfg, &p.environment, Some(&token), allow).ok()
                        })
                        .flatten()
                        .filter(|new| *new != token)
                        .map(|new| bearer(p, &new));
                    match renewed {
                        Some(again) if allow(&again).is_none() => wire(shared, &again),
                        _ => first,
                    }
                }
            }
        }
    };
    let time_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    (up, time_ms)
}

/// `p` with its OAuth 2.0 token written in, getting one if needed. Digest
/// waits for the server's challenge and is left as it is. Blocks.
pub fn authorize(
    shared: &Shared,
    p: &Prepared,
    allow: &dyn Fn(&Prepared) -> Option<String>,
) -> Result<Prepared, OAuthError> {
    match &p.signing {
        Some(SendAuth::OAuth2(cfg)) => {
            let token = access_token(shared, cfg, &p.environment, None, allow)?;
            Ok(bearer(p, &token))
        }
        _ => Ok(p.clone()),
    }
}

/// `p` with the OAuth 2.0 token held in memory written in, if there is one.
/// Sends nothing.
pub fn with_cached_auth(shared: &Shared, p: &Prepared) -> Prepared {
    if let Some(SendAuth::OAuth2(cfg)) = &p.signing
        && let Some(token) = cached_token(shared, cfg, &p.environment)
    {
        return bearer(p, &token);
    }
    p.clone()
}

/// A response's body as the server meant it: chunks joined and the content
/// encoding undone.
pub fn decoded_body(resp: &[u8]) -> Vec<u8> {
    let parts = util::parse_http(resp);
    let mut body = resp[parts.head_len.min(resp.len())..].to_vec();
    if util::get_header(&parts.headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        && let Some((plain, _)) = webprobe_codec::codec::decode_chunked(&body)
    {
        body = plain;
    }
    if let Some(encoding) = util::get_header(&parts.headers, "content-encoding") {
        body = webprobe_codec::codec::decode_content(&body, &encoding);
    }
    body
}

/// The secret variables of every environment as (name, value), the longest
/// value first so that one secret inside another cannot leave a part behind.
pub fn secrets(section: &ProjectApiClient) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = section
        .environments
        .iter()
        .flat_map(|e| &e.variables)
        .filter(|v| v.secret && !v.value.is_empty())
        .map(|v| (v.name.as_str(), v.value.as_str()))
        .collect();
    out.sort_by_key(|(_, value)| std::cmp::Reverse(value.len()));
    out
}

/// `change` applied to every string in `v`.
pub fn rewrite_strings(v: &mut Value, change: &dyn Fn(&str) -> String) {
    match v {
        Value::String(s) => *s = change(s),
        Value::Array(list) => list.iter_mut().for_each(|v| rewrite_strings(v, change)),
        Value::Object(map) => map.values_mut().for_each(|v| rewrite_strings(v, change)),
        _ => {}
    }
}

/// What to say of an export of `c` when [`export_without_secrets`] leaves a
/// secret out that the user has to fill in again.
pub fn export_note(c: &Collection) -> Option<&'static str> {
    let mut hidden = c.clone();
    hide_collection_secrets(&mut hidden, "");
    (hidden != *c).then_some(
        "Secrets in the authentication settings, and in the query of a token or authorization URL, were left out: fill them in after an import, or use {{variables}}",
    )
}

/// A Postman document of `c`. A secret written out literally goes back to
/// being a reference, so the export still works and does not carry the value.
pub fn export_without_secrets(section: &ProjectApiClient, c: &Collection) -> Value {
    // Secrets typed into the newer auth kinds are left out, not referenced.
    let mut hidden = c.clone();
    hide_collection_secrets(&mut hidden, "");
    let mut doc = export_postman(&hidden);
    let secrets = secrets(section);
    rewrite_strings(&mut doc, &|s| {
        secrets.iter().fold(s.to_string(), |out, (name, value)| {
            out.replace(value, &format!("{{{{{name}}}}}"))
        })
    });
    doc
}
