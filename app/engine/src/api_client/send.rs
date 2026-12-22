//! What it takes to send a saved request: which variables and auth are in
//! force, the bytes and the target, the send itself, and an export that
//! carries no secret. The tools and the desktop's API tab both use these, so
//! that a request goes out the same from either.

use serde_json::Value;
use webprobe_support::util;

use super::{
    ApiClientError, Auth, Collection, Environment, Folder, Item, ProjectApiClient, ReadFile,
    SavedRequest, export_postman,
};
use crate::api_workbench::{Vars, unresolved};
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

/// A saved request made ready for the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub raw: Vec<u8>,
    /// The `{{names}}` nothing answers.
    pub missing: Vec<String>,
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
    Ok(Prepared {
        https,
        host,
        port,
        raw,
        missing,
    })
}

/// Send through the same path as the other tools (upstream proxy, session
/// rules, TLS settings, scope), listed in the Logger as [`TOOL`]. Returns
/// what came back and the milliseconds it took. Blocks: not for a UI thread.
pub fn send(shared: &Shared, p: &Prepared) -> (Upstream, u64) {
    let started = std::time::Instant::now();
    let up = {
        let _tool = crate::net::tool_scope(TOOL);
        if p.https {
            crate::net::send_tls_raw(shared, &p.host, p.port, &p.raw)
        } else {
            crate::net::send_raw(shared, &p.host, p.port, &p.raw)
        }
    };
    let time_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    (up, time_ms)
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

/// A Postman document of `c`. A secret written out literally goes back to
/// being a reference, so the export still works and does not carry the value.
pub fn export_without_secrets(section: &ProjectApiClient, c: &Collection) -> Value {
    let mut doc = export_postman(c);
    let secrets = secrets(section);
    rewrite_strings(&mut doc, &|s| {
        secrets.iter().fold(s.to_string(), |out, (name, value)| {
            out.replace(value, &format!("{{{{{name}}}}}"))
        })
    });
    doc
}
