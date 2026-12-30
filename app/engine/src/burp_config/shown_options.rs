//! Sections of Burp's project options that an extension's export shows and
//! an extension's import does not simply set (#633, `burpSuite()`):
//!
//! - where traffic goes and who it logs in as (upstream and SOCKS proxies,
//!   platform authentication, client certificates), the Collaborator server
//!   and the AI switch: the user decides these, so an import that would
//!   change one says so and leaves it alone. Passwords are written as Burp
//!   writes them in a file without them, [`PROMPT_FOR_PASSWORD`];
//! - the display filters, which the desktop app has and the engine does not.

use super::{PROMPT_FOR_PASSWORD, export_connections, export_platform_auth};
use crate::net::Shared;
use serde_json::{Map, Value, json};
use webprobe_support::sync::Mutex;

/// The display filters in Burp's shapes, as the desktop app has them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DisplayFilters {
    pub http_history: Value,
    pub web_sockets_history: Value,
    pub site_map: Value,
    /// Only the `by_method` of these two is written and read.
    pub logger: Value,
    pub organizer: Value,
}

/// The display filters as the extension bridge sees them, as for Repeater:
/// each frame the desktop applies an import (`imported`, taken once) and
/// then mirrors its own filters into `current`, which is None without a
/// desktop.
#[derive(Default)]
pub struct DisplayFiltersState {
    pub current: Mutex<Option<DisplayFilters>>,
    pub imported: Mutex<Option<Value>>,
}

crate::net::tool_slot!(
    /// [`DisplayFiltersState`] as a tool-state slot of `Shared`.
    pub DisplayFiltersSlot(DisplayFiltersState)
);

/// The display filters slot of `shared`.
pub fn display_filters(shared: &Shared) -> DisplayFiltersSlot {
    shared.tool_state.get_or_insert()
}

/// Where the filters are in the tree, by section and key.
const FILTERS: [(&str, &str); 5] = [
    ("proxy", "http_history_display_filter"),
    ("proxy", "web_sockets_history_display_filter"),
    ("target", "filter"),
    ("logger", "display_filter"),
    ("organiser", "display_filter"),
];

/// Write the desktop's display filters into an export; nothing without a
/// desktop, which has no lists to filter.
pub fn add_display_filters(options: &mut Value, shared: &Shared) {
    let slot = display_filters(shared);
    let Some(filters) = slot.current.lock().clone() else {
        return;
    };
    let values = [
        filters.http_history,
        filters.web_sockets_history,
        filters.site_map,
        filters.logger,
        filters.organizer,
    ];
    for ((section, key), value) in FILTERS.into_iter().zip(values) {
        merge(options, &json!({ section: { key: value } }));
    }
}

/// Hand the display filters of an import to the desktop, which applies them
/// on its next frame. True when it was given any.
pub fn import_display_filters(json: &Value, shared: &Shared, notes: &mut Vec<String>) -> bool {
    let mut found = json!({});
    for (section, key) in FILTERS {
        let path = format!("/{section}/{key}");
        if let Some(value) = at(json, &path) {
            merge(&mut found, &json!({ section: { key: value } }));
        }
    }
    if found == json!({}) {
        return false;
    }
    // The text of the filters that are scripts.
    if let Some(scripts) = at(json, "/bambda") {
        merge(&mut found, &json!({ "bambda": scripts }));
    }
    let slot = display_filters(shared);
    if slot.current.lock().is_none() {
        notes.push("display filters are the desktop app's; ignored".to_string());
        return false;
    }
    let mut waiting = slot.imported.lock();
    // Two imports within one frame: the later one goes over the earlier.
    merge(waiting.get_or_insert_with(|| json!({})), &found);
    true
}

/// Sections an import does not change: the path, and where the user does.
const SHOWN: [(&str, &str); 7] = [
    ("/ai", "the AI settings"),
    (
        "/connections/platform_authentication",
        "Settings > Network > Connections, or a --config-file",
    ),
    (
        "/connections/socks_proxy",
        "Settings > Network > Connections, or a --config-file",
    ),
    (
        "/connections/upstream_proxy",
        "Settings > Network > Connections, or a --config-file",
    ),
    (
        "/misc/collaborator_server/location",
        "the Collaborator tab: a Burp Collaborator server is not supported",
    ),
    ("/misc/scheduled_tasks", "nowhere: WebProbe has none"),
    (
        "/ssl/client_certificates",
        "Settings > Network > TLS, or a --config-file",
    ),
];

/// The sections of [`SHOWN`] as they are now, and what was left out.
fn shown(shared: &Shared) -> (Value, Vec<LeftOut>) {
    let mut notes = Vec::new();
    let mut connections = export_connections(
        &shared.egress.rules.lock(),
        &shared.egress.upstream.lock(),
        &mut notes,
    );
    let auth = crate::net::platform_auth::settings(shared);
    let own_auth = auth != Default::default();
    connections["platform_authentication"] = export_platform_auth(&auth);
    let servers = connections["upstream_proxy"]["servers"].as_array();
    let own_servers = servers.is_some_and(|s| !s.is_empty());
    let own_socks = connections["socks_proxy"]["use_proxy"] == true;
    // Burp reads a project's section only when this is false.
    for (section, own) in [
        ("platform_authentication", own_auth),
        ("upstream_proxy", own_servers),
        ("socks_proxy", own_socks),
    ] {
        connections[section]["use_user_options"] = (!own).into();
    }
    hide_passwords(&mut connections);
    let mut sections = json!({
        "ai": {
            "enabled": crate::ext_ai::ext_ai().configured(),
            "use_user_options": true
        },
        "connections": connections,
        "misc": {
            "collaborator_server": { "location": "", "use_user_config": true },
            "scheduled_tasks": { "tasks": [] }
        }
    });
    let mut left_out: Vec<LeftOut> = (notes.into_iter())
        .map(|note| ("project_options.connections.upstream_proxy", note))
        .collect();
    // Burp's form of a certificate row is not known, and the row would name
    // a private key: a project with any leaves the section out, rather than
    // say that it has none.
    let certificates = shared.egress.client_certs.lock().len();
    if certificates == 0 {
        sections["ssl"] = json!({
            "client_certificates": { "certificates": [], "use_user_options": true }
        });
    } else {
        left_out.push((
            "project_options.ssl.client_certificates",
            format!(
                "ssl.client_certificates left out: {certificates} client certificate(s) are not shown to extensions"
            ),
        ));
    }
    (sections, left_out)
}

/// The section something was left out of, and what to say of it.
pub(crate) type LeftOut = (&'static str, String);

/// Whether an export limited to `paths` asks for `section`, for a part of
/// it or for what it is in.
pub(crate) fn asked_for(section: &str, paths: &[String]) -> bool {
    let keys = |path: &str| -> Vec<String> {
        path.split('.')
            .filter(|key| !key.is_empty())
            .map(str::to_string)
            .collect()
    };
    let section = keys(section);
    paths
        .iter()
        .map(|path| keys(path))
        .any(|path| !path.is_empty() && path.iter().zip(&section).all(|(a, b)| a == b))
}

/// Write the sections of [`SHOWN`] into an export. Returns what was left
/// out, for the event log.
pub(crate) fn add_shown_options(options: &mut Value, shared: &Shared) -> Vec<LeftOut> {
    let (sections, notes) = shown(shared);
    merge(options, &sections);
    notes
}

/// Name each section of [`SHOWN`] that an import would change. A section
/// that says what the export says is no change.
pub fn note_unchanged(json: &Value, shared: &Shared, notes: &mut Vec<String>) {
    let (now, _) = shown(shared);
    for (path, place) in SHOWN {
        let asks = at(json, path)
            .is_some_and(|asked| now.pointer(path).is_none_or(|now| differs(asked, now)));
        if asks {
            let name = path.trim_start_matches('/').replace('/', ".");
            notes.push(format!(
                "{name} is not changed by this import; it is set in {place}"
            ));
        }
    }
}

/// A path at the top level or under `project_options`.
fn at<'a>(json: &'a Value, path: &str) -> Option<&'a Value> {
    json.pointer(path)
        .or_else(|| json.pointer(&format!("/project_options{path}")))
}

/// Whether `asked` says something else than `now`; keys it lacks do not.
fn differs(asked: &Value, now: &Value) -> bool {
    match (asked, now) {
        (Value::Object(asked), Value::Object(now)) => asked
            .iter()
            .any(|(k, v)| now.get(k).is_none_or(|now| differs(v, now))),
        _ => asked != now,
    }
}

/// Put `from`'s keys into `into`, object by object.
fn merge(into: &mut Value, from: &Value) {
    match (into, from) {
        (Value::Object(into), Value::Object(from)) => {
            for (key, value) in from {
                let slot = into.entry(key).or_insert_with(|| Value::Object(Map::new()));
                merge(slot, value);
            }
        }
        (into, from) => *into = from.clone(),
    }
}

/// Every `password` that is set becomes Burp's placeholder for one that the
/// reader has to enter.
fn hide_passwords(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                match v {
                    Value::String(s) if key == "password" => {
                        if !s.is_empty() {
                            *s = PROMPT_FOR_PASSWORD.to_string();
                        }
                    }
                    v => hide_passwords(v),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(hide_passwords),
        _ => {}
    }
}

#[cfg(test)]
#[path = "shown_options_tests.rs"]
mod tests;
