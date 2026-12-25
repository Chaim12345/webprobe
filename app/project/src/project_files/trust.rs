//! Project files this computer did not save (Burp's "Trust this project").
//!
//! A project file carries settings that act on their own once it is open: an
//! upstream proxy sees all traffic, a listener can take connections from the
//! network, a rule changes every request, a scan goes on. That is what the
//! user wants of their own project, and not of a file someone sent. So the
//! desktop app remembers the projects it saved, and asks before it puts such
//! settings of another one in force ([`risks`]); [`hold_back`] takes them out of
//! force.
//!
//! What was saved is kept on this computer and never in the project: a mark in
//! the file would come along with it. A project counts as known by its path
//! and its id together, so a changed copy that comes back under another path
//! is asked about. One that is put over the known file, with the same id, is
//! not noticed.
//!
//! Only the desktop app asks. A command, the API and a team server put in
//! force what the project says.

use crate::project::held_back::{self, HeldBack, private_collaborator};
use crate::project::{ProjectData, ProjectScanTask, ProjectSessionRule};
use std::path::{Path, PathBuf};
use webprobe_support::sync::Mutex;
use webprobe_upstream::upstream::{UpstreamKind, UpstreamRule};

/// A setting of a project that acts without a further step of the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    UpstreamProxy,
    HostnameOverrides,
    NetworkListeners,
    ListenerRedirects,
    ListenerTls,
    MatchReplace,
    WebSocketRules,
    ResponseModification,
    SessionRules,
    ClientCertificates,
    SavedClientKeys,
    CustomCa,
    CollaboratorServer,
    BrowserSandbox,
    Tasks,
}

impl std::fmt::Display for Risk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Risk::UpstreamProxy => "An upstream proxy, which sees the traffic of all tools",
            Risk::HostnameOverrides => "Host names sent to addresses the project chose",
            Risk::NetworkListeners => "Proxy listeners that other computers can connect to",
            Risk::ListenerRedirects => "Proxy listeners that redirect to another host",
            Risk::ListenerTls => {
                "Proxy listeners with a certificate or TLS protocols the project chose"
            }
            Risk::MatchReplace => "Match and replace rules that are on",
            Risk::WebSocketRules => "WebSocket match and replace rules that are on",
            Risk::ResponseModification => "Changes to the responses the browser gets",
            Risk::SessionRules => "Session handling rules that are on",
            Risk::ClientCertificates => "Client TLS certificates",
            Risk::SavedClientKeys => "Client certificate keys are saved in the project file",
            Risk::CustomCa => "CA certificates to trust servers by",
            Risk::CollaboratorServer => "A private Collaborator server",
            Risk::BrowserSandbox => "The embedded browser runs without its sandbox",
            Risk::Tasks => "Scans and live tasks that are not paused",
        })
    }
}

fn proxied(rule: &UpstreamRule) -> bool {
    rule.enabled && rule.config.kind != UpstreamKind::None
}

/// Whether other computers reach a listener on `bind`. What is not an address
/// of this computer alone counts as reachable.
fn reachable(bind: &str) -> bool {
    let bind = bind.trim().trim_start_matches('[').trim_end_matches(']');
    let loopback = bind
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    !loopback && !bind.eq_ignore_ascii_case("localhost")
}

/// The cookie jar rule every project can have adds nothing of the project's
/// own but its cookies.
fn acts(rule: &ProjectSessionRule) -> bool {
    rule.enabled && !matches!(rule.action.as_str(), "use cookie" | "use cookie jar")
}

fn unfinished(task: &ProjectScanTask) -> bool {
    task.ended.is_none() && !task.paused
}

/// The settings of `data` that would act by themselves.
pub fn risks(data: &ProjectData) -> Vec<Risk> {
    let proxy = &data.proxy;
    let network = data.network.as_ref();
    [
        (
            Risk::UpstreamProxy,
            data.upstream.kind != UpstreamKind::None || data.upstream_rules.iter().any(proxied),
        ),
        (
            Risk::HostnameOverrides,
            data.hostname_resolution.iter().any(|row| row.enabled),
        ),
        (
            Risk::NetworkListeners,
            proxy.listener_all_interfaces
                || proxy
                    .listeners
                    .iter()
                    .any(|l| l.running && reachable(&l.bind)),
        ),
        (Risk::ListenerRedirects, !proxy.redirects.is_empty()),
        // It could name a certificate file of this computer, or switch a
        // TLS protocol off.
        (Risk::ListenerTls, !proxy.listener_tls.is_empty()),
        (
            Risk::MatchReplace,
            data.match_request
                .iter()
                .chain(&data.match_response)
                .any(|rule| rule.enabled),
        ),
        (
            Risk::WebSocketRules,
            proxy.ws_match_replace_rules.iter().any(|rule| rule.enabled),
        ),
        (
            Risk::ResponseModification,
            proxy.response_modification != Default::default(),
        ),
        (Risk::SessionRules, data.session_rules.iter().any(acts)),
        (
            Risk::ClientCertificates,
            !proxy.client_certificates.is_empty(),
        ),
        (Risk::SavedClientKeys, proxy.embed_client_keys),
        (
            Risk::CustomCa,
            network.is_some_and(|n| !n.custom_ca_certificates.is_empty()),
        ),
        (Risk::CollaboratorServer, private_collaborator(data)),
        (
            Risk::BrowserSandbox,
            data.tool_settings.browser_without_sandbox,
        ),
        (
            Risk::Tasks,
            data.tasks.scans.iter().any(unfinished)
                || data.tasks.live_tasks.iter().any(|task| !task.paused),
        ),
    ]
    .into_iter()
    .filter_map(|(risk, found)| found.then_some(risk))
    .collect()
}

/// The settings the project holds back, out of force.
pub fn held(held: &HeldBack) -> Vec<Risk> {
    [
        (Risk::UpstreamProxy, held.upstream.is_some()),
        (Risk::ListenerRedirects, !held.redirects.is_empty()),
        (Risk::ListenerTls, !held.listener_tls.is_empty()),
        (
            Risk::ResponseModification,
            held.response_modification.is_some(),
        ),
        (
            Risk::ClientCertificates,
            !held.client_certificates.is_empty(),
        ),
        (Risk::SavedClientKeys, held.embed_client_keys),
        (Risk::CustomCa, !held.custom_ca_certificates.is_empty()),
        (Risk::CollaboratorServer, held.collaborator_server.is_some()),
        (Risk::BrowserSandbox, held.browser_without_sandbox),
    ]
    .into_iter()
    .filter_map(|(risk, found)| found.then_some(risk))
    .collect()
}

/// Take what [`risks`] lists out of force. What has a switch of its own is
/// switched off and stays to be looked at; the rest goes back to the default
/// and is kept in the project ([`held_back`]).
pub fn hold_back(data: &mut ProjectData) {
    held_back::hold(data);
    for rule in data.upstream_rules.iter_mut().filter(|rule| proxied(rule)) {
        rule.enabled = false;
    }
    for row in &mut data.hostname_resolution {
        row.enabled = false;
    }
    let proxy = &mut data.proxy;
    proxy.listener_all_interfaces = false;
    for listener in proxy.listeners.iter_mut().filter(|l| reachable(&l.bind)) {
        listener.running = false;
    }
    for rule in data
        .match_request
        .iter_mut()
        .chain(&mut data.match_response)
    {
        rule.enabled = false;
    }
    for rule in &mut proxy.ws_match_replace_rules {
        rule.enabled = false;
    }
    for rule in data.session_rules.iter_mut().filter(|rule| acts(rule)) {
        rule.enabled = false;
    }
    for task in data.tasks.scans.iter_mut().filter(|task| unfinished(task)) {
        task.paused = true;
    }
    for task in &mut data.tasks.live_tasks {
        task.paused = true;
    }
}

/// Projects remembered; past that the one saved longest ago is forgotten.
const MAX_KNOWN: usize = 2000;

/// A project this computer saved, or one the user trusts.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Known {
    path: String,
    /// The project's id. Absent for a project from before this list was kept:
    /// whatever id the file has then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
}

impl Known {
    fn new(path: &Path, id: &str) -> Self {
        Self {
            path: resolved(path),
            id: Some(id.to_ascii_lowercase()),
        }
    }

    fn covers(&self, other: &Known) -> bool {
        self.path == other.path && (self.id.is_none() || self.id == other.id)
    }
}

/// One name for a file, however it was typed.
fn resolved(path: &Path) -> String {
    std::fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

fn known_file() -> Option<PathBuf> {
    super::recent_file().map(|file| file.with_file_name("known-projects.json"))
}

fn read(file: &Path) -> Vec<Known> {
    webprobe_support::util::read_text_file_capped(file, webprobe_support::util::MAX_TEXT_FILE_BYTES)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn write(file: &Path, list: &[Known]) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = serde_json::to_string_pretty(list).map_err(std::io::Error::other)?;
    webprobe_support::files::write_atomic(file, text.as_bytes())
}

/// What this process noted: an autosave does not read the list each time, and
/// a list that cannot be written still holds until WebProbe closes.
static NOTED: Mutex<Vec<Known>> = Mutex::new(Vec::new());

/// Whether the project `id` at `path` was saved here, or trusted.
pub fn is_known(path: &Path, id: &str) -> bool {
    let this = Known::new(path, id);
    NOTED.lock().iter().any(|known| known.covers(&this))
        || known_file().is_some_and(|file| read(&file).iter().any(|known| known.covers(&this)))
}

/// Remember the project `id` at `path`: this computer saved it, or the user
/// trusts it.
pub fn note(path: &Path, id: &str) {
    let this = Known::new(path, id);
    let mut noted = NOTED.lock();
    if noted.contains(&this) {
        return;
    }
    noted.push(this.clone());
    let Some(file) = known_file() else { return };
    let mut list = read(&file);
    if list.contains(&this) {
        return;
    }
    list.retain(|known| known.path != this.path);
    list.push(this);
    let extra = list.len().saturating_sub(MAX_KNOWN);
    list.drain(..extra);
    // A list that is not written costs a question at the next start.
    let _ = write(&file, &list);
}

/// The first start of a build that keeps the list: the projects used before
/// are the user's own. Does nothing once there is a list.
pub fn begin(default_project: &Path) {
    let Some(file) = known_file().filter(|file| !file.exists()) else {
        return;
    };
    let used = super::recent_file()
        .map(|recent| super::load_recent(&recent))
        .unwrap_or_default();
    let list: Vec<Known> = used
        .iter()
        .map(Path::new)
        .chain([default_project])
        .filter(|path| path.exists())
        .map(|path| Known {
            path: resolved(path),
            id: None,
        })
        .collect();
    let _ = write(&file, &list);
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
