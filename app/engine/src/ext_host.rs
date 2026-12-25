// Montoya-shaped extension host.
// Path A (2026-11-15): Burp extensions are in-process plugins that hook the
// message pipeline through the Montoya API (ProxyRequestHandler /
// ProxyResponseHandler). WebProbe is a self-contained Rust binary, so the
// same hook surface is expressed as Rust traits and runs in-process.
// Path B: real Burp Montoya .jar extensions load through a sidecar JVM
// bridge (sidecar/MontoyaBridge.java and the files beside it, compiled
// once per version into a cached class directory) that runs the extension
// against the Montoya
// API jar the resource resolver finds and speaks JSON lines over
// stdin/stdout.

/// What an extension wants done with a message (Montoya's
/// ProxyRequestReceived / ProxyResponseReceived action).
// The extension SDK vocabulary lives in webprobe_support::ext (L8, #38);
// re-exported so crate::ext_host paths keep working.
pub use webprobe_support::ext::*;
pub struct LoadedExtension {
    pub enabled: bool,
    pub hooks: Arc<dyn ProxyHooks>,
    /// Where it was installed from, for extensions the user added (saved
    /// in the extension list); None for built-in / test-hook extensions.
    pub source: Option<webprobe_support::ext::Installed>,
    /// How it was started, so an auto-reload starts it the same way.
    pub launch: Launch,
}

/// How an extension was started: at startup (no UI opened yet) and in a
/// headless run (#1002 review).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Launch {
    pub startup: bool,
    pub headless: bool,
}

impl LoadedExtension {
    pub fn new(hooks: impl ProxyHooks + 'static) -> Self {
        Self {
            enabled: true,
            hooks: Arc::new(hooks),
            source: None,
            launch: Launch::default(),
        }
    }
}

impl crate::net::ExtHookSource for ExtensionHost {
    fn active_hooks(&self) -> Vec<Arc<dyn webprobe_support::ext::ProxyHooks>> {
        self.active()
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

/// The enabled extensions' hooks on this `Shared`, in host order.
/// The keys of an extension hotkey as modifiers and a key name.
pub fn hotkey_chord(keys: &str) -> Option<webprobe_support::hotkey::Chord> {
    webprobe_support::hotkey::parse(keys)
}

pub fn active_hooks(
    shared: &crate::net::Shared,
) -> Vec<Arc<dyn webprobe_support::ext::ProxyHooks>> {
    shared.ext_hooks.lock().active_hooks()
}

/// Whether the extension that calls through the link at `link` is in the list,
/// switched on or not. One that is being started is not yet.
pub fn is_listed(shared: &crate::net::Shared, link: usize) -> bool {
    // Not `with_host`, as in `scope_changed`.
    let mut source = shared.ext_hooks.lock();
    let host = source.as_any_mut().downcast_mut::<ExtensionHost>();
    host.is_some_and(|host| {
        host.extensions
            .iter()
            .any(|ext| ext.hooks.calls_through() == Some(link))
    })
}

/// Run `f` with the extension host a `Shared` carries, installing an empty
/// host on first use (the host lived on `Shared` itself before L8).
pub fn with_host<R>(shared: &crate::net::Shared, f: impl FnOnce(&mut ExtensionHost) -> R) -> R {
    let mut g = shared.ext_hooks.lock();
    if g.as_any_mut().downcast_mut::<ExtensionHost>().is_none() {
        *g = Box::new(ExtensionHost::default());
    }
    f(g.as_any_mut()
        .downcast_mut::<ExtensionHost>()
        .expect("installed above"))
}

/// The Target scope changed through WebProbe's own UI (the scope editor,
/// "Add to scope" / "Remove from scope" menu items): tell every running
/// extension's scope change handlers. Call it with no scope lock held.
pub fn scope_changed(shared: &crate::net::Shared) {
    // Not `with_host`: that installs an empty host when none exists, and
    // the scanner's budgeted transport then reads the host as present.
    for h in active_hooks(shared) {
        h.scope_changed();
    }
}

/// `added` came to the issue list: the extensions' audit issue handlers are
/// told (#1857). Not under the issue list's lock.
pub fn issues_added(shared: &crate::net::Shared, added: &[webprobe_support::issues::ScanIssue]) {
    let extensions = active_hooks(shared);
    if added.is_empty() || extensions.is_empty() {
        return;
    }
    let mut origins = IssueOrigins::new(shared);
    let added: Vec<_> = added.iter().map(|i| issue_json(i, &mut origins)).collect();
    for hooks in extensions {
        hooks.issues_added(&added);
    }
}

/// Where the hosts of WebProbe's own issues are, which name no scheme or port:
/// as last seen in the history or by the crawler.
pub struct IssueOrigins<'a> {
    shared: &'a crate::net::Shared,
    known: std::collections::HashMap<String, String>,
}

impl<'a> IssueOrigins<'a> {
    pub fn new(shared: &'a crate::net::Shared) -> Self {
        IssueOrigins {
            shared,
            known: Default::default(),
        }
    }

    /// The URL an issue is at (Montoya `AuditIssue.baseUrl()`).
    pub fn url(&mut self, i: &webprobe_support::issues::ScanIssue) -> String {
        if let Some(url) = &i.base_url {
            return url.clone();
        }
        let shared = self.shared;
        let origin = self.known.entry(i.host.clone()).or_insert_with(|| {
            let rows = [&shared.history, &shared.crawl.items];
            let seen = rows.into_iter().find_map(|rows| {
                let which = webprobe_session::history::Which::All;
                let newest = rows.newest(which, 1, |e| e.host().eq_ignore_ascii_case(&i.host));
                newest.into_iter().next()
            });
            seen.map_or_else(
                || format!("https://{}", i.host),
                |e| HttpService::new(&i.host, e.port, e.https).origin(),
            )
        });
        format!("{origin}{}", i.path)
    }
}

/// An issue as the bridge builds an `AuditIssue` from it. Its messages stay
/// here until the extension asks for them, by the id (#1857).
pub fn issue_json(
    i: &webprobe_support::issues::ScanIssue,
    origins: &mut IssueOrigins,
) -> serde_json::Value {
    let (detail, remediation) = webprobe_support::issues::detail_and_remediation(&i.detail);
    serde_json::json!({
        "id": i.id, "name": i.name, "detail": detail, "remediation": remediation,
        "severity": if i.false_positive { "false positive" } else { i.sev.as_str() },
        "confidence": i.confidence, "type": i.type_id, "baseUrl": origins.url(i),
    })
}

/// `removed` left the issue list: what no other issue there says is news again
/// to the scan checks that reported it (#1854). Not under the issue list's lock.
pub fn issues_removed(
    shared: &crate::net::Shared,
    removed: &[webprobe_support::issues::ScanIssue],
) {
    // Only an extension's issue has a URL of its own.
    fn at(issue: &webprobe_support::issues::ScanIssue) -> Option<(&str, &str)> {
        let url = issue.base_url.as_deref()?;
        Some((url.split(['?', '#']).next().unwrap_or(url), &issue.name))
    }
    let gone: std::collections::BTreeSet<(&str, &str)> = removed.iter().filter_map(at).collect();
    if gone.is_empty() {
        return;
    }
    let gone: Vec<(String, String)> = {
        let listed = shared.issues.lock();
        let still_there: std::collections::BTreeSet<(&str, &str)> = (listed.iter())
            .filter_map(at)
            .filter(|key| gone.contains(key))
            .collect();
        (gone.iter())
            .filter(|key| !still_there.contains(*key))
            .map(|(url, name)| (url.to_string(), name.to_string()))
            .collect()
    };
    if !gone.is_empty() {
        for hooks in active_hooks(shared) {
            hooks.issues_removed(&gone);
        }
    }
}

/// Registry the proxy pipeline runs. Extensions run in registration order;
/// the first Drop verdict stops the chain and the message.
#[derive(Default)]
pub struct ExtensionHost {
    pub extensions: Vec<LoadedExtension>,
    /// Remembered extensions that failed to load this session (no `java`,
    /// a moved jar): kept so saving the list does not forget them.
    pub not_loaded: Vec<webprobe_support::ext::Installed>,
    /// Raw entries from extensions.json this build does not understand (a
    /// kind or fields a newer build wrote), kept verbatim so saving the
    /// list does not drop them (F-25). Same idea as `not_loaded`, which
    /// holds entries this build understands but could not start.
    pub unknown_entries: Vec<serde_json::Value>,
    /// extensions.json existed at startup but could not be read or
    /// parsed: the host then holds less than the file, and every save is
    /// refused until the user fixes or removes the file (F-25 review).
    pub load_error: Option<String>,
    /// The startup load is still starting extensions in the background:
    /// a save now would write only the entries started so far and drop
    /// the rest, so every save is refused until it finishes (F-25 review).
    pub startup_loading: bool,
    /// The project's saved extension data (Montoya `extensionData()`), by
    /// extension key ([`extension_key`]): handed to an extension when it
    /// starts and kept for extensions not running now.
    pub saved_data: std::collections::BTreeMap<String, serde_json::Value>,
}

/// The key an extension's saved data is filed under in the project: where
/// it was installed from, else its name.
pub fn extension_key(e: &LoadedExtension) -> String {
    e.source
        .as_ref()
        .map(|s| s.source.trim().to_string())
        .unwrap_or_else(|| e.hooks.extension_name().to_string())
}

impl ExtensionHost {
    /// Every extension's data for the project file: the running ones' live
    /// data over what the project had.
    pub fn data_to_save(&self) -> std::collections::BTreeMap<String, serde_json::Value> {
        let mut out = self.saved_data.clone();
        for e in &self.extensions {
            if let Some(d) = e.hooks.extension_data() {
                out.insert(extension_key(e), d);
            }
        }
        out
    }

    /// The session's history and issues are now another project's: scan
    /// checks compare with none of the old issues, and start anew on each
    /// host (#1854).
    pub fn project_opened(&self) {
        for e in &self.extensions {
            e.hooks.project_opened();
        }
    }

    /// A project was loaded: keep its data and give each running extension
    /// its own (an empty object when the project has none for it).
    pub fn restore_data(&mut self, data: std::collections::BTreeMap<String, serde_json::Value>) {
        self.project_opened();
        for e in &self.extensions {
            if e.hooks.extension_data().is_some() || data.contains_key(&extension_key(e)) {
                e.hooks.restore_data(
                    data.get(&extension_key(e))
                        .unwrap_or(&serde_json::json!({})),
                );
            }
        }
        self.saved_data = data;
    }

    /// The enabled extensions that run, in order. Callers run hooks on this snapshot
    /// with the host unlocked, so one slow extension does not hold up every
    /// other connection waiting for the registry.
    pub fn active(&self) -> Vec<Arc<dyn ProxyHooks>> {
        self.extensions
            .iter()
            .filter(|e| e.enabled && e.hooks.run_state() == RunState::Running)
            .map(|e| Arc::clone(&e.hooks))
            .collect()
    }

    pub fn run_request_hooks(
        &self,
        svc: &HttpService,
        method: &str,
        path: &str,
        req: &mut Vec<u8>,
    ) -> bool {
        run_request_hooks(&self.active(), svc, method, path, req)
    }

    pub fn run_response_hooks(
        &self,
        svc: &HttpService,
        method: &str,
        path: &str,
        resp: &mut Vec<u8>,
    ) -> bool {
        run_response_hooks(&self.active(), svc, method, path, resp)
    }
}

/// Built-in example (QA hook WEBPROBE_EXT_TEST): adds an X-WebProbe-Extension
/// header to every request, so the pipeline run is observable in history.
pub struct ExampleHeaderExtension;

impl ProxyHooks for ExampleHeaderExtension {
    fn extension_name(&self) -> &str {
        "Example header add"
    }
    fn hooks_registered(&self) -> &'static str {
        "ProxyRequestHandler"
    }
    fn handle_request_received(
        &self,
        _svc: &crate::ext_host::HttpService,
        _method: &str,
        _path: &str,
        req: &mut Vec<u8>,
    ) -> ProxyAction {
        *req =
            webprobe_support::util::replace_or_add_header(req, "X-WebProbe-Extension", "example");
        ProxyAction::Continue
    }
}

// ---------- Path B: sidecar JVM for real Montoya .jar extensions ----------

use std::io::BufReader;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use webprobe_intruder::byte_text;
use webprobe_support::sync::Mutex;

use crate::ext_lane::{Caller, Lanes, Progress, Refused};
use crate::ext_life::Life;
use crate::ext_pipe::BridgeLink;

/// How long a Montoya handler may take on one message; past it the message
/// passes through unchanged. Counted from when the handler gets it, without
/// the time the handler waits for WebProbe (`ext_lane`).
const HOOK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// A handler that has not returned after this many times that hangs, and its
/// bridge is stopped (its hooks then pass everything through). One that
/// answers late is slow, and goes on for as long as it does answer.
const HANGS_AFTER: u32 = 3;

/// A message that has waited this long for its handler is worth a line.
const LONG_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The level of an event that is WebProbe's own and not the extension's.
pub const OWN_EVENT: &str = "webprobe";
/// The level of the event that an extension has stopped.
pub const STOPPED_EVENT: &str = "webprobe-stopped";

/// In the path of an extension whose bridge puts time stamps in its replies.
#[cfg(test)]
const TRACED_EXTENSION: &str = "wp-stage-traced";

/// The bridge's lanes (`MontoyaBridge.lane`, same mapping): messages of one
/// lane run one at a time in arrival order, lanes run side by side, so an
/// active scan check waiting for its requests does not hold up proxied
/// messages. WebProbe itself does not serialise more than this: Burp calls
/// HTTP handlers on the caller's thread without a lock (burp.Zbpp.Zc and
/// Zb; its lock guards only `refresh`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lane {
    /// The start-up ping (and anything without a lane of its own).
    Ping,
    /// HTTP and Proxy handlers ("request", "response").
    Http,
    Active,
    Passive,
    /// Context menus and message editors.
    Ui,
    Intruder,
    Ws,
    Session,
}

impl Lane {
    fn of(kind: &str) -> Lane {
        match kind {
            "request" | "response" => Lane::Http,
            "scan-active" => Lane::Active,
            "scan-passive" => Lane::Passive,
            "menu" | "menu-invoke" | "hotkey" | "editors" | "editor-get" => Lane::Ui,
            "intruder-generate" | "intruder-process" => Lane::Intruder,
            "ws-open" | "ws-message" | "ws-close" => Lane::Ws,
            "session-action" => Lane::Session,
            _ => Lane::Ping,
        }
    }
}

/// Callers waiting for the bridge, by request id (the pong goes to id 0):
/// the reader thread routes each reply, and each "scan-" call by the
/// `scan` it names, to its caller, so no lock is held across a round trip.
#[derive(Default)]
struct Router {
    pending: std::collections::HashMap<u64, std::sync::mpsc::Sender<serde_json::Value>>,
    /// The bridge closed stdout: nothing more will be routed.
    closed: bool,
}

/// How many message handlers an extension has at each stage, as its bridge
/// last said. The bridge's own lists decide; it tells every change and waits
/// for the answer before a registration returns, so a handler registered when
/// an exchange begins is counted here. None until the first word: then every
/// message is sent.
#[derive(Clone, Copy, Default)]
struct HandlerCounts(Option<StageCounts>);

#[derive(Clone, Copy)]
struct StageCounts {
    http: u64,
    proxy_request: u64,
    proxy_response: u64,
}

impl HandlerCounts {
    /// From the bridge's `handlers` call. A count it does not give is not
    /// known to be zero.
    fn told(args: &serde_json::Value) -> Self {
        let count = |key: &str| args[key].as_u64().unwrap_or(1);
        HandlerCounts(Some(StageCounts {
            http: count("http"),
            proxy_request: count("proxyRequest"),
            proxy_response: count("proxyResponse"),
        }))
    }

    /// Whether the extension is known to have an HTTP handler.
    fn has_http(self) -> bool {
        self.0.is_some_and(|counts| counts.http > 0)
    }

    /// Whether a handler waits for a "request" or "response" at this stage
    /// (`JavaSidecar::run` says which stages there are).
    fn any(self, kind: &str, stage: Option<&str>) -> bool {
        let Some(counts) = self.0 else { return true };
        let proxy = if kind == "request" {
            counts.proxy_request
        } else {
            counts.proxy_response
        };
        match stage {
            Some("proxy" | "received" | "send") => proxy > 0,
            Some("http") => counts.http > 0,
            _ => proxy > 0 || counts.http > 0,
        }
    }
}

/// What a bridged extension may ask of WebProbe: `Http.sendRequest`
/// (through WebProbe's sender, so upstream proxy and session settings
/// apply) and `Logging.raise*Event` (the event log).
/// `Http.sendRequest` through WebProbe's sender.
pub type HostSend =
    Box<dyn Fn(&HttpService, &[u8], Option<&SendOpts>) -> Result<Sent, String> + Send + Sync>;

/// What an extension's send got back: the response, and when the request
/// went out and how long the response took (Montoya `timingData()`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub response: Vec<u8>,
    pub timing: Option<webprobe_support::hist::Timing>,
    /// The request the HTTP handlers sent and the annotations they left
    /// (Montoya `sendRequest` returns both).
    pub handled: Option<webprobe_support::ext::HandledExchange>,
}
/// `Logging.raise*Event` (the event log).
pub type HostEvent = Box<dyn Fn(&str, &str) + Send + Sync>;
/// Engine calls (the ext_calls module): (extension, op, args).
pub type HostCall =
    Box<dyn Fn(&str, &str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync>;

/// Per-request send options from Burp's HttpMode / RequestOptions (R-20):
/// parsed from the bridge's `send` message in `serve_send` and passed
/// explicitly to the [`HostSend`] sender for that one send, so no
/// thread-local carries them to the sender's own thread. The response
/// timeout bounds each wait for response data on an HTTP/1 send; HTTP/2
/// sends ignore it and say so in the event log (see `send_with_opts` in
/// ext_calls).
#[derive(Clone, Debug, Default)]
pub struct SendOpts {
    pub mode: Option<crate::net::Http2Choice>,
    pub sni: Option<String>,
    pub timeout_ms: Option<u64>,
    pub redirect: Option<RedirectMode>,
    /// The extension has an HTTP handler, which is called once the extension
    /// is listed: a request it sends while it starts waits for that (#1995).
    pub for_own_handler: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectMode {
    Always,
    SameHost,
    InScope,
}

impl SendOpts {
    /// Parse the wire fields the bridge sends with a `send` message.
    pub fn from_wire(msg: &serde_json::Value) -> SendOpts {
        let mode = match msg["httpMode"].as_str() {
            Some("HTTP_1") => Some(crate::net::Http2Choice {
                want_h2: Some(false),
                strip_connection: false,
                force_h2: false,
                force_h3: false,
                reuse: Default::default(),
            }),
            Some("HTTP_2") => Some(crate::net::Http2Choice {
                want_h2: Some(true),
                strip_connection: false,
                force_h2: false,
                force_h3: false,
                reuse: Default::default(),
            }),
            Some("HTTP_2_IGNORE_ALPN") => Some(crate::net::Http2Choice {
                want_h2: Some(true),
                strip_connection: false,
                force_h2: true,
                force_h3: false,
                reuse: Default::default(),
            }),
            _ => None,
        };
        let redirect = match msg["redirectMode"].as_str() {
            Some("ALWAYS") => Some(RedirectMode::Always),
            Some("SAME_HOST") => Some(RedirectMode::SameHost),
            Some("IN_SCOPE") => Some(RedirectMode::InScope),
            _ => None,
        };
        SendOpts {
            mode,
            sni: msg["sni"].as_str().map(str::to_string),
            timeout_ms: msg["responseTimeoutMs"].as_u64(),
            redirect,
            for_own_handler: false,
        }
    }
}

/// `WebSockets.createWebSocket`: connect and run the handshake given.
pub type HostWs = Box<dyn Fn(&HttpService, &[u8]) -> crate::net::ExtWsOpen + Send + Sync>;

/// The project's resource pool of this name.
pub type HostPool = Box<dyn Fn(&str) -> Option<crate::resource_pool::NamedPool> + Send + Sync>;

pub struct HostLink {
    pub send: HostSend,
    pub event: HostEvent,
    /// Engine calls (the ext_calls module): (extension, op, args).
    pub call: HostCall,
    pub ws: HostWs,
    /// The project's resource pool of a name, for the request engines.
    pub pool: HostPool,
}

impl crate::ext_engine::Host for HostLink {
    fn pool(&self, name: &str) -> Option<crate::resource_pool::NamedPool> {
        (self.pool)(name)
    }

    fn send(
        &self,
        svc: &HttpService,
        raw: &[u8],
        timeout: std::time::Duration,
    ) -> crate::ext_engine::Answer {
        let opts = SendOpts {
            timeout_ms: u64::try_from(timeout.as_millis()).ok(),
            ..SendOpts::default()
        };
        match (self.send)(svc, raw, Some(&opts)) {
            Ok(sent) => {
                let head = sent.response[..sent.response.len().min(64)].to_vec();
                let unchanged = sent.handled.as_ref().is_some_and(|h| h.request == raw);
                let mut reply = sent_reply(&sent);
                if unchanged && let Some(reply) = reply.as_object_mut() {
                    // The bridge has the request.
                    reply.remove("request");
                }
                crate::ext_engine::Answer { reply, head }
            }
            Err(e) => crate::ext_engine::Answer::failed(&e),
        }
    }
}

/// What the bridge is told of a send that was answered.
fn sent_reply(sent: &Sent) -> serde_json::Value {
    let mut v = serde_json::json!({"raw": webprobe_support::util::b64_encode(&sent.response)});
    if let Some(t) = sent.timing {
        v["timing"] =
            serde_json::json!({ "sent": t.sent_ms, "start": t.start_nanos, "end": t.end_nanos });
    }
    if let Some(h) = &sent.handled {
        v["request"] = webprobe_support::util::b64_encode(&h.request).into();
        v["notes"] = h.annotations.notes.clone().into();
        v["highlight"] = serde_json::json!(h.annotations.colour_name());
    }
    v
}

impl crate::ext_ws::Host for HostLink {
    fn open(&self, svc: &HttpService, handshake: &[u8]) -> crate::net::ExtWsOpen {
        (self.ws)(svc, handshake)
    }

    fn note(&self, text: &str) {
        (self.event)("info", text);
    }
}

/// A Burp Montoya .jar extension running in a sidecar JVM
/// (`sidecar/MontoyaBridge.java` and the files beside it). See the bridge
/// for what is bridged; everything else fails inside the JVM with
/// "<Interface>.<method> is not supported by WebProbe" on the extension's
/// error output, shown in the Errors pane. If the sidecar dies, hooks
/// degrade to pass-through instead of breaking the proxy.
pub struct JavaSidecar {
    name: String,
    life: Arc<Life>,
    /// Lines to the bridge. A bridge that stops reading does not block a
    /// proxy thread on a full pipe.
    to_bridge: Mutex<Option<BridgeLink>>,
    /// Callers waiting for replies, filled by the reader thread (which
    /// itself serves sendRequest, engine calls and events).
    router: Arc<Mutex<Router>>,
    next_id: AtomicU64,
    link: Option<Arc<HostLink>>,
    /// The messages that wait for a handler and those that have one.
    lanes: Lanes,
    /// [`HOOK_TIMEOUT`] and [`LONG_WAIT`], which a test shortens.
    hook_timeout: std::time::Duration,
    long_wait: std::time::Duration,
    /// [`UNLOAD_TIME`](crate::ext_life::UNLOAD_TIME), which a test lengthens.
    unload_time: std::time::Duration,
    /// JVM stderr (the extension's output and errors) and bridge errors,
    /// last 200 lines, for the Errors pane.
    errors: Arc<Mutex<std::collections::VecDeque<String>>>,
    /// Latest userInterface() state the bridge reported.
    ui: Arc<Mutex<ExtUi>>,
    /// Latest extensionData() (saved with the project).
    data: Arc<Mutex<Option<serde_json::Value>>>,
    handlers: Arc<Mutex<HandlerCounts>>,
}

/// Where extension preferences live when the caller names no folder:
/// `extension-preferences` in `WEBPROBE_CONFIG_DIR` when it is set, as the
/// extension store and the BCheck library read it, else in WebProbe's
/// configuration folder. A QA run that sets `WEBPROBE_CONFIG_DIR` therefore
/// keeps extension preferences out of the user's own (before, they went to
/// `~/.config/webprobe` whatever the variable said).
fn default_prefs_home(config_override: Option<std::ffi::OsString>) -> Option<std::path::PathBuf> {
    config_override
        .filter(|d| !d.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(webprobe_support::paths::config_dir)
        .map(|c| c.join("extension-preferences"))
}

/// M5 (#635, ADR 0004): one `preferences()` change from the bridge, written
/// to the extension's preferences file in `dir`. `file` is the file name the
/// bridge chose (the extension's name, made safe); anything that could leave
/// `dir` is refused.
fn apply_prefs_delta(
    dir: &std::path::Path,
    op: &str,
    msg: &serde_json::Value,
) -> std::io::Result<()> {
    let name = msg["file"].as_str().unwrap_or_default();
    let safe = name.ends_with(".json")
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ' ' | '-'));
    if !safe {
        return Err(std::io::Error::other(format!(
            "refused preferences file name {name:?}"
        )));
    }
    let path = dir.join(name);
    let mut prefs = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    apply_persist_delta(&mut prefs, op, msg);
    let text = prefs.unwrap_or_else(|| serde_json::json!({})).to_string();
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, text)?;
    webprobe_support::files::replace(&tmp, &path)
}

/// M5 (#635, ADR 0004): one `extensionData()` change from the bridge,
/// applied to the host's copy. `path` names the `ChildObject` keys from the
/// root down to the object that changed; `kind` and `key` name the value, as
/// in the bridge's snapshot (`Persist.toJson`), which leaves out empty kinds.
/// `op` is the frame's type after the dot: `put`, `delete`, or `list` for an
/// in-place edit of a `PersistedList`.
fn apply_persist_delta(data: &mut Option<serde_json::Value>, op: &str, msg: &serde_json::Value) {
    let (Some(kind), Some(key)) = (msg["kind"].as_str(), msg["key"].as_str()) else {
        return;
    };
    let mut node = data.get_or_insert_with(|| serde_json::json!({}));
    for step in msg["path"].as_array().into_iter().flatten() {
        let Some(step) = step.as_str() else { return };
        let Some(obj) = node.as_object_mut() else {
            return;
        };
        node = obj
            .entry("ChildObject")
            .or_insert_with(|| serde_json::json!({}))
            .as_object_mut()
            .map(|kids| kids.entry(step).or_insert_with(|| serde_json::json!({})))
            .expect("ChildObject is an object");
    }
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    match op {
        "put" => {
            if let Some(m) = obj
                .entry(kind)
                .or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
            {
                m.insert(key.to_string(), msg["value"].clone());
            }
        }
        "delete" => {
            if let Some(m) = obj.get_mut(kind).and_then(|v| v.as_object_mut()) {
                m.remove(key);
                if m.is_empty() {
                    obj.remove(kind);
                }
            }
        }
        "list" => {
            if let Some(list) = obj
                .get_mut(kind)
                .and_then(|m| m.get_mut(key))
                .and_then(|v| v.as_array_mut())
            {
                apply_list_edit(list, msg);
            }
        }
        _ => {}
    }
}

/// M5 step 15: one in-place edit of a `PersistedList`. `splice` replaces
/// `remove` values at `at` with `values` (add, set, remove, clear), `drop`
/// takes out the values at the indices in `at` (removeAll, retainAll) and
/// `order` says which old index each place now holds (sort). A frame that
/// does not fit the list (it raced a project load) changes nothing it cannot.
fn apply_list_edit(list: &mut Vec<serde_json::Value>, msg: &serde_json::Value) {
    let index = |v: &serde_json::Value| v.as_u64().and_then(|n| usize::try_from(n).ok());
    let indices = |v: &serde_json::Value| -> Vec<usize> {
        v.as_array()
            .map(|a| a.iter().filter_map(index).collect())
            .unwrap_or_default()
    };
    match msg["op"].as_str() {
        Some("splice") => {
            let Some(at) = index(&msg["at"]).filter(|&at| at <= list.len()) else {
                return;
            };
            let remove = index(&msg["remove"]).unwrap_or(0);
            let end = at.saturating_add(remove).min(list.len());
            let values = msg["values"].as_array().cloned().unwrap_or_default();
            list.splice(at..end, values);
        }
        Some("drop") => {
            let gone: std::collections::HashSet<usize> = indices(&msg["at"]).into_iter().collect();
            let mut i = 0;
            list.retain(|_| {
                let keep = !gone.contains(&i);
                i += 1;
                keep
            });
        }
        Some("order") => {
            let order = indices(&msg["order"]);
            let distinct: std::collections::HashSet<usize> = order.iter().copied().collect();
            let len = list.len();
            if order.len() != len || distinct.len() != len || order.iter().any(|&i| i >= len) {
                return;
            }
            let mut old: Vec<Option<serde_json::Value>> = list.drain(..).map(Some).collect();
            list.extend(order.into_iter().filter_map(|i| old[i].take()));
        }
        _ => {}
    }
}

fn push_line(errors: &Mutex<std::collections::VecDeque<String>>, line: String) {
    let mut e = errors.lock();
    if e.len() >= 200 {
        e.pop_front();
    }
    e.push_back(line);
}

/// The line for `msg`, an object with a field at least, with these bodies as
/// base64 fields at its end. Straight into the line: as values of the object
/// they would be copied twice and searched for characters to escape, which
/// base64 does not have.
fn line_with(msg: &serde_json::Value, bodies: &[(&str, &[u8])]) -> String {
    let mut line = msg.to_string();
    if bodies.is_empty() {
        return line;
    }
    let size: usize = bodies
        .iter()
        .map(|(key, body)| key.len() + body.len().div_ceil(3) * 4 + 8)
        .sum();
    line.pop();
    line.reserve_exact(size + 2);
    for (key, body) in bodies {
        line.push_str(",\"");
        line.push_str(key);
        line.push_str("\":\"");
        webprobe_support::util::b64_encode_onto(&mut line, body);
        line.push('"');
    }
    line.push('}');
    line
}

/// Longest stderr line kept from an extension's JVM.
const MAX_STDERR_LINE: usize = 64 * 1024;
/// What the pipe to the bridge holds, where the system allows: the most Linux
/// gives an ordinary user. Its memory is taken only as it fills.
const BRIDGE_PIPE: usize = 1024 * 1024;
/// Longest protocol line from the bridge: a message carries base64 bodies
/// up to `codec::MAX_BODY`.
const MAX_BRIDGE_LINE: usize = webprobe_codec::codec::MAX_BODY / 3 * 4 + 1024 * 1024;

/// Why the sidecar JVM could not be started, or stopped answering. The text
/// is what the Extensions tab and the event log show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SidecarError {
    /// The JVM, the Montoya API jar or the bridge classes are not available
    /// (the resolver's account of what is missing and where it looked).
    #[error("{0}")]
    Resource(String),
    #[error("Extension jar not found: {0}")]
    JarNotFound(String),
    #[error("bad class path: {0}")]
    ClassPath(String),
    #[error("could not write extension data: {0}")]
    ExtensionData(String),
    #[error("java launch failed: {0}")]
    Launch(String),
    #[error("sidecar stdin unavailable")]
    StdinUnavailable,
    #[error("sidecar stdout unavailable")]
    StdoutUnavailable,
    #[error("sidecar is dead")]
    Dead,
    #[error("sidecar closed stdout (extension load failure?)")]
    StdoutClosed,
    #[error("sidecar stdin closed")]
    StdinClosed,
    #[error("sidecar did not answer in time")]
    Timeout,
    /// The message went on before a handler had it: it was not wanted any
    /// more, or waited too long, or came from the handler itself.
    #[error("the message went on without the extension")]
    GaveUp,
    #[error("unexpected ping reply: {0}")]
    UnexpectedPing(String),
    /// The extension is made for a later Java than there is.
    #[error(
        "the extension needs Java {needs} or later, and the Java found is older: {}. Set \
         WEBPROBE_JAVA to a later one, or let WebProbe download Java (Settings > Extensions)", .java.display()
    )]
    OldJava {
        needs: u32,
        java: std::path::PathBuf,
    },
    /// The extension did not load; the JVM's last lines say why.
    #[error("{cause}; {}", .jvm.join(" | "))]
    LoadFailed {
        cause: Box<SidecarError>,
        jvm: Vec<String>,
    },
}

/// Callers that report text (the extension store, the Bambda runner) get it
/// through this conversion.
impl From<SidecarError> for String {
    fn from(error: SidecarError) -> String {
        error.to_string()
    }
}

/// What every extension's JVM needs and none brings along.
struct JavaTools {
    java: std::path::PathBuf,
    api_jar: std::path::PathBuf,
    /// The bridge, compiled.
    classes: std::path::PathBuf,
}

/// Find them. The first time that can take minutes: the user may have allowed
/// a download of the JDK, and the bridge is compiled. After that they are kept.
fn java_tools() -> Result<JavaTools, SidecarError> {
    let newer = (FOUND_JAVA_IS_OLD.load(Ordering::Relaxed))
        .then(webprobe_support::jdk::installed)
        .flatten();
    let java = match newer {
        Some(java) => java,
        None => webprobe_support::jdk::java_fetching()
            .map_err(|e| SidecarError::Resource(e.to_string()))?,
    };
    java_tools_with(java)
}

/// An extension was made for a later Java than the one found, and runs on the
/// pinned one: so do those that load after it.
static FOUND_JAVA_IS_OLD: AtomicBool = AtomicBool::new(false);

/// The Java release an extension needs, when the JVM's lines say that it is
/// made for a later one than they come from.
fn needs_java<S: AsRef<str>>(jvm: impl IntoIterator<Item = S>) -> Option<u32> {
    jvm.into_iter().find_map(|line| {
        let (_, after) = (line.as_ref()).split_once("UnsupportedClassVersionError")?;
        let (_, version) = after.split_once("class file version ")?;
        let digits = version.split(|c: char| !c.is_ascii_digit()).next()?;
        // Java 1.1 has 45, and each release one more.
        digits.parse::<u32>().ok()?.checked_sub(44)
    })
}

/// The lines of a JVM that say why an extension did not load: its last ones,
/// without the places in the code where there are others.
fn load_failure_lines(lines: &std::collections::VecDeque<String>) -> Vec<String> {
    let place = |l: &&String| {
        let l = l.strip_prefix("[error] ").unwrap_or(l).trim_start();
        l.starts_with("at ") || (l.starts_with("... ") && l.ends_with(" more"))
    };
    let last = |lines: Vec<&String>| -> Vec<String> {
        let from = lines.len().saturating_sub(5);
        lines[from..].iter().map(|l| l.to_string()).collect()
    };
    let said: Vec<&String> = lines.iter().filter(|l| !place(l)).collect();
    last(if said.is_empty() {
        lines.iter().collect()
    } else {
        said
    })
}

fn java_tools_with(java: std::path::PathBuf) -> Result<JavaTools, SidecarError> {
    let fetch_error = webprobe_support::maven::ensure_extension_apis();
    let api_jar = webprobe_support::paths::montoya_jar().map_err(|m| {
        SidecarError::Resource(match &fetch_error {
            Some(e) => format!("{m} ({e})"),
            None => m.to_string(),
        })
    })?;
    let classes = webprobe_support::paths::montoya_bridge_classes(&java, &api_jar)
        .map_err(SidecarError::Resource)?;
    Ok(JavaTools {
        java,
        api_jar,
        classes,
    })
}

/// Have ready what every Java extension needs, so that a limit on loading one
/// measures that extension and not the first use of Java.
pub fn prepare_java() -> Result<(), SidecarError> {
    java_tools().map(|_| ())
}

impl JavaSidecar {
    /// Launch without a host link (sendRequest fails, events go only to
    /// the Errors pane).
    pub fn spawn(ext_jar: &str) -> Result<JavaSidecar, SidecarError> {
        Self::spawn_with(ext_jar, None)
    }

    /// Launches the sidecar JVM and waits for it to load the extension
    /// (the ping reply only comes back after `initialize()` completed).
    pub fn spawn_with(
        ext_jar: &str,
        link: Option<Arc<HostLink>>,
    ) -> Result<JavaSidecar, SidecarError> {
        Self::spawn_opts(ext_jar, link, SidecarOptions::for_this_session())
    }

    /// [`JavaSidecar::spawn_with`] with explicit start options.
    pub fn spawn_opts(
        ext_jar: &str,
        link: Option<Arc<HostLink>>,
        opts: SidecarOptions,
    ) -> Result<JavaSidecar, SidecarError> {
        // The Montoya API classes come from the jar the resolver finds; the
        // bridge is WebProbe's own source, embedded and written out.
        if !std::path::Path::new(ext_jar).exists() {
            return Err(SidecarError::JarNotFound(ext_jar.to_string()));
        }
        // After the jar check: a wrong path never starts a Java download.
        let tools = java_tools()?;
        let (cause, jvm) = match Self::spawn_on(&tools, ext_jar, link.clone(), opts.clone()) {
            Err(SidecarError::LoadFailed { cause, jvm }) => (cause, jvm),
            done => return done,
        };
        let Some(needs) = needs_java(&jvm) else {
            return Err(SidecarError::LoadFailed { cause, jvm });
        };
        let old = || SidecarError::OldJava {
            needs,
            java: tools.java.clone(),
        };
        if webprobe_support::jdk::pinned_release().is_none_or(|release| release < needs) {
            return Err(old());
        }
        let newer = (webprobe_support::jdk::pinned_fetching())
            .filter(|java| *java != tools.java)
            .ok_or_else(old)?;
        let sidecar = Self::spawn_on(&java_tools_with(newer)?, ext_jar, link, opts)?;
        FOUND_JAVA_IS_OLD.store(true, Ordering::Relaxed);
        Ok(sidecar)
    }

    /// Launch the sidecar JVM of this Java and wait for the extension.
    fn spawn_on(
        JavaTools {
            java,
            api_jar,
            classes,
        }: &JavaTools,
        ext_jar: &str,
        link: Option<Arc<HostLink>>,
        opts: SidecarOptions,
    ) -> Result<JavaSidecar, SidecarError> {
        let mut cmd = Command::new(java);
        webprobe_support::child_env::restore(&mut cmd);
        // The bridge talks to WebProbe in UTF-8 whatever the locale is:
        // under a C or POSIX locale Java writes "?" for every non-ASCII
        // character on its standard streams.
        cmd.arg("-Dstdout.encoding=UTF-8")
            .arg("-Dstderr.encoding=UTF-8")
            .arg("-Dfile.encoding=UTF-8");
        // File names and the arguments of processes an extension starts
        // follow the locale and no property changes that, so a JVM that
        // would start with no locale (or C) gets a UTF-8 one.
        #[cfg(unix)]
        if locale_is_unset() {
            cmd.env("LC_ALL", "C.UTF-8");
        }
        let writable = webprobe_support::sandbox::default_writable();
        if opts.headless {
            cmd.arg("-Djava.awt.headless=true");
        }
        let mut libs = opts.library_jars.clone();
        let legacy = webprobe_support::maven::LEGACY_EXTENDER_API.cached_path();
        if legacy.is_file() && !libs.contains(&legacy) {
            libs.push(legacy);
        }
        let cp = sidecar_class_path(api_jar, classes, &libs)
            .map_err(|e| SidecarError::ClassPath(e.to_string()))?;
        #[cfg(test)]
        if ext_jar.contains("wp-stage-StandIn") {
            // Test-only JVM property: which stand-in interface the shim
            // looks for (see Legacy.ENTRY_INTERFACE). Not reachable in
            // production builds.
            cmd.arg("-Dwebprobe.legacy.entry=StandInLegacyEntry");
        }
        #[cfg(test)]
        if ext_jar.contains(TRACED_EXTENSION) {
            // The latency test asks for time stamps in the replies.
            cmd.arg("-Dwebprobe.bridge.trace=true");
        }
        cmd.arg("-cp").arg(cp).arg("MontoyaBridge");
        // A Python extension (R-13): the bridge runs it in the user's
        // Jython JAR; without one it explains how to set it and exits.
        if ext_jar.to_ascii_lowercase().ends_with(".py") {
            if let Some(j) = &opts.python.jython_jar {
                cmd.arg("--jython").arg(j);
            }
            if let Some(m) = &opts.python.modules_dir {
                cmd.arg("--python-modules").arg(m);
            }
        }
        if opts.startup {
            cmd.arg("--startup");
        }
        if let Some(d) = &opts.data {
            let f = std::env::temp_dir().join(format!(
                "webprobe-extdata-{}-{}.json",
                std::process::id(),
                webprobe_support::util::now_secs()
            ));
            webprobe_support::util::write_private_atomic(&f, d.to_string().as_bytes())
                .map_err(|e| SidecarError::ExtensionData(e.to_string()))?;
            cmd.arg("--data").arg(f);
        }
        let prefs_home = opts
            .prefs_dir
            .clone()
            .or_else(|| default_prefs_home(std::env::var_os("WEBPROBE_CONFIG_DIR")));
        if let Some(p) = &prefs_home {
            // M5 (#635, ADR 0004): the sidecar reads its preferences file
            // here, and WebProbe writes it from the bridge's delta frames, so
            // the extension gets no write access to this directory.
            let _ = std::fs::create_dir_all(p);
            cmd.arg("--prefs").arg(p);
        }
        // The extension is third-party code. It may write its preferences,
        // temporary files and the user's visible folders, but not the rest
        // of the home directory (shell profiles, SSH keys, WebProbe's CA).
        // WEBPROBE_EXT_SANDBOX=0 turns this off for an extension it breaks.
        if std::env::var("WEBPROBE_EXT_SANDBOX").as_deref() != Ok("0")
            && !webprobe_support::sandbox::confine_writes(&mut cmd, &writable)
        {
            static SAID: std::sync::Once = std::sync::Once::new();
            SAID.call_once(|| {
                tracing::warn!(
                    "this system does not limit which files an extension may change: load only extensions you trust"
                );
            });
        }
        let mut child = cmd
            .arg(ext_jar)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| SidecarError::Launch(e.to_string()))?;
        let errors = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        if let Some(stderr) = child.stderr.take() {
            let errors = Arc::clone(&errors);
            let tap = opts.tap.clone();
            webprobe_support::util::spawn_contained("ext_host", move || {
                // Bounded lines: an extension printing without newlines
                // cannot grow memory.
                for line in
                    webprobe_support::util::capped_lines(BufReader::new(stderr), MAX_STDERR_LINE)
                {
                    // #1002: a copy for the extension's output routing.
                    if let Some(tap) = &tap {
                        tap.sidecar_line(&line);
                    }
                    push_line(&errors, line);
                }
            });
        }
        let stdin = child.stdin.take().ok_or(SidecarError::StdinUnavailable)?;
        let stdout = BufReader::new(child.stdout.take().ok_or(SidecarError::StdoutUnavailable)?);
        // A page of 100 KB is a line of 137 KB, and a pipe holds 64 KB: the rest
        // would wait for the writer thread.
        webprobe_support::io_traits::enlarge_stdin(&stdin, BRIDGE_PIPE);
        let to_bridge = BridgeLink::new(stdin);
        let router = Arc::new(Mutex::new(Router::default()));
        let ui = Arc::new(Mutex::new(ExtUi {
            headless: opts.headless,
            ..Default::default()
        }));
        let data = Arc::new(Mutex::new(opts.data.clone()));
        let handlers = Arc::new(Mutex::new(HandlerCounts::default()));
        let lanes = Lanes::default();
        let life = Arc::new(Life::new(Some(child)));
        let own_link = link.clone();
        let prefs_home = prefs_home.clone();
        let file_label = std::path::Path::new(ext_jar)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        {
            let handlers = Arc::clone(&handlers);
            let lanes = lanes.clone();
            let life = Arc::clone(&life);
            let (errors, back, ui, data, label, router) = (
                Arc::clone(&errors),
                to_bridge.clone(),
                Arc::clone(&ui),
                Arc::clone(&data),
                file_label.clone(),
                Arc::clone(&router),
            );
            webprobe_support::util::spawn_contained("ext_host", move || {
                // This extension's sends share a bounded pool (#710).
                let sends = {
                    let link = link.clone();
                    crate::ext_send_pool::SendPool::new(
                        crate::ext_send_pool::Limits::default(),
                        move |line| {
                            if let Some(l) = &link {
                                (l.event)("info", line);
                            }
                        },
                    )
                };
                // Engine calls run off this thread, on threads that are kept
                // for the next one. There is no bound: a call never waits
                // for another, which might be waiting for it.
                let calls = crate::ext_send_pool::SendPool::new(
                    crate::ext_send_pool::Limits {
                        running: usize::MAX,
                        queued: usize::MAX,
                        ..Default::default()
                    },
                    |_| {},
                );
                let sockets = crate::ext_ws::ExtSockets::default();
                let engines = crate::ext_engine::Engines::new(
                    link.clone().map(|l| l as Arc<dyn crate::ext_engine::Host>),
                    sends.clone(),
                    back.clone(),
                );
                for line in webprobe_support::util::capped_lines(stdout, MAX_BRIDGE_LINE) {
                    let msg: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                    // The handler that makes this call waits for it, which is
                    // not its own time.
                    let caller = msg["for"].as_u64().and_then(|id| lanes.called(id));
                    match msg.get("type").and_then(|t| t.as_str()) {
                        Some("send") => {
                            let own_handler = handlers.lock().has_http() && !life.was_asked();
                            let msg = (&msg, own_handler);
                            serve_send(&sends, msg, link.clone(), back.clone(), caller)
                        }
                        // {"type":"abort","sid":K}: the bridge stopped
                        // waiting for this sid's answer (its 120 s wire wait
                        // ran out): drop the send if it is still queued. No
                        // reply: nobody is listening (#713 q).
                        Some("abort") => {
                            sends.abort(msg["sid"].as_u64().unwrap_or(0));
                        }
                        // Answered here, so the count holds for whatever the
                        // bridge writes next and for every later exchange.
                        Some("call") if msg["op"] == "handlers" => {
                            *handlers.lock() = HandlerCounts::told(&msg["args"]);
                            let line = serde_json::json!({"type": "sent", "sid": msg["sid"], "result": true});
                            let _ = back.send(line.to_string());
                        }
                        // The sockets an extension opens: taken here, in the
                        // order they were written, and never waited for.
                        Some("call") if msg["op"] == "ws.create" => {
                            let host = link.clone().map(|l| l as Arc<dyn crate::ext_ws::Host>);
                            sockets.create(&msg, host, back.clone(), caller);
                        }
                        Some(t) if t.starts_with("ws.client-") => sockets.frame(t, &msg),
                        Some("call")
                            if crate::ext_engine::Engines::answers(
                                msg["op"].as_str().unwrap_or(""),
                            ) =>
                        {
                            engines.call(&msg)
                        }
                        Some(t) if t.starts_with("engine.") => engines.frame(t, &msg),
                        // Calls a scan check makes are answered on the scan's
                        // thread (`exchange_with`); the rest here.
                        Some("call") if !msg["op"].as_str().unwrap_or("").starts_with("scan-") => {
                            let back = (back.clone(), caller);
                            serve_call(&calls, msg, link.clone(), back, label.clone())
                        }
                        Some("call") => route_scan_call(&router, msg, &back),
                        Some("ui") => {
                            let names = |k: &str| {
                                msg[k]
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|v| v.as_str().map(str::to_string))
                                            .collect()
                                    })
                                    .unwrap_or_default()
                            };
                            let n = |k: &str| msg[k].as_u64().unwrap_or(0) as usize;
                            *ui.lock() = ExtUi {
                                tabs: names("tabs"),
                                headless: msg["headless"].as_bool().unwrap_or(false),
                                visible: msg["visible"].as_bool().unwrap_or(false),
                                menu_providers: n("menus"),
                                request_editors: n("requestEditors"),
                                response_editors: n("responseEditors"),
                                ws_editors: n("wsEditors"),
                                made_editors: n("madeEditors"),
                                active_checks: n("activeChecks"),
                                passive_checks: n("passiveChecks"),
                                generators: names("generators"),
                                processors: names("processors"),
                                ws_handlers: n("wsHandlers"),
                                session_actions: names("sessionActions"),
                                hotkeys: msg["hotkeys"]
                                    .as_array()
                                    .map(|a| {
                                        let text = |v: &serde_json::Value, k: &str| -> String {
                                            v[k].as_str().unwrap_or("").to_string()
                                        };
                                        a.iter()
                                            .map(|h| ExtHotKey {
                                                id: text(h, "id"),
                                                context: text(h, "context"),
                                                name: text(h, "name"),
                                                keys: text(h, "keys"),
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default(),
                            };
                        }
                        Some("persist") => *data.lock() = Some(msg["data"].clone()),
                        Some(t @ ("persist.put" | "persist.delete" | "persist.list")) => {
                            let op = t.trim_start_matches("persist.");
                            apply_persist_delta(&mut data.lock(), op, &msg);
                        }
                        Some(t @ ("prefs.put" | "prefs.delete" | "prefs.list")) => {
                            let op = t.trim_start_matches("prefs.");
                            if let Some(dir) = &prefs_home
                                && let Err(e) = apply_prefs_delta(dir, op, &msg)
                            {
                                push_line(&errors, format!("[error] [bridge] preferences: {e}"));
                            }
                        }
                        Some("event") => {
                            let (level, text) = (
                                msg["level"].as_str().unwrap_or("info"),
                                msg["message"].as_str().unwrap_or(""),
                            );
                            push_line(&errors, format!("[event {level}] {text}"));
                            if msg["unloaded"] == true {
                                // The extension's own wish.
                                life.ask();
                            }
                            if let Some(l) = &link {
                                (l.event)(level, text);
                            }
                        }
                        _ => route_reply(&router, &lanes, &errors, msg, line),
                    }
                }
                // EOF: the JVM is gone, so sends still waiting for a slot
                // have nobody to answer.
                sends.close();
                calls.close();
                sockets.close_all();
                engines.close();
                // EOF: waiting callers see the channel close at once.
                let mut r = router.lock();
                r.closed = true;
                r.pending.clear();
                drop(r);
                lanes.close();
                // Said now, not when the next message finds out.
                if life.ended("stdout closed") {
                    note_stop(&errors, "stdout closed");
                }
            });
        }
        let mut sidecar = JavaSidecar {
            name: format!("Montoya bridge ({file_label})"),
            life,
            to_bridge: Mutex::new(Some(to_bridge)),
            router,
            next_id: AtomicU64::new(1),
            link: own_link,
            lanes,
            hook_timeout: HOOK_TIMEOUT,
            long_wait: LONG_WAIT,
            unload_time: crate::ext_life::UNLOAD_TIME,
            errors,
            ui,
            data,
            handlers,
        };
        // Loading the jar and running initialize() may take a while; it must
        // not take forever (load_all waits for every extension in turn).
        match sidecar.ping() {
            Ok(name) if !name.is_empty() => sidecar.name = format!("{name} ({file_label})"),
            Ok(_) => {}
            Err(e) => {
                // The JVM's own words are the useful part of a load failure.
                std::thread::sleep(std::time::Duration::from_millis(200));
                let tail = load_failure_lines(&sidecar.errors.lock());
                return Err(if tail.is_empty() {
                    e
                } else {
                    SidecarError::LoadFailed {
                        cause: Box::new(e),
                        jvm: tail,
                    }
                });
            }
        }
        if let Some(link) = sidecar.link.clone() {
            let name = sidecar.name.clone();
            sidecar.life.loaded(Box::new(move |why| {
                let text = format!(
                    "Extension {name} failed and has stopped ({why}): messages now pass it by \
                     unchanged"
                );
                (link.event)(STOPPED_EVENT, &text);
            }));
        }
        Ok(sidecar)
    }

    /// The name the extension gave itself (`extension().setName`).
    fn ping(&self) -> Result<String, SidecarError> {
        // The first ping waits for the JVM to compile the bridge and run the
        // extension's initialize(): about 20 s on an idle machine, over 60 s
        // under a build. Generous, but bounded.
        let reply = self.exchange(
            serde_json::json!({"type": "ping"}),
            std::time::Duration::from_secs(180),
        )?;
        match reply.get("type").and_then(|v| v.as_str()) {
            Some("pong") => Ok(reply
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or_default()
                .to_string()),
            other => Err(SidecarError::UnexpectedPing(format!("{other:?}"))),
        }
    }

    /// Unload the extension: its unloading handlers run, then the JVM
    /// exits (killed after 5 s).
    pub fn unload(&self) {
        self.life.ask();
        if let Some(tx) = self.to_bridge.lock().take() {
            let _ = tx.send(r#"{"type":"shutdown"}"#.into());
        }
        let deadline = std::time::Instant::now() + crate::ext_life::UNLOAD_TIME;
        while !self.life.exited() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // Let the stderr reader take the last lines.
        std::thread::sleep(std::time::Duration::from_millis(200));
        self.life.stop("unloaded");
    }

    /// One JSON-lines round trip: `msg` goes to the bridge and its reply
    /// (the one carrying its `id`; a ping's pong has none) comes back. A
    /// failed round trip passes the message through (Err); the sidecar is
    /// marked dead only when the bridge closed its pipes or a handler hangs
    /// ([`HANGS_AFTER`]).
    fn exchange(
        &self,
        msg: serde_json::Value,
        wait: std::time::Duration,
    ) -> Result<serde_json::Value, SidecarError> {
        let mut no_scan = |_: &str, _: &serde_json::Value| Err("no scan is running".into());
        self.exchange_with(msg, &[], wait, &mut no_scan, &|| false)
    }

    /// [`JavaSidecar::exchange`] that also answers the bridge's "scan-"
    /// calls for this message with `on_call` on this thread, each answered
    /// call restarting the time (a check that keeps working is not cut
    /// off; one that hangs is, after `wait` of silence). No lock is held
    /// while waiting: the reader thread routes the replies (AR-08).
    /// `bodies` are more fields of the message, as in [`line_with`].
    /// `wait` is for the handler's own time: a message may wait longer for
    /// those before it, until `stopped` says that nobody wants it.
    fn exchange_with(
        &self,
        msg: serde_json::Value,
        bodies: &[(&str, &[u8])],
        wait: std::time::Duration,
        on_call: &mut dyn FnMut(&str, &serde_json::Value) -> Result<serde_json::Value, String>,
        stopped: &dyn Fn() -> bool,
    ) -> Result<serde_json::Value, SidecarError> {
        use std::sync::mpsc::RecvTimeoutError;
        if self.life.is_dead() {
            return Err(SidecarError::Dead);
        }
        let kind = msg["type"].as_str().unwrap_or("").to_string();
        let lane = Lane::of(&kind);
        let id = msg.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
        // The start-up ping has no handler and nothing before it.
        let gated = lane != Lane::Ping;
        // A person waits for a menu, and maybe a handler for the answer to a
        // request that an extension sends, which may be what holds the lane
        // up: for these the wait for the others counts too.
        let limit = (lane == Lane::Ui || msg["tool"] == "Extensions")
            .then(|| std::time::Instant::now() + wait);
        let too_late = || limit.is_some_and(|l| std::time::Instant::now() >= l);
        let gave_up = || stopped() || self.life.is_dead() || too_late();
        let refused = |refused: Refused| {
            if refused == Refused::GaveUp && too_late() {
                self.own_event(&format!(
                    "{kind} message {id} waited {} s for its handlers and passed through unchanged",
                    wait.as_secs()
                ));
                return SidecarError::Timeout;
            }
            self.refused(refused, &kind, id, wait)
        };
        if gated {
            let waited = |since| self.report_wait(lane, since);
            self.lanes
                .enter(lane as usize, id, wait * HANGS_AFTER, &gave_up, &waited)
                .map_err(refused)?;
        }
        let line = line_with(&msg, bodies);
        // Registered before the line goes out, so a quick reply finds it.
        let (tx, rx) = std::sync::mpsc::channel();
        let closed = {
            let mut r = self.router.lock();
            if !r.closed {
                r.pending.insert(id, tx);
            }
            r.closed
        };
        let place = || {
            if gated {
                self.lanes.sent(lane as usize, id);
            }
        };
        let sent = !closed
            && self
                .to_bridge
                .lock()
                .as_ref()
                .is_some_and(|tx| tx.send_noting(line, place).is_ok());
        if !sent {
            self.router.lock().pending.remove(&id);
            if gated {
                self.lanes.not_sent(lane as usize, id);
            }
            let (why, error) = if closed {
                ("stdout closed", SidecarError::StdoutClosed)
            } else {
                ("stdin closed", SidecarError::StdinClosed)
            };
            self.mark_dead(why);
            return Err(error);
        }
        let started = std::time::Instant::now();
        let mut look = if gated {
            wait.min(crate::ext_lane::LOOK)
        } else {
            wait
        };
        let outcome = loop {
            match rx.recv_timeout(look) {
                Ok(reply) if reply.get("type").and_then(|t| t.as_str()) == Some("call") => {
                    let sid = reply["sid"].as_u64().unwrap_or(0);
                    let working = self.lanes.called(id);
                    let answer = match on_call(reply["op"].as_str().unwrap_or(""), &reply["args"]) {
                        Ok(v) => serde_json::json!({"type": "sent", "sid": sid, "result": v}),
                        Err(e) => serde_json::json!({"type": "sent", "sid": sid, "error": e}),
                    };
                    self.tell(answer.to_string());
                    drop(working);
                    self.lanes.restart(id);
                }
                Ok(reply) => break Ok(reply),
                Err(RecvTimeoutError::Disconnected) => {
                    self.mark_dead("stdout closed");
                    break Err(SidecarError::StdoutClosed);
                }
                Err(RecvTimeoutError::Timeout) if !gated => {
                    // It has no second chance.
                    self.mark_dead(&format!("no reply within {} s", wait.as_secs()));
                    break Err(SidecarError::Timeout);
                }
                Err(RecvTimeoutError::Timeout) => match self.lanes.progress(id) {
                    Progress::Running(time) if time >= wait => {
                        self.own_event(&format!(
                            "no reply within {} s to {kind} message {id}; it passed through unchanged",
                            wait.as_secs()
                        ));
                        break Err(SidecarError::Timeout);
                    }
                    Progress::Running(time) => look = crate::ext_lane::LOOK.min(wait - time),
                    // The reply is on its way from the reader thread.
                    Progress::Answered => {}
                    Progress::Queued => {
                        self.report_wait(lane, started);
                        let why = if self.lanes.longest(lane as usize) >= wait * HANGS_AFTER {
                            Refused::Stuck
                        } else if gave_up() {
                            Refused::GaveUp
                        } else {
                            continue;
                        };
                        break Err(refused(why));
                    }
                },
            }
        };
        if outcome.is_err() && gated {
            self.lanes.leave(id);
        }
        // Gone already when the reply came; a timed-out caller leaves, so a
        // late reply is logged as such (and a late call refused).
        self.router.lock().pending.remove(&id);
        outcome
    }

    /// Why a message goes on without its handler having had it.
    fn refused(
        &self,
        refused: Refused,
        kind: &str,
        id: u64,
        wait: std::time::Duration,
    ) -> SidecarError {
        match refused {
            Refused::Closed => {
                self.mark_dead("stdout closed");
                SidecarError::StdoutClosed
            }
            Refused::GaveUp => SidecarError::GaveUp,
            Refused::Stuck => {
                self.end_hanging(&format!(
                    "a handler has not returned for {} s",
                    (wait * HANGS_AFTER).as_secs()
                ));
                SidecarError::Timeout
            }
            Refused::OwnCall => {
                push_line(
                    &self.errors,
                    format!(
                        "{kind} message {id} comes from a call of the handler that would get it, \
                         and passed through unchanged"
                    ),
                );
                SidecarError::GaveUp
            }
        }
    }

    /// Say once that messages wait for this extension, when one has since
    /// `since` and that is long.
    fn report_wait(&self, lane: Lane, since: std::time::Instant) {
        if since.elapsed() < self.long_wait {
            return;
        }
        if let Some(n) = self.lanes.report(lane as usize) {
            let messages = if n == 1 { "message is" } else { "messages are" };
            let text = format!("{n} {messages} waiting for its handlers, which run one at a time");
            self.own_event(&text);
            webprobe_support::notice::on_console(&format!("Extension {}: {text}", self.name));
        }
    }

    /// Something WebProbe has to say about this extension: in its errors and
    /// in the event log.
    fn own_event(&self, text: &str) {
        push_line(&self.errors, text.to_string());
        if let Some(link) = &self.link {
            (link.event)(OWN_EVENT, &format!("Extension {}: {text}", self.name));
        }
    }

    /// Stop the bridge: its hooks let everything through from now on.
    fn mark_dead(&self, why: &str) {
        if self.life.stop(why) {
            note_stop(&self.errors, why);
        }
    }

    /// Stop a bridge in which a handler hangs, as [`Life::end`] says.
    fn end_hanging(&self, why: &str) {
        let shutdown = || {
            // Nothing more is written to it.
            if let Some(tx) = self.to_bridge.lock().take() {
                let _ = tx.send(r#"{"type":"shutdown"}"#.into());
            }
        };
        if self.life.end(why, self.unload_time, shutdown) {
            note_stop(&self.errors, why);
        }
    }

    /// One message through the extension's handlers: the verdict, with
    /// `msg` replaced when a handler edited it and `ann` updated.
    /// `call`: the message kind ("request" or "response") and the stage:
    /// "proxy" runs only the proxy handlers ("received" and "send" one of
    /// their two passes), "http" only the HTTP handlers, None both, the proxy
    /// handlers first.
    fn run(
        &self,
        call: (&str, Option<&str>),
        tool: &str,
        svc: &HttpService,
        msg: &mut Vec<u8>,
        req: Option<&[u8]>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        if self.life.is_dead() {
            return ProxyAction::Continue;
        }
        let (kind, stage) = call;
        if ann.message_id == 0 {
            ann.message_id = webprobe_support::ext::next_message_id();
        }
        // No handler would see it: the message is as it was, without a round
        // trip (four for each exchange through the proxy, MX-5).
        if !self.handlers.lock().any(kind, stage) {
            // Nothing is sent that would find out.
            if self.router.lock().closed {
                self.mark_dead("stdout closed");
            }
            return ProxyAction::Continue;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // Where an earlier handler sent it.
        let given = ann.service.clone();
        let svc = given.as_ref().unwrap_or(svc);
        let mut line = serde_json::json!({
            "type": kind,
            "id": id,
            "host": svc.host,
            "port": svc.port,
            "secure": svc.secure,
            "tool": tool,
            "listener": ann.listener,
            "source": ann.source_ip,
            "destination": ann.destination_host,
            "notes": ann.notes,
            "highlight": ann.colour_name(),
            "message": ann.message_id,
        });
        if let Some(stage) = stage {
            line["stage"] = serde_json::Value::String(stage.to_string());
        }
        let mut bodies = vec![("raw", msg.as_slice())];
        bodies.extend(req.map(|r| ("request", r)));
        let mut no_scan = |_: &str, _: &serde_json::Value| Err("no scan is running".into());
        match self.exchange_with(line, &bodies, self.hook_timeout, &mut no_scan, &|| false) {
            Ok(reply) => {
                if let Some(n) = reply.get("notes").and_then(|n| n.as_str()) {
                    ann.notes = n.to_string();
                }
                ann.set_colour(reply.get("highlight").and_then(|h| h.as_str()));
                if !matches!(stage, Some("http" | "send")) {
                    ann.intercept = reply["intercept"].as_bool();
                }
                // Not from an HTTP handler: it runs after the scope was checked.
                if stage != Some("http")
                    && let Some(service) = service_in(&reply["service"])
                {
                    ann.service = Some(service);
                }
                // An HTTP handler's spoof: the response it supplied stands in
                // for the exchange and ends the chain (see
                // `Annotations::spoofed_response`).
                if reply.get("action").and_then(|a| a.as_str()) == Some("spoof") {
                    ann.spoofed_response = reply
                        .get("response")
                        .and_then(|r| r.as_str())
                        .and_then(|r| webprobe_support::util::b64_decode(r).ok());
                    return ProxyAction::Drop;
                }
                if reply.get("action").and_then(|a| a.as_str()) == Some("drop") {
                    return ProxyAction::Drop;
                }
                if let Some(raw) = reply
                    .get("raw")
                    .and_then(|r| r.as_str())
                    .and_then(|r| webprobe_support::util::b64_decode(r).ok())
                {
                    *msg = raw;
                }
                ProxyAction::Continue
            }
            // Degrade to pass-through; the history entry says so.
            Err(e) => {
                if e == SidecarError::Timeout && !ann.unanswered.contains(&self.name) {
                    ann.unanswered.push(self.name.clone());
                }
                ProxyAction::Continue
            }
        }
    }
}

impl JavaSidecar {
    /// A line the bridge does not answer.
    fn tell(&self, line: String) {
        if let Some(tx) = self.to_bridge.lock().as_ref() {
            let _ = tx.send(line);
        }
    }

    /// A request/reply on the bridge's id sequence (menus, editors).
    fn ask(&self, mut line: serde_json::Value) -> Option<serde_json::Value> {
        if self.life.is_dead() {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        line["id"] = id.into();
        self.exchange(line, self.hook_timeout).ok()
    }

    /// Fire-and-forget: tell the bridge whether the reply to scan message
    /// `id` reached WebProbe. It runs on the scan's own lane, so it comes
    /// after that scan's handler.
    fn tell_scan_received(&self, kind: &str, id: u64, ok: bool) {
        self.tell(serde_json::json!({"type": kind, "id": id, "ok": ok}).to_string());
    }
}

/// The service a proxy handler gave a request, when it changed it.
fn service_in(v: &serde_json::Value) -> Option<HttpService> {
    let host = v["host"].as_str().filter(|h| !h.is_empty())?;
    let port = u16::try_from(v["port"].as_u64()?).ok()?;
    Some(HttpService::new(host, port, v["secure"].as_bool()?))
}

fn message_json(m: &MenuMessage) -> serde_json::Value {
    let mut v = serde_json::json!({
        "request": webprobe_support::util::b64_encode(&m.request),
        "host": m.service.host, "port": m.service.port, "secure": m.service.secure,
    });
    if let Some(r) = &m.response {
        v["response"] = webprobe_support::util::b64_encode(r).into();
    }
    if !m.row.is_empty() {
        v["row"] = m.row.as_str().into();
        v["notes"] = m.annotations.notes.as_str().into();
        v["highlight"] = m.annotations.colour_name().into();
    }
    v
}

fn ext_b64(v: &serde_json::Value, k: &str) -> Option<Vec<u8>> {
    v.get(k)
        .and_then(|x| x.as_str())
        .and_then(|x| webprobe_support::util::b64_decode(x).ok())
}

/// The issue an extension reported (Montoya AuditIssue), as WebProbe's.
/// The name Burp gives a point: a URL path folder or filename by its
/// segment's position, from 1 (golden montoya-scanner: /d1/d2/file has
/// folders "1", "2" and filename "3"); other points keep theirs.
fn burp_point_name<'a>(
    points: &'a [webprobe_support::ext::ScanPoint],
    p: &'a webprobe_support::ext::ScanPoint,
) -> std::borrow::Cow<'a, str> {
    match p.kind {
        "URL_PATH_FOLDER" => p
            .name
            .rsplit(' ')
            .next()
            .filter(|n| n.chars().all(|c| c.is_ascii_digit()))
            .map_or(
                std::borrow::Cow::Borrowed(p.name.as_str()),
                std::borrow::Cow::Borrowed,
            ),
        "URL_PATH_FILENAME" => {
            let folders = points
                .iter()
                .filter(|q| q.kind == "URL_PATH_FOLDER")
                .count();
            std::borrow::Cow::Owned((folders + 1).to_string())
        }
        _ => std::borrow::Cow::Borrowed(p.name.as_str()),
    }
}

pub fn issue_of(v: &serde_json::Value, extension: &str) -> webprobe_support::issues::ScanIssue {
    let url = v["baseUrl"].as_str().unwrap_or_default();
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let (auth, path) = rest
        .find('/')
        .map(|i| (&rest[..i], &rest[i..]))
        .unwrap_or((rest, "/"));
    let host = auth
        .rsplit_once(':')
        .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
        .map(|x| x.0)
        .unwrap_or(auth);
    let sev = v["severity"].as_str().unwrap_or("INFORMATION");
    // Extension text is HTML from outside: only plain formatting reaches the
    // finding (#959).
    let mut detail = webprobe_support::issues::untrusted_detail(
        v["detail"].as_str().unwrap_or_default(),
        v["remediation"].as_str().unwrap_or_default(),
    );
    // S-03: an active Bambda check runs as an extension; what it raises is
    // a Bambda issue, with the script's issue name leading the detail.
    let bambda = extension.starts_with(webprobe_support::issues::BAMBDA_CHECK_EXTENSION_PREFIX);
    if bambda {
        // The host's name is "<prefix><script name> (<build directory>)".
        let script = extension
            .strip_prefix(webprobe_support::issues::BAMBDA_CHECK_EXTENSION_PREFIX)
            .unwrap_or(extension);
        let script = script.rsplit_once(" (").map_or(script, |(name, _)| name);
        detail.push_str(&format!(
            "<p>Reported by the Bambda scan check {}.</p>",
            webprobe_support::util::html_encode(script)
        ));
    } else {
        detail.push_str(&format!(
            "<p>Reported by the extension {}.</p>",
            webprobe_support::util::html_encode(extension)
        ));
    }
    let confidence = match v["confidence"].as_str().unwrap_or("FIRM") {
        "CERTAIN" => "Certain",
        "TENTATIVE" => "Tentative",
        _ => "Firm",
    };
    let evidence = v["evidence"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| {
                    Some(webprobe_support::issues::ScanEvidence::new(
                        &ext_b64(m, "request")?,
                        ext_b64(m, "response").as_deref(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let raised = v["name"].as_str().unwrap_or_default();
    let (name, ident, type_name) = if bambda {
        detail = format!(
            "<p><b>{}</b></p>{detail}",
            webprobe_support::util::html_encode(raised)
        );
        (
            webprobe_support::issues::BAMBDA_ISSUE_NAME.to_string(),
            raised.to_string(),
            webprobe_support::issues::BAMBDA_ISSUE_NAME,
        )
    } else {
        (
            raised.to_string(),
            String::new(),
            "Extension generated issue",
        )
    };
    webprobe_support::issues::ScanIssue {
        ident,
        sev: match sev {
            "HIGH" => "high",
            "MEDIUM" => "medium",
            "LOW" => "low",
            _ => "info",
        }
        .into(),
        name,
        host: host.to_string(),
        path: path.split('?').next().unwrap_or("/").to_string(),
        detail,
        false_positive: sev == "FALSE_POSITIVE",
        confidence: confidence.into(),
        ts: webprobe_support::util::now_secs(),
        // Burp files every issue an extension reports under its
        // extension-generated type (burp.Zcot.EXTENSION_GENERATED), whatever
        // the extension calls it.
        type_id: webprobe_support::issues::issue_type_id(type_name),
        evidence,
        // Burp keeps an issue's URL without its query (golden
        // montoya-scanner: an issue reported for /page?p=1 reads back as
        // /page).
        base_url: (!url.is_empty())
            .then(|| url.split(['?', '#']).next().unwrap_or(url).to_string()),
        ..Default::default()
    }
}

fn issues_of(reply: &serde_json::Value, ext: &str) -> Vec<webprobe_support::issues::ScanIssue> {
    reply["issues"]
        .as_array()
        .map(|a| a.iter().map(|i| issue_of(i, ext)).collect())
        .unwrap_or_default()
}

fn b64_field(v: &serde_json::Value, k: &str) -> Option<Vec<u8>> {
    v.get(k)
        .and_then(|x| x.as_str())
        .and_then(|x| webprobe_support::util::b64_decode(x).ok())
}

/// A reply from the bridge to the caller waiting for it, by its `id` (a
/// pong to the ping, id 0). A line that is not JSON, or a late reply to a
/// message whose caller gave up, is logged.
fn route_reply(
    router: &Mutex<Router>,
    lanes: &Lanes,
    errors: &Mutex<std::collections::VecDeque<String>>,
    msg: serde_json::Value,
    line: String,
) {
    if !msg.is_object() {
        push_line(errors, format!("stdout: {line}"));
        return;
    }
    let key = if msg.get("type").and_then(|t| t.as_str()) == Some("pong") {
        Some(0)
    } else {
        msg.get("id").and_then(|v| v.as_u64())
    };
    // The handler is done, whether or not anybody still waits for it.
    let caller_left = key.and_then(|k| lanes.answered(k)).unwrap_or(false);
    let waiter = key.and_then(|k| router.lock().pending.remove(&k));
    if waiter.is_none_or(|tx| tx.send(msg).is_err()) {
        push_line(
            errors,
            match key {
                Some(id) if caller_left => {
                    format!("message {id} was answered after it had gone on without the answer")
                }
                _ => format!("skipped unmatched reply: {line}"),
            },
        );
    }
}

/// A "scan-" call to the scan-active message it belongs to (`scan`, that
/// message's id), answered on that scan's thread; refused at once when that
/// scan no longer waits, so the check does not wait for nothing.
fn route_scan_call(router: &Mutex<Router>, msg: serde_json::Value, back: &BridgeLink) {
    let sid = msg.get("sid").and_then(|v| v.as_u64()).unwrap_or(0);
    let waiter = msg
        .get("scan")
        .and_then(|v| v.as_u64())
        .and_then(|s| router.lock().pending.get(&s).cloned());
    if waiter.is_none_or(|tx| tx.send(msg).is_err()) {
        let _ = back.send(
            serde_json::json!({"type": "sent", "sid": sid, "error": "no scan is running"})
                .to_string(),
        );
    }
}

/// Answer one engine call from the bridge off the reader thread, on a thread
/// that waits for no other call.
fn serve_call(
    calls: &crate::ext_send_pool::SendPool,
    mut msg: serde_json::Value,
    link: Option<Arc<HostLink>>,
    (back, caller): (BridgeLink, Option<Caller>),
    ext: String,
) {
    let sid = msg.get("sid").and_then(|v| v.as_u64()).unwrap_or(0);
    let op = msg["op"].as_str().unwrap_or("").to_string();
    // Taken, not copied: arguments can hold whole bodies.
    let args = msg["args"].take();
    let refused = back.clone();
    let started = calls.submit_sid(0, move |_| {
        // To the end: the handler waits until the answer is written.
        let _caller = caller.map(Caller::here);
        let result = match &link {
            Some(l) => (l.call)(&ext, &op, &args),
            None => Err(format!(
                "{op}: this extension host is not linked to WebProbe's engine"
            )),
        };
        let mut reply = serde_json::json!({"type": "sent", "sid": sid});
        // Moved in: named inside `json!` a large result would be copied.
        match result {
            Ok(v) => reply["result"] = v,
            Err(e) => reply["error"] = e.into(),
        }
        let _ = back.send(reply.to_string());
    });
    if !started {
        // The bridge would wait its 120 s for an answer.
        let line = serde_json::json!({
            "type": "sent", "sid": sid, "error": "WebProbe could not start a thread for this call",
        });
        let _ = refused.send(line.to_string());
    }
}

/// Answer one `Http.sendRequest` from the bridge off the reader thread (the
/// extension may be waiting inside a handler), on the extension's bounded
/// send pool: past its limit a send waits for a slot (#710). `own_handler`:
/// the extension has an HTTP handler and is not being unloaded.
fn serve_send(
    sends: &crate::ext_send_pool::SendPool,
    (msg, own_handler): (&serde_json::Value, bool),
    link: Option<Arc<HostLink>>,
    back: BridgeLink,
    caller: Option<Caller>,
) {
    let sid = msg.get("sid").and_then(|v| v.as_u64()).unwrap_or(0);
    let svc = HttpService::new(
        msg["host"].as_str().unwrap_or(""),
        msg["port"].as_u64().unwrap_or(80) as u16,
        msg["secure"].as_bool().unwrap_or(false),
    );
    let raw = msg["raw"]
        .as_str()
        .and_then(|r| webprobe_support::util::b64_decode(r).ok())
        .unwrap_or_default();
    let send_opts = SendOpts {
        // One that initialize() itself sends cannot wait: the extension is
        // listed after that has returned.
        for_own_handler: own_handler && msg["initializing"] != true,
        ..SendOpts::from_wire(msg)
    };
    let refused = back.clone();
    let accepted = sends.submit_sid(sid, move |expired| {
        // To the end: the handler waits until the answer is written.
        let _caller = caller.map(Caller::here);
        // A send that panics still answers: the bridge would otherwise wait
        // its full 120 s. The panic is raised again after the reply so the
        // pool contains it and tells the user as before (#732 F4).
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &link {
            // The bridge has stopped waiting for this answer: do not send.
            _ if expired => Err("the send waited too long for a free slot and was not sent".into()),
            Some(l) => (l.send)(&svc, &raw, Some(&send_opts)),
            None => Err("this extension host has no HTTP sender".into()),
        }));
        let (result, panicked) = match outcome {
            Ok(result) => (result, None),
            Err(payload) => (
                Err(
                    "the send failed unexpectedly inside WebProbe and was not completed"
                        .to_string(),
                ),
                Some(payload),
            ),
        };
        let reply = match result {
            Ok(sent) => {
                let mut v = sent_reply(&sent);
                v["type"] = "sent".into();
                v["sid"] = sid.into();
                v
            }
            Err(e) => serde_json::json!({"type": "sent", "sid": sid, "error": e}),
        };
        let _ = back.send(reply.to_string());
        if let Some(payload) = panicked {
            std::panic::resume_unwind(payload);
        }
    });
    if !accepted {
        let _ = refused.send(
            serde_json::json!({"type": "sent", "sid": sid, "error": "the send was not started: too many sends are waiting, or the extension is unloading"})
                .to_string(),
        );
    }
}

/// Note in the extension's errors that its JVM stopped, and why.
fn note_stop(errors: &Mutex<std::collections::VecDeque<String>>, why: &str) {
    push_line(
        errors,
        format!("sidecar stopped ({why}); its hooks now let everything through"),
    );
}

impl Drop for JavaSidecar {
    /// Unloading runs the extension's unloading handlers and closes its
    /// window (the JVM is killed if it does not exit in time).
    fn drop(&mut self) {
        if !self.life.is_dead() {
            self.unload();
        }
        self.life.kill();
    }
}

impl ProxyHooks for JavaSidecar {
    fn extension_name(&self) -> &str {
        &self.name
    }

    fn calls_through(&self) -> Option<usize> {
        self.link.as_ref().map(|link| Arc::as_ptr(link).addr())
    }

    fn unload(&self) {
        if !self.life.is_dead() {
            JavaSidecar::unload(self);
        }
    }

    fn hooks_registered(&self) -> &'static str {
        "Montoya HTTP + Proxy handlers (sidecar JVM)"
    }

    fn errors(&self) -> Vec<String> {
        self.errors.lock().iter().cloned().collect()
    }

    fn healthy(&self) -> bool {
        !self.life.is_dead()
    }

    fn ended_as_asked(&self) -> bool {
        self.life.was_asked()
    }

    fn handle_request_received(
        &self,
        svc: &crate::ext_host::HttpService,
        method: &str,
        path: &str,
        req: &mut Vec<u8>,
    ) -> ProxyAction {
        self.handle_request(svc, method, path, req, &mut Annotations::default())
    }

    fn ui(&self) -> Option<ExtUi> {
        Some(self.ui.lock().clone())
    }

    fn show_window(&self) {
        self.tell(r#"{"type":"show"}"#.into());
    }

    fn menu_items(&self, ctx: &MenuContext) -> Vec<MenuItem> {
        if self.ui.lock().menu_providers == 0 {
            return Vec::new();
        }
        let mut line = serde_json::json!({
            "type": "menu", "tool": ctx.tool, "invocation": ctx.invocation, "issues": ctx.issues,
            "messages": ctx.messages.iter().map(message_json).collect::<Vec<_>>(),
        });
        if let Some((context, start, end, caret)) = &ctx.editor {
            line["editor"] =
                serde_json::json!({"context": context, "start": start, "end": end, "caret": caret});
        }
        let Some(reply) = self.ask(line) else {
            return Vec::new();
        };
        reply["items"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|i| {
                        Some(MenuItem {
                            id: i["id"].as_str()?.to_string(),
                            label: i["label"].as_str()?.to_string(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn invoke_menu_item(&self, id: &str) -> MenuOutcome {
        let Some(reply) = self.ask(serde_json::json!({"type": "menu-invoke", "item": id})) else {
            return MenuOutcome::default();
        };
        MenuOutcome {
            ok: reply["ok"].as_bool().unwrap_or(false),
            request: b64_field(&reply, "request"),
            response: b64_field(&reply, "response"),
        }
    }

    /// Fire-and-forget: the UI thread must not wait for extension code.
    fn scope_changed(&self) {
        if !self.life.is_dead() {
            self.tell(serde_json::json!({"type": "scope-change", "id": 0}).to_string());
        }
    }

    fn invoke_hotkey(&self, id: &str, ctx: &MenuContext) -> MenuOutcome {
        let mut line = serde_json::json!({
            "type": "hotkey", "hotkey": id, "tool": ctx.tool, "invocation": ctx.invocation,
            "messages": ctx.messages.iter().map(message_json).collect::<Vec<_>>(),
        });
        if let Some((context, start, end, caret)) = &ctx.editor {
            line["editor"] =
                serde_json::json!({"context": context, "start": start, "end": end, "caret": caret});
        }
        let Some(reply) = self.ask(line) else {
            return MenuOutcome::default();
        };
        MenuOutcome {
            ok: reply["ok"].as_bool().unwrap_or(false),
            request: b64_field(&reply, "request"),
            response: b64_field(&reply, "response"),
        }
    }

    fn open_in_editors(&self, msg: &MenuMessage, tool: &str, show: Option<&str>) -> Vec<EditorTab> {
        let ui = self.ui.lock().clone();
        let ws = tool.starts_with("WEBSOCKET_HISTORY");
        let n = if ws {
            ui.ws_editors
        } else {
            ui.request_editors + ui.response_editors
        };
        if n == 0 {
            return Vec::new();
        }
        let mut line = message_json(msg);
        line["type"] = "editors".into();
        line["tool"] = tool.into();
        if let Some(title) = show {
            line["show"] = title.into();
        }
        let Some(reply) = self.ask(line) else {
            return Vec::new();
        };
        reply["editors"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|e| EditorTab {
                        caption: e["caption"].as_str().unwrap_or("").to_string(),
                        title: e["title"].as_str().unwrap_or("").to_string(),
                        enabled: e["enabled"].as_bool().unwrap_or(false),
                        request: e["request"].as_bool().unwrap_or(false),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn edited_request(&self, now: bool) -> Option<Vec<u8>> {
        b64_field(
            &self.ask(serde_json::json!({"type": "editor-get", "now": now}))?,
            "request",
        )
    }

    fn extension_data(&self) -> Option<serde_json::Value> {
        self.data.lock().clone()
    }

    fn scan_active(
        &self,
        msg: &ScanMessage,
        helper: &dyn ScanHelper,
    ) -> Vec<webprobe_support::issues::ScanIssue> {
        if self.ui.lock().active_checks == 0 || self.life.is_dead() {
            return Vec::new();
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut line = message_json(&MenuMessage {
            request: msg.request.clone(),
            response: msg.response.clone(),
            service: msg.service.clone(),
            ..Default::default()
        });
        line["type"] = "scan-active".into();
        line["id"] = id.into();
        line["points"] = msg
            .points
            .iter()
            .map(|p| {
                let kind = if p.kind.is_empty() {
                    "EXTENSION_PROVIDED"
                } else {
                    p.kind
                };
                serde_json::json!({"name": burp_point_name(&msg.points, p), "base": p.base, "type": kind})
            })
            .collect::<Vec<_>>()
            .into();
        let mut on_call =
            |op: &str, args: &serde_json::Value| -> Result<serde_json::Value, String> {
                if helper.stopped() {
                    return Err("the scan was stopped".into());
                }
                match op {
                    "scan-send" => {
                        let raw = b64_field(args, "request").ok_or("no request")?;
                        Ok(helper
                            .send(&raw)
                            .map(|r| webprobe_support::util::b64_encode(&r))
                            .unwrap_or_default()
                            .into())
                    }
                    "scan-build" => {
                        let payload = b64_field(args, "payload").unwrap_or_default();
                        let point = args["point"].as_u64().unwrap_or(0) as usize;
                        helper
                            .build(point, &payload)
                            .map(|r| webprobe_support::util::b64_encode(&r).into())
                            .ok_or_else(|| format!("no insertion point {point}"))
                    }
                    _ => Err(format!("{op} is not supported by WebProbe")),
                }
            };
        let reply = self.exchange_with(line, &[], self.hook_timeout, &mut on_call, &|| {
            helper.stopped()
        });
        // #962 review: the bridge remembers a legacy check's issues only
        // once WebProbe says it has the reply; a reply that came too late is
        // dropped here, so its issues must not hold back later findings.
        self.tell_scan_received("scan-active-received", id, reply.is_ok());
        match reply {
            Ok(reply) => issues_of(&reply, &self.name),
            Err(_) => Vec::new(),
        }
    }

    fn scan_passive(&self, msg: &ScanMessage) -> Vec<webprobe_support::issues::ScanIssue> {
        if self.ui.lock().passive_checks == 0 {
            return Vec::new();
        }
        let mut line = message_json(&MenuMessage {
            request: msg.request.clone(),
            response: msg.response.clone(),
            service: msg.service.clone(),
            ..Default::default()
        });
        if self.life.is_dead() {
            return Vec::new();
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        line["type"] = "scan-passive".into();
        line["id"] = id.into();
        let reply = self.exchange(line, self.hook_timeout);
        self.tell_scan_received("scan-passive-received", id, reply.is_ok());
        reply.map(|r| issues_of(&r, &self.name)).unwrap_or_default()
    }

    fn generate_payloads(
        &self,
        provider: &str,
        template: &[u8],
        base: &str,
    ) -> Result<Vec<String>, String> {
        let line = serde_json::json!({"type": "intruder-generate", "provider": provider, "request": webprobe_support::util::b64_encode(template), "base": byte_text::shown(base)});
        let reply = self
            .ask(line)
            .ok_or_else(|| format!("{} did not answer", self.name))?;
        if let Some(e) = reply["error"].as_str() {
            return Err(e.to_string());
        }
        Ok(reply["payloads"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    fn process_payloads(
        &self,
        processor: &str,
        payloads: &[String],
        base: &str,
    ) -> Result<Vec<String>, String> {
        // Extensions read a byte of a payload as its Latin-1 character.
        let shown: Vec<_> = payloads.iter().map(|p| byte_text::shown(p)).collect();
        let line = serde_json::json!({"type": "intruder-process", "processor": processor, "payloads": shown, "base": byte_text::shown(base)});
        let reply = self
            .ask(line)
            .ok_or_else(|| format!("{} did not answer", self.name))?;
        if let Some(e) = reply["error"].as_str() {
            return Err(e.to_string());
        }
        let mut out: Vec<String> = reply["payloads"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if out.len() == payloads.len() {
            for (new, old) in out.iter_mut().zip(payloads) {
                if byte_text::has_bytes(old) {
                    *new = byte_text::from_shown(new);
                }
            }
        }
        Ok(out)
    }

    fn ws_open(&self, socket: u64, svc: &HttpService, upgrade: &[u8]) -> bool {
        if self.ui.lock().ws_handlers == 0 {
            return false;
        }
        let mut line = message_json(&MenuMessage {
            request: upgrade.to_vec(),
            response: None,
            service: svc.clone(),
            ..Default::default()
        });
        line["type"] = "ws-open".into();
        line["socket"] = socket.into();
        self.ask(line)
            .is_some_and(|r| r["handlers"].as_u64().unwrap_or(0) > 0)
    }

    fn ws_message(
        &self,
        socket: u64,
        stage: WsStage,
        to_server: bool,
        binary: bool,
        payload: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> WsVerdict {
        let stage = if stage == WsStage::Received {
            "received"
        } else {
            "send"
        };
        let line = serde_json::json!({"type": "ws-message", "socket": socket, "stage": stage, "toServer": to_server, "binary": binary, "payload": webprobe_support::util::b64_encode(payload), "notes": ann.notes, "highlight": ann.colour_name()});
        let Some(reply) = self.ask(line) else {
            return WsVerdict::Continue;
        };
        if let Some(p) = b64_field(&reply, "payload") {
            *payload = p;
        }
        if let Some(n) = reply.get("notes").and_then(|n| n.as_str()) {
            ann.notes = n.to_string();
            ann.set_colour(reply.get("highlight").and_then(|h| h.as_str()));
        }
        match reply["verdict"].as_str().unwrap_or("") {
            "DROP" => WsVerdict::Drop,
            "INTERCEPT" => WsVerdict::Intercept,
            "DO_NOT_INTERCEPT" => WsVerdict::DoNotIntercept,
            _ => WsVerdict::Continue,
        }
    }

    fn session_action(
        &self,
        name: &str,
        svc: &HttpService,
        req: &[u8],
        ran: &[MenuMessage],
    ) -> Result<Vec<u8>, String> {
        let mut line = message_json(&MenuMessage {
            request: req.to_vec(),
            response: None,
            service: svc.clone(),
            ..Default::default()
        });
        line["type"] = "session-action".into();
        line["name"] = name.into();
        line["macro"] = ran.iter().map(message_json).collect();
        let reply = self
            .ask(line)
            .ok_or_else(|| format!("{} did not answer", self.name))?;
        if let Some(e) = reply["error"].as_str() {
            return Err(e.to_string());
        }
        b64_field(&reply, "request").ok_or_else(|| "the action returned no request".to_string())
    }

    fn ws_close(&self, socket: u64) {
        self.tell(serde_json::json!({"type": "ws-close", "socket": socket}).to_string());
    }

    fn project_opened(&self) {
        self.tell(serde_json::json!({"type": "project-opened"}).to_string());
    }

    fn issues_added(&self, issues: &[serde_json::Value]) {
        self.tell(serde_json::json!({"type": "issues-added", "issues": issues}).to_string());
    }

    fn issues_removed(&self, issues: &[(String, String)]) {
        // The third is the bridge's key for a host its checks ran on.
        let issues: Vec<_> = (issues.iter())
            .map(|(url, name)| {
                let host = crate::crawl_confine::authority_of(url).unwrap_or_default();
                let tls = url.to_ascii_lowercase().starts_with("https:");
                [url.clone(), name.clone(), format!("{host}:{tls}")]
            })
            .collect();
        self.tell(serde_json::json!({"type": "issues-removed", "issues": issues}).to_string());
    }

    fn restore_data(&self, data: &serde_json::Value) {
        *self.data.lock() = Some(data.clone());
        self.tell(serde_json::json!({"type": "restore", "data": data}).to_string());
        // The one change deltas cannot express: an edit the extension made
        // while the project was loading has already landed on the new data
        // here, but not there. The bridge's whole store settles it.
        self.tell(serde_json::json!({"type": "persist-snapshot"}).to_string());
    }

    fn handle_http_request(
        &self,
        tool: &str,
        svc: &HttpService,
        req: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        self.run(("request", Some("http")), tool, svc, req, None, ann)
    }

    fn handle_http_response(
        &self,
        tool: &str,
        svc: &HttpService,
        req: &[u8],
        resp: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        self.run(("response", Some("http")), tool, svc, resp, Some(req), ann)
    }

    fn handle_response_received(
        &self,
        svc: &crate::ext_host::HttpService,
        method: &str,
        path: &str,
        resp: &mut Vec<u8>,
    ) -> ProxyAction {
        self.handle_response(svc, method, path, &[], resp, &mut Annotations::default())
    }

    fn handle_request(
        &self,
        svc: &crate::ext_host::HttpService,
        _method: &str,
        _path: &str,
        req: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        let stage = if ann.received { "send" } else { "proxy" };
        let stage = ann.split_stages.then_some(stage);
        self.run(("request", stage), "Proxy", svc, req, None, ann)
    }

    fn request_received(
        &self,
        svc: &HttpService,
        req: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        self.run(("request", Some("received")), "Proxy", svc, req, None, ann)
    }

    fn handle_response(
        &self,
        svc: &crate::ext_host::HttpService,
        _method: &str,
        _path: &str,
        req: &[u8],
        resp: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        let stage = ann.split_stages.then_some("proxy");
        self.run(("response", stage), "Proxy", svc, resp, Some(req), ann)
    }
}

/// The sidecar JVM's class path: the Montoya API jar, the bridge classes,
/// then the jars of the Java library folder (#1009), which an extension's
/// own class loader reaches through its parent.
pub fn sidecar_class_path(
    api_jar: &std::path::Path,
    classes: &std::path::Path,
    library_jars: &[std::path::PathBuf],
) -> Result<std::ffi::OsString, std::env::JoinPathsError> {
    std::env::join_paths(
        [api_jar, classes]
            .into_iter()
            .chain(library_jars.iter().map(std::path::PathBuf::as_path)),
    )
}

/// No locale is set for character types, or it is the C one.
#[cfg(unix)]
fn locale_is_unset() -> bool {
    let value = ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()));
    matches!(value.as_deref(), None | Some("C") | Some("POSIX"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    /// The order of messages, and the shutdown (MX-5).
    mod bridge_tests;
    /// Handlers that are slow or hang (#1847).
    mod lane_tests;
    /// What a proxied exchange costs with an extension loaded (MX-5).
    mod latency_tests;
    /// Stages without a handler are not sent (MX-5).
    mod stages_tests;
    use latency_tests::mono_ns;

    #[test]
    fn http_service_origin_omits_default_ports() {
        assert_eq!(HttpService::new("h", 443, true).origin(), "https://h");
        assert_eq!(HttpService::new("h", 8443, true).origin(), "https://h:8443");
        assert_eq!(HttpService::new("h", 80, false).origin(), "http://h");
    }

    /// An extension that drops every request and counts invocations.
    struct DropExtension;
    impl ProxyHooks for DropExtension {
        fn extension_name(&self) -> &str {
            "Dropper"
        }
        fn handle_request_received(
            &self,
            _svc: &crate::ext_host::HttpService,
            _: &str,
            _: &str,
            _: &mut Vec<u8>,
        ) -> ProxyAction {
            ProxyAction::Drop
        }
    }

    /// Records request method/path so the test can prove invocation order.
    struct EchoExtension {
        name: String,
    }
    impl ProxyHooks for EchoExtension {
        fn extension_name(&self) -> &str {
            &self.name
        }
        fn handle_request_received(
            &self,
            _svc: &crate::ext_host::HttpService,
            method: &str,
            path: &str,
            req: &mut Vec<u8>,
        ) -> ProxyAction {
            req.extend_from_slice(format!("|{method}{path}").as_bytes());
            ProxyAction::Continue
        }
    }

    #[test]
    fn empty_host_lets_everything_through() {
        let host = ExtensionHost::default();
        let mut req = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        assert!(host.run_request_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/",
            &mut req
        ));
        assert!(host.run_response_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/",
            &mut req
        ));
    }

    #[test]
    fn drop_stops_the_chain_and_later_extensions_do_not_run() {
        let host = ExtensionHost {
            not_loaded: Vec::new(),
            unknown_entries: Vec::new(),
            load_error: None,
            startup_loading: false,
            saved_data: Default::default(),
            extensions: vec![
                LoadedExtension {
                    enabled: true,
                    hooks: Arc::new(DropExtension),
                    source: None,
                    launch: Default::default(),
                },
                LoadedExtension {
                    enabled: true,
                    hooks: Arc::new(EchoExtension {
                        name: "Second".into(),
                    }),
                    source: None,
                    launch: Default::default(),
                },
            ],
        };
        let mut req = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        assert!(!host.run_request_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/",
            &mut req
        ));
        assert!(
            !req.windows(5).any(|w| w == b"|GET/"),
            "the extension after the Drop never ran"
        );
    }

    #[test]
    fn disabled_extensions_are_skipped() {
        let host = ExtensionHost {
            not_loaded: Vec::new(),
            unknown_entries: Vec::new(),
            load_error: None,
            startup_loading: false,
            saved_data: Default::default(),
            extensions: vec![
                LoadedExtension {
                    enabled: false,
                    hooks: Arc::new(DropExtension),
                    source: None,
                    launch: Default::default(),
                },
                LoadedExtension {
                    enabled: true,
                    hooks: Arc::new(EchoExtension {
                        name: "Echo".into(),
                    }),
                    source: None,
                    launch: Default::default(),
                },
            ],
        };
        let mut req = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        assert!(
            host.run_request_hooks(
                &crate::ext_host::HttpService::new("qa.test", 80, false),
                "GET",
                "/",
                &mut req
            ),
            "the disabled Dropper is skipped"
        );
        assert!(
            req.windows(5).any(|w| w == b"|GET/"),
            "the enabled Echo ran and edited the message"
        );
    }

    #[test]
    fn example_extension_adds_its_header() {
        let host = ExtensionHost {
            not_loaded: Vec::new(),
            unknown_entries: Vec::new(),
            load_error: None,
            startup_loading: false,
            saved_data: Default::default(),
            extensions: vec![LoadedExtension {
                enabled: true,
                hooks: Arc::new(ExampleHeaderExtension),
                source: None,
                launch: Default::default(),
            }],
        };
        let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        assert!(host.run_request_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/",
            &mut req
        ));
        let text = String::from_utf8_lossy(&req);
        assert!(text.contains("X-WebProbe-Extension: example"));
    }

    /// Wave 30: a real Montoya .jar extension runs through the sidecar JVM.
    /// Skipped when the local prerequisites (java, Burp jar, demo-ext.jar)
    /// are absent so the suite stays green on machines without Burp.
    #[test]
    fn java_sidecar_runs_a_real_montoya_extension() {
        let jar = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../sidecar/demo-ext/demo-ext.jar"
        );
        // CI's jvm-bridge gate sets WEBPROBE_REQUIRE_JAVA=1: missing
        // prerequisites must fail, never skip (issue #602).
        if let Err(e) = webprobe_support::paths::montoya_jar() {
            skip(&e.to_string());
            return;
        }
        if !std::path::Path::new(jar).exists() {
            skip(&format!("{jar} is missing"));
            return;
        }
        let sidecar = match JavaSidecar::spawn(jar) {
            Ok(s) => s,
            Err(e) if matches!(e, SidecarError::Launch(_)) => {
                skip(&format!("no java toolchain ({e})"));
                return;
            }
            Err(e) => panic!("sidecar spawn failed: {e}"),
        };
        assert_eq!(sidecar.extension_name(), "Montoya bridge (demo-ext.jar)");
        let host = ExtensionHost {
            not_loaded: Vec::new(),
            unknown_entries: Vec::new(),
            load_error: None,
            startup_loading: false,
            saved_data: Default::default(),
            extensions: vec![LoadedExtension {
                enabled: true,
                hooks: Arc::new(sidecar),
                source: None,
                launch: Default::default(),
            }],
        };
        // The demo extension drops any path containing "/admin-drop".
        let mut req = b"GET /admin-drop/panel HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        assert!(!host.run_request_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/admin-drop/panel",
            &mut req
        ));
        // Everything else continues, edited by the extension (withAddedHeader).
        let mut req = b"GET http://qa.test/normal HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        assert!(host.run_request_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/normal",
            &mut req
        ));
        let text = String::from_utf8_lossy(&req);
        assert!(
            text.starts_with("GET http://qa.test/normal HTTP/1.1\r\n"),
            "target kept: {text}"
        );
        assert!(text.contains("\r\nX-Montoya-Demo: 1\r\n"), "{text}");
        // Response hooks run and edit too.
        let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello".to_vec();
        assert!(host.run_response_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/normal",
            &mut resp
        ));
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n")
                && text.contains("X-Montoya-Seen: 1")
                && text.ends_with("\r\n\r\nhello"),
            "{text}"
        );
    }

    /// Issue #583: a BApp-style nested bundle (outer jar wrapping the real
    /// extension jar) loads through the nested-jar discovery path in
    /// MontoyaBridge.discover, which previously had no test. The fixture is
    /// `sidecar/demo-ext/nested-bundle.jar` (inner.jar = DemoExtension at
    /// --release 21, plus a BappManifest.bmf placeholder).
    #[test]
    fn java_sidecar_runs_a_nested_bapp_bundle() {
        let jar = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../sidecar/demo-ext/nested-bundle.jar"
        );
        if let Err(e) = webprobe_support::paths::montoya_jar() {
            skip(&e.to_string());
            return;
        }
        if !std::path::Path::new(jar).exists() {
            skip(&format!("{jar} is missing"));
            return;
        }
        let sidecar = match JavaSidecar::spawn(jar) {
            Ok(s) => s,
            Err(e) if matches!(e, SidecarError::Launch(_)) => {
                skip(&format!("no java toolchain ({e})"));
                return;
            }
            Err(e) => panic!("sidecar spawn failed: {e}"),
        };
        assert_eq!(
            sidecar.extension_name(),
            "Montoya bridge (nested-bundle.jar)"
        );
        let host = ExtensionHost {
            not_loaded: Vec::new(),
            unknown_entries: Vec::new(),
            load_error: None,
            startup_loading: false,
            saved_data: Default::default(),
            extensions: vec![LoadedExtension {
                enabled: true,
                hooks: Arc::new(sidecar),
                source: None,
                launch: Default::default(),
            }],
        };
        // The wrapped demo extension drops "/admin-drop" paths and stamps
        // every other request, exactly as when loaded top-level.
        let mut req = b"GET /admin-drop/panel HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        assert!(!host.run_request_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/admin-drop/panel",
            &mut req
        ));
        let mut req = b"GET http://qa.test/normal HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        assert!(host.run_request_hooks(
            &crate::ext_host::HttpService::new("qa.test", 80, false),
            "GET",
            "/normal",
            &mut req
        ));
        let text = String::from_utf8_lossy(&req);
        assert!(text.contains("\r\nX-Montoya-Demo: 1\r\n"), "{text}");
    }

    const NO_LEGACY_JAR: &str = "no user-supplied Burp jar with the legacy burp.* interfaces (set WEBPROBE_BURP_LEGACY_JAR)";

    /// The line a test prints when it leaves early for want of `what`. With
    /// Java required (CI-4: the CI jobs that own these tests set
    /// `WEBPROBE_REQUIRE_JAVA`) it fails instead, so no job passes by skipping.
    fn skip_line(required: bool, what: &str) -> String {
        assert!(
            !required,
            "WEBPROBE_REQUIRE_JAVA is set, but this test cannot run: {what}"
        );
        format!("skipping: {what}")
    }

    fn skip(what: &str) {
        let required = std::env::var_os("WEBPROBE_REQUIRE_JAVA").is_some();
        eprintln!("{}", skip_line(required, what));
    }

    /// [`skip`] for a test that needs a JDK and the Montoya API jar, naming
    /// whichever the lookups did not find.
    fn skip_without_java() {
        let missing: Vec<String> = [
            webprobe_support::paths::java().err(),
            webprobe_support::paths::montoya_jar().err(),
        ]
        .into_iter()
        .flatten()
        .map(|m| m.to_string())
        .collect();
        if missing.is_empty() {
            skip("no javac next to java (a JDK is needed, not a JRE)");
        } else {
            skip(&missing.join("; "));
        }
    }

    #[test]
    fn a_missing_prerequisite_fails_only_where_java_is_required() {
        assert_eq!(skip_line(false, "no JDK"), "skipping: no JDK");
        let failed =
            std::panic::catch_unwind(|| skip_line(true, "no JDK")).expect_err("required: fails");
        let text = failed
            .downcast_ref::<String>()
            .expect("a formatted message");
        assert!(
            text.contains("WEBPROBE_REQUIRE_JAVA") && text.ends_with("cannot run: no JDK"),
            "{text}"
        );
    }

    /// `sc` in the list of extensions, where WebProbe puts one that has started.
    fn listed(shared: &crate::net::Shared, sc: JavaSidecar) -> Arc<JavaSidecar> {
        let sc = Arc::new(sc);
        with_host(shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        sc
    }

    /// Compile one of `sidecar/stage-tests` into a fresh class directory
    /// with its BurpExtension service entry; None (test skipped) without a
    /// JDK or a Montoya API jar.
    fn stage_extension(name: &str) -> Option<std::path::PathBuf> {
        stage_extension_with(name, webprobe_support::paths::montoya_jar().ok()?)
    }

    /// The user-supplied jar that carries Burp's legacy `burp.IBurpExtender`
    /// interfaces: WEBPROBE_BURP_LEGACY_JAR first (needed when the Burp
    /// install is older than the pinned Montoya API), then the jar the
    /// Montoya resolver finds (a Burp install, ~/.m2, WEBPROBE_BURP_JAR) if
    /// it has them. None when only a bare montoya-api.jar exists. Nothing of
    /// Burp is committed or cached by this repo.
    fn legacy_burp_jar() -> Option<std::path::PathBuf> {
        std::env::var_os("WEBPROBE_BURP_LEGACY_JAR")
            .map(std::path::PathBuf::from)
            .into_iter()
            .chain(Some(
                webprobe_support::maven::LEGACY_EXTENDER_API.cached_path(),
            ))
            .chain(webprobe_support::paths::montoya_jar().ok())
            .find(|p| {
                jar_listing(p)
                    .iter()
                    .any(|e| e == "burp/IBurpExtender.class")
            })
    }

    /// Entry names of a jar, from the JDK's own `jar tf` (the JDK is a
    /// prerequisite of these tests anyway). Empty when it cannot be listed.
    fn jar_listing(jar: &std::path::Path) -> Vec<String> {
        let Some(tool) = jdk_tool("jar") else {
            return Vec::new();
        };
        Command::new(tool)
            .arg("tf")
            .arg(jar)
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn jdk_tool(name: &str) -> Option<std::path::PathBuf> {
        let java = webprobe_support::paths::java().ok()?;
        [
            java.with_file_name(name),
            std::fs::canonicalize(&java).ok()?.with_file_name(name),
        ]
        .into_iter()
        .find(|p| p.is_file())
    }

    /// Removes a temporary extension directory (and the legacy interface
    /// classes bundled into it) when dropped, so a panic cannot leave vendor
    /// classes behind.
    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Compile `name` against the Montoya API jar and the legacy jar, then
    /// bundle only the legacy `burp/I*.class` interfaces into the temporary
    /// extension directory, the way a BApp bundles its own copy. The
    /// directory is removed by the test.
    fn legacy_stage_extension(name: &str, legacy: &std::path::Path) -> Option<TempDir> {
        let api = webprobe_support::paths::montoya_jar().ok()?;
        let cp = std::env::join_paths([api.as_path(), legacy]).ok()?;
        let dir = TempDir(stage_extension_with(name, cp.into())?);
        let wanted: Vec<String> = jar_listing(legacy)
            .into_iter()
            .filter(|e| e.starts_with("burp/I") && e.ends_with(".class") && !e[5..].contains('/'))
            .collect();
        let ok = Command::new(jdk_tool("jar")?)
            .current_dir(&dir.0)
            .arg("xf")
            .arg(legacy)
            .args(&wanted)
            .status()
            .ok()?
            .success();
        assert!(
            ok && !wanted.is_empty(),
            "could not bundle the legacy interfaces from {legacy:?}"
        );
        Some(dir)
    }

    fn stage_extension_with(name: &str, api: std::path::PathBuf) -> Option<std::path::PathBuf> {
        let java = webprobe_support::paths::java().ok()?;
        let javac = [
            java.with_file_name("javac"),
            std::fs::canonicalize(&java).ok()?.with_file_name("javac"),
        ]
        .into_iter()
        .find(|p| p.is_file())?;
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wp-stage-{name}-{}-{}-{}",
            std::process::id(),
            webprobe_support::util::now_secs(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(dir.join("META-INF/services")).ok()?;
        std::fs::write(
            dir.join("META-INF/services/burp.api.montoya.BurpExtension"),
            format!("{name}\n"),
        )
        .ok()?;
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../sidecar/stage-tests/").to_string()
            + name
            + ".java";
        let ok = Command::new(javac)
            .arg("-nowarn")
            .arg("-cp")
            .arg(&api)
            .arg("-d")
            .arg(&dir)
            .arg(src)
            .status()
            .ok()?
            .success();
        assert!(ok, "javac failed on {name}");
        Some(dir)
    }

    #[test]
    fn the_library_jars_follow_the_montoya_classes() {
        let libs = [
            std::path::PathBuf::from("/l/a.jar"),
            std::path::PathBuf::from("/l/b.jar"),
        ];
        let cp = sidecar_class_path(
            std::path::Path::new("/api.jar"),
            std::path::Path::new("/cls"),
            &libs,
        )
        .unwrap();
        let parts: Vec<_> = std::env::split_paths(&cp).collect();
        assert_eq!(
            parts,
            ["/api.jar", "/cls", "/l/a.jar", "/l/b.jar"].map(std::path::PathBuf::from)
        );
    }

    /// #1009: an extension that needs a class from a jar in the Java library
    /// folder loads with the folder's jars on the class path, and fails
    /// without them.
    #[test]
    fn a_library_folder_jar_is_on_the_extension_class_path() {
        let (Ok(java), Ok(api)) = (
            webprobe_support::paths::java(),
            webprobe_support::paths::montoya_jar(),
        ) else {
            skip_without_java();
            return;
        };
        let tool = |name: &str| {
            [
                java.with_file_name(name),
                std::fs::canonicalize(&java)
                    .unwrap_or_default()
                    .with_file_name(name),
            ]
            .into_iter()
            .find(|p| p.is_file())
        };
        let (Some(javac), Some(jar)) = (tool("javac"), tool("jar")) else {
            skip("no javac or jar next to java");
            return;
        };
        let root = std::env::temp_dir().join(format!(
            "wp-libfolder-{}-{}",
            std::process::id(),
            webprobe_support::util::now_secs()
        ));
        let (lib_src, lib_out, lib_dir, ext_dir) = (
            root.join("libsrc"),
            root.join("libout"),
            root.join("lib"),
            root.join("ext"),
        );
        for d in [
            &lib_src,
            &lib_out,
            &lib_dir,
            &ext_dir.join("META-INF/services"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            lib_src.join("WpLibGreeting.java"),
            "public class WpLibGreeting { public static String text() { return \"hello from the library folder\"; } }",
        )
        .unwrap();
        std::fs::write(
            root.join("LibraryUserExtension.java"),
            "import burp.api.montoya.*; public class LibraryUserExtension implements BurpExtension { \
             public void initialize(MontoyaApi api) { api.extension().setName(\"Library User\"); \
             api.logging().logToOutput(WpLibGreeting.text()); } }",
        )
        .unwrap();
        std::fs::write(
            ext_dir.join("META-INF/services/burp.api.montoya.BurpExtension"),
            "LibraryUserExtension\n",
        )
        .unwrap();
        let run = |cmd: &mut Command| cmd.status().is_ok_and(|s| s.success());
        assert!(run(Command::new(&javac)
            .arg("-nowarn")
            .arg("-d")
            .arg(&lib_out)
            .arg(lib_src.join("WpLibGreeting.java"))));
        let lib_jar = lib_dir.join("wplib.jar");
        assert!(run(Command::new(&jar)
            .arg("cf")
            .arg(&lib_jar)
            .arg("-C")
            .arg(&lib_out)
            .arg(".")));
        let cp = std::env::join_paths([api.as_path(), lib_jar.as_path()]).unwrap();
        assert!(run(Command::new(&javac)
            .arg("-nowarn")
            .arg("-cp")
            .arg(cp)
            .arg("-d")
            .arg(&ext_dir)
            .arg(root.join("LibraryUserExtension.java"))));

        let settings = webprobe_support::ext::ExtSettings {
            java_library_dir: lib_dir.display().to_string(),
            ..Default::default()
        };
        assert_eq!(settings.library_jars(), std::slice::from_ref(&lib_jar));
        let with_library = SidecarOptions {
            headless: true,
            library_jars: settings.library_jars(),
            python: Default::default(),
            ..Default::default()
        };
        let sc = JavaSidecar::spawn_opts(ext_dir.to_str().unwrap(), None, with_library)
            .expect("loads with the library folder on the class path");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|l| l == "[out] hello from the library folder"),
            "{log:#?}"
        );

        let without = SidecarOptions {
            headless: true,
            ..Default::default()
        };
        let failed = match JavaSidecar::spawn_opts(ext_dir.to_str().unwrap(), None, without) {
            Err(_) => true,
            Ok(sc) => {
                sc.unload();
                !sc.errors()
                    .iter()
                    .any(|l| l == "[out] hello from the library folder")
            }
        };
        assert!(failed, "without the library jar the class is missing");
        let _ = std::fs::remove_dir_all(root);
    }

    /// A line the bridge cannot read costs that line only, and no call waits
    /// for an answer that cannot come (#1861). Needs a JDK, not Burp's API.
    #[test]
    fn the_bridge_reader_outlives_a_bad_line_and_leaves_no_call_waiting() {
        use std::io::{BufRead, Write};
        let Ok(java) = webprobe_support::paths::java() else {
            skip_without_java();
            return;
        };
        let javac = std::fs::canonicalize(&java)
            .unwrap_or_default()
            .with_file_name(format!("javac{}", std::env::consts::EXE_SUFFIX));
        if !javac.is_file() {
            skip("no javac next to java (a JDK is needed, not a JRE)");
            return;
        }
        let dir = std::env::temp_dir().join(format!("wp-wire-reader-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../sidecar");
        assert!(
            Command::new(javac)
                .args(["-nowarn", "-encoding", "UTF-8", "-d"])
                .arg(&dir)
                .arg(sidecar.join("Wire.java"))
                .arg(sidecar.join("stage-tests/WireReader.java"))
                .status()
                .is_ok_and(|s| s.success())
        );
        let mut child = Command::new(&java)
            .arg("-cp")
            .arg(&dir)
            .arg("WireReader")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take();
        let mut ends = std::collections::HashMap::new();
        for line in std::io::BufReader::new(child.stdout.take().unwrap()).lines() {
            let msg: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
            if msg["type"] == "event" {
                let text = |k: &str| msg[k].as_str().unwrap_or("").to_string();
                ends.insert(text("level"), text("message"));
                continue;
            }
            let sid = &msg["sid"];
            // Nested deeper than the parser's stack: an Error, no Exception.
            let deep = "[".repeat(1_000_000);
            let answer = match msg["op"].as_str() {
                Some("unreadable") => format!(
                    "{{not json\n[1]\n{deep}\n{{\"type\":\"ping\"}}\n{{\"result\":\"\\\"sid\\\":2\",\"sid\":{sid},\"type\":\"sent\",\"more\":{deep}\n"
                ),
                Some("answered") => {
                    format!("{{\"result\":\"yes\",\"sid\":{sid},\"type\":\"sent\"}}\n")
                }
                _ => {
                    stdin = None;
                    continue;
                }
            };
            let _ = stdin.as_mut().unwrap().write_all(answer.as_bytes());
        }
        assert!(child.wait().unwrap().success(), "{ends:#?}");
        let _ = std::fs::remove_dir_all(dir);
        let end = |step: &str| ends.get(step).map_or("", String::as_str);
        assert!(end("unreadable").contains("could not be read"), "{ends:#?}");
        assert_eq!(end("answered"), "result yes");
        for step in ["closed", "late", "late send"] {
            assert!(end(step).contains("WebProbe is gone"), "{ends:#?}");
        }
        assert_eq!(end("wait"), "120000 420000 120000 86520000");
        assert_eq!(end("queued"), "[ping, shutdown]");
    }

    /// Jar-free: the shim finds a stand-in entry interface (neutral shape, no
    /// Burp API) and runs it before `initialize`, once, on one instance.
    #[test]
    fn stage7_legacy_entry_runs_before_initialize_with_a_stand_in() {
        let Some(dir) = stage_extension("StandInDualEntryExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("stand-in extension loads");
        sc.unload();
        let log = sc.errors();
        let pos = |want: &str| {
            log.iter()
                .position(|l| l == want)
                .unwrap_or_else(|| panic!("missing {want:?} in {log:#?}"))
        };
        let legacy = pos("stand-in legacy entry ran, token=null");
        let montoya = pos("[out] stand-in initialize after legacy=true instances=1");
        assert!(legacy < montoya, "legacy entry must run first: {log:#?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Jar-free: a failing legacy entry does not stop `initialize`.
    #[test]
    fn stage7_failing_legacy_entry_does_not_stop_initialize_with_a_stand_in() {
        let Some(dir) = stage_extension("StandInLegacyFailsExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("extension still loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|l| l == "[out] stand-in initialize ran after a failed legacy entry"),
            "{log:#?}"
        );
        assert!(
            log.iter()
                .any(|l| l.contains("registerExtenderCallbacks() failed")),
            "the failed entry is reported: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The production names stay exactly what real Burp calls (measured in
    /// docs/specs/legacy-shim-probe.md); only the test-only property can
    /// point the shim elsewhere.
    #[test]
    fn stage7_shim_entry_names_are_the_real_burp_names() {
        let (_, src) = webprobe_support::paths::MONTOYA_BRIDGE_SOURCES
            .iter()
            .find(|(n, _)| *n == "Legacy.java")
            .expect("Legacy.java is embedded");
        assert!(src.contains(r#"ENTRY_INTERFACE_DEFAULT = "burp.IBurpExtender";"#));
        assert!(src.contains(r#"ENTRY_METHOD = "registerExtenderCallbacks";"#));
        assert!(
            src.contains(r#"System.getProperty("webprobe.legacy.entry", ENTRY_INTERFACE_DEFAULT)"#)
        );
    }

    /// An extension that points System.err/System.out at the API's own
    /// logging streams must not make the bridge's log sink recurse (found
    /// with InQL). Needs no Burp jar, so CI runs it.
    #[test]
    fn stage6_redirected_system_streams_do_not_loop() {
        let Some(dir) = stage_extension("StderrRedirectExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("redirecting extension loads");
        sc.unload();
        let log = sc.errors();
        for want in [
            "[error] sink survived a swapped System.err",
            "[error] redirected stderr line",
            "[out] redirected stdout line",
            "[out] redirect survived",
            "[out] plain stdout line",
        ] {
            assert!(
                log.iter().filter(|l| *l == want).count() == 1,
                "{want:?} not logged exactly once in {log:#?}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Legacy shim, slice 1: a dual-entry class gets registerExtenderCallbacks
    /// first (real helpers, printOutput, listener registration) and then
    /// initialize, as measured on real Burp 2026.3.3
    /// (docs/specs/legacy-shim-probe.md). Needs the user-supplied Burp jar;
    /// skips loudly without it. CI does not run it (issue #636), so the lane
    /// gate does.
    #[test]
    fn legacy_dual_entry_runs_callbacks_then_initialize() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("DualEntryExtension", &legacy)
            .expect("dual-entry extension compiles");
        let sc = JavaSidecar::spawn(dir.0.to_str().unwrap()).expect("dual-entry extension loads");
        let dir_name = dir.0.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(sc.extension_name(), format!("Dual Entry ({dir_name})"));
        sc.unload();
        let log = sc.errors();
        let pos = |want: &str| {
            log.iter()
                .position(|l| l == want)
                .unwrap_or_else(|| panic!("missing {want:?} in {log:#?}"))
        };
        let legacy = pos("[out] legacy entry first: helpers=true");
        let montoya = pos("[out] montoya entry after legacy=true");
        assert!(legacy < montoya, "legacy entry must run first: {log:#?}");
        pos("[out] legacy helpers: a+b%26c aGk= hi");
        pos("[error] legacy stderr line");
        pos("[out] legacy unloaded");
    }

    /// #962 review: a legacy issue whose reply WebProbe dropped (it came
    /// after the hook timeout) is not remembered, so the same issue is
    /// reported by the next scan; one WebProbe received is consolidated.
    #[test]
    fn a_legacy_issue_whose_reply_was_dropped_is_reported_again() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacyScanCheckExtension", &legacy)
            .expect("legacy scan extension compiles");
        let opts = SidecarOptions {
            headless: true,
            startup: true,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-legacy-dropped")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = JavaSidecar::spawn_opts(dir.0.to_str().unwrap(), None, opts)
            .expect("legacy scan extension loads");
        eventually(|| sc.ui().filter(|u| u.passive_checks == 1));
        let msg = |path: &str| ScanMessage {
            request: format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n").into_bytes(),
            response: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec()),
            service: HttpService::new("h", 80, false),
            points: Vec::new(),
        };
        let passive = |issues: Vec<webprobe_support::issues::ScanIssue>| {
            issues.iter().filter(|i| i.name == "Legacy passive").count()
        };
        // Received: remembered, so the same issue at the same URL is
        // consolidated away the second time.
        assert_eq!(passive(sc.scan_passive(&msg("/kept"))), 1);
        assert_eq!(
            passive(sc.scan_passive(&msg("/kept"))),
            0,
            "a received issue is consolidated"
        );
        // #1854: another project's list does not have it.
        sc.project_opened();
        assert_eq!(passive(sc.scan_passive(&msg("/kept"))), 1);
        assert_eq!(passive(sc.scan_passive(&msg("/kept"))), 0);
        // Dropped: the reply is read here but WebProbe says it never had it,
        // as it does for a reply that came after the timeout.
        let id = sc.next_id.fetch_add(1, Ordering::Relaxed);
        let mut line = message_json(&MenuMessage {
            request: msg("/dropped").request,
            response: msg("/dropped").response,
            service: HttpService::new("h", 80, false),
            ..Default::default()
        });
        line["type"] = "scan-passive".into();
        line["id"] = id.into();
        let reply = sc.exchange(line, HOOK_TIMEOUT).expect("the bridge answers");
        assert_eq!(passive(issues_of(&reply, &sc.name)), 1);
        sc.tell_scan_received("scan-passive-received", id, false);
        assert_eq!(
            passive(sc.scan_passive(&msg("/dropped"))),
            1,
            "an issue WebProbe never received is reported again: {:#?}",
            sc.errors()
        );
        sc.unload();
    }

    /// Legacy IScannerCheck in WebProbe's real passive and active scans,
    /// through the shim's adapter and insertion points. Jar-dependent.
    #[test]
    fn legacy_scan_check_runs_in_real_passive_and_active_scans() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacyScanCheckExtension", &legacy)
            .expect("legacy scan extension compiles");
        let shared = crate::net::Shared::new();
        let port = echo_responder();
        let opts = SidecarOptions {
            headless: true,
            startup: true,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-legacy-scan")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = Arc::new(
            JavaSidecar::spawn_opts(
                dir.0.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
                opts,
            )
            .expect("legacy scan extension loads"),
        );
        let u = eventually(|| {
            sc.ui()
                .filter(|u| u.active_checks == 1 && u.passive_checks == 1)
        });
        assert_eq!((u.active_checks, u.passive_checks), (1, 1));
        crate::ext_host::with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            });
        });
        let entry = crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/s?q=abc&r=def".into(),
            status: "200".into(),
            req_raw: format!("GET /s?q=abc&r=def HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
        let issue = eventually_for(240, || {
            shared
                .issues
                .lock()
                .iter()
                .find(|i| i.name == "Legacy active r")
                .cloned()
        });
        assert!(
            issue.detail.contains("base=def found=lgcy7"),
            "payload offsets point at the payload in the built request: {}",
            issue.detail
        );
        // #968: every point the scan gave the check (URL parameters, path,
        // headers, ...) has offsets that bound exactly the payload.
        let actives: Vec<String> = shared
            .issues
            .lock()
            .iter()
            .filter(|i| i.name.starts_with("Legacy active "))
            .map(|i| format!("{}: {}", i.name, i.detail))
            .collect();
        assert!(
            actives.iter().all(|d| d.contains(" exact=true ")),
            "a point's offsets do not bound exactly the payload: {actives:#?}"
        );
        // The header point (Referer, added when absent) is among them, typed
        // INS_HEADER (32), and so is the URL path filename (37), named by
        // its segment's position as Burp names it ("1" for /s).
        assert!(
            actives
                .iter()
                .any(|d| d.starts_with("Legacy active Referer:") && d.contains(" type=32 ")),
            "{actives:#?}"
        );
        assert!(
            actives
                .iter()
                .any(|d| d.starts_with("Legacy active 1:") && d.contains(" type=37 ")),
            "{actives:#?}"
        );
        // #968: WebProbe's own points carry their type, here a URL
        // parameter (INS_PARAM_URL = 0), not INS_EXTENSION_PROVIDED (65).
        assert!(
            issue.detail.contains(" type=0 "),
            "a URL parameter point reports INS_PARAM_URL: {}",
            issue.detail
        );
        assert!(
            issue.detail.contains("dupright=true"),
            "offsets are of the point's own span, not the first equal text: {}",
            issue.detail
        );
        assert!(
            !issue.detail.contains("enc=no-offsets") && issue.detail.contains("enc="),
            "an encoded payload still gets its span: {}",
            issue.detail
        );
        assert_eq!(issue.sev, "medium");
        assert_eq!(issue.confidence, "Firm");
        // The same check in the passive scan.
        let passive = crate::scan::passive_check_for(
            &shared,
            &crate::net::HistEntry {
                id: 2,
                method: "GET".into(),
                host: "127.0.0.1".into(),
                port,
                path: "/p".into(),
                status: "200".into(),
                req_raw: format!("GET /p HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .into_bytes()
                    .into(),
                resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec().into()),
                ..Default::default()
            },
        );
        assert!(
            passive
                .iter()
                .any(|i| i.name == "Legacy passive" && i.detail.contains("passive /p")),
            "no Legacy passive issue among {} issues",
            passive.len()
        );
        // Review findings. The check throws on point q; point r still ran.
        let active = shared
            .issues
            .lock()
            .iter()
            .filter(|i| i.name.starts_with("Legacy active "))
            .count();
        assert!(active >= 1, "later points ran after one failed");
        // consolidateDuplicateIssues says -1 for same-named issues: one is kept.
        assert_eq!(
            shared
                .issues
                .lock()
                .iter()
                .filter(|i| i.name == "Legacy dup")
                .count(),
            1,
            "the legacy consolidation answer is applied"
        );
        // Consolidation is per URL (#961, #962): the same-named issue at
        // another URL is a different finding and is kept.
        let other_path = "/other?q=abc&r=def";
        crate::scan::start_active_scan(
            shared.clone(),
            crate::net::HistEntry {
                id: 3,
                method: "GET".into(),
                host: "127.0.0.1".into(),
                port,
                path: other_path.into(),
                status: "200".into(),
                req_raw: format!("GET {other_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .into_bytes()
                    .into(),
                ..Default::default()
            },
            &[],
            &[],
        );
        let kept = eventually_for(240, || {
            let n = shared
                .issues
                .lock()
                .iter()
                .filter(|i| i.name == "Legacy dup")
                .count();
            (n >= 2).then_some(n)
        });
        assert_eq!(
            kept, 2,
            "one same-named issue per URL, not per registration"
        );
        // "False positive" is not "Information".
        assert!(
            passive
                .iter()
                .any(|i| i.name == "Legacy fp" && i.false_positive),
            "false positive severity is kept apart from info"
        );
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|l| l.contains("legacy scan check failed on insertion point")),
            "the failure is logged: {log:#?}"
        );
        let log: Vec<_> = log
            .into_iter()
            .filter(|l| !l.contains("legacy scan check failed on insertion point"))
            .collect();
        assert!(
            !log.iter()
                .any(|l| l.contains("not supported") || l.contains("failed")),
            "{log:#?}"
        );
    }

    /// #968: payload offsets of a body insertion point cover the payload
    /// only: the request built with the payload differs from the one built
    /// with an empty payload in Content-Length too, and that difference must
    /// not stretch the span back into the headers.
    #[test]
    fn legacy_payload_offsets_of_a_body_point_cover_only_the_payload() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacyScanCheckExtension", &legacy)
            .expect("legacy scan extension compiles");
        let shared = crate::net::Shared::new();
        let port = echo_responder();
        let opts = SidecarOptions {
            headless: true,
            startup: true,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-legacy-scan-body")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = Arc::new(
            JavaSidecar::spawn_opts(
                dir.0.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
                opts,
            )
            .expect("legacy scan extension loads"),
        );
        eventually(|| {
            sc.ui()
                .filter(|u| u.active_checks == 1 && u.passive_checks == 1)
        });
        crate::ext_host::with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            });
        });
        let entry = crate::net::HistEntry {
            id: 1,
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/s".into(),
            status: "200".into(),
            req_raw: format!(
                "POST /s HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=1&b=2"
            )
            .into_bytes()
            .into(),
            ..Default::default()
        };
        crate::scan::start_active_scan(shared.clone(), entry, &[], &[]);
        let issue = eventually_for(240, || {
            shared
                .issues
                .lock()
                .iter()
                .find(|i| i.name == "Legacy active b")
                .cloned()
        });
        assert!(
            issue.detail.contains("found=lgcy7 "),
            "the span is the payload, not the Content-Length change before it: {}",
            issue.detail
        );
        assert!(
            issue.detail.contains(" type=1 "),
            "a body parameter point reports INS_PARAM_BODY: {}",
            issue.detail
        );
        sc.unload();
    }

    /// #959: an extension's issue detail and remediation are HTML, but only
    /// plain formatting reaches the finding: script, event handlers, links
    /// and other markup are encoded, in both fields.
    #[test]
    fn extension_issue_detail_and_remediation_are_sanitized() {
        let v = serde_json::json!({
            "baseUrl": "http://h/p",
            "severity": "HIGH",
            "confidence": "FIRM",
            "name": "n",
            "detail": "<p>ok <b>bold</b></p><script>alert(1)</script><img src=x onerror=alert(2)>",
            "remediation": "<i>fix</i> <a href=\"javascript:alert(3)\">x</a> <iframe src=//e></iframe> a & b",
        });
        let i = issue_of(&v, "Ext");
        let d = i.detail.to_lowercase();
        for bad in [
            "<script",
            "<img",
            "<a ",
            "<iframe",
            "onerror=alert(2)>",
            "href=\"javascript",
        ] {
            assert!(!d.contains(bad), "{bad} survived: {}", i.detail);
        }
        for good in [
            "<p>ok <b>bold</b></p>",
            "<i>fix</i>",
            "&lt;script&gt;alert(1)&lt;/script&gt;",
            "a &amp; b",
        ] {
            assert!(i.detail.contains(good), "{good} missing: {}", i.detail);
        }
        assert!(i.detail.contains("Reported by the extension Ext."));
    }

    /// A failing legacy entry must not stop the Montoya entry.
    /// #631/#1018: legacy `helpers.updateParameter` adds a missing parameter
    /// and matches real Burp's delimiter, percent-encoded and bodyless-body
    /// behaviour (real Burp 2026.7.1, lane probe in
    /// docs/specs/legacy-shim-lane-gate.md). Montoya's withUpdatedParameters
    /// alone is a no-op for a missing parameter, which stopped Param Miner's
    /// bulk guess. Needs the user-supplied Burp jar; skips loudly without it.
    #[test]
    fn legacy_update_parameter_adds_a_missing_parameter() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacyParameterHelpersExtension", &legacy)
            .expect("parameter helpers extension compiles");
        let sc = JavaSidecar::spawn(dir.0.to_str().unwrap()).expect("extension loads");
        sc.unload();
        let log = sc.errors();
        for want in [
            "[out] missing empty: GET /pm?a=1&TCZq= HTTP/1.1",
            "[out] missing valued: GET /pm?a=1&zz=v HTTP/1.1",
            "[out] existing: GET /pm?a=2 HTTP/1.1",
            "[out] semicolon existing b: GET /pm?a=1;b=2&b=3 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] semicolon missing c: GET /pm?a=1;b=2&c=4 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] semicolon trailing missing c: GET /pm?a=1;&c=4 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] ampersand existing a: GET /pm?b=2&a=9 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] body semicolon existing b: POST /pm HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: 11\\r\\n\\r\\na=1;b=2&b=3",
            "[out] body semicolon missing c: POST /pm HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: 11\\r\\n\\r\\na=1;b=2&c=4",
            "[out] percent add raw name value: GET /pm?a=1&a b=x y&z HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] percent add encoded name value: GET /pm?a=1&a%20b=x%26y HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] percent update encoded name with raw: GET /pm?a%20b=old&a b=new HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] percent update encoded name with encoded: GET /pm?a%20b=new HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] percent update value raw space: GET /pm?q=a b HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] percent update value encoded space: GET /pm?q=a%20b HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] percent update value plus: GET /pm?q=a+b HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
            "[out] percent add body raw: POST /pm HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: 17\\r\\n\\r\\na=1;b=2&a b=x y&z",
            "[out] bodyless GET body param: GET /pm?a=1 HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: 7\\r\\n\\r\\ndebug=1",
            "[out] bodyless POST body param: POST /pm HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: 7\\r\\n\\r\\ndebug=1",
            "[out] bodyless POST form body param: POST /pm HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: 7\\r\\n\\r\\ndebug=1",
            "[out] zero-length POST form body param: POST /pm HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: 7\\r\\n\\r\\ndebug=1",
            "[out] existing body add body param: POST /pm HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/x-www-form-urlencoded\\r\\nContent-Length: 15\\r\\n\\r\\na=1;b=2&debug=1",
            // #894: legacy urlEncode, verbatim from Burp 2026.7.3 on the same inputs.
            r##"[out] legacy urlEncode: +!"%23$%25%26'()*%2b,-./09%3a%3b<%3d>%3f%40AZ[\]^_`az{|}~é"##,
            r##"[out] legacy urlEncode controls: \x09\x0a\x0d\x00\x7f\x80ÿ\x00¬"##,
            concat!(
                r##"[out] legacy urlEncode bytes: \x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f+!"%23$%25%26'()*%2b,-./0123456789%3a%3b<%3d>%3f%40ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmnopqrstuvwxyz{|}~\x7f\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90\x91\x92\x93\x94\x95\x96\x97\x98\x99\x9a\x9b\x9c\x9d\x9e\x9f ¡¢£¤¥¦§¨©ª«¬"##,
                "\u{ad}",
                r##"®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ"##
            ),
        ] {
            assert!(
                log.iter().any(|l| l == want),
                "{want:?} not logged in {log:#?}"
            );
        }
    }

    /// #1001: IBurpExtenderCallbacks.addScanIssue records the issue, as a
    /// Montoya extension's siteMap().add(AuditIssue) does.
    #[test]
    fn legacy_add_scan_issue_records_the_issue() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacyAddScanIssueExtension", &legacy)
            .expect("add scan issue extension compiles");
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.0.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter().any(|l| l == "[out] issue reported"),
            "addScanIssue did not return: {log:#?}"
        );
        // #837: the payload lands where the point is, Content-Length follows
        // the body, and the offsets cover exactly the payload.
        assert!(
            log.iter()
                .any(|l| l == "[out] point a 1 0123456789 length-fixed extension-type"),
            "makeScannerInsertionPoint: {log:#?}"
        );
        assert!(
            log.iter()
                .any(|l| l == "[out] framing ok ok chunked-refused"),
            "insertion point framing: {log:#?}"
        );
        // #838: doPassiveScan reaches WebProbe's audit: the call returned
        // and the audit is a task in WebProbe's queue.
        assert!(
            log.iter().any(|l| l == "[out] passive queued"),
            "doPassiveScan: {log:#?}"
        );
        assert!(
            shared
                .tasks
                .lock()
                .iter()
                .any(|t| t.name.starts_with("Extension audit of") && t.name.ends_with("/passive")),
            "doPassiveScan queued no audit: {:?}",
            shared
                .tasks
                .lock()
                .iter()
                .map(|t| t.name.clone())
                .collect::<Vec<_>>()
        );
        let issues = shared.issues.lock();
        let issue = issues
            .iter()
            .find(|i| i.name == "Legacy extension issue")
            .unwrap_or_else(|| panic!("no issue recorded: {log:#?}"));
        assert_eq!(
            (
                issue.host.as_str(),
                issue.path.as_str(),
                issue.sev.as_str(),
                issue.confidence.as_str()
            ),
            ("legacy.test", "/p", "high", "Certain")
        );
    }

    /// #657: HttpRequest.withDefaultHeaders adds Burp's default headers after
    /// the request's own, ending with Connection: close.
    #[test]
    fn montoya_with_default_headers_adds_burps_default_set() {
        let Some(dir) = stage_extension("DefaultHeadersExtension").map(TempDir) else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.0.to_str().unwrap()).expect("extension loads");
        sc.unload();
        let log = sc.errors();
        for want in [
            "[out] count 15",
            "[out] first Host second X-Own",
            "[out] ua Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
            "[out] last Connection: close",
            "[out] done",
        ] {
            assert!(
                log.iter().any(|l| l == want),
                "{want:?} not logged in {log:#?}"
            );
        }
    }
    /// #658: a legacy IProxyListener runs for proxied requests, an edit it
    /// makes reaches the message, and ACTION_DROP drops it.
    #[test]
    fn legacy_proxy_listener_edits_and_drops_requests() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacyProxyListenerExtension", &legacy)
            .expect("proxy listener extension compiles");
        let sc = JavaSidecar::spawn(dir.0.to_str().unwrap()).expect("extension loads");
        let svc = HttpService::new("legacy.test", 80, false);
        let mut req = b"GET /x HTTP/1.1\r\nHost: legacy.test\r\n\r\n".to_vec();
        let kept = ProxyHooks::handle_request_received(&sc, &svc, "GET", "/x", &mut req);
        let mut dropped_req = b"GET /drop HTTP/1.1\r\nHost: legacy.test\r\n\r\n".to_vec();
        let dropped =
            ProxyHooks::handle_request_received(&sc, &svc, "GET", "/drop", &mut dropped_req);
        let log = sc.errors();
        sc.unload();
        assert!(
            log.iter().any(|l| l == "[out] proxy listener registered"),
            "registration did not return: {log:#?}"
        );
        assert!(matches!(kept, ProxyAction::Continue), "{log:#?}");
        let text = String::from_utf8_lossy(&req).into_owned();
        assert!(
            text.starts_with("GET /x HTTP/1.1\r\nX-Legacy-Proxy: "),
            "the listener's edit did not reach the request: {text:?} {log:#?}"
        );
        assert!(matches!(dropped, ProxyAction::Drop), "{log:#?}");
    }
    /// R-13: a Python (Jython) legacy extension loads from its .py with the
    /// user's Jython JAR, imports a module from the modules folder, and its
    /// proxy listener edits and drops requests. Needs WEBPROBE_JYTHON_JAR
    /// (a jython-standalone 2.7 JAR) and the legacy burp.* interfaces.
    #[test]
    fn python_extension_proxy_listener_edits_and_drops() {
        // Jython is the user's own download, which no CI job provides, so its
        // absence is a skip even where Java is required.
        let Some(jython) = std::env::var_os("WEBPROBE_JYTHON_JAR").map(std::path::PathBuf::from)
        else {
            eprintln!("skipping: set WEBPROBE_JYTHON_JAR");
            return;
        };
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../sidecar/stage-tests/python");
        let py = dir.join("proxy_listener.py");
        let opts = SidecarOptions {
            headless: true,
            library_jars: vec![legacy],
            python: webprobe_support::ext::PythonEnv {
                jython_jar: Some(jython),
                modules_dir: Some(dir.join("modules")),
            },
            ..Default::default()
        };
        let sc = JavaSidecar::spawn_opts(py.to_str().unwrap(), None, opts).expect("the .py loads");
        let svc = HttpService::new("py.test", 80, false);
        let mut req = b"GET /x HTTP/1.1\r\nHost: py.test\r\n\r\n".to_vec();
        let kept = ProxyHooks::handle_request_received(&sc, &svc, "GET", "/x", &mut req);
        let mut dropped_req = b"GET /drop HTTP/1.1\r\nHost: py.test\r\n\r\n".to_vec();
        let dropped =
            ProxyHooks::handle_request_received(&sc, &svc, "GET", "/drop", &mut dropped_req);
        let log = sc.errors();
        sc.unload();
        assert!(
            log.iter().any(|l| l == "[out] python listener registered"),
            "registration did not return: {log:#?}"
        );
        assert!(matches!(kept, ProxyAction::Continue), "{log:#?}");
        let text = String::from_utf8_lossy(&req).into_owned();
        assert!(
            text.starts_with("GET /x HTTP/1.1\r\nX-Python: 1\r\n"),
            "the listener's edit did not reach the request: {text:?} {log:#?}"
        );
        assert!(matches!(dropped, ProxyAction::Drop), "{log:#?}");
    }

    /// R-13: without a Jython JAR a .py extension does not load, and the
    /// error says where to set one.
    #[test]
    fn python_extension_without_jython_explains_the_setting() {
        if webprobe_support::paths::java().is_err()
            || webprobe_support::paths::montoya_jar().is_err()
        {
            skip_without_java();
            return;
        }
        let py = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../sidecar/stage-tests/python/proxy_listener.py");
        let opts = SidecarOptions {
            headless: true,
            ..Default::default()
        };
        let err = match JavaSidecar::spawn_opts(py.to_str().unwrap(), None, opts) {
            Ok(sc) => {
                sc.unload();
                panic!("a .py loaded without Jython");
            }
            Err(e) => e.to_string(),
        };
        assert!(err.contains("Jython standalone JAR"), "{err}");
    }

    /// #656: IBurpExtenderCallbacks.registerIntruderPayloadProcessor makes
    /// a processor that Intruder runs with the current payload, the original
    /// payload and the position's base value.
    #[test]
    fn legacy_payload_processor_runs_in_intruder() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacyPayloadProcessorExtension", &legacy)
            .expect("payload processor extension compiles");
        let sc = JavaSidecar::spawn(dir.0.to_str().unwrap()).expect("extension loads");
        let out = ProxyHooks::process_payloads(&sc, "Legacy args", &["p1".to_string()], "b");
        let log = sc.errors();
        sc.unload();
        assert!(
            log.iter().any(|l| l == "[out] processor registered"),
            "registration did not return: {log:#?}"
        );
        assert_eq!(out, Ok(vec!["p1|p1|b".to_string()]), "{log:#?}");
    }

    /// #965, #966: one legacy object registered for two hook types. The
    /// processor registration is not dropped because the object is already an
    /// HTTP listener, and removing the HTTP listener leaves it registered.
    #[test]
    fn legacy_object_registered_for_two_hooks_keeps_both_registrations() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacyTwoHooksExtension", &legacy)
            .expect("two-hooks extension compiles");
        let sc = JavaSidecar::spawn(dir.0.to_str().unwrap()).expect("extension loads");
        let out = ProxyHooks::process_payloads(&sc, "Both hooks", &["p1".to_string()], "b");
        let log = sc.errors();
        sc.unload();
        assert!(
            log.iter()
                .any(|l| l == "[out] both registered, http removed"),
            "registration did not return: {log:#?}"
        );
        for want in ["[out] http listed 1 then 0", "[out] stress http left 0"] {
            assert!(log.iter().any(|l| l == want), "{want:?} not in {log:#?}");
        }
        assert_eq!(out, Ok(vec!["p1!".to_string()]), "{log:#?}");
    }

    /// #656: a legacy ITab added with addSuiteTab is a suite tab (once, also
    /// when added twice), and removeSuiteTab takes it out. Distinct tabs that
    /// share a caption and compare equal stay separate registrations.
    #[test]
    fn legacy_add_suite_tab_registers_a_suite_tab() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("LegacySuiteTabExtension", &legacy)
            .expect("suite tab extension compiles");
        let opts = SidecarOptions {
            headless: true,
            startup: false,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-legacy-tab")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc =
            JavaSidecar::spawn_opts(dir.0.to_str().unwrap(), None, opts).expect("extension loads");
        // The extension logs "tabs added" after its last registration call.
        let mut ui = None;
        for _ in 0..200 {
            if sc.errors().iter().any(|l| l == "[out] tabs added") {
                ui = sc.ui().filter(|u| !u.tabs.is_empty());
                if ui.is_some() {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let log = sc.errors();
        let u = ui.unwrap_or_else(|| panic!("no tab reported: {log:#?}"));
        sc.unload();
        assert_eq!(
            u.tabs,
            vec!["Legacy keep".to_string(), "Legacy dup".to_string()],
            "{log:#?}"
        );
        assert!(
            log.iter().any(|l| l == "[out] tabs added"),
            "registration did not return: {log:#?}"
        );
        assert!(
            log.iter().any(|l| l == "[out] keep caption calls 1"),
            "the same tab added twice is one registration: {log:#?}"
        );
    }

    #[test]
    fn legacy_entry_failure_does_not_stop_initialize() {
        let Some(legacy) = legacy_burp_jar() else {
            skip(NO_LEGACY_JAR);
            return;
        };
        let dir = legacy_stage_extension("DualEntryLegacyThrowsExtension", &legacy)
            .expect("extension compiles");
        let sc = JavaSidecar::spawn(dir.0.to_str().unwrap()).expect("extension still loads");
        let dir_name = dir.0.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(sc.extension_name(), format!("Legacy Throws ({dir_name})"));
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|l| l == "[out] montoya entry ran after a failed legacy entry"),
            "{log:#?}"
        );
    }

    /// R-20: the public Montoya keyword analyzer, exercised by a real JVM
    /// extension. Case-insensitive counts and empty keywords follow real Burp
    /// 2026.11.2 (docs/parity/2026-11-22-real-burp); the extension asserts
    /// that behavior.
    #[test]
    fn montoya_response_keyword_analysis() {
        let Some(dir) = stage_extension("KeywordAnalysisExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("keyword extension loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("keyword analysis regression passed") || l.contains("Error"))
                .then_some(())
        });
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("keyword analysis regression passed")),
            "keyword checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: the public Montoya response-variations analyzer, exercised by a
    /// real JVM extension. The factory used to throw
    /// UnsupportedOperationException; real Burp 2026.11.2 returns an analyzer
    /// (docs/parity/2026-11-22-real-burp).
    #[test]
    fn montoya_response_variation_analysis() {
        let Some(dir) = stage_extension("VariationAnalysisExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("variation extension loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("variation analysis regression passed"))
                .then_some(())
        });
        sc.unload();
        let log = sc.errors();
        // The variant set between the two pages is the engine's own diff.
        let page = |status: &str, title: &str, text: &str| {
            format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=1\r\n\r\n<html><head><title>{title}</title></head><body><h1>Hi</h1><a href=\"/x\">go</a><div id=\"main\" class=\"wrap wide\">{text}</div></body></html>"
            )
        };
        let a = webprobe_variations::montoya_attributes(page("200", "Home", "text one").as_bytes());
        let b = webprobe_variations::montoya_attributes(page("404", "Gone", "text two").as_bytes());
        let want: std::collections::BTreeSet<&str> = a
            .iter()
            .zip(&b)
            .filter(|(x, y)| x.1 != y.1)
            .map(|(x, _)| x.0)
            .collect();
        let line = format!(
            "variant=[{}]",
            want.iter().copied().collect::<Vec<_>>().join(", ")
        );
        assert!(log.iter().any(|l| l.contains(&line)), "{line}: {log:#?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: utilities().rankingUtils() ranks responses by how rare their
    /// attribute values are in the set (WebProbe's own definition).
    #[test]
    fn montoya_ranking_utils() {
        let Some(dir) = stage_extension("RankingExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("ranking extension loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("ranking regression passed") || l.contains("Error"))
                .then_some(())
        });
        sc.unload();
        let log = sc.errors();
        // The ranks are Burp's ANOMALY numbers from the Rust port.
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><title>Home</title><body>hello</body></html>".as_slice();
        let odd = b"HTTP/1.1 500 Error\r\nContent-Type: application/json\r\nSet-Cookie: e=1\r\n\r\n{\"error\":\"boom\"}".as_slice();
        let want = webprobe_variations::anomaly_ranks(&[Some(ok), Some(ok), None, Some(odd)]);
        let line = format!(
            "ranks=[{}]",
            want.iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert!(log.iter().any(|l| l.contains(&line)), "{line}: {log:#?}");
        assert!(
            log.iter()
                .any(|line| line.contains("ranking regression passed")),
            "ranking checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: burpSuite().exportProjectOptionsAsJson answers from the engine,
    /// whole and filtered by path.
    #[test]
    fn montoya_export_project_options() {
        let Some(dir) = stage_extension("ProjectOptionsExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("project options extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("project options regression passed")),
            "project options checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: scanner().bChecks().importBCheck validates at import: a valid
    /// script joins the configured bchecks, an invalid one is refused with
    /// errors and not stored.
    #[test]
    fn montoya_bchecks_import() {
        let Some(dir) = stage_extension("BChecksExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let before = crate::scan_config::shared_config(&shared)
            .lock()
            .bchecks
            .len();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("bchecks extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("bchecks regression passed")),
            "bchecks checks did not finish: {log:#?}"
        );
        let after = crate::scan_config::shared_config(&shared)
            .lock()
            .bchecks
            .clone();
        assert_eq!(after.len(), before + 1, "valid import appended one script");
        assert!(
            after.iter().any(|s| s.contains("Imported passive check")),
            "imported script stored: {after:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
    /// R-20: Http.sendRequest overloads (HttpMode, RequestOptions with
    /// redirect following) and createRequestEngine against a loopback
    /// responder the extension serves itself.
    #[test]
    fn montoya_http_modes() {
        let Some(dir) = stage_extension("HttpModesExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("http modes extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("http modes regression passed")),
            "http modes checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #635: Http.sendRequest's timingData() is the exchange's own timer, in
    /// nanoseconds (burp.Zgcw), and empty when no response came back.
    #[test]
    fn montoya_send_request_has_timing_data() {
        let Some(dir) = stage_extension("SendTimingExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("send timing extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("send timing regression passed")),
            "send timing checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Row 25 (#599): createRequestEngine works its queue on worker threads:
    /// results in completion order, the worker cap, live stats, pause, resume,
    /// cancel, the sendAll(Duration) deadline and onComplete, against a
    /// loopback server the extension serves itself.
    #[test]
    fn montoya_request_engine_runs_the_queue_on_workers() {
        let Some(dir) = stage_extension("RequestEngineExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("request engine extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("request engine regression passed")),
            "request engine checks did not finish: {log:#?}"
        );
        // #713 p, s, b: unload ends the paused run before the unloading
        // handler waits for it, and calls no completion handler.
        assert!(
            log.iter().any(|line| line
                .contains("unloading handler saw the run end: cancelled=true dropped=true")),
            "the unloading handler did not see the run end: {log:#?}"
        );
        assert!(
            !log.iter()
                .any(|line| line.contains("completion handler ran during unload")),
            "{log:#?}"
        );
        // #713 h: a run started from an unloading handler is stopped at once
        // and its request never reaches the server.
        assert!(
            log.iter()
                .any(|line| line.contains("sendAll during unload: cancelled=true sent=0")),
            "a sendAll during unload was not stopped: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M4 (#612): bambda().importBambda reaches the registered importer and
    /// reports its errors. The importer here is a stand-in for the library.
    #[test]
    fn montoya_bambda_import_reports_the_librarys_answer() {
        fn stand_in(text: &str) -> Vec<String> {
            if text.starts_with("id:") {
                Vec::new()
            } else {
                vec![format!(
                    "not a bambda: {}",
                    text.lines().next().unwrap_or_default()
                )]
            }
        }
        let Some(dir) = stage_extension("BambdaImportExtension") else {
            skip_without_java();
            return;
        };
        // The first registration in the process wins; the unit test in
        // ext_calls registers an identical stand-in.
        crate::ext_calls::register_bambda_import(stand_in);
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("bambda import extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("bambda import regression passed")),
            "bambda import checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M4 (#612): ai().isEnabled() is false and ai().prompt().execute(..)
    /// throws PromptException for every overload.
    #[test]
    fn montoya_ai_prompt_is_refused_gracefully() {
        // #1351: ai().isEnabled() must read the default, unconfigured state.
        let _ai = crate::ext_ai::test_default_config();
        let Some(dir) = stage_extension("AiUnavailableExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("ai extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("ai unavailable regression passed")),
            "ai checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #627: burpSuite().version() is Burp-shaped (year.month.patch, nonzero
    /// build number) with an honest product name.
    #[test]
    fn montoya_version_is_burp_shaped() {
        let Some(dir) = stage_extension("VersionExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("version extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("version regression passed")),
            "version checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M4 (#612): project().name() and id() follow the project file the app
    /// reports as open.
    #[test]
    fn montoya_project_info_follows_the_open_project() {
        let Some(dir) = stage_extension("ProjectInfoExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        // An opened project file (#642: the id is decided on open).
        crate::ext_calls::open_project_identity(&shared, "/home/u/work/acme-audit.json", Some(""));
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("project info extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("project info regression passed")),
            "project info checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: burpSuite().exportUserOptionsAsJson / importUserOptionsFromJson
    /// answer from the engine's modelled REST API settings, invalid JSON is
    /// refused, and shutdown() stays unsupported.
    #[test]
    fn montoya_export_user_options() {
        let Some(dir) = stage_extension("UserOptionsExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        crate::burp_config::api_state(&shared).config.lock().keys =
            vec!["operator-secret-key".into()];
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("user options extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("user options regression passed")),
            "user options checks did not finish: {log:#?}"
        );
        let api = crate::burp_config::api_state(&shared).config.lock().clone();
        assert_eq!(api.port, 9999);
        assert!(!api.enabled && !api.insecure_mode);
        assert_eq!(api.keys, vec!["operator-secret-key".to_string()]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: websockets().createWebSocket connects, sends text and binary
    /// frames, delivers the replies and the close to the handler, and
    /// reports a failed connection.
    #[test]
    fn montoya_create_websocket() {
        let Some(dir) = stage_extension("CreateWebSocketExtension") else {
            skip_without_java();
            return;
        };
        // WebProbe opens the socket, so the sidecar needs its host.
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("websocket extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("createWebSocket regression passed")),
            "createWebSocket checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An extension's WebSocket is its own connection: with the proxy
    /// running, Burp 2026.7.1 still connects it straight to the server, so
    /// WebSockets history stays empty (golden montoya-websocket). The ws://
    /// and wss:// extensions check their echoes themselves.
    fn extension_websocket_stays_off_the_proxy(extension: &str, passed: &str) {
        let Some(dir) = stage_extension(extension) else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        shared
            .listen
            .proxy_port
            .store(0, std::sync::atomic::Ordering::SeqCst);
        crate::net::start_proxy(shared.clone());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !shared
            .listen
            .running
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "proxy did not start within 20 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("websocket extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter().any(|line| line.contains(passed)),
            "createWebSocket checks did not finish: {log:#?}"
        );
        let rows = shared.ws.history.len();
        assert_eq!(rows, 0, "an extension's WebSocket is not proxied");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn montoya_create_websocket_stays_off_the_proxy() {
        extension_websocket_stays_off_the_proxy(
            "CreateWebSocketExtension",
            "createWebSocket regression passed",
        );
    }

    /// A wss:// extension WebSocket also connects directly, and like Burp
    /// does not check the server's certificate (the echo server's is a
    /// throwaway self-signed one).
    #[test]
    fn montoya_create_websocket_wss_stays_off_the_proxy() {
        extension_websocket_stays_off_the_proxy(
            "CreateWssWebSocketExtension",
            "createWebSocket wss regression passed",
        );
    }

    /// #667: an HttpHandler that calls createWebSocket synchronously gets its
    /// socket (it connects directly) instead of waiting on itself through
    /// the proxy.
    #[test]
    fn montoya_create_websocket_from_inside_a_handler_does_not_stall() {
        handler_websocket_stays_off_the_proxy("HandlerWebSocketExtension");
    }

    /// #996: the same from a thread the handler starts (the bypass follows the
    /// handler's threads, not only the handler's own).
    #[test]
    fn montoya_create_websocket_from_a_handler_worker_thread_does_not_stall() {
        handler_websocket_stays_off_the_proxy("HandlerThreadWebSocketExtension");
    }

    /// #865: frames an extension sends on a proxied WebSocket
    /// (ProxyWebSocket.sendTextMessage) pass the Proxy WebSocket handlers:
    /// the extension's handler drops one and rewrites another, and the
    /// server gets only what the handler let through, in order.
    #[test]
    fn montoya_proxy_websocket_send_passes_the_handlers() {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;
        let Some(dir) = stage_extension("ProxySendVerdictExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        shared.listen.proxy_port.store(0, Ordering::SeqCst);
        crate::net::start_proxy(shared.clone());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !shared.listen.running.load(Ordering::SeqCst) {
            assert!(
                std::time::Instant::now() < deadline,
                "proxy did not start within 20 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("proxy send extension loads"),
        );
        with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server_port = server.local_addr().unwrap().port();
        // The server: the handshake, then the text frames it gets until "done".
        let upstream = std::thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if s.read(&mut byte).unwrap_or(0) == 0 {
                    return Vec::new();
                }
                head.push(byte[0]);
            }
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n")
                .unwrap();
            let mut seen = Vec::new();
            loop {
                let mut h = [0u8; 2];
                if s.read_exact(&mut h).is_err() {
                    break;
                }
                let masked = h[1] & 0x80 != 0;
                let mut mask = [0u8; 4];
                if masked && s.read_exact(&mut mask).is_err() {
                    break;
                }
                let mut data = vec![0u8; usize::from(h[1] & 0x7f)];
                if s.read_exact(&mut data).is_err() {
                    break;
                }
                if masked {
                    for (i, x) in data.iter_mut().enumerate() {
                        *x ^= mask[i % 4];
                    }
                }
                if h[0] & 0x0f == 1 {
                    let text = String::from_utf8_lossy(&data).into_owned();
                    let done = text == "done";
                    seen.push(text);
                    if done {
                        break;
                    }
                }
            }
            seen
        });
        let proxy_port = shared.listen.bound_port.load(Ordering::SeqCst);
        let mut client = std::net::TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        write!(
            client,
            "GET http://127.0.0.1:{server_port}/verdict HTTP/1.1\r\nHost: 127.0.0.1:{server_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .unwrap();
        let seen = upstream.join().unwrap();
        drop(client);
        sc.unload();
        let log = sc.errors();
        assert_eq!(
            seen,
            vec!["rewritten".to_string(), "done".to_string()],
            "the server got what the handler did not drop, rewritten: {log:?}"
        );
        assert!(
            log.iter().any(|l| l.contains("proxy send verdict sent")),
            "{log:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    fn handler_websocket_stays_off_the_proxy(extension: &str) {
        let Some(dir) = stage_extension(extension) else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        shared
            .listen
            .proxy_port
            .store(0, std::sync::atomic::Ordering::SeqCst);
        crate::net::start_proxy(shared.clone());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !shared
            .listen
            .running
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "proxy did not start within 20 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("handler extension loads"),
        );
        // The extension sits in the host the proxy reads, behind a recorder:
        // a createWebSocket that went through the proxy instead of connecting
        // directly would show up here (and would call the handler again). With
        // no hooks installed (NoExtHooks) removing the bypass changed
        // nothing the test could see (#1000).
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        struct Recorder {
            inner: Arc<JavaSidecar>,
            seen: Arc<Mutex<Vec<String>>>,
        }
        impl ProxyHooks for Recorder {
            fn extension_name(&self) -> &str {
                self.inner.extension_name()
            }
            fn handle_request(
                &self,
                svc: &HttpService,
                method: &str,
                path: &str,
                req: &mut Vec<u8>,
                ann: &mut Annotations,
            ) -> ProxyAction {
                self.seen
                    .lock()
                    .push(format!("{method} {path} via {:?}", ann.listener));
                self.inner.handle_request(svc, method, path, req, ann)
            }
        }
        with_host(&shared, |h| {
            h.extensions.push(LoadedExtension::new(Recorder {
                inner: Arc::clone(&sc),
                seen: Arc::clone(&seen),
            }))
        });
        let started = std::time::Instant::now();
        let mut req = b"GET / HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        let _ = sc.handle_request(
            &HttpService::new("qa.test", 80, false),
            "GET",
            "/",
            &mut req,
            &mut Annotations::default(),
        );
        let took = started.elapsed();
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|l| l.contains("handler createWebSocket SUCCESS")),
            "the handler's createWebSocket did not succeed: {log:?}"
        );
        assert!(
            took < std::time::Duration::from_secs(10),
            "the handler stalled for {took:?}"
        );
        // Only the direct call reached the hook: the handler's own socket did
        // not go through the proxy (that would call the extension again).
        let seen = seen.lock().clone();
        assert!(
            seen.is_empty(),
            "the handler's createWebSocket went through the proxy: {seen:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #34: the sidecar's start and exchange failures are typed and read as
    /// they always did.
    #[test]
    fn sidecar_errors_are_typed_and_keep_their_text() {
        let texts = [
            (
                SidecarError::JarNotFound("x.jar".into()),
                "Extension jar not found: x.jar",
            ),
            (SidecarError::ClassPath("bad".into()), "bad class path: bad"),
            (
                SidecarError::ExtensionData("disk full".into()),
                "could not write extension data: disk full",
            ),
            (
                SidecarError::Launch("no such file".into()),
                "java launch failed: no such file",
            ),
            (SidecarError::StdinUnavailable, "sidecar stdin unavailable"),
            (
                SidecarError::StdoutUnavailable,
                "sidecar stdout unavailable",
            ),
            (SidecarError::Dead, "sidecar is dead"),
            (
                SidecarError::StdoutClosed,
                "sidecar closed stdout (extension load failure?)",
            ),
            (SidecarError::StdinClosed, "sidecar stdin closed"),
            (SidecarError::Timeout, "sidecar did not answer in time"),
            (
                SidecarError::UnexpectedPing("Some(\"x\")".into()),
                "unexpected ping reply: Some(\"x\")",
            ),
            (SidecarError::Resource("no JDK".into()), "no JDK"),
        ];
        for (error, text) in texts {
            assert_eq!(error.to_string(), text);
            assert_eq!(String::from(error), text);
        }
        // A load failure keeps the cause and the JVM's last lines apart, and
        // reads as "cause; line | line".
        let failed = SidecarError::LoadFailed {
            cause: Box::new(SidecarError::StdoutClosed),
            jvm: vec!["Exception in thread main".into(), "at X.init".into()],
        };
        assert_eq!(
            failed.to_string(),
            "sidecar closed stdout (extension load failure?); Exception in thread main | at X.init"
        );
        let lines: std::collections::VecDeque<String> = [
            "Exception in thread \"main\" java.lang.UnsupportedClassVersionError: Demo has been compiled by a more recent version of the Java Runtime (class file version 65.0), this version of the Java Runtime only recognizes class file versions up to 61.0",
            "\tat java.base/java.lang.ClassLoader.defineClass1(Native Method)",
            "\tat java.base/java.util.ServiceLoader$3.hasNext(ServiceLoader.java:1393)",
            "\t... 3 more",
            "[error] \tat RequestEngineExtension.check(RequestEngineExtension.java:65)",
        ]
        .map(String::from)
        .into();
        let said = load_failure_lines(&lines);
        assert_eq!(said, [lines[0].clone()], "the cause, not where it was");
        assert_eq!(needs_java(&said), Some(21));
        assert_eq!(needs_java(["java.lang.NoClassDefFoundError: x"]), None);
        let only_places = lines.iter().skip(1).cloned().collect();
        assert_eq!(load_failure_lines(&only_places).len(), 4);
        // Starting from a jar that is not there says so (or, without a JDK
        // here, that the JVM is missing).
        match JavaSidecar::spawn("/no/such/extension.jar") {
            Err(SidecarError::JarNotFound(path)) => assert_eq!(path, "/no/such/extension.jar"),
            Err(SidecarError::Resource(_)) => {}
            Err(other) => panic!("unexpected: {other:?}"),
            Ok(_) => panic!("started a sidecar from a jar that does not exist"),
        }
    }

    /// R-20: WebProbe is told of each registered hotkey, and firing one
    /// runs its handler with the message and selection it was pressed on;
    /// a request the handler sets comes back.
    #[test]
    fn montoya_hotkey_fires_its_handler() {
        let Some(dir) = stage_extension("HotKeyFireExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("hotkey extension loads");
        let keys = eventually(|| {
            let keys = sc.ui().map(|u| u.hotkeys).unwrap_or_default();
            (keys.len() == 4).then_some(keys)
        });
        let listed: Vec<(&str, &str, &str)> = keys
            .iter()
            .map(|k| (k.context.as_str(), k.name.as_str(), k.keys.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("HTTP_MESSAGE_EDITOR", "Tag request", "Ctrl+Shift+U"),
                ("PROXY_HTTP_HISTORY", "", "Ctrl+Alt+H"),
                ("", "Anywhere", "F9"),
                ("HTTP_MESSAGE_EDITOR", "", "Ctrl+Shift+B"),
            ],
            "the deregistered one is not listed"
        );
        let msg = MenuMessage {
            request: b"GET /x HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec(),
            response: None,
            service: HttpService::new("qa.test", 80, false),
            ..Default::default()
        };
        let editor = MenuContext {
            tool: "Repeater".into(),
            invocation: "MESSAGE_EDITOR_REQUEST".into(),
            messages: vec![msg.clone()],
            editor: Some(("REQUEST".into(), 4, 6, 4)),
            ..Default::default()
        };
        let out = sc.invoke_hotkey(&keys[0].id, &editor);
        assert!(out.ok, "{:#?}", sc.errors());
        let edited = String::from_utf8(out.request.expect("the handler set the request")).unwrap();
        assert!(
            edited.contains("\r\nX-Hotkey: Repeater REQUEST 4-6 true true 0\r\n"),
            "{edited}"
        );
        // A table row: the selected message, no editor, nothing set.
        let row = MenuContext {
            tool: "Proxy".into(),
            invocation: "PROXY_HISTORY".into(),
            messages: vec![msg],
            editor: None,
            ..Default::default()
        };
        let out = sc.invoke_hotkey(&keys[1].id, &row);
        assert_eq!((out.ok, out.request), (true, None));
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("history hotkey: 1 /x editor=false"))
                .then_some(())
        });
        // A handler that throws, and an id that is not registered.
        assert!(!sc.invoke_hotkey(&keys[3].id, &editor).ok);
        assert!(!sc.invoke_hotkey("999", &editor).ok);
        // The bridge still answers afterwards.
        assert!(sc.invoke_hotkey(&keys[2].id, &row).ok);
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Row 20: a scope change made in WebProbe's own UI reaches the
    /// extension's scope change handler, once per change.
    #[test]
    fn montoya_scope_change_handler_hears_ui_changes() {
        let Some(dir) = stage_extension("ScopeChangeExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("scope extension loads");
        let heard = |n: u32| {
            let want = format!("scope change heard: {n}");
            move |sc: &JavaSidecar| sc.errors().iter().any(|l| l.contains(&want))
        };
        assert!(!sc.errors().iter().any(|l| l.contains("scope change heard")));
        sc.scope_changed();
        eventually(|| heard(1)(&sc).then_some(()));
        sc.scope_changed();
        eventually(|| heard(2)(&sc).then_some(()));
        assert!(!heard(3)(&sc), "one message, one call");
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #777: a slow scope change handler does not hold up the extension's
    /// hotkeys (another lane), and a burst of scope changes that arrives
    /// while it runs is delivered as one more call, not one each.
    #[test]
    fn montoya_slow_scope_handler_neither_blocks_the_ui_lane_nor_queues_a_burst() {
        let Some(dir) = stage_extension("SlowScopeExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("slow scope extension loads");
        let keys = eventually(|| {
            let keys = sc.ui().map(|u| u.hotkeys).unwrap_or_default();
            (keys.len() == 1).then_some(keys)
        });
        let logged = |want: &str| sc.errors().iter().any(|l| l.contains(want));
        // The first call starts and then waits for the hotkey (a latch in the
        // extension, no sleep).
        sc.scope_changed();
        eventually(|| logged("scope start 1").then_some(()));
        // While it waits: a burst of changes, then the hotkey on the UI lane.
        // The sidecar reads its input in order, so the nine are queued or
        // coalesced before the hotkey message is handled.
        for _ in 0..9 {
            sc.scope_changed();
        }
        let row = MenuContext {
            tool: "Proxy".into(),
            invocation: "PROXY_HISTORY".into(),
            messages: vec![MenuMessage {
                request: b"GET /x HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec(),
                response: None,
                service: HttpService::new("qa.test", 80, false),
                ..Default::default()
            }],
            editor: None,
            ..Default::default()
        };
        assert!(sc.invoke_hotkey(&keys[0].id, &row).ok, "{:#?}", sc.errors());
        // The nine changes made one more call.
        eventually(|| logged("scope end 2").then_some(()));
        let lines = sc.errors();
        let at = |want: &str| lines.iter().position(|l| l.contains(want));
        assert!(
            !lines.iter().any(|l| l.contains("scope gate timed out")),
            "the hotkey waited for the scope handler: {lines:#?}"
        );
        let find = |want: &str| at(want).unwrap_or_else(|| panic!("no {want:?} in {lines:#?}"));
        let (hotkey, end1, start2) = (
            find("hotkey ran"),
            find("scope end 1"),
            find("scope start 2"),
        );
        assert!(
            hotkey < end1 && end1 < start2,
            "order: hotkey ran while the first call was in its call, then the next call: {lines:#?}"
        );
        // Nothing follows the second call. This waits a fixed time for an
        // absence, so it can miss a bug but cannot fail a correct run.
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!logged("scope start 3"), "{:#?}", sc.errors());
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The host-level call reaches every enabled extension and none that is
    /// switched off.
    #[test]
    fn scope_changed_reaches_enabled_extensions_only() {
        use std::sync::atomic::AtomicUsize;
        struct Counting(Arc<AtomicUsize>);
        impl ProxyHooks for Counting {
            fn extension_name(&self) -> &str {
                "counting"
            }
            fn scope_changed(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let shared = crate::net::Shared::in_memory();
        let on = Arc::new(AtomicUsize::new(0));
        let off = Arc::new(AtomicUsize::new(0));
        // No host yet: the call reaches nobody and installs none.
        super::scope_changed(&shared);
        assert!(
            shared
                .ext_hooks
                .lock()
                .as_any_mut()
                .downcast_mut::<ExtensionHost>()
                .is_none(),
            "a scope change does not install an extension host"
        );
        with_host(&shared, |h| {
            h.extensions
                .push(LoadedExtension::new(Counting(on.clone())));
            h.extensions
                .push(LoadedExtension::new(Counting(on.clone())));
            let mut disabled = LoadedExtension::new(Counting(off.clone()));
            disabled.enabled = false;
            h.extensions.push(disabled);
        });
        super::scope_changed(&shared);
        assert_eq!(
            (on.load(Ordering::SeqCst), off.load(Ordering::SeqCst)),
            (2, 0),
            "each enabled extension once, the disabled one never"
        );
    }

    /// R-20: an extension that registers hotkeys or asks for the project
    /// loads.
    #[test]
    fn montoya_hotkey_registration_and_project() {
        let Some(dir) = stage_extension("HotKeyProjectExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("hotkey extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("hotkey and project regression passed")),
            "hotkey and project checks did not finish: {log:#?}"
        );
        assert!(
            !log.iter().any(|line| line.contains("is not supported")),
            "{log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20, the wider BApp check: load each jar named in
    /// `WEBPROBE_BAPP_JARS` (paths separated by `:`) unmodified, headless,
    /// and print what it registered and every unsupported call it made
    /// while loading. A survey, not an assertion: run it with
    /// `--ignored --nocapture` and record the lines in
    /// docs/MONTOYA-COVERAGE.md.
    #[test]
    #[ignore = "needs WEBPROBE_BAPP_JARS, a JDK and the Montoya API jar"]
    fn bapp_compat_survey() {
        let jars = std::env::var("WEBPROBE_BAPP_JARS").expect("set WEBPROBE_BAPP_JARS");
        for jar in jars.split(':').filter(|j| !j.is_empty()) {
            let file = std::path::Path::new(jar)
                .file_name()
                .map_or_else(|| jar.to_string(), |n| n.to_string_lossy().into_owned());
            let shared = crate::net::Shared::new();
            // A legacy-only BApp needs the burp.* interfaces on the class
            // path, as the app's Java library folder provides them (#1009):
            // the survey takes that jar from WEBPROBE_BURP_LEGACY_JAR.
            let library_jars = std::env::var_os("WEBPROBE_BURP_LEGACY_JAR")
                .map(std::path::PathBuf::from)
                .into_iter()
                .collect();
            let opts = SidecarOptions {
                headless: true,
                startup: true,
                data: None,
                prefs_dir: Some(std::env::temp_dir().join("wp-prefs-bapp-survey")),
                tap: None,
                library_jars,
                python: Default::default(),
            };
            let sc = match JavaSidecar::spawn_opts(
                jar,
                Some(crate::ext_calls::host_link(&shared)),
                opts,
            ) {
                Ok(sc) => sc,
                Err(e) => {
                    println!(
                        "BAPP {file} | LOAD FAILED | {}",
                        e.to_string().replace('\n', " / ")
                    );
                    continue;
                }
            };
            // Extensions register on their own threads after initialize().
            std::thread::sleep(std::time::Duration::from_secs(4));
            let ui = sc.ui().unwrap_or_default();
            let log = sc.errors();
            let unsupported: std::collections::BTreeSet<String> = log
                .iter()
                .filter(|l| l.contains("is not supported by WebProbe"))
                .map(|l| {
                    l.split(" is not supported")
                        .next()
                        .unwrap_or(l)
                        .rsplit(' ')
                        .next()
                        .unwrap_or(l)
                        .to_string()
                })
                .collect();
            let other: Vec<&String> = log
                .iter()
                .filter(|l| {
                    !l.contains("is not supported by WebProbe")
                        && (l.contains("Exception") || l.contains("Error"))
                })
                .take(3)
                .collect();
            println!(
                "BAPP {file} | loaded, healthy={} | tabs={:?} menus={} editors={}/{} checks={}/{} generators={} processors={} ws={} session={} | unsupported={:?} | errors={:?}",
                sc.healthy(),
                ui.tabs,
                ui.menu_providers,
                ui.request_editors,
                ui.response_editors,
                ui.active_checks,
                ui.passive_checks,
                ui.generators.len(),
                ui.processors.len(),
                ui.ws_handlers,
                ui.session_actions.len(),
                unsupported,
                other
            );
            sc.unload();
        }
    }

    /// R-20: Scanner.generateReport writes the given issues as XML (the
    /// element names of Burp's issue export) and as HTML; the extension
    /// parses the XML back and asserts on it.
    #[test]
    fn montoya_generate_report() {
        let Some(dir) = stage_extension("ReportExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("report extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("report regression passed")),
            "report checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: a registered audit issue handler is told about issues reported
    /// after it registered, and not about the ones already listed.
    #[test]
    fn montoya_audit_issue_handler_sees_new_issues_only() {
        let Some(dir) = stage_extension("IssueHandlerExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let entry = crate::net::HistEntry {
            host: "old.test".into(),
            path: "/".into(),
            ..Default::default()
        };
        crate::scan::add_issues(
            &shared,
            vec![crate::scan::mk("low", "Listed before", &entry, "d")],
        );
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("issue handler extension loads"),
        );
        with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("audit issue handler registered"))
                .then_some(())
        });
        let entry = crate::net::HistEntry {
            id: 1,
            host: "new.test".into(),
            port: 8080,
            path: "/x".into(),
            ..Default::default()
        };
        shared.history.push(entry.clone());
        crate::scan::add_issues(
            &shared,
            vec![
                crate::scan::mk("high", "Reported after", &entry, "d").with_evidence(vec![
                    webprobe_support::issues::ScanEvidence::new(
                        b"GET /x HTTP/1.1\r\nHost: new.test\r\n\r\n",
                        Some(b"HTTP/1.1 204 No Content\r\n\r\n"),
                    ),
                ]),
            ],
        );
        // With its place and its messages (#1857).
        let want = "saw: Reported after @ http://new.test:8080/x [http://new.test:8080/x 204]";
        eventually(|| sc.errors().iter().any(|l| l.contains(want)).then_some(()));
        let log = sc.errors();
        assert!(
            !log.iter().any(|l| l.contains("saw: Listed before")),
            "{log:#?}"
        );
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// For a host link whose extension opens no WebSocket.
    fn no_websockets() -> HostWs {
        Box::new(|_, _| crate::net::ExtWsOpen::Failed("unused".into()))
    }

    /// R-20: payload options round-trip through the public Montoya API.
    #[test]
    fn montoya_payload_without_server_location() {
        let Some(dir) = stage_extension("PayloadOptionsExtension") else {
            skip_without_java();
            return;
        };
        let counter = AtomicU64::new(0);
        let link = Arc::new(HostLink {
            send: Box::new(|_, _, _| Err("unused".into())),
            event: Box::new(|_, _| {}),
            call: Box::new(move |_, op, _| {
                assert_eq!(op, "collab.payload");
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(serde_json::json!({
                    "id": format!("option{n}"),
                    "payload": format!("option{n}.oast.test"),
                    "server": "oast.test",
                }))
            }),
            ws: no_websockets(),
            pool: Box::new(|_| None),
        });
        let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link))
            .expect("payload options extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("payload options regression passed")),
            "payload checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: CollaboratorClient.generatePayload(customData) carries the
    /// custom data on the payload (also through the default generator and
    /// combined with WITHOUT_SERVER_LOCATION), via a fake host link that
    /// echoes the op's customData argument like the engine does.
    #[test]
    fn montoya_collaborator_custom_data() {
        let Some(dir) = stage_extension("CollaboratorCustomDataExtension") else {
            skip_without_java();
            return;
        };
        let counter = AtomicU64::new(0);
        let link = Arc::new(HostLink {
            send: Box::new(|_, _, _| Err("unused".into())),
            event: Box::new(|_, _| {}),
            call: Box::new(move |_, op, args| {
                assert_eq!(op, "collab.payload");
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                let custom = args["customData"].as_str().unwrap_or_default();
                Ok(serde_json::json!({
                    "id": format!("custom{n}"),
                    "payload": format!("custom{n}.oast.test"),
                    "server": "oast.test",
                    "customData": custom,
                }))
            }),
            ws: no_websockets(),
            pool: Box::new(|_| None),
        });
        let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link))
            .expect("collaborator custom data extension loads");
        sc.unload();
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|line| line.contains("collaborator custom data regression passed")),
            "collaborator custom data checks did not finish: {log:#?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #1856: after a reload, a client restored by its secret key still gets
    /// the interactions of its own payloads, with their custom data and the
    /// address and port they came from.
    #[test]
    fn montoya_restored_collaborator_client_gets_its_interactions() {
        let Some(dir) = stage_extension("CollaboratorRestoreExtension") else {
            skip_without_java();
            return;
        };
        let load = |data: Option<serde_json::Value>| {
            let made = AtomicU64::new(0);
            let link = Arc::new(HostLink {
                send: Box::new(|_, _, _| Err("unused".into())),
                event: Box::new(|_, _| {}),
                call: Box::new(move |_, op, args| match op {
                    "collab.payload" => {
                        let id = format!("pay{}", made.fetch_add(1, Ordering::SeqCst) + 1);
                        Ok(serde_json::json!({
                            "id": id, "payload": format!("{id}.oast.test"), "server": "oast.test",
                            "customData": args["customData"].as_str().unwrap_or_default(),
                        }))
                    }
                    // As after a restart: WebProbe has no custom data left.
                    "collab.interactions" => {
                        let mut ids: Vec<&str> = args["ids"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(|v| v.as_str())
                            .collect();
                        ids.sort_unstable();
                        let from = ["192.0.2.1:53", "[2001:db8::7]:4711", "198.51.100.9"];
                        Ok(ids
                            .iter()
                            .zip(from)
                            .map(|(id, client)| {
                                serde_json::json!({
                                    "id": 1, "token": id, "time": 0, "client": client,
                                    "type": "DNS", "qtype": 1, "query": "",
                                })
                            })
                            .collect())
                    }
                    other => panic!("{other}"),
                }),
                ws: no_websockets(),
                pool: Box::new(|_| None),
            });
            let opts = SidecarOptions {
                headless: true,
                startup: false,
                data,
                prefs_dir: None,
                tap: None,
                library_jars: Vec::new(),
                python: Default::default(),
            };
            let sc =
                JavaSidecar::spawn_opts(dir.to_str().unwrap(), Some(link), opts).expect("loads");
            eventually(|| {
                sc.errors()
                    .iter()
                    .any(|l| l.contains("restore end"))
                    .then_some(())
            });
            sc.unload();
            let log: Vec<String> = sc
                .errors()
                .iter()
                .filter_map(|l| l.find("restore ").map(|i| l[i + 8..].to_string()))
                .collect();
            (log, sc.extension_data())
        };
        let (log, saved) = load(None);
        assert_eq!(log, ["made", "end"]);
        let (log, _) = load(saved);
        assert_eq!(
            log,
            [
                "pay1 first 192.0.2.1 53",
                "pay2 - 2001:db8:0:0:0:0:0:7 4711",
                "filtered 1",
                "keys []",
                "end",
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-03 stage 1: setName, the unloading handler, every logging()
    /// channel, burpSuite(), and Unsupported for what is not bridged.
    #[test]
    fn stage1_extension_loads_logs_and_unloads() {
        let Some(dir) = stage_extension("Stage1Extension") else {
            skip_without_java();
            return;
        };
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = Arc::clone(&events);
        let link = Arc::new(HostLink {
            send: Box::new(|_, _, _| Err("unused".into())),
            event: Box::new(move |l, m| seen.lock().push(format!("{l}: {m}"))),
            call: Box::new(|_, op, _| Err(format!("{op} unused"))),
            ws: no_websockets(),
            pool: Box::new(|_| None),
        });
        let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link)).expect("stage 1 loads");
        let dir_name = dir.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(sc.extension_name(), format!("Stage One ({dir_name})"));
        sc.unload();
        let log = sc.errors();
        for want in [
            format!("[out] filename={dir_name} bapp=false"),
            "[error] an error line".into(),
            "[out] via output stream".into(),
            "[out] version=WebProbe edition=COMMUNITY_EDITION".into(),
            "[out] state=PAUSED args=0".into(),
            "[out] bambda accessor answers: true".into(),
            "[out] caught: BurpSuite.shutdown is not supported by WebProbe".into(),
            "[event info] stage1 event".into(),
            "[out] stage1 unloaded".into(),
        ] {
            assert!(log.contains(&want), "missing {want:?} in {log:#?}");
        }
        assert!(events.lock().contains(&"info: stage1 event".to_string()));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-03 stage 2: an HTTP handler that edits and annotates requests,
    /// round-trips Http.sendRequest through WebProbe's sender to a loopback
    /// responder, and edits responses; the annotations reach the history
    /// entry.
    /// #629 M0 follow-up (prerequisites 1 to 4): the real ext_host dispatch
    /// to an HTTP handler, timed from the host, at 4 KB, 10 KB and 100 KB
    /// bodies and with one re-entrant host call from inside the handler,
    /// plus the Java-only dispatch baseline the extension times itself. A
    /// measurement, not a pass/fail check; run it on a quiet machine:
    /// `cargo test -p webprobe-engine --release -- --ignored m0_dispatch --nocapture`
    #[test]
    #[ignore = "measurement run for #629; see the doc comment"]
    fn m0_dispatch_latency() {
        let _alone = latency_tests::alone();
        let Some(dir) = stage_extension("DispatchBenchExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("bench extension loads"),
        );
        let exts: Vec<Arc<dyn ProxyHooks>> = vec![sc.clone()];
        let svc = HttpService::new("qa.test", 80, false);
        const WARM: usize = 1000;
        const N: usize = 3000;
        let mut table = String::from("| case | calls | p50 | p99 | max |\n|---|---|---|---|---|\n");
        let p50 = |v: &mut Vec<f64>| -> f64 {
            v.sort_by(f64::total_cmp);
            v.get(v.len() / 2).copied().unwrap_or(f64::NAN)
        };
        let mut legs = String::from(
            "| case | round trip p50 | host to handler exit p50 | handler exit to host p50 | host JSON encode p50 |\n|---|---|---|---|---|\n",
        );
        for (label, size, reenter) in [
            ("empty body", 0usize, false),
            ("4 KB", 4096usize, false),
            ("10 KB", 10_240, false),
            ("100 KB", 102_400, false),
            ("4 KB, one re-entrant host call", 4096, true),
        ] {
            let request = format!(
                "POST /m0 HTTP/1.1\r\nHost: qa.test\r\nX-Stamp: 1\r\n{}Content-Length: {size}\r\n\r\n{}",
                if reenter { "X-Reenter: 1\r\n" } else { "" },
                "x".repeat(size)
            )
            .into_bytes();
            let mut times = Vec::with_capacity(N);
            let (mut out_leg, mut back_leg, mut total) = (Vec::new(), Vec::new(), Vec::new());
            for i in 0..WARM + N {
                let mut req = request.clone();
                let mut ann = Annotations::default();
                let t = std::time::Instant::now();
                run_request_hooks_annotated(&exts, &svc, "POST", "/m0", &mut req, &mut ann);
                let done = std::time::Instant::now();
                if i >= WARM {
                    times.push(done - t);
                    let stamp = ann.notes.parse::<i128>().ok();
                    if let (Some(s), Some(a), Some(b)) = (stamp, mono_ns(t), mono_ns(done)) {
                        out_leg.push((s - a) as f64 / 1e3);
                        back_leg.push((b - s) as f64 / 1e3);
                        total.push((b - a) as f64 / 1e3);
                    }
                }
                assert_eq!(
                    req.len(),
                    request.len(),
                    "the handler passes the request on unchanged"
                );
            }
            // What the host spends building the message line (base64 and
            // JSON), the part of the first leg that runs before the write.
            let mut encode = Vec::with_capacity(N);
            for _ in 0..N {
                let t = std::time::Instant::now();
                let line = serde_json::json!({
                    "type": "request", "id": 1u64,
                    "raw": webprobe_support::util::b64_encode(&request),
                    "host": svc.host, "port": svc.port, "secure": svc.secure,
                    "tool": "Proxy", "listener": "", "source": "", "destination": "",
                    "notes": "", "highlight": serde_json::Value::Null,
                })
                .to_string();
                encode.push(t.elapsed().as_secs_f64() * 1e6);
                std::hint::black_box(line);
            }
            legs.push_str(&format!(
                "| {label} | {:.1} µs | {:.1} µs | {:.1} µs | {:.1} µs |\n",
                p50(&mut total),
                p50(&mut out_leg),
                p50(&mut back_leg),
                p50(&mut encode),
            ));
            times.sort();
            table.push_str(&format!(
                "| {label} | {N} | {:.1} µs | {:.1} µs | {:.1} µs |\n",
                times[N / 2].as_secs_f64() * 1e6,
                times[N * 99 / 100].as_secs_f64() * 1e6,
                times[N - 1].as_secs_f64() * 1e6,
            ));
        }
        let mut req = b"GET /baseline HTTP/1.1\r\nHost: qa.test\r\nX-Baseline: 1\r\n\r\n".to_vec();
        run_request_hooks_annotated(
            &exts,
            &svc,
            "GET",
            "/baseline",
            &mut req,
            &mut Annotations::default(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let baseline = loop {
            if let Some(line) = sc.errors().into_iter().find(|l| l.contains("m0 baseline:")) {
                break line;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no baseline line: {:#?}",
                sc.errors()
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        // One thread-to-thread hop on this machine: a channel ping-pong
        // between two threads, half its round trip. The bridge path makes six
        // such hops per message (host caller, host writer, bridge reader,
        // bridge main loop, bridge lane, host reader, host caller).
        let (to_peer, peer_rx) = std::sync::mpsc::channel::<u64>();
        let (to_host, host_rx) = std::sync::mpsc::channel::<u64>();
        let peer = std::thread::spawn(move || {
            for v in peer_rx {
                if to_host.send(v).is_err() {
                    break;
                }
            }
        });
        let mut hops = Vec::with_capacity(N);
        for i in 0..(WARM + N) as u64 {
            let t = std::time::Instant::now();
            to_peer.send(i).unwrap();
            host_rx.recv().unwrap();
            if i >= WARM as u64 {
                hops.push(t.elapsed().as_secs_f64() * 1e6 / 2.0);
            }
        }
        drop(to_peer);
        let _ = peer.join();
        let hop = p50(&mut hops);
        eprintln!(
            "\n{table}\n{legs}\none thread hop (channel ping-pong / 2): p50 {hop:.1} µs\n{baseline}\n"
        );
        drop(exts);
        if let Ok(sc) = Arc::try_unwrap(sc) {
            sc.unload();
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stage2_http_handler_edits_annotates_and_sends() {
        let Some(dir) = stage_extension("Stage2Extension") else {
            skip_without_java();
            return;
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match std::io::Read::read(&mut s, &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong",
                );
            }
        });
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("stage 2 loads");
        let exts: Vec<Arc<dyn ProxyHooks>> = vec![Arc::new(sc)];
        let svc = HttpService::new("qa.test", 80, false);
        let mut ann = Annotations::default();
        let mut req =
            format!("GET /a?body=x HTTP/1.1\r\nHost: qa.test\r\nX-Target-Port: {port}\r\n\r\n")
                .into_bytes();
        assert!(run_request_hooks_annotated(
            &exts,
            &svc,
            "GET",
            "/a?body=x",
            &mut req,
            &mut ann
        ));
        let text = String::from_utf8_lossy(&req).into_owned();
        assert!(text.starts_with("GET /a?body=x HTTP/1.1\r\n"), "{text}");
        assert!(
            text.contains("\r\nX-Stage2: Proxy GET /a\r\n")
                && text.contains("\r\nX-Sent: 200 pong\r\n"),
            "{text}"
        );
        assert!(!text.contains("X-Target-Port"), "{text}");
        assert!(
            text.ends_with("Content-Length: 8\r\n\r\nedited=x"),
            "withBody keeps Content-Length right: {text}"
        );
        assert_eq!(
            ann,
            Annotations {
                notes: "seen by stage2".into(),
                highlight: Some(4),
                // One id for the request and its response (messageId()).
                message_id: ann.message_id,
                ..Default::default()
            },
            "CYAN"
        );
        let mut resp = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 2\r\n\r\nok".to_vec();
        assert!(run_response_hooks_annotated(
            &exts,
            &svc,
            "GET",
            "/a?body=x",
            &req,
            &mut resp,
            &mut ann
        ));
        assert_eq!(
            String::from_utf8_lossy(&resp),
            "HTTP/1.1 200 OK\r\nServer: stage2 saw /a?body=x\r\nContent-Length: 2\r\n\r\nok"
        );
        assert_eq!(ann.notes, "seen by stage2; response 200");
        // As Proxy history shows it.
        let mut e = crate::net::HistEntry {
            note: Some("upstream note".into()),
            ..Default::default()
        };
        crate::net::annotate(&mut e, &ann);
        assert_eq!(
            (e.note.as_deref(), e.highlight),
            (Some("upstream note; seen by stage2; response 200"), Some(4))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `RequestToBeSentAction.spoof` through the real bridge: the handler's
    /// response answers an Intruder send, nothing goes out, the second
    /// handler never sees the request and no response handler runs, as in
    /// Burp 2026.7 (qa/burp-captures-2026-12-09/spoof/).
    #[test]
    fn spoofed_response_answers_a_tool_send_without_sending() {
        let Some(dir) = stage_extension("SpoofExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("the spoof extension loads");
        let hooks: Arc<dyn ProxyHooks> = Arc::new(sc);
        with_host(&shared, |host| {
            host.extensions.push(LoadedExtension {
                enabled: true,
                hooks: hooks.clone(),
                source: None,
                launch: Launch::default(),
            });
        });
        // A loopback origin that counts what reaches it.
        let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = origin.local_addr().unwrap().port();
        origin.set_nonblocking(true).unwrap();
        let spoofed = {
            let _t = crate::net::tool_scope("Intruder");
            crate::net::send_raw(
                &shared,
                "127.0.0.1",
                port,
                format!("GET /spoof HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
            )
        };
        assert_eq!(
            String::from_utf8_lossy(spoofed.resp.as_deref().unwrap_or_default()),
            "HTTP/1.1 299 Spoofed\r\nX-Spoof: 1\r\nContent-Length: 4\r\n\r\nfake",
            "{:?}",
            spoofed.error
        );
        assert!(
            matches!(origin.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the spoofed request reached the origin"
        );
        // The hook chain itself: the verdict, the response and the annotations.
        let mut ann = Annotations::default();
        let mut req = b"GET /spoof HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        assert!(!run_http_request_hooks(
            std::slice::from_ref(&hooks),
            "Scanner",
            &HttpService::new("qa.test", 80, false),
            &mut req,
            &mut ann
        ));
        assert_eq!(
            ann.spoofed_response.as_deref(),
            Some(&b"HTTP/1.1 299 Spoofed\r\nX-Spoof: 1\r\nContent-Length: 4\r\n\r\nfake"[..])
        );
        assert_eq!(
            (ann.notes.as_str(), ann.colour_name()),
            ("spoofed for Scanner", Some("GREEN"))
        );
        assert!(
            !String::from_utf8_lossy(&req).contains("X-Second"),
            "a later handler ran"
        );
        // A request it does not spoof goes through both handlers.
        let mut ann = Annotations::default();
        let mut req = b"GET /real HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        assert!(run_http_request_hooks(
            std::slice::from_ref(&hooks),
            "Scanner",
            &HttpService::new("qa.test", 80, false),
            &mut req,
            &mut ann
        ));
        assert!(ann.spoofed_response.is_none());
        assert!(String::from_utf8_lossy(&req).contains("\r\nX-Second: saw\r\n"));
        with_host(&shared, |host| host.extensions.clear());
        drop(hooks);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A Proxy history item's timingData() (burp.Ziv6.timingData): whole
    /// milliseconds from the item's timings, a null duration where it was not
    /// measured, and null for an item with no timing (burp.Zgcw.Zh).
    #[test]
    fn montoya_proxy_history_item_timing_data() {
        let Some(dir) = stage_extension("HistoryTimingExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let entry = |id: u64, path: &str| crate::net::HistEntry {
            id,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port: 18951,
            path: path.into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:18951\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        shared.history.push(crate::net::HistEntry {
            timing: Some(webprobe_support::hist::Timing {
                sent_ms: 1_796_000_000_123,
                start_nanos: Some(61_400_000),
                end_nanos: Some(212_900_000),
            }),
            ..entry(1, "/timed")
        });
        shared.history.push(crate::net::HistEntry {
            timing: Some(webprobe_support::hist::Timing {
                sent_ms: 1_796_000_000_500,
                start_nanos: None,
                end_nanos: Some(5_000_000),
            }),
            ..entry(2, "/half")
        });
        shared.history.push(entry(3, "/untimed"));
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("htiming done"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("htiming ").map(|i| l[i + 8..].to_string()))
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(
            got,
            [
                "/timed start=61000000 end=212000000 sent=1796000000123 str=TimingData{nanoSecondsBetweenRequestSentAndStartOfResponse=61000000, nanoSecondsBetweenRequestSentAndEndOfResponse=212000000, timeRequestSentMillis=1796000000123, isLoadedFromProjectFile=false}",
                "/half start=null end=5000000 sent=1796000000500 str=TimingData{nanoSecondsBetweenRequestSentAndStartOfResponse=-2147483648, nanoSecondsBetweenRequestSentAndEndOfResponse=5000000, timeRequestSentMillis=1796000000500, isLoadedFromProjectFile=false}",
                "/untimed null",
                "done",
            ]
        );
    }

    /// #1864: what an extension sets on the annotations of a listed item is
    /// set on its row, and a copy made of them is not.
    #[test]
    fn montoya_annotations_set_on_listed_items_are_kept() {
        let Some(dir) = stage_extension("AnnotateExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        shared.history.push(crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port: 18951,
            path: "/one".into(),
            req_raw: b"GET /one HTTP/1.1\r\nHost: 127.0.0.1:18951\r\n\r\n"
                .to_vec()
                .into(),
            ..Default::default()
        });
        shared
            .ws
            .history
            .push(webprobe_session::ws_history::WsEntry {
                id: 7,
                ts: 0,
                host: "127.0.0.1:18951".into(),
                direction: "client -> server".into(),
                opcode: "text".into(),
                payload: b"hello".to_vec().into(),
                socket: 1,
            });
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("annotate done"))
                .then_some(())
        });
        // Menus: the row's own notes are read and set, for an HTTP item and a
        // WebSocket message, and an issue list's menu names the issue.
        eventually(|| (sc.ui()?.menu_providers > 0).then_some(()));
        let message = |row: String| MenuMessage {
            request: b"GET /one HTTP/1.1\r\nHost: 127.0.0.1:18951\r\n\r\n".to_vec(),
            service: HttpService::new("127.0.0.1", 18951, false),
            row,
            annotations: Annotations {
                notes: "shown".into(),
                highlight: Some(0),
                ..Default::default()
            },
            ..Default::default()
        };
        let row = crate::ext_calls::row_name("history", shared.history.loads(), 1);
        sc.menu_items(&MenuContext {
            tool: "Proxy".into(),
            invocation: "PROXY_HISTORY".into(),
            messages: vec![message(row)],
            ..Default::default()
        });
        let row = crate::ext_calls::row_name("ws", shared.ws.history.loads(), 7);
        sc.menu_items(&MenuContext {
            tool: "Proxy".into(),
            invocation: "WEBSOCKET_HISTORY:client".into(),
            messages: vec![message(row)],
            ..Default::default()
        });
        sc.menu_items(&MenuContext {
            tool: "Target".into(),
            invocation: "SCANNER_RESULTS".into(),
            issues: vec![serde_json::json!({
                "id": 1, "name": "Mine", "severity": "low", "confidence": "Firm",
                "type": 1, "baseUrl": "https://a.test/x",
            })],
            ..Default::default()
        });
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("annotate issue="))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("annotate ").map(|i| l[i + 9..].to_string()))
            .filter(|l| !l.starts_with("theme="))
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(
            got,
            [
                "contains=true",
                "again=seen \"/one\",CYAN",
                "done",
                "menu=shown,RED",
                "issue=Mine,LOW,https://a.test/x,true",
            ]
        );
        let row = shared.history.get(1).expect("the row");
        assert_eq!(row.note.as_deref(), Some("from the menu"));
        assert_eq!(row.highlight, Some(4));
        let frame = shared.ws.annotations.lock()[&7].clone();
        assert_eq!((frame.notes.as_str(), frame.highlight), ("frame", Some(0)));
    }

    /// proxy().history() items as Burp 2026.7.3 builds them (burp.Ziv6,
    /// qa/burp-captures-2026-12-09/proxy-history/): request() and
    /// finalRequest() are the edited request; response() and
    /// originalResponse() are the response as the server sent it; contains()
    /// searches the notes first; mimeType() follows the history row; time()
    /// is in the system zone.
    #[test]
    fn montoya_proxy_history_items_match_burp() {
        let Some(dir) = stage_extension("HistoryItemExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let html = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 28\r\n\r\n<html><body>ok</body></html>";
        let entry = |id: u64, path: &str| crate::net::HistEntry {
            id,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port: 18951,
            path: path.into(),
            status: "200".into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:18951\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(html.to_vec().into()),
            ..Default::default()
        };
        shared.history.push(entry(1, "/"));
        shared.history.push(crate::net::HistEntry {
            edited: true,
            orig_req: Some(
                b"GET /search HTTP/1.1\r\nHost: 127.0.0.1:18951\r\n\r\n"
                    .to_vec()
                    .into(),
            ),
            req_raw: b"GET /search HTTP/1.1\r\nHost: 127.0.0.1:18951\r\nX-Edited-Req: 1\r\n\r\n"
                .to_vec()
                .into(),
            ..entry(2, "/search")
        });
        shared.history.push(crate::net::HistEntry {
            edited: true,
            orig_resp: Some(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}".to_vec().into()),
            resp_raw: Some(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\nX-Edited-Resp: 1\r\n\r\n{\"a\":1}"
                    .to_vec()
                    .into(),
            ),
            ..entry(3, "/json")
        });
        shared.history.push(crate::net::HistEntry {
            note: Some("needle in notes".into()),
            ..entry(4, "/notes")
        });
        shared.history.push(crate::net::HistEntry {
            resp_raw: None,
            status: String::new(),
            ..entry(5, "/pending")
        });
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("hist done"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("hist /").map(|i| l[i + 5..].to_string()))
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let svc = "svc=http://127.0.0.1:18951";
        assert_eq!(
            got,
            [
                format!(
                    "/ edited=false hasResponse=true mime=HTML reqEdit=false finalEdit=false respEdit=false origEdit=false notes=false,false,false body=true zone=true {svc}"
                ),
                format!(
                    "/search edited=true hasResponse=true mime=HTML reqEdit=true finalEdit=true respEdit=false origEdit=false notes=false,false,false body=true zone=true {svc}"
                ),
                format!(
                    "/json edited=true hasResponse=true mime=JSON reqEdit=false finalEdit=false respEdit=false origEdit=false notes=false,false,false body=false zone=true {svc}"
                ),
                format!(
                    "/notes edited=false hasResponse=true mime=HTML reqEdit=false finalEdit=false respEdit=false origEdit=false notes=true,false,true body=true zone=true {svc}"
                ),
                format!(
                    "/pending edited=false hasResponse=false mime=NONE reqEdit=false finalEdit=false respEdit=false origEdit=false notes=false,false,false body=false zone=true {svc}"
                ),
            ]
        );
    }

    #[test]
    fn annotation_colours_follow_burps_order() {
        let mut a = Annotations::default();
        a.set_colour(Some("magenta"));
        assert_eq!((a.highlight, a.colour_name()), (Some(7), Some("MAGENTA")));
        a.set_colour(Some("NONE"));
        assert_eq!(a.highlight, None);
        a.set_colour(None);
        assert_eq!(a.colour_name(), None);
    }

    fn stage3(
        data: Option<serde_json::Value>,
        prefs: &std::path::Path,
    ) -> Option<(JavaSidecar, std::path::PathBuf)> {
        let dir = stage_extension("Stage3Extension")?;
        let opts = SidecarOptions {
            headless: true,
            startup: false,
            data,
            prefs_dir: Some(prefs.to_path_buf()),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = JavaSidecar::spawn_opts(dir.to_str().unwrap(), None, opts).expect("stage 3 loads");
        Some((sc, dir))
    }

    /// Wait for an asynchronous bridge report (ui state, persisted data).
    fn eventually<T>(mut f: impl FnMut() -> Option<T>) -> T {
        for _ in 0..100 {
            if let Some(v) = f() {
                return v;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("the bridge never reported it");
    }

    /// R-03 stage 3, headless: the tab registers but cannot be shown, the
    /// context-menu items round-trip (an action sets the editor's request
    /// from the selection), the request editor takes a message, and
    /// utilities() work.
    /// #994: deregistering editor providers drops the editors the sidecar made
    /// for them, so no stale instance stays referenced after the extension
    /// withdrew its providers.
    #[test]
    fn deregistered_editor_providers_lose_their_made_editors() {
        let Some(dir) = stage_extension("EditorDeregisterExtension") else {
            skip_without_java();
            return;
        };
        let opts = SidecarOptions {
            headless: true,
            startup: false,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-editor-dereg")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = JavaSidecar::spawn_opts(dir.to_str().unwrap(), None, opts).expect("loads");
        let u = eventually(|| {
            sc.ui()
                .filter(|u| (u.request_editors, u.response_editors, u.ws_editors) == (1, 1, 1))
        });
        assert_eq!(u.made_editors, 0, "nothing made before an editor opens");
        let http = MenuMessage {
            request: b"GET /x HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec(),
            response: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec()),
            service: HttpService::new("qa.test", 80, false),
            ..Default::default()
        };
        let captions: Vec<String> = sc
            .open_in_editors(&http, "Repeater", Some(""))
            .into_iter()
            .map(|t| t.caption)
            .collect();
        assert_eq!(captions, ["Gone req", "Gone resp"]);
        let ws = MenuMessage {
            request: b"GET /chat HTTP/1.1\r\nHost: qa.test\r\nUpgrade: websocket\r\n\r\n".to_vec(),
            response: Some(b"hello".to_vec()),
            service: HttpService::new("qa.test", 80, false),
            ..Default::default()
        };
        assert_eq!(
            sc.open_in_editors(&ws, "WEBSOCKET_HISTORY:client", Some(""))
                .len(),
            1
        );
        eventually(|| sc.ui().filter(|u| u.made_editors == 3));
        let ctx = MenuContext {
            tool: "Repeater".into(),
            invocation: "MESSAGE_EDITOR_REQUEST".into(),
            messages: vec![http.clone()],
            editor: None,
            ..Default::default()
        };
        let items = sc.menu_items(&ctx);
        let drop = items
            .iter()
            .find(|i| i.label == "Drop editors")
            .expect("the drop item");
        assert!(sc.invoke_menu_item(&drop.id).ok);
        let u = eventually(|| sc.ui().filter(|u| u.request_editors == 0));
        assert_eq!(
            (u.response_editors, u.ws_editors, u.made_editors),
            (0, 0, 0),
            "the made editors are dropped with their providers"
        );
        assert!(
            u.tabs.iter().all(|t| !t.starts_with("Editor: Gone")),
            "{:?}",
            u.tabs
        );
        assert!(sc.open_in_editors(&http, "Repeater", Some("")).is_empty());
        sc.unload();
    }

    /// #1769: a message goes to the editors without their window coming up.
    /// An edit is told once, reaches the other editors, and is not taken from
    /// an editor that does not handle the message shown now. An editor nobody
    /// touched is not asked, whatever it says of itself (#2028). A request
    /// and a response editor of the same name each have a tab.
    #[test]
    fn editors_follow_the_message_and_tell_an_edit_once() {
        let Some(dir) = stage_extension("EditorFollowExtension") else {
            skip_without_java();
            return;
        };
        let opts = SidecarOptions {
            headless: true,
            startup: false,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-editor-follow")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = JavaSidecar::spawn_opts(dir.to_str().unwrap(), None, opts).expect("loads");
        eventually(|| {
            sc.ui()
                .filter(|u| (u.request_editors, u.response_editors) == (2, 1))
        });
        let message = |path: &str, response: Option<&str>| MenuMessage {
            request: format!("GET {path} HTTP/1.1\r\nHost: qa.test\r\n\r\n").into_bytes(),
            response: response.map(|r| r.as_bytes().to_vec()),
            service: HttpService::new("qa.test", 80, false),
            ..Default::default()
        };
        let enabled = |message: &MenuMessage| -> Vec<String> {
            let tabs = sc.open_in_editors(message, "Repeater", None);
            let on = tabs.into_iter().filter(|t| t.enabled);
            on.map(|t| t.title).collect()
        };
        let first = message("/a/edit", Some("HTTP/1.1 200 OK\r\n\r\nok"));
        let titles = ["Editor: Same", "Editor: Other", "Editor: Same (response)"];
        assert_eq!(enabled(&first), titles);
        let u = eventually(|| {
            sc.ui()
                .filter(|u| titles.iter().all(|t| u.tabs.iter().any(|x| x == t)))
        });
        assert!(!u.visible);
        let edit = eventually(|| sc.edited_request(false));
        assert!(edit.starts_with(b"GET /a/done1 HTTP/1.1\r\n"), "{edit:?}");
        assert_eq!(sc.edited_request(true), None, "told once");
        assert_eq!(enabled(&message("/a/look", None)), titles[..2]);
        assert_eq!(sc.edited_request(true), None, "nobody touched it");
        // The editor that changed it has nothing to do with the next message.
        assert_eq!(enabled(&message("/b", None)), ["Editor: Other"]);
        assert_eq!(sc.edited_request(true), None);
        eventually(|| {
            sc.ui()
                .filter(|u| !u.tabs.iter().any(|t| t.starts_with("Editor: Same")))
        });
        sc.unload();
        let log = sc.errors();
        let got: Vec<&str> = (log.iter().map(String::as_str))
            .filter(|l| l.starts_with("[out] other"))
            .collect();
        assert_eq!(
            got,
            [
                "[out] other /a/edit",
                "[out] other /a/done1",
                "[out] other /a/look",
                "[out] other /b"
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #994 review: a provider registered twice, or as both an HTTP and a
    /// WebSocket editor, keeps each kind's editor and tab until its last
    /// registration of that kind is withdrawn.
    #[test]
    fn a_provider_keeps_its_editor_until_its_last_registration_of_that_kind_goes() {
        let Some(dir) = stage_extension("EditorSharedProviderExtension") else {
            skip_without_java();
            return;
        };
        let opts = SidecarOptions {
            headless: true,
            startup: false,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-editor-shared")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = JavaSidecar::spawn_opts(dir.to_str().unwrap(), None, opts).expect("loads");
        let u = eventually(|| {
            sc.ui()
                .filter(|u| (u.request_editors, u.response_editors, u.ws_editors) == (2, 0, 1))
        });
        assert_eq!(u.made_editors, 0);
        let http = MenuMessage {
            request: b"GET /x HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec(),
            response: None,
            service: HttpService::new("qa.test", 80, false),
            ..Default::default()
        };
        assert!(!sc.open_in_editors(&http, "Repeater", Some("")).is_empty());
        let ws = MenuMessage {
            request: b"GET /chat HTTP/1.1\r\nHost: qa.test\r\nUpgrade: websocket\r\n\r\n".to_vec(),
            response: Some(b"hello".to_vec()),
            service: HttpService::new("qa.test", 80, false),
            ..Default::default()
        };
        assert_eq!(
            sc.open_in_editors(&ws, "WEBSOCKET_HISTORY:client", Some(""))
                .len(),
            1
        );
        let u = eventually(|| sc.ui().filter(|u| u.made_editors == 2));
        assert!(
            u.tabs.iter().any(|t| t == "Editor: Shared http"),
            "{:?}",
            u.tabs
        );
        assert!(
            u.tabs.iter().any(|t| t == "Editor: Shared ws"),
            "{:?}",
            u.tabs
        );
        let ctx = MenuContext {
            tool: "Repeater".into(),
            invocation: "MESSAGE_EDITOR_REQUEST".into(),
            messages: vec![http.clone()],
            editor: None,
            ..Default::default()
        };
        let click = |label: &str| {
            let items = sc.menu_items(&ctx);
            let item = items
                .iter()
                .find(|i| i.label == label)
                .unwrap_or_else(|| panic!("no {label} item"));
            assert!(sc.invoke_menu_item(&item.id).ok);
        };
        // The WebSocket registration goes: only the WebSocket editor is dropped.
        click("Drop ws");
        let u = eventually(|| sc.ui().filter(|u| u.ws_editors == 0));
        assert_eq!((u.request_editors, u.made_editors), (2, 1), "{u:?}");
        assert!(
            u.tabs.iter().any(|t| t == "Editor: Shared http"),
            "{:?}",
            u.tabs
        );
        assert!(
            !u.tabs.iter().any(|t| t == "Editor: Shared ws"),
            "{:?}",
            u.tabs
        );
        // One of two request registrations goes: the editor stays.
        click("Drop one request");
        let u = eventually(|| sc.ui().filter(|u| u.request_editors == 1));
        assert_eq!(u.made_editors, 1, "{u:?}");
        assert!(
            u.tabs.iter().any(|t| t == "Editor: Shared http"),
            "{:?}",
            u.tabs
        );
        // The last one goes: the editor and its tab go with it.
        click("Drop last request");
        let u = eventually(|| sc.ui().filter(|u| u.request_editors == 0));
        assert_eq!(u.made_editors, 0, "{u:?}");
        assert!(
            u.tabs.iter().all(|t| !t.starts_with("Editor: Shared")),
            "{:?}",
            u.tabs
        );
        sc.unload();
    }

    #[test]
    fn stage3_ui_headless_menus_editors_and_utilities() {
        let prefs = std::env::temp_dir().join(format!(
            "wp-prefs-{}-{}",
            std::process::id(),
            webprobe_support::util::now_secs()
        ));
        let Some((sc, dir)) = stage3(None, &prefs) else {
            skip_without_java();
            return;
        };
        assert_eq!(
            sc.extension_name(),
            format!(
                "Stage Three ({})",
                dir.file_name().unwrap().to_string_lossy()
            )
        );
        let u = eventually(|| sc.ui().filter(|u| u.request_editors == 1));
        assert_eq!(
            (u.tabs.clone(), u.headless, u.visible, u.menu_providers),
            (vec!["Stage3".to_string()], true, false, 1)
        );
        sc.show_window(); // headless: a no-op, nothing throws
        let req = b"GET /x HTTP/1.1\r\nHost: qa.test\r\nX-Edit: 1\r\n\r\nbody".to_vec();
        let msg = MenuMessage {
            request: req.clone(),
            response: None,
            service: HttpService::new("qa.test", 80, false),
            ..Default::default()
        };
        let ctx = MenuContext {
            tool: "Repeater".into(),
            invocation: "MESSAGE_EDITOR_REQUEST".into(),
            messages: vec![msg.clone()],
            editor: Some(("REQUEST".into(), 4, 6, 4)),
            ..Default::default()
        };
        let items = sc.menu_items(&ctx);
        assert_eq!(
            items.iter().map(|i| i.label.as_str()).collect::<Vec<_>>(),
            ["Log selection", "Tools > Tag request"]
        );
        let out = sc.invoke_menu_item(&items[1].id);
        assert!(out.ok);
        let edited = String::from_utf8(out.request.expect("the action set the request")).unwrap();
        assert!(edited.contains("\r\nX-Stage3: /x REQUEST\r\n"), "{edited}");
        let out = sc.invoke_menu_item(&items[0].id);
        assert_eq!((out.ok, out.request), (true, None));
        let tabs = sc.open_in_editors(&msg, "Repeater", Some(""));
        assert_eq!(
            tabs,
            vec![EditorTab {
                caption: "Stage3 editor".into(),
                title: "Editor: Stage3 editor".into(),
                enabled: true,
                request: true
            }]
        );
        assert_eq!(sc.edited_request(true), None, "nothing typed in the editor");
        // M3 (#645): a WebSockets history row goes to the WebSocket message
        // editors only, with its direction, payload and upgrade request.
        let ws_msg = MenuMessage {
            request: b"GET /chat HTTP/1.1\r\nHost: qa.test\r\nUpgrade: websocket\r\n\r\n".to_vec(),
            response: Some(b"hello ws".to_vec()),
            service: HttpService::new("qa.test", 80, false),
            ..Default::default()
        };
        assert_eq!(sc.ui().unwrap().ws_editors, 1);
        assert_eq!(
            sc.open_in_editors(&ws_msg, "WEBSOCKET_HISTORY:client", Some("")),
            vec![EditorTab {
                caption: "Stage3 ws editor".into(),
                title: "Editor: Stage3 ws editor".into(),
                enabled: true,
                request: false
            }]
        );
        let mut plain = msg.clone();
        plain.request = b"GET / HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        assert!(!sc.open_in_editors(&plain, "Repeater", Some(""))[0].enabled);
        sc.unload();
        let log = sc.errors();
        for want in [
            "[out] menu tool=Repeater type=MESSAGE_EDITOR_REQUEST",
            "[out] ws-editor dir=CLIENT_TO_SERVER payload=hello ws upgrade=/chat",
            "[out] pref=dark",
            "[out] b64=aGk=",
            "[out] sha256=ba7816bf",
            "[out] gzip=zip me",
            "[out] url=a+b%26c html=&lt;x&gt; hex=ff",
            "[out] json=2 {\"a\":2}",
            "[out] headless window=HeadlessException",
            "[out] editor area=syntaxTextArea in messageEditor,syntaxTextArea in messageEditor,syntaxTextArea in messageEditor",
        ] {
            assert!(
                log.iter().any(|l| l == want),
                "missing {want:?} in {log:#?}"
            );
        }
        assert!(
            std::fs::read_to_string(prefs.join("Stage Three.json"))
                .unwrap()
                .contains("\"theme\":\"dark\"")
        );
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(prefs);
    }

    /// A preferences frame cannot name a file outside the preferences dir.
    #[test]
    fn extension_preferences_follow_webprobe_config_dir() {
        assert_eq!(
            default_prefs_home(Some("/tmp/qa-config".into())),
            Some(std::path::PathBuf::from(
                "/tmp/qa-config/extension-preferences"
            ))
        );
        // Unset or empty: WebProbe's own configuration folder.
        assert_eq!(
            default_prefs_home(Some("".into())),
            webprobe_support::paths::config_dir().map(|c| c.join("extension-preferences"))
        );
        assert_eq!(
            default_prefs_home(None),
            webprobe_support::paths::config_dir().map(|c| c.join("extension-preferences"))
        );
    }

    #[test]
    fn a_prefs_frame_cannot_leave_the_preferences_directory() {
        let dir = std::env::temp_dir().join(format!("wp-prefs-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let frame = |file: &str| serde_json::json!({"file": file, "path": [], "kind": "String", "key": "k", "value": "v"});
        for bad in ["../x.json", "a/b.json", ".hidden.json", "x.txt", ""] {
            assert!(
                apply_prefs_delta(&dir, "put", &frame(bad)).is_err(),
                "{bad}"
            );
        }
        apply_prefs_delta(&dir, "put", &frame("My Ext.json")).unwrap();
        apply_prefs_delta(&dir, "delete", &frame("My Ext.json")).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("My Ext.json")).unwrap(),
            "{}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M5 (#635): `HttpResponse.attributes` and the variations analyzer answer
    /// from Burp's attribute engine in Rust (webprobe_variations), not from a
    /// Java approximation: the values an extension sees equal the engine's on
    /// the same bytes, and the analyzer keeps Burp's rules (every attribute
    /// invariant before a response; variant once it differs from the first).
    #[test]
    fn montoya_attributes_come_from_the_rust_engine() {
        let Some(dir) = stage_extension("AttributesExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("attributes done"))
                .then_some(())
        });
        sc.unload();
        let log = sc.errors();
        let a = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 63\r\n\r\n<html><head><title>One</title></head><body><h1>a b c</h1></body></html>";
        let want = webprobe_variations::montoya_attributes(a);
        for name in ["STATUS_CODE", "PAGE_TITLE", "WORD_COUNT", "TAG_NAMES"] {
            let v = want.iter().find(|(n, _)| *n == name).unwrap().1;
            let line = format!("attr {name}={v}");
            assert!(log.iter().any(|l| l.contains(&line)), "{line}: {log:#?}");
        }
        for line in [
            "before invariant=33 variant=0",
            "same variant=0",
            "status variant=true title variant=true total=33",
        ] {
            assert!(log.iter().any(|l| l.contains(line)), "{line}: {log:#?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every Montoya utility (html, base64, compression, crypto, string,
    /// number, byte) gives what Burp's own implementation gives on the same
    /// 624 calls, exceptions included. The golden file was produced by
    /// running the same corpus against Burp 2026.7.1's utility classes
    /// (qa/burp-captures-2026-12-09/montoya-utils, BurpUtilsProbe.java).
    #[test]
    fn montoya_utilities_match_burp() {
        let Some(dir) = stage_extension("UtilsCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("corpus done"))
                .then_some(())
        });
        sc.unload();
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("corpus ").map(|i| l[i + 7..].to_string()))
            .filter(|l| !l.starts_with("done"))
            .flat_map(|l| l.split('\u{1}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-utils/burp-2026.7.1-corpus.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        let _ = std::fs::remove_dir_all(dir);
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ (got {} lines):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// HttpRequest, HttpResponse, HttpParameter, HttpService,
    /// HttpRequestResponse, Marker, Range and Annotations give what Burp's own
    /// classes give on the same corpus (parsing, parameter offsets, every
    /// with* edit, markers, equality, cookies, MIME types),
    /// exceptions included. The golden file comes from Burp 2026.7.1's
    /// factory (burp.Zsdk) run headless
    /// (qa/burp-captures-2026-12-09/montoya-http, BurpHttpProbe.java); lines
    /// where that headless factory lacked a collaborator of the running
    /// application (NullPointerException) are not compared.
    #[test]
    fn montoya_http_messages_match_burp() {
        let Some(dir) = stage_extension("HttpCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("corpus done"))
                .then_some(())
        });
        sc.unload();
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("corpus ").map(|i| l[i + 7..].to_string()))
            .filter(|l| !l.starts_with("done"))
            .flat_map(|l| l.split('\u{1}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-http/burp-2026.7.1-corpus.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g && !w.ends_with("throws NullPointerException"))
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        let _ = std::fs::remove_dir_all(dir);
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ (got {} lines):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: AuditIssue.auditIssue(..) and AuditIssueDefinition behave as
    /// Burp 2026.7.1's (burp.Zpwe, burp.Zeko): getters, the service parsed
    /// from the base URL, null and bad arguments, both overloads and the
    /// definition, run headless against Burp
    /// (qa/burp-captures-2026-12-09/montoya-issues/) and in a real extension
    /// here, must agree line for line.
    #[test]
    fn montoya_audit_issue_matches_burp() {
        let Some(dir) = stage_extension("AuditIssueCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("icorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("icorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-issues/burp-2026.7.1-issues.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: the core value types (HttpService, Range, Marker, Annotations,
    /// HighlightColor, HttpHeader, HttpParameter) behave as Burp 2026.7.1's,
    /// run headless against Burp (qa/burp-captures-2026-12-09/montoya-core/)
    /// and in a real extension here, must agree line for line.
    #[test]
    fn montoya_core_values_match_burp() {
        let Some(dir) = stage_extension("CoreValuesCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("ccorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("ccorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-core/burp-2026.7.1-core.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: Intruder value types behave as Burp 2026.7.1's: request
    /// templates (given offsets and Burp's automatic insertion points for
    /// query, cookie, form, JSON, XML and multipart requests), generated
    /// payloads and payload processing results, run headless against Burp
    /// (qa/burp-captures-2026-12-09/montoya-intruder/) and in a real
    /// extension here, must agree line for line.
    #[test]
    fn montoya_intruder_values_match_burp() {
        let Some(dir) = stage_extension("IntruderCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("ncorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("ncorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-intruder/burp-2026.7.1-intruder.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: JSON nodes behave as Burp 2026.7.1's: parsing, the node
    /// factories, editing, typed getters, conversions and serialisation, run
    /// headless against Burp (qa/burp-captures-2026-12-09/montoya-json/) and
    /// in a real extension here, must agree line for line.
    #[test]
    fn montoya_json_nodes_match_burp() {
        let Some(dir) = stage_extension("JsonCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("jcorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("jcorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-json/burp-2026.7.1-json.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #1864: a JSON edit keeps the numbers it does not touch, a stored long
    /// keeps every digit, and odd cookies, boundaries and nesting give what
    /// can be read of them instead of an exception.
    #[test]
    fn montoya_small_values_stay_as_written() {
        let Some(dir) = stage_extension("SmallValuesExtension") else {
            skip_without_java();
            return;
        };
        let opts = SidecarOptions {
            headless: true,
            startup: false,
            data: Some(serde_json::json!({"Long": {"big": 9_007_199_254_740_993_i64}})),
            prefs_dir: None,
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = JavaSidecar::spawn_opts(dir.to_str().unwrap(), None, opts).expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("small end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("small ").map(|i| l[i + 6..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(
            got,
            [
                r#"numbers = {"id":12345678901234567890,"n":9007199254740993,"d":1.50,"x":2}"#,
                r#"null = {"x":null,"y":2}"#,
                r#"remove = {"y":2}"#,
                "valid = false,false,true",
                "long = 9007199254740993",
                "cookie = 1",
                "quoted = a=1|b=2",
                "followed = a=1|b=2",
                "deep = a=1",
            ]
        );
    }

    /// #635: handler action results (proxy HTTP and WebSocket, HTTP handler,
    /// WebSocket handler) behave as Burp 2026.7.1's, run headless against
    /// Burp (qa/burp-captures-2026-12-09/montoya-actions/) and in a real
    /// extension here, must agree line for line.
    #[test]
    fn montoya_actions_match_burp() {
        let Some(dir) = stage_extension("ActionsCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("acorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("acorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-actions/burp-2026.7.1-actions.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: scope rules and the site map (includeInScope, excludeFromScope,
    /// isInScope; site map adds and prefix filters) behave as Burp
    /// 2026.7.1's, run inside Burp on a fresh project
    /// (qa/burp-captures-2026-12-09/montoya-scope/) and in a real extension
    /// here, must agree line for line.
    #[test]
    fn montoya_scope_and_site_map_match_burp() {
        let Some(dir) = stage_extension("ScopeCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("kcorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("kcorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-scope/burp-2026.7.1-scope.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// The corpus server of qa/burp-captures-2026-12-09/montoya-runtime/srv.py
    /// on 127.0.0.1:18777: the same status lines, headers (no Date or
    /// Server) and bodies, keep-alive.
    /// Started once per test process and shared: its thread holds the port
    /// for the rest of the run, so a second bind would fail.
    fn runtime_corpus_server() {
        use std::io::{BufRead, BufReader, Read, Write};
        static STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        STARTED.get_or_init(|| {
            let l = std::net::TcpListener::bind("127.0.0.1:18777").expect("port 18777 free");
            std::thread::spawn(move || {
                for conn in l.incoming() {
                    let Ok(conn) = conn else { return };
                    std::thread::spawn(move || {
                        let mut w = conn.try_clone().unwrap();
                        let mut r = BufReader::new(conn);
                        loop {
                            let mut line = String::new();
                            if r.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            let mut parts = line.split_whitespace();
                            let method = parts.next().unwrap_or_default().to_string();
                            let path = parts.next().unwrap_or_default().to_string();
                            let (mut len, mut cookie) = (0usize, String::new());
                            loop {
                                let mut h = String::new();
                                if r.read_line(&mut h).unwrap_or(0) == 0 {
                                    return;
                                }
                                let h = h.trim_end();
                                if h.is_empty() {
                                    break;
                                }
                                if let Some((k, v)) = h.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        len = v.trim().parse().unwrap_or(0);
                                    } else if k.eq_ignore_ascii_case("cookie") {
                                        cookie = v.trim().to_string();
                                    }
                                }
                            }
                            let mut body = vec![0; len];
                            if r.read_exact(&mut body).is_err() {
                                return;
                            }
                            let body = String::from_utf8_lossy(&body);
                            let (status, extra, out): (&str, Vec<(&str, &str)>, String) =
                                if path.starts_with("/hello") {
                                    (
                                        "200 OK",
                                        vec![("Set-Cookie", "sid=abc; Path=/")],
                                        "hello".into(),
                                    )
                                } else if path.starts_with("/echo") {
                                    (
                                        "200 OK",
                                        vec![],
                                        format!("{method} {path} {body} cookie={cookie}"),
                                    )
                                } else if path.starts_with("/redir") {
                                    ("302 Found", vec![("Location", "/hello")], String::new())
                                } else if path.starts_with("/cookie2") {
                                    (
                                        "200 OK",
                                        vec![("Set-Cookie", "pref=dark; Path=/app; Max-Age=3600")],
                                        "c2".into(),
                                    )
                                } else {
                                    ("404 Not Found", vec![], "missing".into())
                                };
                            let mut resp = format!("HTTP/1.1 {status}\r\n");
                            for (k, v) in extra {
                                resp.push_str(&format!("{k}: {v}\r\n"));
                            }
                            resp.push_str(&format!(
                                "Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{out}",
                                out.len()
                            ));
                            if w.write_all(resp.as_bytes()).is_err() {
                                return;
                            }
                        }
                    });
                }
            });
        });
    }

    /// #635: an HTTP handler on the extension's own sends and on proxy
    /// traffic (tool, message id, scope, annotations, request and response
    /// edits, deregistration, the history left), run inside Burp 2026.7.1
    /// (qa/burp-captures-2026-12-09/montoya-http-handlers/) and through
    /// WebProbe here, must agree line for line.
    #[test]
    fn montoya_http_handlers_match_burp() {
        use std::sync::atomic::Ordering;
        let Some(dir) = stage_extension("HttpHandlerCorpusExtension") else {
            skip_without_java();
            return;
        };
        runtime_corpus_server();
        let shared = crate::net::Shared::in_memory();
        shared.listen.proxy_port.store(0, Ordering::SeqCst);
        crate::net::start_proxy(shared.clone());
        eventually(|| shared.listen.running.load(Ordering::SeqCst).then_some(()));
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("loads"),
        );
        with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        while !sc.errors().iter().any(|l| l.contains("hhcorpus end")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the HTTP corpus did not finish: {:#?}",
                sc.errors()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("hhcorpus ").map(|i| l[i + 9..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-http-handlers/burp-2026.7.1-http-handlers.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// A WebSocket echo server on 127.0.0.1:18778, as wssrv.py beside the
    /// golden: text comes back as "echo:" + text, binary reversed, a close
    /// is answered with a close. 127.0.0.1:18780 serves the same over TLS
    /// with a certificate from a throwaway CA the sidecar does not know
    /// (#1382: wssrv.py uses a self-signed one there). Every 101 carries a
    /// wrong Sec-WebSocket-Accept, which neither Burp nor WebProbe checks
    /// (wssrv.py sends a wrong one only on /bad-accept). Started once per
    /// test process.
    fn websocket_corpus_server() {
        use std::io::{Read, Write};
        fn echo<S: Read + Write>(mut s: S) {
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if s.read(&mut b).unwrap_or(0) == 0 {
                    return;
                }
                head.push(b[0]);
            }
            if s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n").is_err() {
                return;
            }
            loop {
                let mut h = [0u8; 2];
                if s.read_exact(&mut h).is_err() {
                    return;
                }
                let op = h[0] & 15;
                let mut len = usize::from(h[1] & 127);
                if len == 126 {
                    let mut e = [0u8; 2];
                    if s.read_exact(&mut e).is_err() {
                        return;
                    }
                    len = usize::from(u16::from_be_bytes(e));
                }
                let mut mask = [0u8; 4];
                if h[1] & 128 != 0 && s.read_exact(&mut mask).is_err() {
                    return;
                }
                let mut data = vec![0u8; len];
                if s.read_exact(&mut data).is_err() {
                    return;
                }
                for (i, d) in data.iter_mut().enumerate() {
                    *d ^= mask[i % 4];
                }
                let (op, reply) = match op {
                    8 => (8, data.iter().take(2).copied().collect::<Vec<u8>>()),
                    9 => (10, data),
                    1 => (1, [b"echo:".as_slice(), &data].concat()),
                    2 => (2, data.iter().rev().copied().collect()),
                    _ => continue,
                };
                let mut frame = vec![0x80 | op, reply.len() as u8];
                frame.extend_from_slice(&reply);
                if s.write_all(&frame).is_err() || op == 8 {
                    return;
                }
            }
        }
        static STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        STARTED.get_or_init(|| {
            let l = std::net::TcpListener::bind("127.0.0.1:18778").expect("port 18778 free");
            std::thread::spawn(move || {
                for s in l.incoming().flatten() {
                    std::thread::spawn(move || echo(s));
                }
            });
            let tls = std::net::TcpListener::bind("127.0.0.1:18780").expect("port 18780 free");
            let config = webprobe_support::tls::MitmAuthority::in_memory()
                .expect("throwaway CA")
                .server_config("127.0.0.1")
                .expect("echo certificate");
            std::thread::spawn(move || {
                for s in tls.incoming().flatten() {
                    let config = config.clone();
                    std::thread::spawn(move || {
                        if let Ok(conn) = rustls::ServerConnection::new(config) {
                            echo(rustls::StreamOwned::new(conn, s));
                        }
                    });
                }
            });
        });
    }

    /// #635: WebSocket created, proxy WebSocket and extension WebSocket
    /// handlers (stage order, drop, edit, annotations, close, the history
    /// left), run inside Burp 2026.7.1
    /// (qa/burp-captures-2026-12-09/montoya-websocket/) and through WebProbe
    /// here, must agree line for line.
    #[test]
    fn montoya_websockets_match_burp() {
        use std::sync::atomic::Ordering;
        let Some(dir) = stage_extension("WsCorpusExtension") else {
            skip_without_java();
            return;
        };
        websocket_corpus_server();
        let shared = crate::net::Shared::in_memory();
        shared.listen.proxy_port.store(0, Ordering::SeqCst);
        crate::net::start_proxy(shared.clone());
        eventually(|| shared.listen.running.load(Ordering::SeqCst).then_some(()));
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("loads"),
        );
        with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        while !sc.errors().iter().any(|l| l.contains("wscorpus end")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the WebSocket corpus did not finish: {:#?}",
                sc.errors()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("wscorpus ").map(|i| l[i + 9..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-websocket/burp-2026.7.1-websocket.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: proxy request and response handlers (actions, annotations,
    /// order), what the client gets for a dropped message, the intercept
    /// switch and the history the traffic leaves, run inside Burp 2026.7.1
    /// (qa/burp-captures-2026-12-09/montoya-proxy/) and through WebProbe's
    /// proxy here, must agree line for line.
    #[test]
    fn montoya_proxy_handlers_match_burp() {
        use std::sync::atomic::Ordering;
        let Some(dir) = stage_extension("ProxyCorpusExtension") else {
            skip_without_java();
            return;
        };
        runtime_corpus_server();
        let shared = crate::net::Shared::in_memory();
        shared.listen.proxy_port.store(0, Ordering::SeqCst);
        crate::net::start_proxy(shared.clone());
        eventually(|| shared.listen.running.load(Ordering::SeqCst).then_some(()));
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("loads"),
        );
        with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        // Nine exchanges through the proxy with pauses: longer than
        // `eventually` allows.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        while !sc.errors().iter().any(|l| l.contains("pxcorpus end")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the proxy corpus did not finish: {:#?}",
                sc.errors()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("pxcorpus ").map(|i| l[i + 9..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-proxy/burp-2026.7.1-proxy.txt"
        ));
        // The one difference, pinned: Burp's error page names Burp Suite in
        // its title and heading, WebProbe's names WebProbe (the honest
        // product name, as version() keeps it).
        let pinned = golden
            .replace("<title>Burp Suite</title>", "<title>WebProbe</title>")
            .replace("<h1>Burp Suite</h1>", "<h1>WebProbe</h1>");
        let want: Vec<&str> = pinned.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: the runtime services (http.sendRequest against a loopback
    /// server, the cookie jar, Organizer, Bambda and BCheck import, the Burp
    /// version, options export and import, the project), run inside Burp
    /// 2026.7.1 (qa/burp-captures-2026-12-09/montoya-runtime/) and in a real
    /// extension here, must agree line for line.
    #[test]
    fn montoya_runtime_services_match_burp() {
        let Some(dir) = stage_extension("RuntimeCorpusExtension") else {
            skip_without_java();
            return;
        };
        runtime_corpus_server();
        let shared = crate::net::Shared::in_memory();
        // Burp ran on a fresh project file named s.burp.
        crate::ext_calls::set_open_project(&shared, "/tmp/webprobe-runtime-corpus/s.burp");
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("rcorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("rcorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-runtime/burp-2026.7.1-runtime.txt"
        ));
        // Where WebProbe answers differently, on purpose or not yet, each
        // pinned to WebProbe's exact answer so a change shows up here:
        // - bcheck.junk: WebProbe's own BCheck parser words its errors.
        // - bs.version: the honest product name with Burp's version shape
        //   (docs/MONTOYA-COVERAGE.md, burpSuite row; #627).
        // - project.id.shape: project ids are UUIDs, kept in saved projects.
        // - bs.export.*: only the sections WebProbe models are exported
        //   (#633): no `bambda`, `logger` or `organiser` (their display
        //   and capture filters live in the desktop crate).
        let known: &[(&str, &str)] = &[
            (
                "rt.bcheck.junk",
                "LOADED_WITH_ERRORS [line 1: expected `metadata`, got `nonsense`]",
            ),
            (
                "rt.bs.version",
                "WebProbe|2026|11|3|COMMUNITY_EDITION|20261103000000000",
            ),
            ("rt.project.id.shape", "36 false"),
            (
                "rt.bs.export.project.none",
                "doc [project_options, proxy, repeater, sequencer, target]",
            ),
            (
                "rt.bs.export.project.empty",
                "doc [project_options, proxy, repeater, sequencer, target]",
            ),
        ];
        let pinned: Vec<String> = golden
            .lines()
            .map(|line| {
                let key = line.split(" = ").next().unwrap_or_default();
                known
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map_or_else(|| line.to_string(), |(k, v)| format!("{k} = {v}"))
            })
            .collect();
        let want: Vec<&str> = pinned.iter().map(String::as_str).collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: settings panels (the setting factories, the builder, and the
    /// values read before registration, after it and after the UI is built)
    /// behave as Burp 2026.7.1's, run inside Burp
    /// (qa/burp-captures-2026-12-09/montoya-settings/) and in a real
    /// extension here, must agree line for line.
    #[test]
    fn montoya_settings_panels_match_burp() {
        let Some(dir) = stage_extension("SettingsCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("scorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("scorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-settings/burp-2026.7.1-settings.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: the value objects of the remaining factory groups (AI messages,
    /// request and engine options, resource pools, sourced requests, action
    /// and payload processing results, menus, hot keys, selections, scanner
    /// configurations, audit results, Collaborator filters) behave as Burp
    /// 2026.7.1's, run headless against Burp
    /// (qa/burp-captures-2026-12-09/montoya-misc/) and in a real extension
    /// here, must agree line for line.
    #[test]
    fn montoya_misc_values_match_burp() {
        let Some(dir) = stage_extension("MiscCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("mcorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("mcorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-misc/burp-2026.7.1-misc.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: ByteArray behaves as Burp 2026.7.1's (burp.Zg_d): creation,
    /// access, sub arrays, every indexOf and countMatches overload,
    /// appending, text and equality, exceptions included, run headless
    /// against Burp (qa/burp-captures-2026-12-09/montoya-bytes/) and in a
    /// real extension here, must agree line for line.
    #[test]
    fn montoya_bytearray_matches_burp() {
        let Some(dir) = stage_extension("ByteArrayCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("bcorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("bcorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-bytes/burp-2026.7.1-bytes.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: shellUtils() and ExecuteOptions behave as Burp 2026.7.1's
    /// (burp.Zibs, burp.Zipx): 43 calls (results, timeouts, stderr, exit
    /// codes, environment, every error message), run headless against Burp
    /// (qa/burp-captures-2026-12-09/montoya-shell/) and in a real extension
    /// here, must agree line for line.
    #[test]
    fn montoya_shell_utils_match_burp() {
        let Some(dir) = stage_extension("ShellCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("scorpus end"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("scorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "end")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-shell/burp-2026.7.1-shell.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// #635: rankingUtils() ranks as Burp 2026.7.1's (burp.Zb1o, Zbrx): the
    /// ten ranking attributes of each response and the ranks of eleven
    /// response sets, run headless against Burp
    /// (qa/burp-captures-2026-12-09/montoya-rank/) and in a real extension
    /// here, must agree line for line.
    #[test]
    fn montoya_ranking_matches_burp() {
        let Some(dir) = stage_extension("RankCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("rcorpus done"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("rcorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "done")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-rank/burp-2026.7.1-rank.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ (got {} lines):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// Montoya persistence value types (PersistedObject, PersistedList) as
    /// Burp 2026.7.1's factory builds them: the same corpus, run headless
    /// against Burp (qa/burp-captures-2026-12-09/montoya-persist/) and in a
    /// real extension here, must agree line for line.
    #[test]
    fn montoya_persistence_values_match_burp() {
        let Some(dir) = stage_extension("PersistCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l.contains("pcorpus done"))
                .then_some(())
        });
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("pcorpus ").map(|i| l[i + 8..].to_string()))
            .filter(|l| l != "done")
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-persist/burp-2026.7.1-persist.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ (got {} lines):\n{}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// The thread context class loader is the extension's in initialize()
    /// and in a handler on a bridge lane, as on Burp's threads. With the
    /// bridge's own loader there, Jackson inside Reshaper could not resolve
    /// the rule classes it had saved, and Reshaper failed to start once it
    /// had any saved rule (#881).
    #[test]
    fn extension_code_runs_with_the_extension_class_loader() {
        let Some(dir) = stage_extension("ContextLoaderExtension") else {
            skip_without_java();
            return;
        };
        let sc = JavaSidecar::spawn(dir.to_str().unwrap()).expect("loads");
        let mut req = b"GET / HTTP/1.1\r\nHost: qa.test\r\n\r\n".to_vec();
        let _ = sc.handle_request(
            &HttpService::new("qa.test", 80, false),
            "GET",
            "/",
            &mut req,
            &mut Annotations::default(),
        );
        sc.unload();
        let log = sc.errors();
        for place in ["initialize", "handler"] {
            assert!(
                log.iter().any(|l| l.contains(&format!("tccl {place} ok"))),
                "{place}: {log:#?}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M5 step 15: list edit frames change the host's copy as the Java list
    /// changed, and a frame that does not fit leaves it as it was.
    #[test]
    fn persist_list_edits_apply_to_the_hosts_copy() {
        let mut data = Some(serde_json::json!({
            "ChildObject": {"c": {"IntegerList": {"n": [1, 2, 3]}}}
        }));
        let mut edit = |edit: serde_json::Value| {
            let mut frame = serde_json::json!({"path": ["c"], "kind": "IntegerList", "key": "n"});
            for (k, v) in edit.as_object().unwrap() {
                frame[k] = v.clone();
            }
            apply_persist_delta(&mut data, "list", &frame);
            data.as_ref().unwrap()["ChildObject"]["c"]["IntegerList"]["n"].clone()
        };
        let splice = |at: u64, remove: u64, values: serde_json::Value| serde_json::json!({"op": "splice", "at": at, "remove": remove, "values": values});
        let json = |v: &[i64]| serde_json::json!(v);
        assert_eq!(edit(splice(3, 0, json(&[4, 5]))), json(&[1, 2, 3, 4, 5]));
        assert_eq!(edit(splice(0, 0, json(&[0]))), json(&[0, 1, 2, 3, 4, 5]));
        assert_eq!(edit(splice(1, 1, json(&[9]))), json(&[0, 9, 2, 3, 4, 5]));
        assert_eq!(edit(splice(1, 1, json(&[]))), json(&[0, 2, 3, 4, 5]));
        assert_eq!(
            edit(serde_json::json!({"op": "drop", "at": [0, 2]})),
            json(&[2, 4, 5])
        );
        assert_eq!(
            edit(serde_json::json!({"op": "order", "order": [2, 0, 1]})),
            json(&[5, 2, 4])
        );
        // Frames that do not fit.
        assert_eq!(edit(splice(7, 0, json(&[1]))), json(&[5, 2, 4]));
        for order in [json(&[0, 0, 1]), json(&[0, 1]), json(&[0, 1, 3])] {
            assert_eq!(
                edit(serde_json::json!({"op": "order", "order": order})),
                json(&[5, 2, 4])
            );
        }
        assert_eq!(edit(splice(0, 9, json(&[]))), json(&[]));
    }

    /// M5 (#635) golden test, ADR 0004: the store the host rebuilds from the
    /// bridge's delta frames equals the bridge's own snapshot (`Persist.toJson`,
    /// asked for once the sequence is done) for a fixed sequence of sets,
    /// deletes and in-place list edits on nested objects, lists, byte arrays
    /// and HTTP values, including a list and a child object held under two
    /// keys.
    #[test]
    fn persist_deltas_rebuild_the_bridge_snapshot() {
        let Some(dir) = stage_extension("PersistDeltaExtension") else {
            skip_without_java();
            return;
        };
        let prefs_dir = std::env::temp_dir().join(format!(
            "wp-prefs-delta-{}-{}",
            std::process::id(),
            webprobe_support::util::now_secs()
        ));
        let opts = SidecarOptions {
            headless: true,
            startup: false,
            data: None,
            prefs_dir: Some(prefs_dir.clone()),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = JavaSidecar::spawn_opts(dir.to_str().unwrap(), None, opts).expect("loads");
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l == "[out] persist sequence done")
                .then_some(())
        });
        // A ping is answered on the same line, after every delta before it.
        sc.ping().expect("answers");
        let from_deltas = sc.extension_data().expect("deltas arrived");
        *sc.data.lock() = None;
        sc.tell(serde_json::json!({"type": "persist-snapshot"}).to_string());
        let snapshot = eventually(|| sc.extension_data());
        assert_eq!(from_deltas, snapshot);
        // The unloading handler's list edits arrive as deltas too.
        sc.unload();
        let unloaded = sc.extension_data().expect("kept after unload");
        let child = &unloaded["ChildObject"]["child"];
        assert_eq!(
            child["StringList"]["names"],
            serde_json::json!(["a", "b", "c", "unload"])
        );
        assert_eq!(
            unloaded["StringList"]["alias"],
            child["StringList"]["names"]
        );
        // The sequence's end state, spot-checked.
        assert_eq!(snapshot["String"]["name"], "second");
        assert!(snapshot["String"].get("gone").is_none());
        assert!(
            snapshot.get("Boolean").is_none(),
            "an emptied kind is left out"
        );
        let child = &snapshot["ChildObject"]["child"];
        assert_eq!(child["Integer"]["n"], 3);
        assert_eq!(
            child["ChildObject"]["inner"]["Long"]["big"],
            9_000_000_000_i64
        );
        assert_eq!(
            child["StringList"]["names"],
            serde_json::json!(["a", "b", "c"])
        );
        assert_eq!(
            snapshot["StringList"]["alias"],
            child["StringList"]["names"]
        );
        assert_eq!(snapshot["StringList"]["cleared"], serde_json::json!(["z"]));
        assert_eq!(
            snapshot["IntegerList"]["ports"],
            serde_json::json!([3, 7, 80, 8443])
        );
        assert_eq!(
            snapshot["ByteArrayList"]["blobs"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(
            snapshot["HttpRequestList"]["requests"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        let twin = &snapshot["ChildObject"]["twin"];
        assert_eq!(twin["String"]["s"], "both");
        assert_eq!(child["ChildObject"]["inner"]["String"]["s"], "both");
        assert_eq!(twin["ChildObject"]["back"]["Integer"]["n"], 3);
        assert!(snapshot["ChildObject"].get("old").is_none());
        assert_eq!(snapshot["ChildObject"]["swapped"]["String"]["v"], "new");
        assert!(snapshot["HttpRequest"]["req"]["request"].is_string());
        assert!(snapshot["ByteArray"]["raw"].is_string());
        // Preferences: the host wrote the file from the delta frames.
        let prefs: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(prefs_dir.join("Persist Delta.json")).expect("host wrote it"),
        )
        .unwrap();
        assert_eq!(
            prefs,
            serde_json::json!({"Boolean": {"flag": true}, "Integer": {"n": 2}, "String": {"theme": "dark"}})
        );
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(prefs_dir);
    }

    /// extensionData() goes into the project file and comes back: a second
    /// load sees the first one's data, and loading a project hands a
    /// running extension that project's data.
    #[test]
    fn stage3_extension_data_round_trips_through_a_project_file() {
        let prefs = std::env::temp_dir().join(format!(
            "wp-prefs2-{}-{}",
            std::process::id(),
            webprobe_support::util::now_secs()
        ));
        let Some((sc, dir)) = stage3(None, &prefs) else {
            skip_without_java();
            return;
        };
        let source = webprobe_support::ext::Installed {
            kind: webprobe_support::ext::Kind::Java,
            source: dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let mut host = ExtensionHost::default();
        host.extensions.push(LoadedExtension {
            enabled: true,
            hooks: Arc::new(sc),
            source: Some(source.clone()),
            launch: Default::default(),
        });
        let saved = eventually(|| {
            host.data_to_save()
                .get(&source.source)
                .filter(|d| d.get("HttpRequest").is_some())
                .cloned()
        });
        assert_eq!(saved["Integer"]["runs"], 1);
        assert_eq!(
            saved["ChildObject"]["child"]["StringList"]["names"],
            serde_json::json!(["a", "b"])
        );
        // Through a project file.
        let file = std::env::temp_dir().join(format!("wp-extdata-{}.json", std::process::id()));
        let data = crate::project::ProjectData {
            extension_data: host.data_to_save(),
            ..Default::default()
        };
        crate::project::save(&file, &data).unwrap();
        let back = crate::project::load(&file).unwrap();
        assert_eq!(back.extension_data, data.extension_data);
        // A new load of the extension with the project's data sees it.
        let opts = SidecarOptions {
            headless: true,
            startup: true,
            data: back.extension_data.get(&source.source).cloned(),
            prefs_dir: Some(prefs.clone()),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let again = JavaSidecar::spawn_opts(&source.source, None, opts).unwrap();
        let second = eventually(|| again.extension_data().filter(|d| d["Integer"]["runs"] == 2));
        assert_eq!(
            second["HttpRequest"]["req"]["request"],
            saved["HttpRequest"]["req"]["request"]
        );
        again.unload();
        assert!(
            again
                .errors()
                .iter()
                .any(|l| l == "[out] runs before=1 child=[a, b]"),
            "{:#?}",
            again.errors()
        );
        // Loading another project hands the running extension that data.
        host.restore_data(
            [(
                source.source.clone(),
                serde_json::json!({"Integer": {"runs": 7}}),
            )]
            .into_iter()
            .collect(),
        );
        assert_eq!(
            host.extensions[0].hooks.extension_data().unwrap()["Integer"]["runs"],
            7
        );
        let _ = std::fs::remove_file(file);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(prefs);
    }

    /// #1854: what an extension's checks reported, and the hosts they ran
    /// for, are the open project's. Opening another one with any extension
    /// loaded, one with no saved data included, starts them anew.
    #[test]
    fn montoya_scan_checks_report_again_in_another_project() {
        let Some(dir) = stage_extension("RescanExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = Arc::new(JavaSidecar::spawn(dir.to_str().unwrap()).expect("loads"));
        eventually(|| sc.ui().filter(|u| u.passive_checks == 2));
        with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        let scan = |path: &str| {
            let issues = sc.scan_passive(&ScanMessage {
                request: format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n").into_bytes(),
                response: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec()),
                service: HttpService::new("h", 80, false),
                points: Vec::new(),
            });
            let mut names: Vec<String> = issues.into_iter().map(|i| i.name).collect();
            names.sort();
            names
        };
        assert_eq!(scan("/a"), ["per host", "per request"]);
        assert_eq!(scan("/a?x=1"), Vec::<String>::new(), "known at this path");
        assert_eq!(scan("/b"), ["per request"]);

        // A deleted issue is reported again, unless its like is still listed.
        let issue = |name: &str| webprobe_support::issues::ScanIssue {
            name: name.into(),
            base_url: Some("http://h/a".into()),
            ..Default::default()
        };
        shared.issues.lock().push(issue("per host"));
        issues_removed(&shared, &[issue("per host"), issue("per request")]);
        assert_eq!(scan("/a"), ["per request"]);
        shared.issues.lock().clear();
        issues_removed(&shared, &[issue("per host")]);
        assert_eq!(scan("/a"), ["per host"]);
        assert_eq!(scan("/a"), Vec::<String>::new());

        // The desktop app's switch, then the tool's.
        assert!(sc.extension_data().is_none());
        with_host(&shared, |h| h.restore_data(Default::default()));
        assert_eq!(scan("/a"), ["per host", "per request"]);
        #[cfg(feature = "agent")]
        {
            let path = std::env::temp_dir().join(format!("wp-rescan-{}.json", std::process::id()));
            crate::project::save(&path, &crate::project::ProjectData::new_project()).unwrap();
            let args = serde_json::json!({"path": path.to_string_lossy()});
            let opened = crate::agent::artex::catalog::call(
                &shared,
                1,
                "test",
                "goal",
                &[],
                "project_open",
                args,
            );
            assert_eq!(opened["ok"], true, "{opened}");
            assert_eq!(scan("/a"), ["per host", "per request"]);
            let _ = std::fs::remove_file(path);
        }
        assert_eq!(scan("/a"), Vec::<String>::new());
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A loopback responder that echoes each request's first line (URL
    /// decoded) in its body: a reflection target for scan checks.
    fn echo_responder() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 8192];
                let n = std::io::Read::read(&mut s, &mut buf).unwrap_or(0);
                let first = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body = webprobe_support::util::url_decode(&first);
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        port
    }

    /// R-20: Scanner.startAudit queues an active audit of the exact request
    /// an extension adds, as a task, and reports when it has finished.
    /// The scanner corpus's web server (qa/.../montoya-scanner/srv.py) on
    /// 127.0.0.1:18779: every method answers 200 with a small HTML page that
    /// shows the `a` query parameter (escaped) and a form.
    fn scanner_corpus_server() {
        use std::io::{BufRead, BufReader, Read, Write};
        static STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        STARTED.get_or_init(|| {
            let l = std::net::TcpListener::bind("127.0.0.1:18779").expect("port 18779 free");
            std::thread::spawn(move || {
                for conn in l.incoming() {
                    let Ok(conn) = conn else { return };
                    std::thread::spawn(move || {
                        let Ok(mut w) = conn.try_clone() else { return };
                        let mut r = BufReader::new(conn);
                        loop {
                            let mut line = String::new();
                            if r.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            let target = line.split_whitespace().nth(1).unwrap_or_default().to_string();
                            let mut len = 0usize;
                            loop {
                                let mut h = String::new();
                                if r.read_line(&mut h).unwrap_or(0) == 0 {
                                    return;
                                }
                                let h = h.trim_end();
                                if h.is_empty() {
                                    break;
                                }
                                if let Some((k, v)) = h.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    len = v.trim().parse().unwrap_or(0);
                                }
                            }
                            let mut body = vec![0; len];
                            if r.read_exact(&mut body).is_err() {
                                return;
                            }
                            let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
                            let a = query
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("a="))
                                .map(webprobe_support::util::url_decode)
                                .unwrap_or_default();
                            let page = format!(
                                "<html><body><p>value {}</p><form method=POST action=/scan><input name=x></form></body></html>",
                                a.replace('<', "&lt;")
                            );
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                                page.len()
                            );
                            if w.write_all(head.as_bytes()).is_err() || w.write_all(page.as_bytes()).is_err() {
                                return;
                            }
                        }
                    });
                }
            });
        });
    }

    /// #635: the Montoya scanner against Burp 2026.7.1 (golden
    /// qa/burp-captures-2026-12-09/montoya-scanner/): registration checks,
    /// which extension checks an extension's audits call and with what,
    /// the insertion points of an active audit, payloads, highlights,
    /// consolidation, issue handlers and site map issues.
    #[test]
    fn montoya_scanner_matches_burp() {
        let Some(dir) = stage_extension("ScanCorpusExtension") else {
            skip_without_java();
            return;
        };
        crate::scan::register_scan_hooks();
        crate::scan::register_task_ops();
        crate::scan::register_type_checks();
        scanner_corpus_server();
        let shared = crate::net::Shared::new();
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("loads"),
        );
        with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(420);
        while !sc.errors().iter().any(|l| l.contains("scancorpus end")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the scanner corpus did not finish: {:#?}",
                sc.errors()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("scancorpus ").map(|i| l[i + 11..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        let errors: Vec<String> = sc
            .errors()
            .into_iter()
            .filter(|l| !l.contains("scancorpus"))
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-scanner/burp-2026.7.1-scanner.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        // PER_HOST after the counting audits: Burp's line names "GET /", and
        // any audited request will do here, as long as it is one, seen once.
        // The audits run side by side, each a task of its own (#1428), in
        // Burp too, so which is the host's first is a race, and a single
        // recording does not prove an order. Keeping one in WebProbe could
        // cost a host its check, when the audit chosen for it is stopped.
        let counted = |check: &str| {
            let head = format!("scan.after.counts.passive.{check} = [");
            got.iter()
                .find_map(|l| l.strip_prefix(&head)?.strip_suffix(']'))
                .unwrap_or_default()
        };
        let audited: Vec<&str> = counted("PER_REQUEST")
            .split(", ")
            .filter_map(|l| Some(l.rsplit_once(" x")?.0))
            .collect();
        let one_of_them = counted("PER_HOST")
            .strip_suffix(" x1")
            .is_some_and(|first| audited.contains(&first));
        let same = |w: &str, g: &str| {
            let per_host = "scan.after.counts.passive.PER_HOST = ";
            w == g || (one_of_them && w.starts_with(per_host) && g.starts_with(per_host))
        };
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| !same(w, g))
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}\nextension log: {errors:#?}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// R-20: Scanner.startAudit queues an active audit of the exact request
    /// an extension adds, as a task, and reports when it has finished.
    /// #635: Montoya message editors against Burp 2026.7.1 (golden
    /// qa/burp-captures-2026-12-09/montoya-editors/): option checks, contents
    /// round trips, the modified flag, caret and selection, null messages,
    /// and the component names extensions look up.
    #[test]
    fn montoya_editors_match_burp() {
        let Some(dir) = stage_extension("EditorCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !sc.errors().iter().any(|l| l.contains("edcorpus end")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the editor corpus did not finish: {:#?}",
                sc.errors()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("edcorpus ").map(|i| l[i + 9..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        let errors: Vec<String> = sc
            .errors()
            .into_iter()
            .filter(|l| !l.contains("edcorpus"))
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-editors/burp-2026.7.1-editors.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}\nextension log: {errors:#?}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    /// MX-2: the request engine gives the lines recorded from it as it was in
    /// Java, before any of it moved to the host
    /// (qa/request-engine-java-2026-12-23/README.md). Burp cannot be the
    /// oracle: 2026.7.1 never sends from its engine. With
    /// `WEBPROBE_RECORD_REQUEST_ENGINE` set this writes the recording instead.
    #[test]
    fn montoya_request_engine_matches_the_recorded_java() {
        let Some(dir) = stage_extension("RequestEngineDiffExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("request engine comparison loads");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
        while !sc.errors().iter().any(|l| l.contains("rqdiff end")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the request engine comparison did not finish: {:#?}",
                sc.errors()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let mut got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("rqdiff ").map(|i| l[i + 7..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        // What an unloading handler sees comes on lines of its own.
        sc.unload();
        let errors = sc.errors();
        got.extend(
            errors
                .iter()
                .filter_map(|l| l.find("rqunload ").map(|i| l[i + 2..].to_string())),
        );
        let _ = std::fs::remove_dir_all(dir);
        let log: Vec<&String> = errors.iter().filter(|l| !l.contains("rqdiff")).collect();
        let recording = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/request-engine-java-2026-12-23/java-request-engine.txt"
        );
        if std::env::var_os("WEBPROBE_RECORD_REQUEST_ENGINE").is_some() {
            // A run that gave up on something is not a recording.
            assert!(
                got.iter().any(|l| l == "final.waitsRunOut = 0")
                    && !got
                        .iter()
                        .any(|l| l.contains(".failed = ") || l.starts_with("stopped = ")),
                "not recorded, the run was not clean: {got:#?}\nextension log: {log:#?}"
            );
            std::fs::write(recording, got.join("\n") + "\n").expect("write the recording");
            return;
        }
        let want = std::fs::read_to_string(recording).unwrap_or_else(|e| {
            panic!("{recording}: {e}; see the README beside it for how it is recorded")
        });
        let want: Vec<&str> = want.lines().collect();
        let diffs: Vec<String> = (0..want.len().max(got.len()))
            .map(|i| {
                (
                    want.get(i).copied().unwrap_or("<none>"),
                    got.get(i).map_or("<missing>", String::as_str),
                )
            })
            .filter(|(w, g)| w != g)
            .map(|(w, g)| format!("java: {w}\n  now: {g}"))
            .collect();
        assert!(
            diffs.is_empty(),
            "{} of {} lines differ ({} lines now):\n{}\nextension log: {log:#?}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    #[test]
    fn montoya_stages_without_a_handler_cost_no_round_trip() {
        stages_tests::stages_without_a_handler_cost_no_round_trip();
    }

    #[test]
    fn montoya_requests_behind_a_slow_handler_all_go_through() {
        lane_tests::requests_behind_a_slow_handler_all_go_through();
    }

    #[test]
    fn montoya_only_a_handler_that_does_not_return_stops_the_extension() {
        lane_tests::only_a_handler_that_does_not_return_stops_the_extension();
    }

    #[test]
    fn montoya_an_extensions_request_that_waits_too_long_goes_on_and_says_so() {
        lane_tests::an_extensions_request_that_waits_too_long_goes_on_and_says_so();
    }

    #[test]
    fn montoya_the_time_of_a_handlers_own_request_is_not_its_own() {
        lane_tests::the_time_of_a_handlers_own_request_is_not_its_own();
    }

    #[test]
    fn montoya_a_stopped_extension_is_reported_once_and_an_unloaded_one_is_not() {
        lane_tests::a_stopped_extension_is_reported_once_and_an_unloaded_one_is_not();
    }

    #[test]
    fn montoya_messages_of_a_lane_keep_their_order() {
        bridge_tests::messages_of_a_lane_keep_their_order();
    }

    #[test]
    fn montoya_bodies_of_any_size_go_both_ways_unchanged() {
        bridge_tests::bodies_of_any_size_go_both_ways_unchanged();
    }

    #[test]
    fn montoya_a_message_after_the_shutdown_does_not_cut_the_bridge_off() {
        bridge_tests::a_message_after_the_shutdown_does_not_cut_the_bridge_off();
    }

    #[test]
    fn montoya_a_registered_handler_is_never_left_out() {
        stages_tests::a_registered_handler_is_never_left_out();
    }

    #[test]
    fn montoya_an_idle_bridge_that_ended_is_reported() {
        stages_tests::an_idle_bridge_that_ended_is_reported();
    }

    #[test]
    fn montoya_request_engine_arguments_match_burp() {
        let Some(dir) = stage_extension("EngineCorpusExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("loads");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !sc.errors().iter().any(|l| l.contains("rqcorpus end")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the request engine corpus did not finish: {:#?}",
                sc.errors()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let got: Vec<String> = sc
            .errors()
            .iter()
            .filter_map(|l| l.find("rqcorpus ").map(|i| l[i + 9..].to_string()))
            .filter(|l| l != "end")
            .flat_map(|l| l.split('\u{1e}').map(str::to_string).collect::<Vec<_>>())
            .collect();
        let errors: Vec<String> = sc
            .errors()
            .into_iter()
            .filter(|l| !l.contains("rqcorpus"))
            .collect();
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
        let golden = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-captures-2026-12-09/montoya-request-engine/burp-2026.7.1-request-engine.txt"
        ));
        let want: Vec<&str> = golden.lines().collect();
        let diffs: Vec<String> = want
            .iter()
            .zip(
                got.iter()
                    .map(String::as_str)
                    .chain(std::iter::repeat("<missing>")),
            )
            .filter(|&(w, g)| *w != g)
            .map(|(w, g)| format!("burp: {w}\n  wp: {g}"))
            .collect();
        assert!(
            diffs.is_empty() && got.len() == want.len(),
            "{} of {} lines differ ({} lines from WebProbe):\n{}\nextension log: {errors:#?}",
            diffs.len(),
            want.len(),
            got.len(),
            diffs.join("\n")
        );
    }

    #[test]
    fn montoya_start_audit() {
        let Some(dir) = stage_extension("StartAuditExtension") else {
            skip_without_java();
            return;
        };
        // Register into THIS (test) copy of the engine: webprobe-core is a
        // dev-dependency, so its register_runtime() would store the ops in
        // the separate non-test engine copy linked through core, and the
        // runner driven by this test's Shared would never see them.
        crate::scan::register_scan_hooks();
        crate::scan::register_task_ops();
        crate::scan::register_type_checks();
        let shared = crate::net::Shared::new();
        let port = echo_responder();
        shared.history.push(crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/audit?q=1".into(),
            status: "200".into(),
            req_raw: format!("GET /audit?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec().into()),
            ..Default::default()
        });
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("start audit extension loads");
        let sc = listed(&shared, sc);
        let seen = |needle: &str| sc.errors().iter().any(|l| l.contains(needle));
        eventually_for(60, || seen("audit after delete:").then_some(()));
        let log = sc.errors();
        // Burp 2026.7.1 (burp.Zbp8): statusMessage() joins the items'
        // states, empty with none; requestCount() is the requests sent.
        assert!(seen("audit before:  requests=0"), "{log:#?}");
        assert!(
            log.iter()
                .any(|l| l.contains("audit status: finished sent=true issues=")),
            "{log:#?}"
        );
        assert!(
            log.iter().any(|l| l.ends_with("audit after delete: ")),
            "{log:#?}"
        );
        assert!(shared.tasks.lock().is_empty(), "delete removes the task");
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #1995: a request an extension sends from a thread of its own while it
    /// starts goes through its HTTP handler, as in Burp. One that
    /// `initialize` itself sends does not wait for that.
    #[test]
    fn an_early_request_of_an_extension_goes_through_its_own_handler() {
        let Some(dir) = stage_extension("EarlySendExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let link = crate::ext_calls::host_link(&shared);
        let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link)).expect("loads");
        // As when the thread that starts extensions gets no time to go on.
        std::thread::sleep(std::time::Duration::from_secs(1));
        let sc = listed(&shared, sc);
        let said = |text: &str| sc.errors().iter().any(|l| l.contains(text));
        eventually_for(60, || said("early end").then_some(()));
        assert!(said("handled /from-thread"), "{:#?}", sc.errors());
        assert!(said("initialize waited false"), "{:#?}", sc.errors());
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #1991: an extension is listed once its `initialize` has returned. An audit
    /// it starts before that waits for it, and runs its checks.
    #[test]
    fn an_audit_from_initialize_runs_the_extensions_own_checks() {
        let Some(dir) = stage_extension("InitAuditExtension") else {
            skip_without_java();
            return;
        };
        crate::scan::register_scan_hooks();
        crate::scan::register_task_ops();
        crate::scan::register_type_checks();
        let shared = crate::net::Shared::new();
        let link = crate::ext_calls::host_link(&shared);
        let sc = JavaSidecar::spawn_with(dir.to_str().unwrap(), Some(link)).expect("loads");
        let state = || shared.tasks.lock().first().map(|t| t.state);
        assert!(state().is_some(), "{:#?}", sc.errors());
        // As when the thread that starts extensions gets no time to go on.
        std::thread::sleep(std::time::Duration::from_secs(1));
        assert!(state().is_some_and(|s| s.is_open()), "it did not wait");
        let sc = listed(&shared, sc);
        eventually_for(60, || {
            let checked = sc.errors().iter().any(|l| l.contains("own check ran"));
            checked.then_some(())
        });
        eventually_for(60, || {
            (state() == Some(crate::tasks::TaskState::Finished)).then_some(())
        });
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// M4 rows 9-10 (#612): a passive audit configuration is passive, ranges
    /// restrict the points attacked, and insertionPointCount reports them.
    #[test]
    fn montoya_audit_configuration_and_ranges() {
        let Some(dir) = stage_extension("AuditConfigExtension") else {
            skip_without_java();
            return;
        };
        crate::scan::register_scan_hooks();
        crate::scan::register_task_ops();
        crate::scan::register_type_checks();
        let shared = crate::net::Shared::new();
        let port = echo_responder();
        shared.history.push(crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/audit?q=1".into(),
            status: "200".into(),
            req_raw: format!("GET /audit?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec().into()),
            ..Default::default()
        });
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("audit configuration extension loads");
        let sc = listed(&shared, sc);
        let seen = |needle: &str| sc.errors().iter().any(|l| l.contains(needle));
        eventually_for(120, || {
            (seen("audit config regression done") || seen("regression failed")).then_some(())
        });
        let log = sc.errors();
        assert!(seen("passive: finished requests=0"), "{log:#?}");
        assert!(seen("unmatched: finished requests=0"), "{log:#?}");
        assert!(seen("ranged: finished sent=true"), "{log:#?}");
        // Points attacked per audit: none for the passive one and the
        // unmatched ranges, only q's value for the ranged one.
        let mut points: Vec<usize> = shared
            .tasks
            .lock()
            .iter()
            .map(|t| crate::audit_plan::totals(&shared, &[t.id]).0)
            .collect();
        points.sort_unstable();
        assert_eq!(points, [0, 0, 1], "{log:#?}");
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-20: Scanner.startCrawl crawls the seed in the background, reports
    /// progress, adds what it finds to the site map, and can be deleted.
    #[test]
    fn montoya_start_crawl() {
        let Some(dir) = stage_extension("StartCrawlExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let port = echo_responder();
        shared.history.push(crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/seed".into(),
            status: "200".into(),
            req_raw: format!("GET /seed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nx".to_vec().into()),
            ..Default::default()
        });
        let sc = JavaSidecar::spawn_with(
            dir.to_str().unwrap(),
            Some(crate::ext_calls::host_link(&shared)),
        )
        .expect("start crawl extension loads");
        let seen = |needle: &str| sc.errors().iter().any(|l| l.contains(needle));
        eventually_for(20, || seen("crawl after delete:").then_some(()));
        let log = sc.errors();
        assert!(
            log.iter()
                .any(|l| l.contains("crawl status: Crawl finished items=")
                    && !l.contains("items=0 ")),
            "{log:#?}"
        );
        assert!(seen("crawl after delete: Deleted"), "{log:#?}");
        assert!(
            !shared.crawl.items.snapshot().is_empty(),
            "the crawl adds its items to the site map"
        );
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// R-03 stages 4-5 in one JVM: the extension's active check runs inside
    /// a WebProbe active scan (payload placed by WebProbe, request through
    /// the scan) and raises an issue; a stopped scan refuses its requests;
    /// its passive check runs in the passive scan; a menu action tours
    /// proxy(), scope(), siteMap(), repeater(), organizer(), intruder(),
    /// comparer(), decoder(), cookieJar() and collaborator() against the
    /// engine; a session rule invokes its session handling action; its
    /// proxy WebSocket handlers edit and drop frames; and its Intruder
    /// generator and processor feed a real attack.
    #[test]
    fn stage4_scan_checks_and_engine_calls() {
        // #1351: the extension logs ai().isEnabled(), expected false.
        let _ai = crate::ext_ai::test_default_config();
        let Some(dir) = stage_extension("Stage4Extension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let port = echo_responder();
        let entry = |path: &str, resp: Option<&[u8]>| crate::net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "127.0.0.1".into(),
            port,
            path: path.into(),
            status: "200".into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: resp.map(|r| r.to_vec().into()),
            ..Default::default()
        };
        shared
            .history
            .push(entry("/hist", Some(b"HTTP/1.1 200 OK\r\n\r\nx")));
        let opts = SidecarOptions {
            headless: true,
            startup: true,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-stage4")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = Arc::new(
            JavaSidecar::spawn_opts(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
                opts,
            )
            .expect("stage 4 loads"),
        );
        let u = eventually(|| {
            sc.ui()
                .filter(|u| u.active_checks == 1 && u.passive_checks == 1 && u.menu_providers == 1)
        });
        assert_eq!((u.active_checks, u.passive_checks), (1, 1));
        crate::ext_host::with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            });
        });
        // A stopped scan: the check's request is refused, nothing is sent.
        struct Stopped(std::sync::atomic::AtomicUsize);
        impl ScanHelper for Stopped {
            fn send(&self, _: &[u8]) -> Option<Vec<u8>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                None
            }
            fn build(&self, _: usize, _: &[u8]) -> Option<Vec<u8>> {
                Some(b"GET / HTTP/1.1\r\n\r\n".to_vec())
            }
            fn stopped(&self) -> bool {
                true
            }
        }
        let stopped = Stopped(Default::default());
        let msg = ScanMessage {
            request: b"GET /s?q=a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
            response: None,
            service: HttpService::new("h", 80, false),
            points: vec![ScanPoint::new("q", "a", "PARAM_URL")],
        };
        assert!(sc.scan_active(&msg, &stopped).is_empty());
        assert_eq!(
            stopped.0.load(Ordering::SeqCst),
            0,
            "a stopped scan sends nothing for the extension"
        );
        // A real active scan of a reflecting page.
        crate::scan::start_active_scan(shared.clone(), entry("/s?q=abc", None), &[], &[]);
        let issue = eventually_for(240, || {
            shared
                .issues
                .lock()
                .iter()
                .find(|i| i.name == "Stage4 reflection")
                .cloned()
        });
        assert_eq!(
            (
                issue.sev.as_str(),
                issue.confidence.as_str(),
                issue.path.as_str()
            ),
            ("high", "Certain", "/s")
        );
        assert!(
            issue
                .detail
                .contains("Reported by the extension Stage Four")
                && !issue.evidence.is_empty(),
            "{}",
            issue.detail
        );
        assert!(
            sc.errors().iter().any(|l| l
                .starts_with("[out] active sent /s?q=st4%3cprobe%3e got 200")
                || l.starts_with("[out] active sent /s?q=st4<probe> got 200")),
            "{:#?}",
            sc.errors()
        );
        // The passive check in the passive scan.
        let v = crate::scan::passive_check_for(
            &shared,
            &entry(
                "/p",
                Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nthe secret"),
            ),
        );
        assert!(
            v.iter()
                .any(|i| i.name == "Stage4 passive" && i.sev == "info")
        );
        // Engine calls.
        let ctx = MenuContext {
            tool: "Proxy".into(),
            invocation: "PROXY_HISTORY".into(),
            messages: vec![MenuMessage {
                request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                response: None,
                service: HttpService::new("h", 80, false),
                ..Default::default()
            }],
            editor: None,
            ..Default::default()
        };
        shared.oob.stock([
            ("st4one".to_string(), "st4one.oast.test".to_string()),
            ("st4two".to_string(), "st4two.oast.test".to_string()),
            ("st4three".to_string(), "st4three.oast.test".to_string()),
        ]);
        let items = sc.menu_items(&ctx);
        assert!(sc.invoke_menu_item(&items[0].id).ok, "{:#?}", sc.errors());
        // Extension output arrives on the JVM's stderr, read by its own
        // thread: the reply can overtake it under load. Wait for the
        // action's last line before reading the log.
        let log = eventually(|| {
            let log = sc.errors();
            log.iter()
                .any(|l| l.starts_with("[out] organizer="))
                .then_some(log)
        });
        assert!(
            log.iter().any(|l| l.starts_with("[out] sitemap=2 issues=")),
            "{log:#?}"
        );
        for want in [
            "[out] history=1 first=/hist filtered=1",
            "[out] intercept=true",
            "[out] scope=true,false",
            "[out] cookies=sid",
            "[out] organizer=1 /added NEW",
            "[out] menu registered true ai=false",
        ] {
            assert!(
                log.iter().any(|l| l == want),
                "missing {want:?} in {log:#?}"
            );
        }
        assert!(!shared.intercept.on.load(Ordering::SeqCst));
        // Collaborator: payloads from WebProbe's pool, interactions it saw.
        let pay = log
            .iter()
            .find(|l| l.starts_with("[out] payload="))
            .expect("payload line")
            .clone();
        assert!(
            pay.contains(".oast.test bare=") && pay.ends_with("server=oast.test"),
            "{pay}"
        );
        let token = pay
            .trim_start_matches("[out] payload=")
            .split('.')
            .next()
            .unwrap()
            .to_string();
        shared
            .oob
            .observe(&[webprobe_collab::collaborator::Interaction {
                id: 1,
                at: 0,
                source: "10.0.0.9".into(),
                token: Some(token.clone()),
                detail: webprobe_collab::collaborator::InteractionDetail::Dns(
                    webprobe_collab::collaborator::DnsInteraction {
                        qname: format!("{token}.oast.test"),
                        qtype: 1,
                        raw_query: Vec::new(),
                    },
                ),
            }]);
        let items = sc.menu_items(&ctx);
        assert!(sc.invoke_menu_item(&items[1].id).ok);
        let interactions = eventually(|| {
            sc.errors()
                .into_iter()
                .find(|l| l.starts_with("[out] interactions="))
        });
        assert_eq!(
            interactions,
            format!("[out] interactions=1 type=DNS client=10.0.0.9 id={token}"),
            "{:#?}",
            sc.errors()
        );
        assert!(
            shared
                .repeaters
                .lock()
                .iter()
                .any(|t| t.name == "From Stage4" && t.request.starts_with("GET /added HTTP/1.1"))
        );
        assert!(
            shared
                .issues
                .lock()
                .iter()
                .any(|i| i.name == "Stage4 sitemap issue" && i.sev == "low")
        );
        use webprobe_support::ext::ToolSend;
        assert_eq!(
            shared.ui_events.tool_sends(),
            vec![
                ToolSend::Intruder {
                    request: "GET /?a=\u{a7}1\u{a7} HTTP/1.1\r\n\r\n".into(),
                    target: "https://site.test:8443".into(),
                    https: true,
                    tab_name: String::new(),
                },
                ToolSend::Comparer(b"left".to_vec()),
                ToolSend::Comparer(b"right".to_vec()),
                ToolSend::Decoder(b"to decode".to_vec()),
            ]
        );
        // Intruder: the generator's payloads, through the processor (which
        // changes one and skips another), drive an attack.
        let u = sc.ui().unwrap();
        assert_eq!(
            (u.generators, u.processors),
            (
                vec!["Stage4 generator".to_string()],
                vec!["Stage4 processor".to_string()]
            )
        );
        assert_eq!(
            crate::ext_calls::payload_generators(&shared),
            ["Stage4 generator"]
        );
        let request =
            format!("GET /i?q=\u{a7}base\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let mut sources = vec![webprobe_intruder::intruder::PayloadSource::Extension {
            provider: "Stage4 generator".into(),
            payloads: Vec::new(),
        }];
        crate::ext_calls::fill_extension_payloads(&shared, &request, &mut sources).unwrap();
        let template = webprobe_intruder::intruder::Template::parse(&request).unwrap();
        let mut specs = webprobe_intruder::intruder::resolve_specs(
            &template,
            webprobe_intruder::intruder::AttackType::Sniper,
            &sources,
        )
        .unwrap();
        crate::ext_calls::apply_extension_processors(
            &shared,
            &template,
            &mut specs,
            &["Stage4 processor".to_string()],
        )
        .unwrap();
        let run = crate::intruder_run::start(
            shared.clone(),
            &request,
            webprobe_intruder::intruder::AttackType::Sniper,
            specs,
            ("127.0.0.1".into(), port, false),
            Default::default(),
        )
        .unwrap();
        eventually(|| (!run.is_running()).then_some(()));
        let mut got: Vec<String> = run
            .snapshot_rows()
            .iter()
            .map(|r| {
                String::from_utf8_lossy(r.response.as_deref().unwrap_or_default())
                    .rsplit("\r\n\r\n")
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                "GET /i?q=base HTTP/1.1",
                "GET /i?q=base-1-1-pbase HTTP/1.1",
                "GET /i?q=base-3-1-pbase HTTP/1.1"
            ],
            "processor appends, and skips the second"
        );
        // M4 row 17: the generator is asked with each position's base value.
        {
            use webprobe_intruder::intruder::{AttackType, PayloadSource, SetSpec, Template};
            let two = format!(
                "GET /i?q=\u{a7}one\u{a7}&r=\u{a7}two\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            );
            let template = Template::parse(&two).unwrap();
            let mut sources = vec![PayloadSource::Extension {
                provider: "Stage4 generator".into(),
                payloads: Vec::new(),
            }];
            crate::ext_calls::fill_extension_payloads(&shared, &two, &mut sources).unwrap();
            let specs_for = |kind: AttackType, sources: &[PayloadSource]| {
                let mut specs =
                    webprobe_intruder::intruder::resolve_specs(&template, kind, sources).unwrap();
                crate::ext_calls::apply_extension_generators(
                    &shared, &two, &template, kind, sources, &mut specs,
                )
                .unwrap();
                specs
            };
            assert_eq!(
                specs_for(AttackType::Sniper, &sources),
                vec![SetSpec::PerPosition(vec![
                    vec!["one-1-2".to_string(), "one-2-2".into(), "one-3-2".into()],
                    vec!["two-1-2".to_string(), "two-2-2".into(), "two-3-2".into()],
                ])],
                "each sniper position gets payloads from its own base value"
            );
            assert_eq!(
                specs_for(AttackType::BatteringRam, &sources),
                vec![SetSpec::List(vec![
                    "one-1-2".to_string(),
                    "one-2-2".into(),
                    "one-3-2".into()
                ])],
                "battering ram uses the first position's base"
            );
            let two_sets = [sources[0].clone(), sources[0].clone()];
            let mut filled = two_sets.to_vec();
            crate::ext_calls::fill_extension_payloads(&shared, &two, &mut filled).unwrap();
            let specs = specs_for(AttackType::Pitchfork, &filled);
            assert_eq!(
                specs,
                vec![
                    SetSpec::List(vec![
                        "one-1-2".to_string(),
                        "one-2-2".into(),
                        "one-3-2".into()
                    ]),
                    SetSpec::List(vec![
                        "two-1-2".to_string(),
                        "two-2-2".into(),
                        "two-3-2".into()
                    ]),
                ],
                "set i is asked with position i's base"
            );
        }
        // A payload processor on a Copy other payload set runs on the copied
        // value only: the source keeps its own (here unprocessed) value.
        let copy_request = format!(
            "GET /i?q=\u{a7}a\u{a7}&r=\u{a7}b\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        );
        let copy_template = webprobe_intruder::intruder::Template::parse(&copy_request).unwrap();
        let copy_sources = |items: &[&str]| {
            vec![
                webprobe_intruder::intruder::PayloadSource::SimpleList {
                    items: items.iter().map(|s| s.to_string()).collect(),
                },
                webprobe_intruder::intruder::PayloadSource::CopyOtherPayload { from_position: 1 },
            ]
        };
        let mut specs = webprobe_intruder::intruder::resolve_specs(
            &copy_template,
            webprobe_intruder::intruder::AttackType::Pitchfork,
            &copy_sources(&["x", "y"]),
        )
        .unwrap();
        crate::ext_calls::apply_extension_processors(
            &shared,
            &copy_template,
            &mut specs,
            &[String::new(), "Stage4 processor".to_string()],
        )
        .unwrap();
        let run = crate::intruder_run::start(
            shared.clone(),
            &copy_request,
            webprobe_intruder::intruder::AttackType::Pitchfork,
            specs,
            ("127.0.0.1".into(), port, false),
            Default::default(),
        )
        .unwrap();
        eventually(|| (!run.is_running()).then_some(()));
        let mut got: Vec<String> = run
            .snapshot_rows()
            .iter()
            .map(|r| {
                String::from_utf8_lossy(r.response.as_deref().unwrap_or_default())
                    .rsplit("\r\n\r\n")
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                "GET /i?q=a&r=b HTTP/1.1",
                "GET /i?q=x&r=x-pb HTTP/1.1",
                "GET /i?q=y&r=y-pb HTTP/1.1"
            ],
            "the baseline request first, then the copy position processed (base of position 2) and the source not"
        );
        // A processor that skips a copied value is refused before any request.
        let mut specs = webprobe_intruder::intruder::resolve_specs(
            &copy_template,
            webprobe_intruder::intruder::AttackType::Pitchfork,
            &copy_sources(&["x", "x-2-"]),
        )
        .unwrap();
        let err = crate::ext_calls::apply_extension_processors(
            &shared,
            &copy_template,
            &mut specs,
            &[String::new(), "Stage4 processor".to_string()],
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                crate::ext_calls::PayloadError::CopyProcessorCount {
                    position: 2,
                    expected: 2,
                    got: 1,
                    ..
                }
            ),
            "{err}"
        );
        assert!(
            matches!(
                specs[1],
                webprobe_intruder::intruder::SetSpec::Copy {
                    processed: None,
                    ..
                }
            ),
            "a refused copy stays unprocessed and no attack is built"
        );
        let err = crate::ext_calls::apply_extension_processors(
            &shared,
            &copy_template,
            &mut specs,
            &[String::new(), "No such processor".to_string()],
        )
        .unwrap_err();
        assert_eq!(
            err,
            crate::ext_calls::PayloadError::NoProcessor("No such processor".into())
        );
        // A session rule invokes the extension's session handling action.
        let mut rule = crate::net::SessionRule::new();
        (rule.action, rule.value, rule.tools) = (
            "invoke extension".into(),
            "Stage4 session".into(),
            vec!["Proxy".into()],
        );
        *shared.session.rules.lock() = vec![rule];
        let out = crate::net::apply_session_rules(
            &shared,
            b"GET /sess HTTP/1.1\r\nHost: s.test\r\n\r\n",
            80,
            false,
        )
        .unwrap();
        assert!(
            String::from_utf8_lossy(&out).contains("X-Stage4: token-0\r\n"),
            "{}",
            String::from_utf8_lossy(&out)
        );
        // After a macro the action has its exchanges (#1862). Nothing
        // answers this one: its step has a request and no response.
        shared.session.macros.lock().push(crate::net::Macro {
            name: "before".into(),
            request: "GET /token HTTP/1.1\nHost: 127.0.0.1:1\n\n".into(),
        });
        let mut before = crate::net::SessionRule::new();
        (before.action, before.value) = ("run macro".into(), "before".into());
        before.tools = vec!["Proxy".into()];
        shared.session.rules.lock().insert(0, before);
        let request = b"GET /sess HTTP/1.1\r\nHost: s.test\r\n\r\n";
        let out = crate::net::apply_session_rules(&shared, request, 80, false).unwrap();
        let out = String::from_utf8_lossy(&out);
        assert!(out.contains("X-Stage4: token-1\r\n"), "{out}");
        shared.session.rules.lock().clear();
        // Proxy WebSocket handlers edit and drop messages; close is heard.
        let watch = crate::net::WsWatch::open(
            &shared,
            shared
                .ws
                .next_socket
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst),
            "ws.test",
            80,
            false,
            b"GET /chat HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\n\r\n",
        );
        let mut st = crate::net::WsStream::watched(&watch);
        drop(watch);
        let out = crate::net::intercept_ws_stream(
            &shared,
            "ws.test",
            &crate::net::build_ws_frame(0x81, b"hello", true),
            &mut st,
            true,
        );
        assert_eq!(crate::net::parse_ws_frame(&out).unwrap().2, b"hello+ext>");
        assert!(
            crate::net::intercept_ws_stream(
                &shared,
                "ws.test",
                &crate::net::build_ws_frame(0x81, b"please drop", false),
                &mut st,
                false
            )
            .is_empty()
        );
        let out = crate::net::intercept_ws_stream(
            &shared,
            "ws.test",
            &crate::net::build_ws_frame(0x82, &[1, 2], false),
            &mut st,
            false,
        );
        assert_eq!(crate::net::parse_ws_frame(&out).unwrap().2, [1, 2]);
        // Held for the user: "received" handlers run before (the user sees
        // "hi+ext"), "to be sent" handlers after the user's edit.
        shared.intercept.on.store(true, Ordering::SeqCst);
        shared.ws.intercept_client.store(true, Ordering::SeqCst);
        let held = std::thread::scope(|s| {
            let relay = s.spawn(|| {
                crate::net::intercept_ws_stream(
                    &shared,
                    "ws.test",
                    &crate::net::build_ws_frame(0x81, b"hi", true),
                    &mut st,
                    true,
                )
            });
            let item = eventually(|| shared.intercept.queue.lock().pop());
            assert_eq!(item.edited, "hi+ext");
            item.tx.send(Some("user edit".into())).unwrap();
            relay.join().unwrap()
        });
        assert_eq!(crate::net::parse_ws_frame(&held).unwrap().2, b"user edit>");
        shared.intercept.on.store(false, Ordering::SeqCst);
        drop(st);
        eventually(|| {
            sc.errors()
                .iter()
                .any(|l| l == "[out] ws closed")
                .then_some(())
        });
        assert!(sc.errors().iter().any(|l| l == "[out] ws open /chat"));
        let mut missing = vec![webprobe_intruder::intruder::PayloadSource::Extension {
            provider: "Gone".into(),
            payloads: Vec::new(),
        }];
        assert!(
            crate::ext_calls::fill_extension_payloads(
                &shared,
                std::str::from_utf8(request).unwrap(),
                &mut missing
            )
            .unwrap_err()
            .to_string()
            .contains("Gone")
        );
        crate::ext_host::with_host(&shared, |h| h.extensions.clear());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// AR-08: the reader hands each reply to the caller waiting for its id
    /// (the pong to the ping's slot 0) and logs a late one; a scan check's
    /// call goes to the scan it names, and is refused when that scan no
    /// longer waits.
    #[test]
    fn sidecar_replies_and_scan_calls_are_routed_by_id() {
        let router = Mutex::new(Router::default());
        let errors = Mutex::new(std::collections::VecDeque::new());
        let (back, from_host) = BridgeLink::to_channel();
        let lanes = Lanes::default();
        let (seven, seven_rx) = std::sync::mpsc::channel();
        let (ping, ping_rx) = std::sync::mpsc::channel();
        router.lock().pending.insert(7, seven);
        router.lock().pending.insert(0, ping);
        route_scan_call(
            &router,
            serde_json::json!({"type": "call", "sid": 3, "op": "scan-send", "scan": 7}),
            &back,
        );
        route_reply(
            &router,
            &lanes,
            &errors,
            serde_json::json!({"id": 7, "issues": []}),
            String::new(),
        );
        route_reply(
            &router,
            &lanes,
            &errors,
            serde_json::json!({"type": "pong", "name": "x"}),
            String::new(),
        );
        assert_eq!(seven_rx.recv().unwrap()["sid"], 3, "the call first");
        assert_eq!(seven_rx.recv().unwrap()["id"], 7, "then the reply");
        assert_eq!(ping_rx.recv().unwrap()["name"], "x");
        assert!(router.lock().pending.is_empty());
        // Nobody waits for 7 any more: a late call is refused, a late reply
        // logged, a line that is not JSON shown as output.
        route_scan_call(
            &router,
            serde_json::json!({"type": "call", "sid": 4, "op": "scan-send", "scan": 7}),
            &back,
        );
        let refused: serde_json::Value = serde_json::from_str(&from_host.recv().unwrap()).unwrap();
        assert_eq!(
            refused,
            serde_json::json!({"type": "sent", "sid": 4, "error": "no scan is running"})
        );
        route_reply(
            &router,
            &lanes,
            &errors,
            serde_json::json!({"id": 7}),
            "{\"id\":7}".into(),
        );
        route_reply(
            &router,
            &lanes,
            &errors,
            serde_json::Value::Null,
            "hello".into(),
        );
        assert_eq!(
            errors.lock().iter().cloned().collect::<Vec<_>>(),
            ["skipped unmatched reply: {\"id\":7}", "stdout: hello"]
        );
        assert_eq!(Lane::of("request"), Lane::of("response"));
        assert_ne!(Lane::of("request"), Lane::of("scan-active"));
        assert_eq!(Lane::of("ws-message"), Lane::of("ws-close"));
    }

    /// AR-08 (qa/ARCH-REVIEW-2026-11-18.md, F2): while an extension's active
    /// check waits for its scan request (held here by the scan helper), a
    /// proxy hook of the same extension answers without waiting for it, and
    /// the check still completes once its request is released.
    #[test]
    fn stage5_proxy_hook_does_not_wait_for_a_scan_check() {
        let Some(dir) = stage_extension("LaneExtension") else {
            skip_without_java();
            return;
        };
        let opts = SidecarOptions {
            headless: true,
            startup: true,
            data: None,
            prefs_dir: Some(std::env::temp_dir().join("wp-prefs-stage5")),
            tap: None,
            library_jars: Vec::new(),
            python: Default::default(),
        };
        let sc = JavaSidecar::spawn_opts(dir.to_str().unwrap(), None, opts).expect("lanes loads");
        eventually(|| sc.ui().filter(|u| u.active_checks == 1));
        /// Holds the check's request until the test releases it.
        struct Held {
            entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release: Mutex<std::sync::mpsc::Receiver<()>>,
        }
        impl ScanHelper for Held {
            fn send(&self, _: &[u8]) -> Option<Vec<u8>> {
                if let Some(tx) = self.entered.lock().take() {
                    let _ = tx.send(());
                }
                let _ = self
                    .release
                    .lock()
                    .recv_timeout(std::time::Duration::from_secs(120));
                Some(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nheld".to_vec())
            }
            fn build(&self, _: usize, payload: &[u8]) -> Option<Vec<u8>> {
                let mut r = b"GET /s?q=".to_vec();
                r.extend_from_slice(payload);
                r.extend_from_slice(b" HTTP/1.1\r\nHost: h\r\n\r\n");
                Some(r)
            }
            fn stopped(&self) -> bool {
                false
            }
        }
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let held = Held {
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(release_rx),
        };
        let msg = ScanMessage {
            request: b"GET /s?q=a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
            response: None,
            service: HttpService::new("h", 80, false),
            points: vec![ScanPoint::new("q", "a", "PARAM_URL")],
        };
        let (hooked, issues) = std::thread::scope(|s| {
            let scan = s.spawn(|| sc.scan_active(&msg, &held));
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(120))
                .expect("the check's request reached WebProbe");
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let sc = &sc;
            s.spawn(move || {
                let mut req = b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
                let mut ann = Annotations::default();
                sc.handle_http_request(
                    "Proxy",
                    &HttpService::new("h", 80, false),
                    &mut req,
                    &mut ann,
                );
                let _ = done_tx.send(req);
            });
            // The hook must answer while the check's request is still held.
            let hooked = done_rx.recv_timeout(std::time::Duration::from_secs(20));
            let _ = release_tx.send(());
            (hooked, scan.join().unwrap())
        });
        let req = hooked.expect("the proxy hook answered while the scan check's request was held");
        assert!(
            String::from_utf8_lossy(&req).contains("\r\nX-Lane: hook\r\n"),
            "{}",
            String::from_utf8_lossy(&req)
        );
        assert!(
            issues.iter().any(|i| i.name == "Lane check"),
            "the check completed after its request was released: {:#?}",
            sc.errors()
        );
        assert!(sc.healthy(), "{:#?}", sc.errors());
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #880: an intercepted message's listenerInterface is the name of the
    /// proxy listener processing it ("ip:port", the Proxy Listeners UI
    /// format), carried to the extension on the exchange's annotations.
    #[test]
    fn stage8_listener_interface_reports_the_listener_name() {
        let Some(dir) = stage_extension("ProxyListenerExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::new();
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("listener stage loads"),
        );
        let exts: Vec<Arc<dyn ProxyHooks>> = vec![sc.clone()];
        // Plain and post-CONNECT (TLS) exchanges share this path:
        // upstream_and_deliver sets the listener on the annotations once.
        for (svc, path) in [
            (HttpService::new("qa.test", 80, false), "/a"),
            (HttpService::new("qa.test", 443, true), "/b"),
        ] {
            let mut ann = Annotations {
                listener: "127.0.0.1:18080".into(),
                source_ip: "127.0.0.9".into(),
                destination_host: svc.host.clone(),
                ..Default::default()
            };
            let mut req = format!("GET {path} HTTP/1.1\r\nHost: qa.test\r\n\r\n").into_bytes();
            assert!(run_request_hooks_annotated(
                &exts, &svc, "GET", path, &mut req, &mut ann
            ));
            let text = String::from_utf8_lossy(&req).into_owned();
            assert!(
                text.contains("\r\nX-Listener-Interface: 127.0.0.1:18080\r\n"),
                "{text}"
            );
            // #885: sourceIpAddress is the client's address; the reserved
            // .test name does not resolve, so destinationIpAddress is null.
            assert!(text.contains("\r\nX-Source-Ip: 127.0.0.9\r\n"), "{text}");
            assert!(text.contains("\r\nX-Destination-Ip: none\r\n"), "{text}");
            let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
            assert!(run_response_hooks_annotated(
                &exts, &svc, "GET", path, &req, &mut resp, &mut ann
            ));
            let text = String::from_utf8_lossy(&resp).into_owned();
            assert!(
                text.contains("\r\nX-Listener-Interface: 127.0.0.1:18080\r\n"),
                "{text}"
            );
        }
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #1863: the received stage runs alone, before interception, and its
    /// intercept action and service come back; the to-be-sent stage follows
    /// and sees that service.
    #[test]
    fn the_received_stage_decides_on_interception_and_the_service() {
        let Some(dir) = stage_extension("ReceivedStageExtension") else {
            skip_without_java();
            return;
        };
        let shared = crate::net::Shared::in_memory();
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(crate::ext_calls::host_link(&shared)),
            )
            .expect("received stage loads"),
        );
        let exts: Vec<Arc<dyn ProxyHooks>> = vec![sc.clone()];
        let svc = HttpService::new("qa.test", 80, false);
        let other = HttpService::new("other.test", 8443, true);
        for (path, intercept, service) in [
            ("/hold", Some(true), None),
            ("/pass", Some(false), None),
            ("/move", None, Some(other)),
            ("/other", None, None),
        ] {
            let mut ann = Annotations {
                split_stages: true,
                received: true,
                ..Default::default()
            };
            let mut req = format!("GET {path} HTTP/1.1\r\nHost: qa.test\r\n\r\n").into_bytes();
            assert!(webprobe_support::ext::run_received_hooks(
                &exts, &svc, &mut req, &mut ann
            ));
            assert_eq!(ann.intercept, intercept, "{path}");
            assert_eq!(ann.service, service, "{path}");
            let message = ann.message_id;
            assert_ne!(message, 0, "{path}");
            let text = String::from_utf8_lossy(&req).into_owned();
            assert!(
                text.contains("X-Stage: received\r\n") && !text.contains("X-Sent-To"),
                "{text}"
            );
            assert!(run_request_hooks_annotated(
                &exts, &svc, "GET", path, &mut req, &mut ann
            ));
            let text = String::from_utf8_lossy(&req).into_owned();
            let host = service.as_ref().unwrap_or(&svc).host.clone();
            assert!(text.contains(&format!("X-Sent-To: {host}\r\n")), "{text}");
            assert_eq!(text.matches("X-Stage").count(), 1, "{text}");
            assert_eq!(ann.service, service, "{path}");
            ann.intercept = None;
            let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
            assert!(run_response_hooks_annotated(
                &exts, &svc, "GET", path, &req, &mut resp, &mut ann
            ));
            assert_eq!(ann.intercept, Some(true), "{path}");
            assert_eq!(ann.message_id, message, "one id for every stage");
        }
        sc.unload();
        let _ = std::fs::remove_dir_all(dir);
    }

    fn eventually_for<T>(secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
        for _ in 0..secs * 10 {
            if let Some(v) = f() {
                return v;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("not reached within {secs} s");
    }
}

#[cfg(test)]
mod panic_policy_tests {
    use super::*;

    struct PanicExt;
    impl ProxyHooks for PanicExt {
        fn extension_name(&self) -> &str {
            "panic-ext"
        }
        fn handle_request(
            &self,
            _svc: &HttpService,
            _m: &str,
            _p: &str,
            _req: &mut Vec<u8>,
            _ann: &mut Annotations,
        ) -> ProxyAction {
            panic!("extension bug");
        }
        fn handle_response(
            &self,
            _svc: &HttpService,
            _m: &str,
            _p: &str,
            _req: &[u8],
            _resp: &mut Vec<u8>,
            _ann: &mut Annotations,
        ) -> ProxyAction {
            panic!("extension bug");
        }
    }

    struct MarkerExt;
    impl ProxyHooks for MarkerExt {
        fn extension_name(&self) -> &str {
            "marker-ext"
        }
        fn handle_request(
            &self,
            _svc: &HttpService,
            _m: &str,
            _p: &str,
            req: &mut Vec<u8>,
            _ann: &mut Annotations,
        ) -> ProxyAction {
            req.extend_from_slice(b"X-Marker: ran\r\n");
            ProxyAction::Continue
        }
    }

    #[test]
    fn a_panicking_hook_is_skipped_and_later_hooks_still_run() {
        let svc = HttpService::new("example.com", 80, false);
        let exts: Vec<Arc<dyn ProxyHooks>> = vec![Arc::new(PanicExt), Arc::new(MarkerExt)];
        let mut req = b"GET / HTTP/1.0\r\n\r\n".to_vec();
        // The panic neither fails the exchange nor stops the next extension.
        assert!(run_request_hooks(&exts, &svc, "GET", "/", &mut req));
        assert!(
            req.windows(b"X-Marker: ran".len())
                .any(|w| w == b"X-Marker: ran")
        );
        let mut resp = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
        assert!(run_response_hooks(&exts, &svc, "GET", "/", &mut resp));
    }
}

#[cfg(test)]
mod hardening_hook_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ResponseMarker(Arc<AtomicUsize>);
    impl ProxyHooks for ResponseMarker {
        fn extension_name(&self) -> &str {
            "response-marker"
        }
        fn handle_response(
            &self,
            svc: &HttpService,
            method: &str,
            path: &str,
            req: &[u8],
            resp: &mut Vec<u8>,
            ann: &mut Annotations,
        ) -> ProxyAction {
            assert_eq!(svc, &HttpService::new("h.test", 443, true));
            assert_eq!(
                (method, path, req),
                ("POST", "/test", b"original request".as_slice())
            );
            self.0.fetch_add(1, Ordering::SeqCst);
            resp.extend_from_slice(b"+marker");
            ann.notes.push_str("marker");
            ProxyAction::Continue
        }
    }
    struct Stop;
    impl ProxyHooks for Stop {
        fn extension_name(&self) -> &str {
            "stop"
        }
        fn handle_request_received(
            &self,
            _: &HttpService,
            _: &str,
            _: &str,
            _: &mut Vec<u8>,
        ) -> ProxyAction {
            ProxyAction::Drop
        }
        fn handle_response_received(
            &self,
            _: &HttpService,
            _: &str,
            _: &str,
            _: &mut Vec<u8>,
        ) -> ProxyAction {
            ProxyAction::Drop
        }
    }
    struct CountCalls(Arc<AtomicUsize>);
    impl ProxyHooks for CountCalls {
        fn extension_name(&self) -> &str {
            "count-calls"
        }
        fn handle_request_received(
            &self,
            _: &HttpService,
            _: &str,
            _: &str,
            _: &mut Vec<u8>,
        ) -> ProxyAction {
            self.0.fetch_add(1, Ordering::SeqCst);
            ProxyAction::Continue
        }
        fn handle_response_received(
            &self,
            _: &HttpService,
            _: &str,
            _: &str,
            _: &mut Vec<u8>,
        ) -> ProxyAction {
            self.0.fetch_add(1, Ordering::SeqCst);
            ProxyAction::Continue
        }
    }
    struct PanicResponse;
    impl ProxyHooks for PanicResponse {
        fn extension_name(&self) -> &str {
            "panic-response"
        }
        fn handle_response_received(
            &self,
            _: &HttpService,
            _: &str,
            _: &str,
            _: &mut Vec<u8>,
        ) -> ProxyAction {
            panic!("response hook bug")
        }
    }

    #[test]
    fn response_panic_continues_with_original_context_and_shared_annotations() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hooks: Vec<Arc<dyn ProxyHooks>> = vec![
            Arc::new(PanicResponse),
            Arc::new(ResponseMarker(calls.clone())),
        ];
        let mut response = b"response".to_vec();
        let mut annotations = Annotations {
            notes: "before:".into(),
            highlight: Some(2),
            ..Default::default()
        };
        assert!(run_response_hooks_annotated(
            &hooks,
            &HttpService::new("h.test", 443, true),
            "POST",
            "/test",
            b"original request",
            &mut response,
            &mut annotations
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(response, b"response+marker");
        assert_eq!(annotations.notes, "before:marker");
        assert_eq!(annotations.highlight, Some(2));
    }

    #[test]
    fn request_drop_stops_before_later_hooks() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hooks: Vec<Arc<dyn ProxyHooks>> =
            vec![Arc::new(Stop), Arc::new(CountCalls(calls.clone()))];
        let mut request = b"request".to_vec();
        assert!(!run_request_hooks(
            &hooks,
            &HttpService::default(),
            "GET",
            "/",
            &mut request
        ));
        assert_eq!(request, b"request");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn response_drop_stops_before_later_hooks() {
        let calls = Arc::new(AtomicUsize::new(0));
        let hooks: Vec<Arc<dyn ProxyHooks>> =
            vec![Arc::new(Stop), Arc::new(CountCalls(calls.clone()))];
        let mut response = b"response".to_vec();
        assert!(!run_response_hooks(
            &hooks,
            &HttpService::default(),
            "GET",
            "/",
            &mut response
        ));
        assert_eq!(response, b"response");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn empty_hook_lists_preserve_messages_and_annotations() {
        let service = HttpService::default();
        let mut message = b"message".to_vec();
        let mut annotations = Annotations {
            notes: "keep".into(),
            highlight: Some(1),
            ..Default::default()
        };
        let before = annotations.clone();
        assert!(run_request_hooks_annotated(
            &[],
            &service,
            "GET",
            "/",
            &mut message,
            &mut annotations
        ));
        assert!(run_response_hooks_annotated(
            &[],
            &service,
            "GET",
            "/",
            b"request",
            &mut message,
            &mut annotations
        ));
        assert_eq!(message, b"message");
        assert_eq!(annotations, before);
    }
}

#[cfg(test)]
mod send_panic_reply_tests {
    use super::*;

    /// A send that panics still answers the bridge with an error, so the
    /// extension does not wait out its 120 s, and the pool's slot is free
    /// for the next send (#732 F4).
    #[test]
    fn a_panicking_send_answers_with_an_error() {
        let pool = crate::ext_send_pool::SendPool::new(
            crate::ext_send_pool::Limits::default(),
            |_: &str| {},
        );
        let link = Arc::new(HostLink {
            send: Box::new(|_, _, _| panic!("a send that panics")),
            event: Box::new(|_, _| {}),
            call: Box::new(|_, _, _| Err("unused".into())),
            ws: Box::new(|_, _| crate::net::ExtWsOpen::Failed("unused".into())),
            pool: Box::new(|_| None),
        });
        let (tx, rx) = BridgeLink::to_channel();
        let msg =
            serde_json::json!({"sid": 7, "host": "h", "port": 80, "secure": false, "raw": ""});
        serve_send(&pool, (&msg, false), Some(link), tx, None);
        let reply = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the bridge gets a reply");
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["sid"], 7);
        assert_eq!(reply["type"], "sent");
        assert!(
            reply["error"]
                .as_str()
                .is_some_and(|e| e.contains("failed unexpectedly")),
            "{reply}"
        );
    }
}
