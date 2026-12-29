use std::sync::Arc;

// Extension SDK vocabulary, moved from core ext_host.rs (L8, issue #38):
// the Montoya-shaped hook surface (ProxyHooks), its message and menu
// types, annotations and extension issue types. Pure data and traits
// with default methods, so modules that implement or consume the
// surface (ext_process) no longer pull the host into their graph.

pub enum ProxyAction {
    /// Let the message continue through the pipeline.
    Continue,
    /// Drop the message (Montoya `drop`).
    Drop,
}

/// The service a message goes to (Montoya `HttpService`): host, port and
/// whether TLS is used, so extensions that scope by service or URL see the
/// real target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpService {
    pub host: String,
    pub port: u16,
    pub secure: bool,
}

impl HttpService {
    pub fn new(host: &str, port: u16, secure: bool) -> Self {
        HttpService {
            host: host.to_string(),
            port,
            secure,
        }
    }

    /// `host[:port]`, as a Host header has it: the port omitted when it is
    /// the default, an IPv6 address in brackets.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.secure { 443 } else { 80 };
        if self.port == default || self.port == 0 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// `scheme://host[:port]`, as [`Self::authority`] writes it.
    pub fn origin(&self) -> String {
        let scheme = if self.secure { "https" } else { "http" };
        format!("{scheme}://{}", self.authority())
    }

    /// Whether both name one host, however it is written.
    pub fn same_host(&self, other: &Self) -> bool {
        let bare = |s: &Self| {
            let host = s.host.trim_start_matches('[').trim_end_matches(']');
            host.to_ascii_lowercase()
        };
        bare(self) == bare(other)
    }
}

/// Whether an installed extension's code runs (#1796). A switched-off one
/// is listed by a stand-in that is `Off`, or `Changing` while the extension
/// starts or stops behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    Running,
    Off,
    Changing,
}

/// The hook surface an extension registers. Every method defaults to
/// Continue with no edits, mirroring Montoya's default implementations.
pub trait ProxyHooks: Send + Sync {
    /// Extension name shown in the Extensions tab.
    fn extension_name(&self) -> &str;
    /// Which hook kinds this extension registered (Montoya:
    /// isProxyRequestHandler() / isProxyResponseHandler()).
    fn hooks_registered(&self) -> &'static str {
        ""
    }
    fn handle_request_received(
        &self,
        _svc: &HttpService,
        _method: &str,
        _path: &str,
        _req: &mut Vec<u8>,
    ) -> ProxyAction {
        ProxyAction::Continue
    }
    fn handle_response_received(
        &self,
        _svc: &HttpService,
        _method: &str,
        _path: &str,
        _resp: &mut Vec<u8>,
    ) -> ProxyAction {
        ProxyAction::Continue
    }
    /// The request hook with the exchange's annotations (Montoya notes and
    /// highlight), which the extension may change. Defaults to
    /// [`ProxyHooks::handle_request_received`]. `ann.listener` carries the
    /// proxy listener the connection arrived on ("" away from the proxy).
    fn handle_request(
        &self,
        svc: &HttpService,
        method: &str,
        path: &str,
        req: &mut Vec<u8>,
        _ann: &mut Annotations,
    ) -> ProxyAction {
        self.handle_request_received(svc, method, path, req)
    }
    /// Montoya's `handleRequestReceived` stage on a proxied request, before
    /// interception: it may edit or drop the request, decide on interception
    /// (`ann.intercept`) and send it elsewhere (`ann.service`). The rest of
    /// the extension's proxy handlers follow in [`ProxyHooks::handle_request`]
    /// with `ann.received` set. An extension without the two stages does
    /// everything there.
    fn request_received(
        &self,
        _svc: &HttpService,
        _req: &mut Vec<u8>,
        _ann: &mut Annotations,
    ) -> ProxyAction {
        ProxyAction::Continue
    }
    /// The response hook with the request that was sent and the exchange's
    /// annotations. Defaults to [`ProxyHooks::handle_response_received`].
    fn handle_response(
        &self,
        svc: &HttpService,
        method: &str,
        path: &str,
        _req: &[u8],
        resp: &mut Vec<u8>,
        _ann: &mut Annotations,
    ) -> ProxyAction {
        self.handle_response_received(svc, method, path, resp)
    }
    /// HTTP handlers for tool sends, separate from proxy-only hooks.
    /// Defaults intentionally do not call `handle_request`: Repeater must
    /// not invoke a ProxyRequestHandler (nor a process extension's proxy hook).
    fn handle_http_request(
        &self,
        _tool: &str,
        _svc: &HttpService,
        _req: &mut Vec<u8>,
        _ann: &mut Annotations,
    ) -> ProxyAction {
        ProxyAction::Continue
    }
    fn handle_http_response(
        &self,
        _tool: &str,
        _svc: &HttpService,
        _req: &[u8],
        _resp: &mut Vec<u8>,
        _ann: &mut Annotations,
    ) -> ProxyAction {
        ProxyAction::Continue
    }
    /// Issue types the extension can report (Burp's custom issue
    /// definitions), shown in the Extensions tab.
    fn issue_definitions(&self) -> Vec<IssueDefinition> {
        Vec::new()
    }
    /// Issues reported since the last call; the host adds them to the
    /// issue list, attributed to the message they were reported on.
    fn take_issues(&self) -> Vec<ExtIssue> {
        Vec::new()
    }
    /// Title of the extension's own tab, if it registered one.
    fn tab_title(&self) -> Option<String> {
        None
    }
    /// Text of the extension's tab as of the last `refresh_tab` (cheap:
    /// the UI may call it every frame).
    fn tab_content(&self) -> String {
        String::new()
    }
    /// Fetch fresh tab text; may block on the extension, so the UI runs it
    /// off its thread.
    fn refresh_tab(&self) {}
    /// Recent errors (crashes, timeouts, protocol errors, stderr lines),
    /// newest last, for the Extensions tab's Errors pane.
    fn errors(&self) -> Vec<String> {
        Vec::new()
    }
    /// False once the extension has stopped working (its hooks then let
    /// everything through).
    fn healthy(&self) -> bool {
        true
    }
    /// Whether it stopped because the user or the extension itself wanted it
    /// to.
    fn ended_as_asked(&self) -> bool {
        false
    }
    /// What tells the calls this extension makes from those of others: the
    /// address of its link to the engine. None for one that makes none.
    fn calls_through(&self) -> Option<usize> {
        None
    }
    /// [`RunState::Running`] for everything but a switched-off extension's
    /// stand-in.
    fn run_state(&self) -> RunState {
        RunState::Running
    }
    /// The extension's Swing UI, for extensions that have one (Montoya).
    fn ui(&self) -> Option<ExtUi> {
        None
    }
    /// Show (or raise) the extension's own window.
    fn show_window(&self) {}
    /// Items the extension adds to a context menu for these messages.
    fn menu_items(&self, _ctx: &MenuContext) -> Vec<MenuItem> {
        Vec::new()
    }
    /// Run a menu item from the last `menu_items` call; a message the
    /// action set in the editor comes back.
    fn invoke_menu_item(&self, _id: &str) -> MenuOutcome {
        MenuOutcome::default()
    }
    /// Run the handler of a hotkey the extension registered, with where it
    /// was pressed; a message the handler set in the editor comes back.
    fn invoke_hotkey(&self, _id: &str, _ctx: &MenuContext) -> MenuOutcome {
        MenuOutcome::default()
    }
    /// The Target scope changed through WebProbe's own UI: tell the
    /// extension's scope change handlers (Montoya `registerScopeChangeHandler`).
    /// Changes the extension made itself are reported by its own API call.
    /// A scope replaced by an extension's project options import is reported
    /// here too, to every enabled extension including the importer (#772).
    fn scope_changed(&self) {}
    /// Hand a message to the extension's own editors (tabs of its window).
    /// `show` brings the window up, with the tab of that title; any, when it
    /// is empty.
    fn open_in_editors(
        &self,
        _msg: &MenuMessage,
        _tool: &str,
        _show: Option<&str>,
    ) -> Vec<EditorTab> {
        Vec::new()
    }
    /// The request as an extension editor changed it since the last call, if
    /// one did. Only editors that handle the message handed over last count.
    /// An edit is told when the user has left the editor, or `now`.
    fn edited_request(&self, _now: bool) -> Option<Vec<u8>> {
        None
    }
    /// Run the extension's active scan checks on one request of a scan; its
    /// requests go through `helper` (the scan's own send path).
    fn scan_active(
        &self,
        _msg: &ScanMessage,
        _helper: &dyn ScanHelper,
    ) -> Vec<crate::issues::ScanIssue> {
        Vec::new()
    }
    /// The insertion points the extension provides for one request
    /// (name and base value), and the number the extension keeps them under
    /// until [`ProxyHooks::drop_points`]. The wait for it ends when the scan
    /// is `stopped`.
    fn provide_points(
        &self,
        _msg: &ScanMessage,
        _stopped: &dyn Fn() -> bool,
    ) -> Option<(u64, Vec<ScanPoint>)> {
        None
    }
    /// The request with `payload` at point `point` of set `set`. The wait for
    /// it ends when the scan is `stopped`.
    fn build_point(
        &self,
        _set: u64,
        _point: usize,
        _payload: &[u8],
        _stopped: &dyn Fn() -> bool,
    ) -> Option<Vec<u8>> {
        None
    }
    /// The scan asks for no more requests at the point called `name`, after
    /// `failures` in a row were not built: say so in the extension's log.
    fn point_given_up(&self, _name: &str, _failures: u32) {}
    /// The scan is done with the points of `set`.
    fn drop_points(&self, _set: u64) {}
    /// Run the extension's passive scan checks on one exchange.
    fn scan_passive(&self, _msg: &ScanMessage) -> Vec<crate::issues::ScanIssue> {
        Vec::new()
    }
    /// [`ProxyHooks::scan_passive`] honoring the scan configuration's issue
    /// selection: `enabled` says whether a check's issue name is selected.
    /// The default filters the issues after the fact; an extension whose
    /// checks are expensive, or that must not observe exchanges its check is
    /// switched off for (F-25 Wasm guests, design §7 acceptance 10),
    /// overrides this to skip those checks before they run.
    fn scan_passive_filtered(
        &self,
        msg: &ScanMessage,
        enabled: &dyn Fn(&str) -> bool,
    ) -> Vec<crate::issues::ScanIssue> {
        self.scan_passive(msg)
            .into_iter()
            .filter(|i| enabled(&i.name))
            .collect()
    }
    /// Payloads from the extension's Intruder payload generator `provider`
    /// for a request template (the base value of its first position).
    fn generate_payloads(
        &self,
        provider: &str,
        _template: &[u8],
        _base: &str,
    ) -> Result<Vec<String>, String> {
        Err(format!(
            "{} has no Intruder payload generator named {provider}",
            self.extension_name()
        ))
    }
    /// Run payloads through the extension's Intruder payload processor
    /// `processor`; skipped payloads are left out.
    fn process_payloads(
        &self,
        processor: &str,
        _payloads: &[String],
        _base: &str,
    ) -> Result<Vec<String>, String> {
        Err(format!(
            "{} has no Intruder payload processor named {processor}",
            self.extension_name()
        ))
    }
    /// A proxied WebSocket was upgraded: true when the extension's handlers
    /// watch it (its messages then go through `ws_message`).
    fn ws_open(&self, _socket: u64, _svc: &HttpService, _upgrade: &[u8]) -> bool {
        false
    }
    /// One data message of a watched socket at one stage: the handlers may
    /// edit `payload`, drop it, or (when received) force or skip
    /// interception.
    /// `ann`: the message's annotations, set by a proxy handler in one
    /// stage and seen by the next and by WebSockets history.
    fn ws_message(
        &self,
        _socket: u64,
        _stage: WsStage,
        _to_server: bool,
        _binary: bool,
        _payload: &mut Vec<u8>,
        _ann: &mut Annotations,
    ) -> WsVerdict {
        WsVerdict::Continue
    }
    /// A watched socket closed.
    fn ws_close(&self, _socket: u64) {}
    /// Run the extension's session handling action `name` on a request
    /// (session rule "invoke extension"); the request it returns is sent.
    /// `_ran`: what the macro sent and got that ran for this request before,
    /// if one did. `_tool`: the tool that sends the request; for the
    /// extension's own requests, "Extensions".
    fn session_action(
        &self,
        _tool: &str,
        name: &str,
        _svc: &HttpService,
        _req: &[u8],
        _ran: &[MenuMessage],
    ) -> Result<Vec<u8>, String> {
        Err(format!(
            "{} has no session handling action named {name}",
            self.extension_name()
        ))
    }
    /// The extension's saved data (Montoya `extensionData()`), as JSON.
    fn extension_data(&self) -> Option<serde_json::Value> {
        None
    }
    /// Replace the extension's saved data (a project was loaded).
    fn restore_data(&self, _data: &serde_json::Value) {}
    /// Another project was opened: what the extension's scan checks reported
    /// before is not in its issue list (#1854).
    fn project_opened(&self) {}
    /// Issues the extension reported were deleted: (URL, name) of each. Its
    /// scan checks may report them again (#1854).
    fn issues_removed(&self, _issues: &[(String, String)]) {}
    /// Issues came to the issue list, as the bridge reads one: for the
    /// extension's audit issue handlers. Does not wait for them.
    fn issues_added(&self, _issues: &[serde_json::Value]) {}
    /// Unload now: the extension's unloading handlers run and it stops
    /// (#881: at app exit, while WebProbe is still running). Calling it
    /// again does nothing.
    fn unload(&self) {}
}

/// When a proxied WebSocket message meets extension handlers, as in Burp:
/// `Received` before interception, `ToBeSent` after the user's edit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsStage {
    Received,
    ToBeSent,
}

/// What extension WebSocket handlers decided for one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsVerdict {
    Continue,
    /// Hold it in Intercept whatever the interception rules say.
    Intercept,
    /// Do not hold it, whatever the rules say.
    DoNotIntercept,
    Drop,
}

/// What an extension registered in Montoya's `userInterface()`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtUi {
    /// Suite tabs (and extension editors shown as tabs), by title.
    pub tabs: Vec<String>,
    /// No display: tabs cannot be shown.
    pub headless: bool,
    pub visible: bool,
    pub menu_providers: usize,
    pub request_editors: usize,
    pub response_editors: usize,
    /// WebSocket message editor providers.
    pub ws_editors: usize,
    /// Editors the sidecar has created for the registered providers (HTTP and
    /// WebSocket); a deregistered provider's editors are dropped (#994).
    pub made_editors: usize,
    pub active_checks: usize,
    /// Insertion point providers.
    pub point_providers: usize,
    pub passive_checks: usize,
    /// Intruder payload generators and processors, by display name.
    pub generators: Vec<String>,
    pub processors: Vec<String>,
    /// Proxy WebSocket creation handlers and `websockets()` created handlers.
    pub ws_handlers: usize,
    /// Session handling actions (`http().registerSessionHandlingAction`).
    pub session_actions: Vec<String>,
    /// Hotkeys (`userInterface().registerHotKeyHandler`).
    pub hotkeys: Vec<ExtHotKey>,
}

/// A hotkey an extension registered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtHotKey {
    /// The extension host's id for it, for [`ProxyHooks::invoke_hotkey`].
    pub id: String,
    /// Montoya `HotKeyContext` name (`HTTP_MESSAGE_EDITOR`, ...); empty
    /// when the extension named none.
    pub context: String,
    /// The label the extension gave it; may be empty.
    pub name: String,
    /// The keys as the extension wrote them, e.g. `Ctrl+Shift+Y`.
    pub keys: String,
}

/// One exchange handed to extension scan checks, with WebProbe's
/// insertion points (name, base value) for active checks.
#[derive(Clone, Debug, Default)]
pub struct ScanMessage {
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    pub service: HttpService,
    pub points: Vec<ScanPoint>,
}

/// One insertion point given to an extension's active check: its name, base
/// value and Montoya type, kept together so they cannot fall out of step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanPoint {
    pub name: String,
    pub base: String,
    /// The Montoya `AuditInsertionPointType` name (#968); empty means
    /// EXTENSION_PROVIDED.
    pub kind: &'static str,
}

impl ScanPoint {
    pub fn new(name: impl Into<String>, base: impl Into<String>, kind: &'static str) -> Self {
        ScanPoint {
            name: name.into(),
            base: base.into(),
            kind,
        }
    }
}

/// What an extension's active check may use while it runs inside a scan.
pub trait ScanHelper {
    /// Send through the scan (stop, pause, progress, stored input).
    fn send(&self, req: &[u8]) -> Option<Vec<u8>>;
    /// The base request with `payload` at insertion point `point`.
    fn build(&self, point: usize, payload: &[u8]) -> Option<Vec<u8>>;
    fn stopped(&self) -> bool;
}

/// One message of a context menu: request, optional response, service.
#[derive(Clone, Debug, Default)]
pub struct MenuMessage {
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    pub service: HttpService,
    /// The row it is listed in, by the name the bridge's `row.annotate`
    /// takes: what an extension sets on the annotations is set there. Empty
    /// for a message of an editor or of a tool without such rows.
    pub row: String,
    pub annotations: Annotations,
}

/// Where a context menu was opened (Montoya `ContextMenuEvent`).
#[derive(Clone, Debug, Default)]
pub struct MenuContext {
    /// "Proxy", "Repeater" ... (ToolType).
    pub tool: String,
    /// Montoya InvocationType name, e.g. PROXY_HISTORY,
    /// MESSAGE_EDITOR_REQUEST.
    pub invocation: String,
    pub messages: Vec<MenuMessage>,
    /// For a message editor: "REQUEST" / "RESPONSE", selection and caret
    /// (byte offsets in the message).
    pub editor: Option<(String, usize, usize, usize)>,
    /// The issues of an issue list's menu (`ext_host::issue_json`).
    pub issues: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuItem {
    pub id: String,
    /// "Submenu > Item" for items in an extension's submenus.
    pub label: String,
}

/// What a menu action did to the editor's message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MenuOutcome {
    pub ok: bool,
    pub request: Option<Vec<u8>>,
    pub response: Option<Vec<u8>>,
}

/// An extension editor a message was offered to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorTab {
    pub caption: String,
    /// The title of its tab in the extension's window.
    pub title: String,
    pub enabled: bool,
    pub request: bool,
}

/// How a Montoya extension's JVM is started.
#[derive(Clone, Debug, Default)]
pub struct SidecarOptions {
    /// Run without a display (no windows): forced on when there is none.
    pub headless: bool,
    /// Loaded with WebProbe: the window opens on demand only.
    pub startup: bool,
    /// Saved `extensionData()` from the project.
    pub data: Option<serde_json::Value>,
    /// Where `preferences()` files go (default
    /// `~/.config/webprobe/extension-preferences`).
    pub prefs_dir: Option<std::path::PathBuf>,
    /// A copy of each JVM line, for the extension's output routing.
    pub tap: Option<LineTap>,
    /// Jars of the Java library folder (#1009), on the JVM's class path
    /// after the Montoya classes.
    pub library_jars: Vec<std::path::PathBuf>,
    /// Burp's "Python environment", used for a `.py` extension.
    pub python: PythonEnv,
    /// Burp's "Ruby environment", used for a `.rb` extension: the user's
    /// complete JRuby JAR (never bundled or downloaded).
    pub jruby_jar: Option<std::path::PathBuf>,
}

/// Burp's Settings > Extensions > Python environment: the user's Jython
/// standalone JAR (never bundled or downloaded) and an optional folder
/// added to the Python module search path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PythonEnv {
    pub jython_jar: Option<std::path::PathBuf>,
    pub modules_dir: Option<std::path::PathBuf>,
}

impl SidecarOptions {
    /// Headless when there is no X11 / Wayland display.
    pub fn for_this_session() -> Self {
        let no_display = std::env::var_os("DISPLAY").is_none_or(|d| d.is_empty())
            && std::env::var_os("WAYLAND_DISPLAY").is_none_or(|d| d.is_empty());
        let settings = load_ext_settings();
        SidecarOptions {
            headless: no_display,
            library_jars: settings.library_jars(),
            python: settings.python_env(),
            jruby_jar: settings.jruby_jar(),
            ..Default::default()
        }
    }
}

/// Extensions > Extensions settings (#1009), saved per user beside the
/// installed list: Burp's Java, Python and Ruby items.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ExtSettings {
    /// "Automatically reload extensions on startup" (Burp's default: on).
    /// Off: the installed extensions are listed but not loaded at start.
    pub reload_on_startup: bool,
    /// "Automatically update installed BApps on startup": ask the BApp Store
    /// once the installed extensions are loaded, and install what is newer.
    /// Off by default: it contacts the store and runs what it downloads.
    pub update_bapps_on_startup: bool,
    /// Do not show the load dialog when an extension loads successfully.
    pub hide_reload_dialog: bool,
    /// "Folder for loading library JAR files (optional)".
    pub java_library_dir: String,
    /// Python environment: "Location of Jython standalone JAR file".
    pub jython_jar: String,
    /// Python environment: "Folder for loading modules (optional)".
    pub python_modules_dir: String,
    /// Ruby environment: "Location of JRuby JAR file".
    pub jruby_jar: String,
}

/// A path from a text field; a blank one is none.
fn typed_path(text: &str) -> Option<std::path::PathBuf> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.into())
}

fn path_var(name: &str) -> Option<std::path::PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
}

impl Default for ExtSettings {
    fn default() -> Self {
        ExtSettings {
            reload_on_startup: true,
            update_bapps_on_startup: false,
            hide_reload_dialog: false,
            java_library_dir: String::new(),
            jython_jar: String::new(),
            python_modules_dir: String::new(),
            jruby_jar: String::new(),
        }
    }
}

impl ExtSettings {
    /// The Python environment for a `.py` extension (blank fields: none).
    /// With no JAR set, `WEBPROBE_JYTHON_JAR` is used (batch runs and CI).
    pub fn python_env(&self) -> PythonEnv {
        PythonEnv {
            jython_jar: typed_path(&self.jython_jar).or_else(|| path_var("WEBPROBE_JYTHON_JAR")),
            modules_dir: typed_path(&self.python_modules_dir),
        }
    }

    /// The JRuby JAR for a `.rb` extension; with none set,
    /// `WEBPROBE_JRUBY_JAR`.
    pub fn jruby_jar(&self) -> Option<std::path::PathBuf> {
        typed_path(&self.jruby_jar).or_else(|| path_var("WEBPROBE_JRUBY_JAR"))
    }

    /// The .jar files directly in the library folder, by name. None set,
    /// or a folder that cannot be read: no jars.
    pub fn library_jars(&self) -> Vec<std::path::PathBuf> {
        let dir = self.java_library_dir.trim();
        if dir.is_empty() {
            return Vec::new();
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut jars: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("jar")))
            .collect();
        jars.sort();
        jars
    }
}

/// Where [`ExtSettings`] are kept: `extension-settings.json` in the
/// configuration folder (`WEBPROBE_CONFIG_DIR`, else WebProbe's own).
pub fn ext_settings_file() -> Option<std::path::PathBuf> {
    if let Some(d) = std::env::var_os("WEBPROBE_CONFIG_DIR") {
        return Some(std::path::PathBuf::from(d).join("extension-settings.json"));
    }
    crate::tls::default_ca_dir().map(|d| d.join("extension-settings.json"))
}

/// The saved settings; Burp's defaults when there are none or the file
/// cannot be read.
pub fn load_ext_settings() -> ExtSettings {
    ext_settings_file()
        .and_then(|f| std::fs::read_to_string(f).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// Save the settings for the next start and every later extension load.
pub fn save_ext_settings(settings: &ExtSettings) -> std::io::Result<()> {
    let file = ext_settings_file().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no configuration folder")
    })?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = serde_json::to_string_pretty(settings).map_err(std::io::Error::other)?;
    crate::util::write_private_atomic(&file, text.as_bytes())
}

/// Montoya annotations of one exchange: the comment and highlight Proxy
/// history shows. `highlight` indexes Burp's colours in menu order (Red,
/// Orange, Yellow, Green, Cyan, Blue, Pink, Magenta, Gray).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Annotations {
    pub notes: String,
    pub highlight: Option<u8>,
    /// Input, not an annotation: the name of the proxy listener the
    /// connection arrived on, in the Proxy Listeners UI format
    /// ("127.0.0.1:8080"), reported as InterceptedHttpMessage's
    /// listenerInterface (#880). Empty away from the proxy.
    pub listener: String,
    /// Input, not an annotation: the proxied client's IP address (the
    /// connection's peer), reported as InterceptedHttpMessage's
    /// sourceIpAddress (#885). Empty when not known (away from the proxy,
    /// or an HTTP/2 stream, which has no socket of its own).
    pub source_ip: String,
    /// Input, not an annotation: the host the exchange really goes to
    /// (after a listener redirect), for InterceptedHttpMessage's
    /// destinationIpAddress (#885). The engine replaces it with its own DNS
    /// answer, an IP literal, before the hooks run (#1095 review). Empty
    /// when an upstream proxy carries the exchange and resolves the target
    /// itself.
    pub destination_host: String,
    /// Output, not an annotation: the response an extension's HTTP handler
    /// returned instead of letting the request go out (Montoya
    /// `RequestToBeSentAction.spoof`). The handler chain stops there, as in
    /// Burp 2026.7: later handlers never see the request, nothing is sent,
    /// no response handler runs, and the caller answers with these bytes.
    pub spoofed_response: Option<Vec<u8>>,
    /// Input and output: the id of this message, the same for its request
    /// and its response (Montoya `messageId()`: a response handler gets the
    /// request handler's id). 0 until a handler first sees the message.
    pub message_id: u32,
    /// Output, not an annotation: the extensions that did not answer in time
    /// for this message, which went on without them. Kept apart from the
    /// notes, which every later handler sees and may replace; the history
    /// entry's note names them after all others.
    pub unanswered: Vec<String>,
    /// Input: the caller runs the HTTP handlers as a stage of their own (the
    /// proxy listener, as Burp does), so the proxy hooks must not run them.
    pub split_stages: bool,
    /// Input: the "received" handlers had this request before interception
    /// ([`ProxyHooks::request_received`]), so only the "to be sent" ones are
    /// left for the proxy hooks.
    pub received: bool,
    /// Output, not an annotation: a "received" handler's word on
    /// interception. Hold the message, let it pass, or (None) follow the
    /// user's rules. The last handler's counts, as in Burp.
    pub intercept: Option<bool>,
    /// Output, not an annotation: the service a proxy handler gave the
    /// request (Montoya `request.withService`), where it goes instead. Later
    /// handlers see it as the message's own.
    pub service: Option<HttpService>,
}

/// The next message id for [`Annotations::message_id`]: one counter for
/// every extension, so all of them see the same id for one message.
pub fn next_message_id() -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// What the extension HTTP handlers made of one tool send: the request that
/// went out and the annotations they left. Montoya's `sendRequest` returns
/// both in its `HttpRequestResponse` (golden montoya-http-handlers).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HandledExchange {
    pub request: Vec<u8>,
    pub annotations: Annotations,
}

/// Montoya `HighlightColor` names, in the order of [`Annotations::highlight`].
pub const HIGHLIGHT_COLOURS: [&str; 9] = [
    "RED", "ORANGE", "YELLOW", "GREEN", "CYAN", "BLUE", "PINK", "MAGENTA", "GRAY",
];

impl Annotations {
    /// The Montoya colour name, if highlighted.
    pub fn colour_name(&self) -> Option<&'static str> {
        self.highlight
            .and_then(|i| HIGHLIGHT_COLOURS.get(i as usize).copied())
    }

    /// Set the highlight from a Montoya colour name (None / NONE clears it).
    pub fn set_colour(&mut self, name: Option<&str>) {
        self.highlight = name
            .and_then(|n| {
                HIGHLIGHT_COLOURS
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(n))
            })
            .map(|i| i as u8);
    }
}

/// An issue type an extension declares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssueDefinition {
    pub name: String,
    pub severity: String,
    pub description: String,
    pub remediation: String,
}

/// An issue an extension reported on a message. Empty `host`/`path` are
/// filled from the message the hook ran on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtIssue {
    pub name: String,
    /// high | medium | low | info
    pub severity: String,
    /// Certain | Firm | Tentative
    pub confidence: String,
    pub detail: String,
    pub host: String,
    pub path: String,
}

/// A message an extension sent to a tool whose state is the desktop
/// app's; the app applies it on its next frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolSend {
    /// The request's bytes (with section position markers) and its target
    /// origin.
    Intruder {
        request: Vec<u8>,
        target: String,
        https: bool,
        /// Montoya `sendToIntruder(..., tabName)`: the new tab's title;
        /// empty when none was given (#663).
        tab_name: String,
    },
    /// The item's bytes, exactly as the extension sent them.
    Comparer(Vec<u8>),
    /// The item's bytes, exactly as the extension sent them (#958).
    Decoder(Vec<u8>),
}

/// The kind of an installed extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A Montoya .jar run by the sidecar JVM.
    Java,
    /// A WebProbe API v1 executable (ext_process).
    #[default]
    Process,
    /// A WebAssembly module sandboxed by wasmtime (F-25, issue #1316).
    Wasm,
}

/// Where one of an extension's streams goes (#1002, Burp's "Standard
/// output" / "Standard error" choice). The Extensions tab always keeps the
/// last lines, so a failed load can still be explained.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputTo {
    /// "Show in UI": the Output / Errors panes.
    #[default]
    Ui,
    /// "Save to file": appended to a file.
    File,
    /// "Output to system console": WebProbe's own standard error.
    Console,
}

/// An extension's two streams and where each goes.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OutputRouting {
    #[serde(default)]
    pub output: OutputTo,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output_file: String,
    #[serde(default)]
    pub errors: OutputTo,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub errors_file: String,
}

impl OutputRouting {
    pub fn is_ui(&self) -> bool {
        self.output == OutputTo::Ui && self.errors == OutputTo::Ui
    }

    /// Why the choice cannot be used: a file target with no file name.
    pub fn problem(&self) -> Option<&'static str> {
        if self.output == OutputTo::File && self.output_file.trim().is_empty() {
            return Some("Choose a file for standard output");
        }
        if self.errors == OutputTo::File && self.errors_file.trim().is_empty() {
            return Some("Choose a file for standard error");
        }
        None
    }

    /// Where `stream` goes, as the panes say it; None for "Show in UI".
    pub fn elsewhere(&self, stream: Stream) -> Option<String> {
        let (to, file) = match stream {
            Stream::Output => (self.output, &self.output_file),
            Stream::Errors => (self.errors, &self.errors_file),
        };
        match to {
            OutputTo::Ui => None,
            OutputTo::File => Some(format!("Saved to {}", file.trim())),
            OutputTo::Console => Some("Sent to the system console".to_string()),
        }
    }
}

/// An extension's standard output or standard error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Output,
    Errors,
}

/// What a [`LineTap`] calls with each line.
pub type LineFn = dyn Fn(Stream, &str) + Send + Sync;

/// A copy of each line an extension writes, for its routing (#1002).
#[derive(Clone)]
pub struct LineTap(pub std::sync::Arc<LineFn>);

impl std::fmt::Debug for LineTap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LineTap")
    }
}

impl LineTap {
    /// The tap for a sidecar line: "[out] " is standard output, anything
    /// else standard error; the marker is dropped.
    pub fn sidecar_line(&self, line: &str) {
        match line.strip_prefix("[out] ") {
            Some(rest) => (self.0)(Stream::Output, rest),
            None => (self.0)(
                Stream::Errors,
                line.strip_prefix("[error] ").unwrap_or(line),
            ),
        }
    }
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Java => "Java",
            Kind::Process => "Process",
            Kind::Wasm => "Wasm",
        }
    }
}

/// One installed extension, remembered across runs like Burp's extension
/// list (user-level, not per project).
///
/// `deny_unknown_fields` is load-bearing for forward compatibility: an
/// entry written by a newer build (a new `Kind`, a new field) must fail to
/// parse here so the store can keep it aside verbatim instead of loading a
/// half-understood entry or dropping it on the next save (F-25). The
/// flip side: a field added to this struct needs `#[serde(default)]` (or
/// an `Option`), or every extensions.json written before the field
/// existed fails to parse and the entry lands in the unknown list.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    pub kind: Kind,
    /// The .jar path (Java), the command line (Process), or the
    /// extension.toml path (Wasm).
    pub source: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Where its output and errors go (#1002).
    #[serde(default, skip_serializing_if = "OutputRouting::is_ui")]
    pub routing: OutputRouting,
    /// Burp's "Reload extension automatically when file changes" (#1002).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_reload: bool,
}

impl Default for Installed {
    fn default() -> Self {
        Installed {
            kind: Kind::default(),
            source: String::new(),
            enabled: true,
            routing: OutputRouting::default(),
            auto_reload: false,
        }
    }
}

fn yes() -> bool {
    true
}

// ---- Hook runners (moved from core ext_host.rs, L8 #38): pure over
// the SDK types, notice and std::panic, so net never names the host.

pub fn run_request_hooks(
    exts: &[Arc<dyn ProxyHooks>],
    svc: &HttpService,
    method: &str,
    path: &str,
    req: &mut Vec<u8>,
) -> bool {
    run_request_hooks_annotated(exts, svc, method, path, req, &mut Annotations::default())
}

/// Run response hooks in order; false when one dropped the message.
pub fn run_response_hooks(
    exts: &[Arc<dyn ProxyHooks>],
    svc: &HttpService,
    method: &str,
    path: &str,
    resp: &mut Vec<u8>,
) -> bool {
    run_response_hooks_annotated(
        exts,
        svc,
        method,
        path,
        &[],
        resp,
        &mut Annotations::default(),
    )
}

/// [`run_request_hooks`] with the exchange's annotations.
pub fn run_request_hooks_annotated(
    exts: &[Arc<dyn ProxyHooks>],
    svc: &HttpService,
    method: &str,
    path: &str,
    req: &mut Vec<u8>,
    ann: &mut Annotations,
) -> bool {
    exts.iter().all(|e| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.handle_request(svc, method, path, req, ann)
        }));
        match r {
            Ok(action) => !matches!(action, ProxyAction::Drop) && ann.spoofed_response.is_none(),
            // A panicking extension is skipped, not fatal: it must not kill
            // the proxied connection or drop the message (panic policy, #32).
            Err(_) => {
                crate::notice::toast(
                    crate::notice::Level::Warn,
                    format!(
                        "request hook of extension '{}' panicked; the hook was skipped",
                        e.extension_name()
                    ),
                );
                true
            }
        }
    })
}

/// The "received" proxy handlers of `exts` on a request, before
/// interception. False when one dropped it.
pub fn run_received_hooks(
    exts: &[Arc<dyn ProxyHooks>],
    svc: &HttpService,
    req: &mut Vec<u8>,
    ann: &mut Annotations,
) -> bool {
    exts.iter().all(|e| {
        let run = std::panic::AssertUnwindSafe(|| e.request_received(svc, req, ann));
        std::panic::catch_unwind(run).map_or_else(
            |_| {
                let name = e.extension_name();
                crate::notice::toast(
                    crate::notice::Level::Warn,
                    format!("request hook of extension '{name}' panicked; the hook was skipped"),
                );
                true
            },
            |action| !matches!(action, ProxyAction::Drop),
        )
    })
}

/// [`run_response_hooks`] with the request that was sent and the
/// exchange's annotations.
pub fn run_response_hooks_annotated(
    exts: &[Arc<dyn ProxyHooks>],
    svc: &HttpService,
    method: &str,
    path: &str,
    req: &[u8],
    resp: &mut Vec<u8>,
    ann: &mut Annotations,
) -> bool {
    exts.iter().all(|e| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.handle_response(svc, method, path, req, resp, ann)
        }));
        match r {
            Ok(action) => !matches!(action, ProxyAction::Drop),
            Err(_) => {
                crate::notice::toast(
                    crate::notice::Level::Warn,
                    format!(
                        "response hook of extension '{}' panicked; the hook was skipped",
                        e.extension_name()
                    ),
                );
                true
            }
        }
    })
}

/// Run only HTTP handlers, not proxy handlers, on an outgoing tool request.
pub fn run_http_request_hooks(
    exts: &[Arc<dyn ProxyHooks>],
    tool: &str,
    svc: &HttpService,
    req: &mut Vec<u8>,
    ann: &mut Annotations,
) -> bool {
    exts.iter().all(|e| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.handle_http_request(tool, svc, req, ann)
        })) {
            Ok(action) => !matches!(action, ProxyAction::Drop) && ann.spoofed_response.is_none(),
            Err(_) => {
                crate::notice::toast(
                    crate::notice::Level::Warn,
                    format!(
                        "HTTP request hook of extension '{}' panicked; the hook was skipped",
                        e.extension_name()
                    ),
                );
                true
            }
        }
    })
}

/// Run only HTTP handlers on a tool response, with its initiating request.
pub fn run_http_response_hooks(
    exts: &[Arc<dyn ProxyHooks>],
    tool: &str,
    svc: &HttpService,
    req: &[u8],
    resp: &mut Vec<u8>,
    ann: &mut Annotations,
) -> bool {
    exts.iter().all(|e| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.handle_http_response(tool, svc, req, resp, ann)
        })) {
            Ok(action) => !matches!(action, ProxyAction::Drop),
            Err(_) => {
                crate::notice::toast(
                    crate::notice::Level::Warn,
                    format!(
                        "HTTP response hook of extension '{}' panicked; the hook was skipped",
                        e.extension_name()
                    ),
                );
                true
            }
        }
    })
}
