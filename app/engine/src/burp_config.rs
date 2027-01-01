//! R-15: Burp's settings JSON for `--config-file` / `--user-config-file` on
//! the command line and for Project / User options export and import.
//!
//! Scope note (agreed on PR #5, 2026-11-18): the scan configuration model
//! (checks, insertion points, crawl limits) belongs to R-11
//! (`scan_config.rs`); this module deliberately does not parse or emit
//! scan-configuration JSON. What is covered here is the rest of Burp's
//! options files: the project options' proxy listener and the user
//! options' REST API section (`user_options.misc.api`, UserDefaults.json
//! shape per the R-15 research document). Settings WebProbe does not
//! support are ignored on import with a note, the same way Burp ignores
//! keys it does not know.

mod listener_extras;
mod macro_params;
pub mod session_rules;
pub mod shown_options;
pub use listener_extras::ListenerExtras;

use crate::net::NEVER_MATCHING;
use crate::net::Shared;
use serde_json::{Map, Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use webprobe_analysis::rules::{MrRule, MrScope};
use webprobe_support::sync::Mutex;
use webprobe_upstream::upstream::ProxyLogin;

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect::<Map<String, Value>>(),
    )
}

fn get_bool(v: &Map<String, Value>, key: &str) -> Option<bool> {
    v.get(key).and_then(Value::as_bool)
}

fn get_usize(v: &Map<String, Value>, key: &str) -> Option<usize> {
    v.get(key).and_then(Value::as_u64).map(|n| n as usize)
}

fn get_str(v: &Map<String, Value>, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(|s| s.to_string())
}

/// A client TLS certificate as Burp's project options name it
/// (`project_options.ssl.client_certificates`): file paths, resolved to
/// [`net::ClientCertRule`]s by the caller (issue #505's follow-up, #506).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCertFile {
    /// `destination_hosts`: every host gets its own rule.
    pub hosts: Vec<String>,
    /// `certificate_file`; the key comes from it when no key file is named.
    /// A `.p12` or `.pfx` path is a PKCS#12 archive.
    pub certificate_file: String,
    /// `private_key_file`; empty in Burp's JSON when the key is embedded.
    /// Unused when `certificate_file` is PKCS#12.
    pub private_key_file: String,
    /// `password` for a PKCS#12 archive. Empty when the file is PEM, and
    /// empty is a valid PKCS#12 password.
    pub password: String,
}

/// The client TLS certificates of Burp's
/// `project_options.ssl.client_certificates`. Entries without a host list
/// or without a certificate file are skipped: neither can be used.
pub fn client_cert_files(json: &Value) -> Vec<ClientCertFile> {
    json.pointer("/project_options/ssl/client_certificates")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|e| {
                    let e = e.as_object()?;
                    let hosts: Vec<String> = e
                        .get("destination_hosts")
                        .and_then(Value::as_array)
                        .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })?;
                    let certificate_file = get_str(e, "certificate_file")?;
                    (!hosts.is_empty() && !certificate_file.trim().is_empty()).then(|| {
                        ClientCertFile {
                            hosts,
                            certificate_file,
                            private_key_file: get_str(e, "private_key_file").unwrap_or_default(),
                            password: {
                                let raw = get_str(e, "password").unwrap_or_default();
                                // A placeholder is not the password: it loads
                                // as empty, and an archive that needs one then
                                // fails to open, which the caller reports.
                                config_password(&raw, "client certificate", &mut Vec::new())
                            },
                        }
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The proxy listener: Burp's project options `proxy.request_listeners`
/// (Burp > Project options > Save project options).
#[derive(Clone, Debug, PartialEq)]
pub struct ProxyListener {
    pub port: u16,
    pub running: bool,
    /// `loopback_only`, `specific_address` or `all_interfaces`.
    pub listen_mode: String,
    /// "Support HTTP/2".
    pub http2: bool,
    /// The other listeners of the file or of the project.
    pub others: Vec<crate::net::ListenerSpec>,
    /// The redirect and the TLS settings of those that have any, by port.
    pub extras: Vec<ListenerExtras>,
}

impl ProxyListener {
    /// The listeners in force.
    pub fn of(shared: &Shared) -> Self {
        let listen = &shared.listen;
        let all = listen.all_interfaces.load(Ordering::SeqCst);
        Self {
            port: listen.proxy_port.load(Ordering::SeqCst),
            running: !listen.off.load(Ordering::SeqCst),
            listen_mode: if all { ALL_INTERFACES } else { LOOPBACK_ONLY }.to_string(),
            http2: listen.http2.load(Ordering::SeqCst),
            others: crate::net::listener_specs_of(shared),
            extras: listener_extras::in_force(shared),
        }
    }

    /// Put these listeners in force. One that is running and stays as it is
    /// keeps its connections.
    pub fn apply(&self, shared: &std::sync::Arc<Shared>) -> Result<(), crate::net::NetError> {
        let now = Self::of(shared);
        if self.others != now.others {
            crate::net::set_listeners(shared, self.others.clone())?;
        }
        listener_extras::apply(shared, &self.extras);
        let listen = &shared.listen;
        listen.http2.store(self.http2, Ordering::SeqCst);
        let all = self.listen_mode == ALL_INTERFACES;
        listen.proxy_port.store(self.port, Ordering::SeqCst);
        listen.off.store(!self.running, Ordering::SeqCst);
        listen.all_interfaces.store(all, Ordering::SeqCst);
        if (self.port, self.running, &self.listen_mode) != (now.port, now.running, &now.listen_mode)
        {
            listen.restart.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
}

const LOOPBACK_ONLY: &str = "loopback_only";
const ALL_INTERFACES: &str = "all_interfaces";
const SPECIFIC_ADDRESS: &str = "specific_address";
/// The key beside `specific_address` that names the address. No Burp export
/// with one is on record here, so this is WebProbe's reading of the name.
const LISTEN_ADDRESS: &str = "listen_specific_address";

/// One entry of `proxy.request_listeners`; None when it cannot be used.
fn listener_entry(
    entry: &Map<String, Value>,
    notes: &mut Vec<String>,
) -> Option<(String, crate::net::ListenerSpec)> {
    let port =
        get_usize(entry, "listener_port").unwrap_or(usize::from(ProxyListener::default().port));
    let Some(port) = u16::try_from(port).ok().filter(|p| *p > 0) else {
        notes.push(format!(
            "listener_port {port} out of range; the listener is left out"
        ));
        return None;
    };
    let mode = entry
        .get("listen_mode")
        .and_then(Value::as_str)
        .unwrap_or(LOOPBACK_ONLY);
    let bind = match mode {
        LOOPBACK_ONLY => "127.0.0.1",
        ALL_INTERFACES => "0.0.0.0",
        SPECIFIC_ADDRESS => {
            let address = entry
                .get(LISTEN_ADDRESS)
                .and_then(Value::as_str)
                .unwrap_or_default();
            if address.trim().parse::<std::net::IpAddr>().is_err() {
                notes.push(format!(
                    "the listener on port {port} names no usable `{LISTEN_ADDRESS}`; it is left out"
                ));
                return None;
            }
            address.trim()
        }
        other => {
            notes.push(format!(
                "unknown listen_mode `{other}`; the listener on port {port} is left out"
            ));
            return None;
        }
    };
    let spec = crate::net::ListenerSpec {
        http2: get_bool(entry, "enable_http2").unwrap_or(true),
        enabled: get_bool(entry, "running").unwrap_or(true),
        ..crate::net::ListenerSpec::new(bind, port)
    };
    Some((mode.to_string(), spec))
}

/// Read a file's listeners. WebProbe's own tools reach the proxy over the
/// primary listener, so that is the first running one they can reach, else
/// the first that is not running; a listener on one address is always one of
/// the others. A file with only such listeners
/// leaves the primary where it was, switched off.
fn listeners_from_entries(entries: &[Value], to: &mut ProxyListener, notes: &mut Vec<String>) {
    let mut read: Vec<(String, crate::net::ListenerSpec)> = Vec::new();
    let mut extras: Vec<ListenerExtras> = Vec::new();
    for entry in entries.iter().filter_map(Value::as_object) {
        let Some((mode, spec)) = listener_entry(entry, notes) else {
            continue;
        };
        if read
            .iter()
            .any(|(_, s)| (&s.bind, s.port) == (&spec.bind, spec.port))
        {
            notes.push(format!(
                "{}:{} is listed twice; the first is used",
                spec.bind, spec.port
            ));
        } else {
            let of_this = ListenerExtras::read(entry, spec.port, notes);
            match extras.iter().find(|e| e.port == spec.port) {
                Some(first) if *first != of_this => notes.push(format!(
                    "the listeners on port {} share one redirect and one certificate; those of the first are used",
                    spec.port
                )),
                Some(_) => {}
                None => extras.push(of_this),
            }
            read.push((mode, spec));
        }
    }
    let rank = |(mode, spec): &(String, crate::net::ListenerSpec)| match mode.as_str() {
        SPECIFIC_ADDRESS => None,
        _ => Some(!spec.enabled),
    };
    let primary = (0..read.len())
        .filter_map(|i| Some((rank(&read[i])?, i)))
        .min();
    match primary {
        Some((_, i)) => {
            let (mode, spec) = read.remove(i);
            to.port = spec.port;
            to.running = spec.enabled;
            to.http2 = spec.http2;
            to.listen_mode = mode;
        }
        // An empty list, or none that could be read, changes nothing.
        None if read.is_empty() => return,
        None => to.running = false,
    }
    to.others = read.into_iter().map(|(_, spec)| spec).collect();
    extras.retain(|e| !e.is_usual());
    extras.sort_by_key(|e| e.port);
    to.extras = extras;
}

impl Default for ProxyListener {
    fn default() -> Self {
        // Burp's default listener: 127.0.0.1:8080, running.
        Self {
            port: 8080,
            running: true,
            listen_mode: LOOPBACK_ONLY.to_string(),
            http2: true,
            others: Vec::new(),
            extras: Vec::new(),
        }
    }
}

/// The REST API's settings (user_options.misc.api, R-15) and whether its
/// server was started.
#[derive(Default)]
pub struct ApiState {
    pub config: Mutex<ApiConfig>,
    pub started: AtomicBool,
    /// The running server's stop flag and address.
    pub stop: Mutex<Option<(std::sync::Arc<AtomicBool>, std::net::SocketAddr)>>,
}

crate::net::tool_slot!(
    /// [`ApiState`] as a tool-state slot of `Shared`.
    pub ApiSlot(ApiState)
);

/// The REST API state of `shared`.
pub fn api_state(shared: &Shared) -> ApiSlot {
    shared.tool_state.get_or_insert()
}

/// REST API settings: Burp's `user_options.misc.api` (UserDefaults.json).
/// The defaults match Burp's: disabled, loopback only, port 1337, API key
/// required (`insecure_mode` false).
#[derive(Clone, Debug, PartialEq)]
pub struct ApiConfig {
    pub enabled: bool,
    /// `loopback_only` or `all_interfaces`.
    pub listen_mode: String,
    /// Explicit listen address override (`null` = derive from listen_mode).
    pub address: Option<String>,
    pub port: u16,
    /// Burp's `insecure_mode`: serve the API without an API key.
    pub insecure_mode: bool,
    /// API keys (Burp's newer API authenticates with a key in the path).
    pub keys: Vec<String>,
    /// WebProbe's own switch, not a Burp field (F-28, #1319): serve GET
    /// routes only, so the listener is a pure read surface. A Burp options
    /// file never carries it, so imports leave it at the default and
    /// Burp-shaped exports omit it.
    pub dashboard_only: bool,
}

/// Keys must be a nonempty, printable single URL path segment. In particular,
/// a blank key would authenticate a double-slash path, and CR/LF or a slash
/// must never be interpolated into a Location response header.
pub fn valid_api_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'/' | b'?' | b'#' | b'\\'))
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_mode: "loopback_only".to_string(),
            address: None,
            port: 1337,
            insecure_mode: false,
            keys: Vec::new(),
            dashboard_only: false,
        }
    }
}

/// Burp's project options `http` section. Only the fields WebProbe acts on
/// are modelled; unknown keys are left alone on import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpOptions {
    /// `http.http2.enable_http2` (Burp's default: on). With it off the
    /// Hidden HTTP/2 check does not run.
    pub http2_enabled: bool,
    /// `http.http1.enable_keep_alive` (Burp's default: off). With it on,
    /// tools reuse an HTTP/1 connection for the next request to the host.
    pub keep_alive: bool,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            http2_enabled: true,
            keep_alive: false,
        }
    }
}

/// The `http` settings that options files name. One they leave out is None,
/// and what the project or the user chose for it stays (#1869).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NamedHttpOptions {
    /// `http.http2.enable_http2`.
    pub http2_enabled: Option<bool>,
    /// `http.http1.enable_keep_alive`.
    pub keep_alive: Option<bool>,
}

impl NamedHttpOptions {
    /// Take what one more file names; the later file wins.
    pub fn read(&mut self, json: &Value) {
        // `http` at the top level (what WebProbe writes) or under
        // `project_options` (where the settings' own names put it:
        // project_options.http.http2.enable_http2).
        let http = json
            .get("http")
            .or_else(|| json.pointer("/project_options/http"));
        let named = |section: &str, key: &str| http?.get(section)?.get(key)?.as_bool();
        self.http2_enabled = named("http2", "enable_http2").or(self.http2_enabled);
        self.keep_alive = named("http1", "enable_keep_alive").or(self.keep_alive);
    }

    /// Put the named settings in `http`.
    pub fn set(&self, http: &mut HttpOptions) {
        if let Some(on) = self.http2_enabled {
            http.http2_enabled = on;
        }
        if let Some(on) = self.keep_alive {
            http.keep_alive = on;
        }
    }
}

/// Burp's `repeater.follow_redirections` values. Only `"never"` is
/// confirmed from a live export (qa/burp-comparison-2026-12-07); the
/// others are exported in snake_case and imported under the common
/// spellings, since which strings Burp reads back is unconfirmed (#805).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RepeaterFollow {
    #[default]
    Never,
    OnSite,
    InScope,
    Always,
}

impl RepeaterFollow {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::OnSite => "on_site",
            Self::InScope => "in_scope",
            Self::Always => "always",
        }
    }

    pub fn from_burp_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "never" => Some(Self::Never),
            "on_site" | "onsite" | "on-site" => Some(Self::OnSite),
            "in_scope" | "inscope" | "in-scope" => Some(Self::InScope),
            "always" => Some(Self::Always),
            _ => None,
        }
    }
}

impl From<crate::redirect_follow::FollowMode> for RepeaterFollow {
    fn from(follow: crate::redirect_follow::FollowMode) -> Self {
        use crate::redirect_follow::FollowMode;
        match follow {
            FollowMode::Never => Self::Never,
            FollowMode::OnSite => Self::OnSite,
            FollowMode::InScope => Self::InScope,
            FollowMode::Always => Self::Always,
        }
    }
}

impl From<RepeaterFollow> for crate::redirect_follow::FollowMode {
    fn from(follow: RepeaterFollow) -> Self {
        match follow {
            RepeaterFollow::Never => Self::Never,
            RepeaterFollow::OnSite => Self::OnSite,
            RepeaterFollow::InScope => Self::InScope,
            RepeaterFollow::Always => Self::Always,
        }
    }
}

/// Burp's project options `repeater` section, modelled as a snapshot the
/// desktop UI fills from its Repeater state (the state itself lives in the
/// app crate, which this crate cannot reach; #805). Only the keys WebProbe
/// acts on are modelled. Defaults match a live Burp export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepeaterOptions {
    pub allow_http2_alpn_override: bool,
    /// `enable_http1_keep_alive`: HTTP/1 connection reuse.
    pub enable_http1_keep_alive: bool,
    /// `enable_http2_connection_reuse`.
    pub enable_http2_connection_reuse: bool,
    pub enforce_protocol_in_redirections: bool,
    pub follow_redirections: RepeaterFollow,
    pub normalize_line_endings: bool,
    pub process_cookies_in_redirections: bool,
    /// How long Repeater waits for more of a streaming response, 0 for no
    /// limit. In force from `StreamSettings::repeater_idle_ms`.
    pub streaming_response_timeout_millis: u64,
    pub strip_connection_header_over_http2: bool,
    /// "Unpack compressed responses".
    pub unpack_gzip_deflate: bool,
    pub update_content_length: bool,
}

impl Default for RepeaterOptions {
    fn default() -> Self {
        Self {
            allow_http2_alpn_override: false,
            enable_http1_keep_alive: false,
            enable_http2_connection_reuse: true,
            enforce_protocol_in_redirections: false,
            follow_redirections: RepeaterFollow::Never,
            normalize_line_endings: true,
            process_cookies_in_redirections: false,
            streaming_response_timeout_millis:
                webprobe_support::streaming::StreamSettings::default().repeater_idle_ms,
            strip_connection_header_over_http2: true,
            unpack_gzip_deflate: true,
            update_content_length: true,
        }
    }
}

/// Repeater's settings as the extension bridge sees them (#633 row 2).
/// The desktop owns the Repeater state; each frame it applies an
/// extension's import (`imported`, taken once) and then mirrors its own
/// settings into `current`. Without a desktop (headless) `current` is
/// what the last import set, or Burp's defaults.
#[derive(Default)]
pub struct RepeaterOptionsState {
    pub current: Mutex<RepeaterOptions>,
    pub imported: Mutex<Option<RepeaterOptions>>,
}

crate::net::tool_slot!(
    /// [`RepeaterOptionsState`] as a tool-state slot of `Shared`.
    pub RepeaterSlot(RepeaterOptionsState)
);

/// The Repeater settings slot of `shared`.
pub fn repeater_state(shared: &Shared) -> RepeaterSlot {
    shared.tool_state.get_or_insert()
}

/// Sequencer's analysis options and its "ignore abnormal length tokens"
/// switch, as Burp's `sequencer` section holds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencerOptions {
    pub settings: webprobe_support::seq_bits::Settings,
    pub ignore_abnormal_length_tokens: bool,
}

impl Default for SequencerOptions {
    fn default() -> Self {
        Self {
            settings: webprobe_support::seq_bits::Settings::default(),
            ignore_abnormal_length_tokens: true,
        }
    }
}

/// Sequencer's settings as the extension bridge sees them, as for
/// Repeater: the desktop owns the state; each frame it applies an
/// extension's import (`imported`, taken once) and then mirrors its own
/// settings into `current`. Without a desktop `current` is what the last
/// import set, or Burp's defaults.
#[derive(Default)]
pub struct SequencerOptionsState {
    pub current: Mutex<SequencerOptions>,
    pub imported: Mutex<Option<SequencerOptions>>,
}

crate::net::tool_slot!(
    /// [`SequencerOptionsState`] as a tool-state slot of `Shared`.
    pub SequencerSlot(SequencerOptionsState)
);

/// The Sequencer settings slot of `shared`.
pub fn sequencer_state(shared: &Shared) -> SequencerSlot {
    shared.tool_state.get_or_insert()
}

/// Project options JSON, Burp's `proxy.request_listeners` and
/// `http.http2.enable_http2` shapes: the primary listener first.
pub fn export_project_options(listener: &ProxyListener, http: &HttpOptions) -> Value {
    let mut listeners = vec![json!({
        "certificate_mode": "per_host",
        "custom_tls_protocols": [],
        "enable_http2": listener.http2,
        "listen_mode": listener.listen_mode,
        "listener_port": listener.port,
        "running": listener.running,
        "use_custom_tls_protocols": false,
    })];
    for other in &listener.others {
        let mode = match other.bind.as_str() {
            "127.0.0.1" => LOOPBACK_ONLY,
            "0.0.0.0" => ALL_INTERFACES,
            _ => SPECIFIC_ADDRESS,
        };
        let mut entry = json!({
            "certificate_mode": "per_host",
            "custom_tls_protocols": [],
            "enable_http2": other.http2,
            "listen_mode": mode,
            "listener_port": other.port,
            "running": other.enabled,
            "use_custom_tls_protocols": false,
        });
        if mode == SPECIFIC_ADDRESS {
            entry[LISTEN_ADDRESS] = json!(other.bind);
        }
        listeners.push(entry);
    }
    for entry in &mut listeners {
        let port = entry["listener_port"].as_u64();
        if let Some(extras) = (listener.extras.iter()).find(|e| Some(u64::from(e.port)) == port) {
            extras.write(entry);
        }
    }
    obj(vec![
        (
            "proxy",
            obj(vec![("request_listeners", Value::Array(listeners))]),
        ),
        (
            "http",
            obj(vec![
                (
                    "http1",
                    obj(vec![("enable_keep_alive", Value::Bool(http.keep_alive))]),
                ),
                (
                    "http2",
                    obj(vec![("enable_http2", Value::Bool(http.http2_enabled))]),
                ),
            ]),
        ),
    ])
}

/// `http.streaming_responses` in Burp's key names (`urls`,
/// `use_text_event_stream_header`, `store`,
/// `strip_chunked_encoding_metadata`), added to an exported options tree.
pub fn add_streaming_options(
    options: &mut Value,
    streaming: &webprobe_support::streaming::StreamSettings,
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let http = root
        .entry("http")
        .or_insert_with(|| Value::Object(Map::new()));
    if let (Some(http), Ok(mut value)) = (http.as_object_mut(), serde_json::to_value(streaming)) {
        // WebProbe's URLs are Burp's simple ones: prefixes, not rules.
        value["scope_advanced_mode"] = false.into();
        http.insert("streaming_responses".to_string(), value);
    }
}

/// Apply `http.streaming_responses` (top level, or under `project_options`
/// as the settings' own names put it). Only the keys present change; a key
/// of the wrong type, a key WebProbe does not model and a section that is
/// not an object are reported in `notes` and left alone. True when the
/// tree carries the section as an object.
pub fn apply_streaming_options(
    json: &Value,
    streaming: &mut webprobe_support::streaming::StreamSettings,
    notes: &mut Vec<String>,
) -> bool {
    let Some(value) = json
        .get("http")
        .or_else(|| json.get("project_options").and_then(|p| p.get("http")))
        .and_then(|h| h.get("streaming_responses"))
    else {
        return false;
    };
    let Some(section) = value.as_object() else {
        notes.push("streaming_responses is not an object; ignored".to_string());
        return false;
    };
    for (key, value) in section {
        if key == "scope_advanced_mode" && value == false {
            continue;
        }
        if !matches!(
            key.as_str(),
            "urls" | "use_text_event_stream_header" | "store" | "strip_chunked_encoding_metadata"
        ) {
            notes.push(format!(
                "unsupported setting `streaming_responses.{key}` ignored"
            ));
        }
    }
    if let Some(urls) = section.get("urls") {
        match urls.as_array().map(|a| {
            a.iter()
                .map(|u| u.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
        }) {
            Some(Some(list)) => streaming.urls = list,
            _ => {
                notes.push("streaming_responses.urls is not a list of strings; ignored".to_string())
            }
        }
    }
    for (key, slot) in [
        ("use_text_event_stream_header", &mut streaming.event_stream),
        ("store", &mut streaming.store),
        (
            "strip_chunked_encoding_metadata",
            &mut streaming.strip_chunked,
        ),
    ] {
        match section.get(key) {
            None => {}
            Some(Value::Bool(b)) => *slot = *b,
            Some(_) => notes.push(format!(
                "streaming_responses.{key} is not true or false; ignored"
            )),
        }
    }
    true
}

/// The top-level `repeater` section of an exported options tree, in the
/// key names and shapes of a live Burp export (#805).
pub fn add_repeater_options(options: &mut Value, repeater: &RepeaterOptions) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    root.insert(
        "repeater".to_string(),
        obj(vec![
            (
                "allow_http2_alpn_override",
                Value::Bool(repeater.allow_http2_alpn_override),
            ),
            (
                "enable_http1_keep_alive",
                Value::Bool(repeater.enable_http1_keep_alive),
            ),
            (
                "enable_http2_connection_reuse",
                Value::Bool(repeater.enable_http2_connection_reuse),
            ),
            (
                "enforce_protocol_in_redirections",
                Value::Bool(repeater.enforce_protocol_in_redirections),
            ),
            (
                "follow_redirections",
                Value::String(repeater.follow_redirections.as_str().to_string()),
            ),
            (
                "normalize_line_endings",
                Value::Bool(repeater.normalize_line_endings),
            ),
            (
                "process_cookies_in_redirections",
                Value::Bool(repeater.process_cookies_in_redirections),
            ),
            (
                "streaming_response_timeout_millis",
                repeater.streaming_response_timeout_millis.into(),
            ),
            (
                "strip_connection_header_over_http2",
                Value::Bool(repeater.strip_connection_header_over_http2),
            ),
            (
                "unpack_gzip_deflate",
                Value::Bool(repeater.unpack_gzip_deflate),
            ),
            (
                "update_content_length",
                Value::Bool(repeater.update_content_length),
            ),
        ]),
    );
}

/// Apply the `repeater` section (top level, as Burp exports it, or under
/// `project_options`). Only the keys present change; a key of the wrong
/// type, an unrecognised follow value, a key WebProbe does not model and
/// a section that is not an object are reported in `notes` and left
/// alone. True when the tree carries the section as an object.
pub fn apply_repeater_options(
    json: &Value,
    repeater: &mut RepeaterOptions,
    notes: &mut Vec<String>,
) -> bool {
    let Some(value) = json
        .get("repeater")
        .or_else(|| json.get("project_options").and_then(|p| p.get("repeater")))
    else {
        return false;
    };
    let Some(section) = value.as_object() else {
        notes.push("repeater is not an object; ignored".to_string());
        return false;
    };
    for key in section.keys() {
        if !matches!(
            key.as_str(),
            "allow_http2_alpn_override"
                // Read by `tool_settings::apply_options`.
                | "default_tab_group"
                | "enable_http1_keep_alive"
                | "enable_http2_connection_reuse"
                | "enforce_protocol_in_redirections"
                | "follow_redirections"
                | "normalize_line_endings"
                | "process_cookies_in_redirections"
                | "streaming_response_timeout_millis"
                | "strip_connection_header_over_http2"
                | "unpack_gzip_deflate"
                | "update_content_length"
        ) {
            notes.push(format!("unsupported setting `repeater.{key}` ignored"));
        }
    }
    match section.get("follow_redirections") {
        None => {}
        Some(Value::String(s)) => match RepeaterFollow::from_burp_str(s) {
            Some(follow) => repeater.follow_redirections = follow,
            None => notes.push(format!(
                "repeater.follow_redirections value \"{s}\" not understood; ignored"
            )),
        },
        Some(_) => notes.push("repeater.follow_redirections is not a string; ignored".to_string()),
    }
    if let Some(value) = section.get("streaming_response_timeout_millis") {
        match value.as_u64() {
            Some(ms) => repeater.streaming_response_timeout_millis = ms,
            None => notes.push(
                "repeater.streaming_response_timeout_millis is not a number of milliseconds; ignored"
                    .to_string(),
            ),
        }
    }
    for (key, slot) in [
        (
            "allow_http2_alpn_override",
            &mut repeater.allow_http2_alpn_override,
        ),
        (
            "enable_http1_keep_alive",
            &mut repeater.enable_http1_keep_alive,
        ),
        (
            "enable_http2_connection_reuse",
            &mut repeater.enable_http2_connection_reuse,
        ),
        (
            "enforce_protocol_in_redirections",
            &mut repeater.enforce_protocol_in_redirections,
        ),
        (
            "normalize_line_endings",
            &mut repeater.normalize_line_endings,
        ),
        (
            "process_cookies_in_redirections",
            &mut repeater.process_cookies_in_redirections,
        ),
        (
            "strip_connection_header_over_http2",
            &mut repeater.strip_connection_header_over_http2,
        ),
        ("unpack_gzip_deflate", &mut repeater.unpack_gzip_deflate),
        ("update_content_length", &mut repeater.update_content_length),
    ] {
        match section.get(key) {
            None => {}
            Some(Value::Bool(b)) => *slot = *b,
            Some(_) => notes.push(format!("repeater.{key} is not true or false; ignored")),
        }
    }
    true
}

/// Enabled simple rules that have no form in Burp's simple list: a literal
/// that is not a URL start, or a hand-written regex. When there is one,
/// [`add_scope_options`] leaves the whole `target.scope` section out (fail
/// closed: an importing Burp keeps its own scope rather than taking one
/// that is missing a rule - a missing exclude widens it, and a missing
/// include narrows it, since Burp reads "no includes" as nothing in scope)
/// and [`scope_export_notes`] names each. The internal [`NEVER_MATCHING`] include
/// is skipped: it is not a rule the operator wrote. So are a blank rule and
/// an invalid regex: `ScopeRules` compiles neither into a match, so leaving
/// them out of the export changes nothing (#893).
fn unexportable_rules(scope: &crate::net::ScopeRules) -> Vec<(String, bool, Unexportable)> {
    if scope.advanced_mode() {
        return Vec::new();
    }
    scope
        .rules()
        .iter()
        .filter(|r| {
            r.enabled
                && !(r.include && r.is_regex && r.pattern == NEVER_MATCHING)
                && !matches_nothing(r)
        })
        .filter_map(|r| {
            let why = match burp_prefix_of(r) {
                None => Unexportable::NoBurpForm,
                // #893 item 6 (decided 2026-12-09, fail closed as for #841):
                // a literal exclude matches anywhere in a URL here but only
                // at the start of one as a Burp prefix, so Burp would scan
                // URLs WebProbe excludes.
                Some(_) if !r.include && !r.is_regex => Unexportable::NarrowerExclude,
                Some(_) => return None,
            };
            Some((r.pattern.clone(), r.include, why))
        })
        .collect()
}

/// Why a simple scope rule keeps the whole scope out of an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unexportable {
    /// No Burp form at all (a literal exports only as a URL-start prefix).
    NoBurpForm,
    /// A literal exclude Burp would apply only at the start of a URL.
    NarrowerExclude,
}

/// A simple rule that can never match: blank, or an invalid regex.
fn matches_nothing(r: &crate::net::ScopeRule) -> bool {
    r.pattern.trim().is_empty() || (r.is_regex && regex::Regex::new(&r.pattern).is_err())
}

/// True when an export filtered to `paths` (see [`select_paths`]) asks for
/// the `target.scope` section: no paths, `target`, or a path under
/// `target.scope`, with empty segments ignored as [`select_paths`] ignores
/// them (#893).
pub fn paths_select_scope(paths: &[String]) -> bool {
    paths.is_empty()
        || paths.iter().any(|p| {
            let keys: Vec<&str> = p.split('.').filter(|k| !k.is_empty()).collect();
            keys == ["target"] || keys.starts_with(&["target", "scope"])
        })
}

/// True when the scope export notes describe what a caller got: the paths
/// ask for the scope, and either the filtered export holds it or the scope
/// section was left out of the whole export (the notes then say why). A
/// path to a key the scope does not have, such as `target.scope.missing`,
/// selects nothing and gets no notes (#893 review).
pub fn scope_notes_apply(all: &Value, chosen: &Value, paths: &[String]) -> bool {
    paths_select_scope(paths)
        && (chosen.pointer("/target/scope").is_some() || all.pointer("/target/scope").is_none())
}

/// Notes about what the scope export does, for the event log. When an
/// enabled rule has no Burp form the export fails closed (no scope section
/// at all, [`unexportable_rules`]) and each such rule is named with the
/// reason. Otherwise, one note per enabled simple exclude rule
/// that [`add_scope_options`] writes as an anchored Burp prefix although
/// WebProbe matches it anywhere in the URL (a literal exclude that starts
/// with `http://` or `https://`): in Burp it excludes less, so the scope
/// there is wider, and a URL that only contains the text, for example in
/// its query string, is no longer excluded. A literal include needs no note
/// (it includes less, the safe side), nor does a rule that was read from a
/// Burp prefix (it means the same), nor a disabled rule (inert). Empty in
/// advanced mode. The caller writes the notes to the event log.
pub fn scope_export_notes(scope: &crate::net::ScopeRules) -> Vec<String> {
    let unexportable = unexportable_rules(scope);
    if !unexportable.is_empty() {
        return unexportable
            .iter()
            .map(|(p, include, why)| match why {
                Unexportable::NoBurpForm => format!(
                    "Scope export: the {} rule {p:?} has no form in Burp's simple list (a literal exports only as a URL-start prefix); the whole target.scope section was left out, so an importing Burp keeps its own scope",
                    if *include { "include" } else { "exclude" }
                ),
                Unexportable::NarrowerExclude => format!(
                    "Scope export: the exclude rule {p:?} matches anywhere in a URL here but only at its start as a Burp prefix, so Burp would scan URLs WebProbe excludes; the whole target.scope section was left out, so an importing Burp keeps its own scope (use a regex exclude to export it)"
                ),
            })
            .collect();
    }
    Vec::new()
}

/// `target.scope` in Burp's key names, added to an exported options tree:
/// `advanced_mode` and the `include` and `exclude` lists of the list that
/// decides. An advanced rule is `enabled`, `protocol` (any, http, https),
/// `host`, `port`, `file` (burp.Zef5); a simple rule is `enabled`, `prefix`,
/// `include_subdomains` (burp.Zsk). A simple WebProbe rule is written only
/// when it means the same there ([`burp_prefix_of`]): a literal that is a
/// URL start, or a rule that was read from such a file. A literal that
/// matches anywhere in the URL, or a hand-written regex, is left out. A
/// literal exclude that is a URL start is written as a prefix, which is
/// narrower than WebProbe's rule: [`scope_export_notes`] names each one.
/// With an enabled rule that has no Burp form at all, no scope section is
/// written ([`unexportable_rules`]).
pub fn add_scope_options(options: &mut Value, scope: &crate::net::ScopeRules) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    // Fail closed: with an enabled rule that Burp cannot express, write no
    // scope section at all, so an importing Burp keeps its own scope
    // instead of one that is missing a rule. The notes name the rule.
    if !unexportable_rules(scope).is_empty() {
        return;
    }
    let (mut include, mut exclude) = (Vec::new(), Vec::new());
    if scope.advanced_mode() {
        for r in scope.advanced_rules() {
            // The import's "nothing in scope" marker (an advanced scope with
            // no enabled include) is not a rule the operator wrote; Burp
            // reads an empty include list the same way (#893).
            if r.include
                && [&r.host, &r.port, &r.file]
                    .iter()
                    .any(|f| f.as_str() == NEVER_MATCHING)
            {
                continue;
            }
            let rule = obj(vec![
                ("enabled", Value::Bool(r.enabled)),
                ("file", Value::String(r.file.clone())),
                ("host", Value::String(r.host.clone())),
                ("port", Value::String(r.port.clone())),
                ("protocol", Value::String(r.protocol.key().to_string())),
            ]);
            if r.include {
                &mut include
            } else {
                &mut exclude
            }
            .push(rule);
        }
    } else {
        for r in scope.rules() {
            let Some((prefix, subdomains)) = burp_prefix_of(r) else {
                continue;
            };
            let rule = obj(vec![
                ("enabled", Value::Bool(r.enabled)),
                ("include_subdomains", Value::Bool(subdomains)),
                ("prefix", Value::String(prefix)),
            ]);
            if r.include {
                &mut include
            } else {
                &mut exclude
            }
            .push(rule);
        }
    }
    let target = root
        .entry("target")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(target) = target.as_object_mut() {
        target.insert(
            "scope".to_string(),
            obj(vec![
                ("advanced_mode", Value::Bool(scope.advanced_mode())),
                ("exclude", Value::Array(exclude)),
                ("include", Value::Array(include)),
            ]),
        );
    }
}

/// `connections.out_of_scope_requests` in Burp's key names (#831):
/// `drop_all_out_of_scope`, `scope_option` ("suite" or "custom") and the
/// custom scope's `advanced_mode`, `include` and `exclude`, written as
/// [`add_scope_options`] writes `target.scope`.
pub fn add_out_of_scope_options(options: &mut Value, setting: &crate::net::OutOfScopeRequests) {
    let mut custom = obj(vec![]);
    add_scope_options(&mut custom, &setting.custom);
    let mut section = custom
        .pointer("/target/scope")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(|| {
            let mut m = Map::new();
            m.insert(
                "advanced_mode".into(),
                Value::Bool(setting.custom.advanced_mode()),
            );
            m.insert("include".into(), json!([]));
            m.insert("exclude".into(), json!([]));
            m
        });
    section.insert(
        "drop_all_out_of_scope".into(),
        Value::Bool(setting.drop_all),
    );
    section.insert(
        "scope_option".into(),
        Value::String(setting.scope.key().into()),
    );
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let connections = root
        .entry("connections")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(c) = connections.as_object_mut() {
        c.insert("out_of_scope_requests".into(), Value::Object(section));
    }
}

/// `proxy.intercept_web_sockets_messages` in Burp's key names (#633 row 2;
/// names and defaults as in a Burp 2026 project options export,
/// `qa/burp-comparison-2026-12-07/mcp/project-options.json`).
pub fn add_ws_intercept_options(
    options: &mut Value,
    client_to_server: bool,
    server_to_client: bool,
    in_scope_only: bool,
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let proxy = root
        .entry("proxy")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(p) = proxy.as_object_mut() {
        p.insert(
            "intercept_web_sockets_messages".into(),
            json!({
                "client_to_server_messages": client_to_server,
                "intercept_in_scope_only": in_scope_only,
                "server_to_client_messages": server_to_client,
            }),
        );
    }
}

/// Burp's `match_type` and `match_relationship` keys for an interception
/// rule (names as in a Burp 2026 project options export,
/// `qa/burp-comparison-2026-12-07/mcp/project-options.json`; the kinds that
/// export has no row for follow the same pattern). A header or body rule says
/// which message it looks at: the one of its own table, a response's in
/// `of_responses`.
fn intercept_rule_keys(
    kind: webprobe_support::intercept_rules::Kind,
    negate: bool,
    of_responses: bool,
) -> (&'static str, &'static str) {
    use webprobe_support::intercept_rules::Kind;
    let match_type = match kind {
        Kind::DomainName => "domain_name",
        Kind::Url | Kind::InScope => "url",
        Kind::FileExtension => "file_extension",
        Kind::HttpMethod => "http_method",
        Kind::AnyHeader | Kind::RequestHeader => "any_header",
        Kind::Body | Kind::RequestBody => "body",
        Kind::IpAddress => "ip_address",
        Kind::Protocol => "protocol",
        Kind::CookieName | Kind::RequestCookieName => "cookie_name",
        Kind::CookieValue | Kind::RequestCookieValue => "cookie_value",
        Kind::ParamName => "param_name",
        Kind::ParamValue => "param_value",
        Kind::ListenerPort => "listener_port",
        Kind::MimeText | Kind::MimeMedia => "mime_type",
        Kind::PageTitle => "page_title",
        Kind::HasParameters | Kind::WasModified | Kind::WasIntercepted => "request",
        Kind::ContentType => "content_type_header",
        Kind::StatusCode => "status_code",
    };
    let relationship = match (kind, negate) {
        (Kind::HasParameters, false) => "contains_parameters",
        (Kind::HasParameters, true) => "does_not_contain_parameters",
        (Kind::InScope, false) => "is_in_target_scope",
        (Kind::InScope, true) => "is_not_in_target_scope",
        (Kind::WasModified, false) => "was_modified",
        (Kind::WasModified, true) => "was_not_modified",
        (Kind::WasIntercepted, false) => "was_intercepted",
        (Kind::WasIntercepted, true) => "was_not_intercepted",
        (Kind::IpAddress, false) => "is_in_range",
        (Kind::IpAddress, true) => "is_not_in_range",
        (Kind::Protocol, false) => "is_http",
        (Kind::Protocol, true) => "is_https",
        (Kind::MimeText, false) => "is_text",
        (Kind::MimeText, true) => "is_not_text",
        (Kind::MimeMedia, false) => "is_media",
        (Kind::MimeMedia, true) => "is_not_media",
        (Kind::AnyHeader | Kind::CookieName | Kind::CookieValue, _) if of_responses => {
            if negate {
                "in_response_does_not_match"
            } else {
                "in_response_matches"
            }
        }
        (
            Kind::AnyHeader
            | Kind::CookieName
            | Kind::CookieValue
            | Kind::RequestHeader
            | Kind::RequestCookieName
            | Kind::RequestCookieValue,
            _,
        ) => {
            if negate {
                "in_request_does_not_match"
            } else {
                "in_request_matches"
            }
        }
        (Kind::Body, false) if of_responses => "of_response_matches",
        (Kind::Body, true) if of_responses => "of_response_does_not_match",
        (Kind::Body | Kind::RequestBody, false) => "of_request_matches",
        (Kind::Body | Kind::RequestBody, true) => "of_request_does_not_match",
        (_, false) => "matches",
        (_, true) => "does_not_match",
    };
    (match_type, relationship)
}

const REQUEST_FIX_NEWLINES: &str =
    "automatically_fix_missing_or_superfluous_new_lines_at_end_of_request";
const REQUEST_UPDATE_LENGTH: &str =
    "automatically_update_content_length_header_when_the_request_is_edited";
const RESPONSE_UPDATE_LENGTH: &str =
    "automatically_update_content_length_header_when_the_response_is_edited";

/// The switches of the two interception sections beside their rule
/// tables: the request section's `do_intercept` and the three edit
/// switches. `None` for a key the tree does not have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterceptEditSwitches {
    pub intercept_requests: Option<bool>,
    pub fix_request_newlines: Option<bool>,
    pub update_request_length: Option<bool>,
    pub update_response_length: Option<bool>,
}

impl InterceptEditSwitches {
    pub fn any(&self) -> bool {
        *self != Self::default()
    }

    pub fn apply(&self, edits: &mut crate::net::IncomingRequestEdits) {
        if let Some(v) = self.intercept_requests {
            edits.intercept_requests = v;
        }
        if let Some(v) = self.fix_request_newlines {
            edits.fix_request_newlines = v;
        }
        if let Some(v) = self.update_request_length {
            edits.update_request_length = v;
        }
        if let Some(v) = self.update_response_length {
            edits.update_response_length = v;
        }
    }
}

/// [`InterceptEditSwitches`] from a project options tree (top level, or
/// under `project_options`). A value that is not true or false is
/// reported in `notes` and left out.
pub fn intercept_edit_switches_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> InterceptEditSwitches {
    let mut read = |section: &str, key: &str| -> Option<bool> {
        let v = json
            .pointer(&format!("/proxy/{section}/{key}"))
            .or_else(|| json.pointer(&format!("/project_options/proxy/{section}/{key}")))?;
        let b = v.as_bool();
        if b.is_none() {
            notes.push(format!(
                "proxy.{section}.{key} is not true or false; ignored"
            ));
        }
        b
    };
    InterceptEditSwitches {
        intercept_requests: read("intercept_client_requests", "do_intercept"),
        fix_request_newlines: read("intercept_client_requests", REQUEST_FIX_NEWLINES),
        update_request_length: read("intercept_client_requests", REQUEST_UPDATE_LENGTH),
        update_response_length: read("intercept_server_responses", RESPONSE_UPDATE_LENGTH),
    }
}

/// Write [`InterceptEditSwitches`]' keys into the two interception
/// sections, beside whatever they already hold.
pub fn add_intercept_edit_switches(options: &mut Value, edits: &crate::net::IncomingRequestEdits) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let proxy = root
        .entry("proxy")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(proxy) = proxy.as_object_mut() else {
        return;
    };
    let mut put = |section: &str, key: &str, value: bool| {
        let s = proxy
            .entry(section)
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(s) = s.as_object_mut() {
            s.insert(key.into(), Value::Bool(value));
        }
    };
    put(
        "intercept_client_requests",
        "do_intercept",
        edits.intercept_requests,
    );
    put(
        "intercept_client_requests",
        REQUEST_FIX_NEWLINES,
        edits.fix_request_newlines,
    );
    put(
        "intercept_client_requests",
        REQUEST_UPDATE_LENGTH,
        edits.update_request_length,
    );
    put(
        "intercept_server_responses",
        RESPONSE_UPDATE_LENGTH,
        edits.update_response_length,
    );
}

/// An interception rule table, as Burp writes it.
fn intercept_rules_json(
    rules: &[webprobe_support::intercept_rules::InterceptRule],
    of_responses: bool,
) -> Vec<Value> {
    use webprobe_support::intercept_rules::Operator;
    rules
        .iter()
        .map(|r| {
            let (match_type, relationship) = intercept_rule_keys(r.kind, r.negate, of_responses);
            let mut m = Map::new();
            m.insert(
                "boolean_operator".into(),
                Value::String(
                    match r.operator {
                        Operator::And => "and",
                        Operator::Or => "or",
                    }
                    .into(),
                ),
            );
            m.insert("enabled".into(), Value::Bool(r.enabled));
            if r.kind.takes_condition() {
                m.insert("match_condition".into(), Value::String(r.condition.clone()));
            }
            m.insert(
                "match_relationship".into(),
                Value::String(relationship.into()),
            );
            m.insert("match_type".into(), Value::String(match_type.into()));
            Value::Object(m)
        })
        .collect()
}

/// `proxy.intercept_client_requests.rules` in Burp's key names (#633).
/// Only the rule table is written; [`add_intercept_edit_switches`] writes
/// the section's other keys.
pub fn add_request_intercept_rules(
    options: &mut Value,
    rules: &[webprobe_support::intercept_rules::InterceptRule],
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let proxy = root
        .entry("proxy")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(p) = proxy.as_object_mut() {
        p.insert(
            "intercept_client_requests".into(),
            json!({ "rules": intercept_rules_json(rules, false) }),
        );
    }
}

/// Read an interception rule table. A row WebProbe cannot express is
/// reported in `notes` and skipped.
fn intercept_rules_from(
    section: &str,
    items: &[Value],
    kinds: &[webprobe_support::intercept_rules::Kind],
    notes: &mut Vec<String>,
) -> Vec<webprobe_support::intercept_rules::InterceptRule> {
    use webprobe_support::intercept_rules::{InterceptRule, Kind, Operator};
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let text = |k: &str| item.get(k).and_then(Value::as_str);
        let operator = match text("boolean_operator") {
            Some("and") => Operator::And,
            Some("or") => Operator::Or,
            _ => {
                notes.push(format!(
                    "{section}.rules[{i}]: unknown boolean_operator; skipped"
                ));
                continue;
            }
        };
        let Some(enabled) = item.get("enabled").and_then(Value::as_bool) else {
            notes.push(format!(
                "{section}.rules[{i}]: enabled is not true or false; skipped"
            ));
            continue;
        };
        let (Some(match_type), Some(relationship)) =
            (text("match_type"), text("match_relationship"))
        else {
            notes.push(format!(
                "{section}.rules[{i}]: missing match_type or match_relationship; skipped"
            ));
            continue;
        };
        let of_responses = kinds.contains(&Kind::StatusCode);
        let found = kinds.iter().find_map(|&kind| {
            // Files WebProbe wrote before have "matches" for every kind with a
            // condition.
            let is = |negate: bool| {
                intercept_rule_keys(kind, negate, of_responses) == (match_type, relationship)
                    || matches!(kind, Kind::AnyHeader | Kind::Body)
                        && intercept_rule_keys(kind, negate, of_responses).0 == match_type
                        && relationship == if negate { "does_not_match" } else { "matches" }
            };
            [false, true]
                .into_iter()
                .find(|&negate| is(negate))
                .map(|negate| (kind, negate))
        });
        let Some((kind, negate)) = found else {
            notes.push(format!(
                "{section}.rules[{i}]: match type `{match_type}` with `{relationship}` is not supported; skipped"
            ));
            continue;
        };
        let condition = if kind.takes_condition() {
            match text("match_condition") {
                Some(c) => c.to_string(),
                None => {
                    notes.push(format!(
                        "{section}.rules[{i}]: missing match_condition; skipped"
                    ));
                    continue;
                }
            }
        } else {
            String::new()
        };
        let rule = InterceptRule {
            enabled,
            operator,
            kind,
            negate,
            condition,
        };
        if !rule.condition_is_valid() {
            notes.push(format!(
                "{section}.rules[{i}]: the condition `{}` cannot be used; it matches nothing until it is changed",
                rule.condition
            ));
        }
        out.push(rule);
    }
    out
}

/// `proxy.intercept_client_requests.rules` (top level, or under
/// `project_options`), or None when the tree has none. A rule WebProbe
/// cannot express (an unknown match type or relationship, a missing
/// condition) is reported in `notes` and skipped; the section's other
/// keys are reported as not modelled.
pub fn request_intercept_rules_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<Vec<webprobe_support::intercept_rules::InterceptRule>> {
    use webprobe_support::intercept_rules::Kind;
    const KEY: &str = "proxy.intercept_client_requests";
    let section = json
        .pointer("/proxy/intercept_client_requests")
        .or_else(|| json.pointer("/project_options/proxy/intercept_client_requests"))?;
    let Some(section) = section.as_object() else {
        notes.push(format!("{KEY} is not an object; ignored"));
        return None;
    };
    for key in section.keys() {
        if !matches!(
            key.as_str(),
            "rules" | "do_intercept" | REQUEST_FIX_NEWLINES | REQUEST_UPDATE_LENGTH
        ) {
            notes.push(format!("unsupported setting `{KEY}.{key}` ignored"));
        }
    }
    let items = match section.get("rules") {
        None => return None,
        Some(Value::Array(a)) => a,
        Some(_) => {
            notes.push(format!("{KEY}.rules is not a list; ignored"));
            return None;
        }
    };
    Some(intercept_rules_from(KEY, items, &Kind::REQUEST, notes))
}

/// `proxy.intercept_server_responses` in Burp's key names (#633):
/// `do_intercept` and the rule table, in the
/// shape of a Burp 2026 export. [`add_intercept_edit_switches`]
/// writes the edit switch.
pub fn add_response_intercept_options(
    options: &mut Value,
    rules: &crate::net::ResponseInterceptRules,
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let proxy = root
        .entry("proxy")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(p) = proxy.as_object_mut() {
        p.insert(
            "intercept_server_responses".into(),
            json!({ "do_intercept": rules.enabled, "rules": intercept_rules_json(&rules.rules, true) }),
        );
    }
}

/// Apply `proxy.intercept_server_responses` (top level, or under
/// `project_options`) to `rules`. True when the tree carries the section.
/// Unmodelled keys and rows are reported.
pub fn apply_response_intercept_options(
    json: &Value,
    rules: &mut crate::net::ResponseInterceptRules,
    notes: &mut Vec<String>,
) -> bool {
    const KEY: &str = "proxy.intercept_server_responses";
    let Some(section) = json
        .pointer("/proxy/intercept_server_responses")
        .or_else(|| json.pointer("/project_options/proxy/intercept_server_responses"))
    else {
        return false;
    };
    let Some(section) = section.as_object() else {
        notes.push(format!("{KEY} is not an object; ignored"));
        return false;
    };
    for key in section.keys() {
        if !matches!(
            key.as_str(),
            "do_intercept" | "rules" | RESPONSE_UPDATE_LENGTH
        ) {
            notes.push(format!("unsupported setting `{KEY}.{key}` ignored"));
        }
    }
    match section.get("do_intercept") {
        None => {}
        Some(Value::Bool(b)) => rules.enabled = *b,
        Some(_) => notes.push(format!("{KEY}.do_intercept is not true or false; ignored")),
    }
    match section.get("rules") {
        None => {}
        Some(Value::Array(items)) => {
            let kinds = &webprobe_support::intercept_rules::Kind::RESPONSE;
            rules.rules = intercept_rules_from(KEY, items, kinds, notes);
        }
        Some(_) => notes.push(format!("{KEY}.rules is not a list; ignored")),
    }
    true
}

/// `proxy.response_modification` in Burp's key names (#633): the struct's
/// field names are Burp's keys.
pub fn add_response_modification_options(
    options: &mut Value,
    value: &webprobe_analysis::response_mod::ResponseModification,
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let proxy = root
        .entry("proxy")
        .or_insert_with(|| Value::Object(Map::new()));
    if let (Some(p), Ok(v)) = (proxy.as_object_mut(), serde_json::to_value(value)) {
        p.insert("response_modification".into(), v);
    }
}

/// Apply `proxy.response_modification` (top level, or under
/// `project_options`) to `value`. Only the keys present change; a key of
/// the wrong type and an unknown key are reported and left alone. True
/// when the tree carries the section as an object.
pub fn apply_response_modification_options(
    json: &Value,
    value: &mut webprobe_analysis::response_mod::ResponseModification,
    notes: &mut Vec<String>,
) -> bool {
    const KEY: &str = "proxy.response_modification";
    let Some(section) = json
        .pointer("/proxy/response_modification")
        .or_else(|| json.pointer("/project_options/proxy/response_modification"))
    else {
        return false;
    };
    let Some(section) = section.as_object() else {
        notes.push(format!("{KEY} is not an object; ignored"));
        return false;
    };
    for (key, v) in section {
        let slot = match key.as_str() {
            "convert_https_links_to_http" => &mut value.convert_https_links_to_http,
            "enable_disabled_form_fields" => &mut value.enable_disabled_form_fields,
            "highlight_unhidden_fields" => &mut value.highlight_unhidden_fields,
            "remove_all_javascript" => &mut value.remove_all_javascript,
            "remove_input_field_length_limits" => &mut value.remove_input_field_length_limits,
            "remove_javascript_form_validation" => &mut value.remove_javascript_form_validation,
            "remove_object_tags" => &mut value.remove_object_tags,
            "remove_secure_flag_from_cookies" => &mut value.remove_secure_flag_from_cookies,
            "unhide_hidden_form_fields" => &mut value.unhide_hidden_form_fields,
            other => {
                notes.push(format!("unsupported setting `{KEY}.{other}` ignored"));
                continue;
            }
        };
        match v {
            Value::Bool(b) => *slot = *b,
            _ => notes.push(format!("{KEY}.{key} is not true or false; ignored")),
        }
    }
    true
}

/// Apply the proxy message-handling sections of a project options tree to
/// `shared`: `proxy.response_modification`, the `proxy.miscellaneous`
/// switches for incoming requests and error messages, the request and
/// response interception rules, the HTTP and WebSocket match and replace
/// rules, the WebSocket interception switches, streaming responses,
/// session macros and the tools the cookie jar is updated from. For
/// the headless `--config-file` (proxy and scan); the Montoya import
/// applies the same sections itself. Returns one line per
/// section applied.
pub fn apply_proxy_message_options(
    json: &Value,
    shared: &Shared,
    notes: &mut Vec<String>,
) -> Vec<String> {
    let mut applied = Vec::new();
    let mut m = crate::net::response_modification(shared);
    if apply_response_modification_options(json, &mut m, notes) {
        crate::net::set_response_modification(shared, m);
        applied.push(format!(
            "response modification {}",
            if m.any() { "on" } else { "off" }
        ));
    }
    let mut tools = crate::tool_settings::get(shared);
    if crate::tool_settings::apply_options(json, &mut tools, notes) {
        crate::tool_settings::set(shared, tools);
        applied.push("tool settings".to_string());
    }
    let switches = proxy_switches_from_options(json, notes);
    if let Some(v) = switches.match_replace_in_scope_only {
        crate::net::set_mr_in_scope_only(shared, v);
    }
    if let Some(v) = switches.ws_match_replace_in_scope_only {
        shared
            .ws
            .rules_in_scope_only
            .store(v, std::sync::atomic::Ordering::SeqCst);
    }
    if let Some(v) = switches.strip_ws_extensions {
        shared
            .ws
            .strip_extensions
            .store(v, std::sync::atomic::Ordering::SeqCst);
    }
    if switches.strip_proxy_headers.is_some()
        || switches.remove_unsupported_encodings.is_some()
        || switches.suppress_error_messages.is_some()
        || switches.use_http1_keep_alive.is_some()
        || switches.connection_close_on_responses.is_some()
        || switches.disable_logging.is_some()
        || switches.disable_out_of_scope_logging.is_some()
        || switches.http10_to_server.is_some()
        || switches.http10_to_client.is_some()
        || switches.unpack_responses.is_some()
        || switches.unpack_requests.is_some()
        || switches.disable_web_interface.is_some()
        || switches.set_connection_header.is_some()
        || switches.tls_auto_add.is_some()
        || switches.tls_out_of_scope.is_some()
    {
        let mut edits = crate::net::incoming_request_edits(shared);
        switches.apply_more(&mut edits);
        if let Some(v) = switches.use_http1_keep_alive {
            edits.use_http1_keep_alive = v;
        }
        if let Some(v) = switches.strip_proxy_headers {
            edits.strip_proxy_headers = v;
        }
        if let Some(v) = switches.remove_unsupported_encodings {
            edits.remove_unsupported_encodings = v;
        }
        if let Some(v) = switches.suppress_error_messages {
            edits.suppress_error_messages = v;
        }
        crate::net::set_incoming_request_edits(shared, edits);
        applied.push("proxy miscellaneous switches".to_string());
    }
    let intercept_switches = intercept_edit_switches_from_options(json, notes);
    if intercept_switches.any() {
        let mut edits = crate::net::incoming_request_edits(shared);
        intercept_switches.apply(&mut edits);
        crate::net::set_incoming_request_edits(shared, edits);
        applied.push("interception edit switches".to_string());
    }
    if let Some(rules) = request_intercept_rules_from_options(json, notes) {
        applied.push(format!("{} request interception rule(s)", rules.len()));
        *shared.intercept.rules.lock() =
            webprobe_support::intercept_rules::CompiledInterceptRules::new(rules);
    }
    let mut r = shared.intercept.response_rules.lock().rules();
    if apply_response_intercept_options(json, &mut r, notes) {
        applied.push(format!(
            "response interception {}",
            if r.enabled { "on" } else { "off" }
        ));
        *shared.intercept.response_rules.lock() =
            crate::net::CompiledResponseInterceptRules::new(r);
    }
    // The match and replace rules, HTTP and WebSocket.
    if let Some((request, response)) = match_replace_from_options(json, notes) {
        applied.push(format!(
            "match and replace: {} request and {} response rule(s)",
            request.len(),
            response.len()
        ));
        *shared.mr.request.lock() =
            std::sync::Arc::new(webprobe_analysis::rules::CompiledMrRules::new(request));
        *shared.mr.response.lock() =
            std::sync::Arc::new(webprobe_analysis::rules::CompiledMrRules::new(response));
    }
    if let Some(rules) = ws_rules_from_options(json, notes) {
        applied.push(format!(
            "{} WebSocket match and replace rule(s)",
            rules.len()
        ));
        *shared.ws.rules.lock() = webprobe_session::ws_rules::CompiledWsRules::new(rules);
    }
    if let Some(w) = ws_intercept_from_options(json, notes) {
        for (value, flag) in [
            (w.client_to_server, &shared.ws.intercept_client),
            (w.server_to_client, &shared.ws.intercept_server),
            (w.in_scope_only, &shared.ws.intercept_in_scope),
        ] {
            if let Some(v) = value {
                flag.store(v, std::sync::atomic::Ordering::SeqCst);
            }
        }
        applied.push("WebSocket interception switches".to_string());
    }
    // Streaming responses, session macros and the cookie jar's tools.
    {
        let slot = shared.streaming();
        let mut streaming = slot.lock();
        if apply_streaming_options(json, &mut streaming, notes) {
            applied.push(format!(
                "streaming responses: {} URL prefix(es)",
                streaming.urls.len()
            ));
        }
    }
    if let Some(m) = json
        .pointer("/sessions/macros")
        .or_else(|| json.pointer("/project_options/sessions/macros"))
    {
        let mut macros = shared.session.macros.lock().clone();
        apply_macros(m, &mut macros, notes);
        applied.push(format!("{} macro(s)", macros.len()));
        *shared.session.macros.lock() = macros;
    }
    if let Some(monitors) = cookie_jar_monitors_from_options(json, notes) {
        let mut jar = shared.session.cookie_jar.lock();
        for (tool, on) in monitors {
            jar.update_from.retain(|t| t != tool);
            if on {
                jar.update_from.push(tool.to_string());
            }
        }
        applied.push("cookie jar tools".to_string());
    }
    if let Some(n) = session_rules::apply_session_rules(json, shared, notes)
        && n > 0
    {
        applied.push(format!("{n} session handling rule(s)"));
    }
    if let Some(users) = cookie_jar_users_from_options(json, notes) {
        applied.push(format!(
            "cookie jar used by: {}",
            if users.is_empty() {
                "no tool".to_string()
            } else {
                users.join(", ")
            }
        ));
        shared.session.cookie_jar.lock().apply_to = users;
    }
    applied
}

/// The WebSocket intercept switches an options tree names.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WsInterceptOptions {
    pub client_to_server: Option<bool>,
    pub server_to_client: Option<bool>,
    pub in_scope_only: Option<bool>,
}

/// `proxy.intercept_web_sockets_messages` (top level, or under
/// `project_options`), or None when the tree has no such section. Only the
/// keys present are set; a key of the wrong type and a key WebProbe does
/// not model are reported in `notes` and left alone.
pub fn ws_intercept_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<WsInterceptOptions> {
    const KEY: &str = "proxy.intercept_web_sockets_messages";
    let section = json
        .pointer("/proxy/intercept_web_sockets_messages")
        .or_else(|| json.pointer("/project_options/proxy/intercept_web_sockets_messages"))?;
    let Some(section) = section.as_object() else {
        notes.push(format!("{KEY} is not an object; ignored"));
        return None;
    };
    let mut out = WsInterceptOptions::default();
    for (key, value) in section {
        let slot = match key.as_str() {
            "client_to_server_messages" => &mut out.client_to_server,
            "server_to_client_messages" => &mut out.server_to_client,
            "intercept_in_scope_only" => &mut out.in_scope_only,
            other => {
                notes.push(format!("unsupported setting `{KEY}.{other}` ignored"));
                continue;
            }
        };
        match value {
            Value::Bool(b) => *slot = Some(*b),
            _ => notes.push(format!("{KEY}.{key} is not true or false; ignored")),
        }
    }
    Some(out)
}

/// `proxy.ws_match_replace_rules` in an options tree (top level or under
/// `project_options`): `None` when the key is absent. An entry that is not
/// a rule, or whose `rule_type` is not `client_to_server`,
/// `server_to_client` or WebProbe's `both`, is reported and skipped (#633
/// row 2). A rule with a regex that does not compile is kept and reported.
pub fn ws_rules_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<Vec<webprobe_session::ws_rules::WsRule>> {
    let list = json
        .pointer("/proxy/ws_match_replace_rules")
        .or_else(|| json.pointer("/project_options/proxy/ws_match_replace_rules"))?;
    let Some(items) = list.as_array() else {
        notes.push("proxy.ws_match_replace_rules is not a list; ignored".to_string());
        return None;
    };
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let mut item = item.clone();
        // Current Burp versions have a category in place of `is_simple_match`,
        // and another word for a rule of both directions (#2368).
        match item.get("category").and_then(Value::as_str) {
            Some(category @ ("literal" | "regex")) => {
                item["is_simple_match"] = (category == "literal").into();
            }
            Some(other) => {
                notes.push(format!(
                    "WebSocket match and replace rule {} has category \"{other}\"; skipped",
                    i + 1
                ));
                continue;
            }
            None => {}
        }
        if item.get("rule_type").and_then(Value::as_str) == Some("both_directions") {
            item["rule_type"] = "both".into();
        }
        match serde_json::from_value::<webprobe_session::ws_rules::WsRule>(item) {
            Ok(rule) if rule.type_is_known() => {
                if !rule.pattern_is_valid() {
                    notes.push(format!(
                        "WebSocket match and replace rule {} has an invalid regex; kept, it does not apply until fixed",
                        i + 1
                    ));
                }
                out.push(rule);
            }
            Ok(rule) => notes.push(format!(
                "WebSocket match and replace rule {} has unknown type {:?}; skipped",
                i + 1,
                rule.rule_type
            )),
            Err(e) => notes.push(format!(
                "WebSocket match and replace rule {} is not a rule ({e}); skipped",
                i + 1
            )),
        }
    }
    Some(out)
}

/// The rules as `proxy.ws_match_replace_rules` of a current Burp version.
pub fn ws_rules_to_options(rules: &[webprobe_session::ws_rules::WsRule]) -> Value {
    let rule = |r: &webprobe_session::ws_rules::WsRule| {
        serde_json::json!({
            "category": if r.is_simple_match { "literal" } else { "regex" },
            "comment": r.comment,
            "enabled": r.enabled,
            "rule_type": match r.rule_type.as_str() {
                "both" => "both_directions",
                other => other,
            },
            "string_match": r.string_match,
            "string_replace": r.string_replace,
        })
    };
    rules.iter().map(rule).collect()
}

/// Three proxy switches WebProbe models, in Burp's key names (#633 row 2;
/// names and defaults from a Burp 2026 export,
/// `qa/burp-comparison-2026-12-07/mcp/project-options.json`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProxySwitches {
    /// `proxy.match_replace_disable_out_of_scope`
    pub match_replace_in_scope_only: Option<bool>,
    /// `proxy.ws_match_replace_disable_out_of_scope`
    pub ws_match_replace_in_scope_only: Option<bool>,
    /// `proxy.miscellaneous.strip_sec_websocket_extensions_headers_in_incoming_requests`
    pub strip_ws_extensions: Option<bool>,
    /// `proxy.miscellaneous.strip_proxy_headers_in_incoming_requests`
    pub strip_proxy_headers: Option<bool>,
    /// `proxy.miscellaneous.remove_unsupported_encodings_from_accept_encoding_headers_in_incoming_requests`
    pub remove_unsupported_encodings: Option<bool>,
    /// `proxy.miscellaneous.suppress_burp_error_messages_in_browser`
    pub suppress_error_messages: Option<bool>,
    /// `proxy.miscellaneous.use_http1_keep_alive`
    pub use_http1_keep_alive: Option<bool>,
    /// `proxy.miscellaneous.set_connection_close_header_on_responses`
    pub connection_close_on_responses: Option<bool>,
    /// `proxy.miscellaneous.disable_logging_to_history_and_site_map`
    pub disable_logging: Option<bool>,
    /// `proxy.miscellaneous.disable_out_of_scope_logging_to_history_and_site_map`
    pub disable_out_of_scope_logging: Option<bool>,
    /// `proxy.miscellaneous.use_http_10_in_requests_to_server`
    pub http10_to_server: Option<bool>,
    /// `proxy.miscellaneous.use_http_10_in_responses_to_client`
    pub http10_to_client: Option<bool>,
    /// `proxy.miscellaneous.unpack_gzip_deflate_in_responses`
    pub unpack_responses: Option<bool>,
    /// `proxy.miscellaneous.unpack_gzip_deflate_in_requests`
    pub unpack_requests: Option<bool>,
    /// `proxy.miscellaneous.disable_web_interface`
    pub disable_web_interface: Option<bool>,
    /// `proxy.miscellaneous.set_connection_header_on_requests`
    pub set_connection_header: Option<bool>,
    /// `proxy.ssl_pass_through.automatically_add_entries_on_client_ssl_negotiation_failure`
    pub tls_auto_add: Option<bool>,
    /// `proxy.ssl_pass_through.apply_to_out_of_scope_items`
    pub tls_out_of_scope: Option<bool>,
}

impl ProxySwitches {
    /// The three later switches, where they are set.
    pub fn apply_more(&self, edits: &mut crate::net::IncomingRequestEdits) {
        if let Some(v) = self.connection_close_on_responses {
            edits.connection_close_on_responses = v;
        }
        if let Some(v) = self.disable_logging {
            edits.disable_logging = v;
        }
        if let Some(v) = self.disable_out_of_scope_logging {
            edits.disable_out_of_scope_logging = v;
        }
        if let Some(v) = self.http10_to_server {
            edits.http10_to_server = v;
        }
        if let Some(v) = self.http10_to_client {
            edits.http10_to_client = v;
        }
        if let Some(v) = self.unpack_responses {
            edits.unpack_responses = v;
        }
        if let Some(v) = self.unpack_requests {
            edits.unpack_requests = v;
        }
        if let Some(v) = self.disable_web_interface {
            edits.disable_web_interface = v;
        }
        if let Some(v) = self.set_connection_header {
            edits.set_connection_header_on_requests = v;
        }
        if let Some(v) = self.tls_auto_add {
            edits.tls_pass_through_auto_add = v;
        }
        if let Some(v) = self.tls_out_of_scope {
            edits.tls_pass_through_out_of_scope = v;
        }
    }
}

const CLOSE_ON_RESPONSES: &str = "set_connection_close_header_on_responses";
const DISABLE_LOGGING: &str = "disable_logging_to_history_and_site_map";
const DISABLE_OOS_LOGGING: &str = "disable_out_of_scope_logging_to_history_and_site_map";
const HTTP10_TO_SERVER: &str = "use_http_10_in_requests_to_server";
const HTTP10_TO_CLIENT: &str = "use_http_10_in_responses_to_client";
const UNPACK_RESPONSES: &str = "unpack_gzip_deflate_in_responses";
const UNPACK_REQUESTS: &str = "unpack_gzip_deflate_in_requests";
const DISABLE_WEB_INTERFACE: &str = "disable_web_interface";
const SET_CONNECTION_HEADER: &str = "set_connection_header_on_requests";
const TLS_AUTO_ADD: &str = "automatically_add_entries_on_client_ssl_negotiation_failure";
const TLS_OUT_OF_SCOPE: &str = "apply_to_out_of_scope_items";

const PROXY_KEEP_ALIVE: &str = "use_http1_keep_alive";

const SUPPRESS_ERRORS: &str = "suppress_burp_error_messages_in_browser";

const STRIP_PROXY_HEADERS: &str = "strip_proxy_headers_in_incoming_requests";
const REMOVE_UNSUPPORTED_ENCODINGS: &str =
    "remove_unsupported_encodings_from_accept_encoding_headers_in_incoming_requests";

const STRIP_WS_EXTENSIONS: &str = "strip_sec_websocket_extensions_headers_in_incoming_requests";

/// Every [`ProxySwitches`] value in force, for an export.
pub fn proxy_switches_in_force(shared: &Shared) -> ProxySwitches {
    use std::sync::atomic::Ordering::SeqCst;
    let edits = crate::net::incoming_request_edits(shared);
    ProxySwitches {
        match_replace_in_scope_only: Some(crate::net::mr_in_scope_only(shared)),
        ws_match_replace_in_scope_only: Some(shared.ws.rules_in_scope_only.load(SeqCst)),
        strip_ws_extensions: Some(shared.ws.strip_extensions.load(SeqCst)),
        strip_proxy_headers: Some(edits.strip_proxy_headers),
        remove_unsupported_encodings: Some(edits.remove_unsupported_encodings),
        suppress_error_messages: Some(edits.suppress_error_messages),
        use_http1_keep_alive: Some(edits.use_http1_keep_alive),
        connection_close_on_responses: Some(edits.connection_close_on_responses),
        disable_logging: Some(edits.disable_logging),
        disable_out_of_scope_logging: Some(edits.disable_out_of_scope_logging),
        http10_to_server: Some(edits.http10_to_server),
        http10_to_client: Some(edits.http10_to_client),
        unpack_responses: Some(edits.unpack_responses),
        unpack_requests: Some(edits.unpack_requests),
        disable_web_interface: Some(edits.disable_web_interface),
        set_connection_header: Some(edits.set_connection_header_on_requests),
        tls_auto_add: Some(edits.tls_pass_through_auto_add),
        tls_out_of_scope: Some(edits.tls_pass_through_out_of_scope),
    }
}

/// Write the [`ProxySwitches`] that are set into `options.proxy`.
pub fn add_proxy_switches(options: &mut Value, switches: ProxySwitches) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let proxy = root
        .entry("proxy")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(p) = proxy.as_object_mut() else {
        return;
    };
    if let Some(v) = switches.match_replace_in_scope_only {
        p.insert("match_replace_disable_out_of_scope".into(), Value::Bool(v));
    }
    if let Some(v) = switches.ws_match_replace_in_scope_only {
        p.insert(
            "ws_match_replace_disable_out_of_scope".into(),
            Value::Bool(v),
        );
    }
    for (key, value) in [
        (STRIP_WS_EXTENSIONS, switches.strip_ws_extensions),
        (STRIP_PROXY_HEADERS, switches.strip_proxy_headers),
        (
            REMOVE_UNSUPPORTED_ENCODINGS,
            switches.remove_unsupported_encodings,
        ),
        (SUPPRESS_ERRORS, switches.suppress_error_messages),
        (PROXY_KEEP_ALIVE, switches.use_http1_keep_alive),
        (CLOSE_ON_RESPONSES, switches.connection_close_on_responses),
        (DISABLE_LOGGING, switches.disable_logging),
        (DISABLE_OOS_LOGGING, switches.disable_out_of_scope_logging),
        (HTTP10_TO_SERVER, switches.http10_to_server),
        (HTTP10_TO_CLIENT, switches.http10_to_client),
        (UNPACK_RESPONSES, switches.unpack_responses),
        (UNPACK_REQUESTS, switches.unpack_requests),
        (DISABLE_WEB_INTERFACE, switches.disable_web_interface),
        (SET_CONNECTION_HEADER, switches.set_connection_header),
    ] {
        let Some(v) = value else { continue };
        let misc = p
            .entry("miscellaneous")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(m) = misc.as_object_mut() {
            m.insert(key.into(), Value::Bool(v));
        }
    }
}

fn read_switch(path: &str, value: &Value, slot: &mut Option<bool>, notes: &mut Vec<String>) {
    match value {
        Value::Bool(b) => *slot = Some(*b),
        _ => notes.push(format!("proxy.{path} is not true or false; ignored")),
    }
}

/// Writes Burp's `proxy.ssl_pass_through` from WebProbe's TLS pass through
/// lines. A host becomes an anchored regex, as Burp's "Paste URL" writes
/// it; `*.example.com` (one label) becomes `^[^.]+\.example\.com$`. An
/// address range is written as it is, a port as `^8443$`, and a range of
/// ports as every port of it (`^(8000|8001)$`); ports 1 to 65535 are every
/// port. The section's two switches come from `edits`.
///
/// A line is never written as more than it says. One that cannot be read,
/// or whose range holds more than [`EXPORTED_PORTS`] ports, is left out
/// and named in the notes this returns.
pub fn add_tls_pass_through_options(
    options: &mut Value,
    hosts: &[String],
    edits: &crate::net::IncomingRequestEdits,
) -> Vec<String> {
    use crate::net::tls_pass::{Entry, Who};
    let mut notes = Vec::new();
    let Some(root) = options.as_object_mut() else {
        return notes;
    };
    let proxy = root
        .entry("proxy")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(p) = proxy.as_object_mut() else {
        return notes;
    };
    let rules: Vec<Value> = hosts
        .iter()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let Some(mut entry) = Entry::parse(line) else {
                notes.push(format!(
                    "TLS pass through: `{}` cannot be read; not exported",
                    line.trim()
                ));
                return None;
            };
            if entry.ports == Some((1, u16::MAX)) {
                entry.ports = None;
            }
            if let Some((low, high)) = entry.ports
                && usize::from(high - low) >= EXPORTED_PORTS
            {
                notes.push(format!(
                    "TLS pass through: `{}` names more than {EXPORTED_PORTS} ports, which a Burp port rule would have to list one by one; not exported",
                    line.trim()
                ));
                return None;
            }
            Some(entry)
        })
        .map(|entry| {
            let mut rule = Map::new();
            rule.insert("enabled".into(), Value::Bool(true));
            let host = match &entry.who {
                Who::Any => None,
                Who::Host(h) => Some(match h.strip_prefix("*.") {
                    Some(rest) => format!("^[^.]+\\.{}$", regex::escape(rest)),
                    None => format!("^{}$", regex::escape(h)),
                }),
                // One address or a range: Burp reads both as they are.
                Who::Net(..) | Who::Parts(_) => Some(
                    Entry {
                        who: entry.who.clone(),
                        ports: None,
                    }
                    .to_string(),
                ),
            };
            if let Some(host) = host {
                rule.insert("host".into(), Value::String(host));
            }
            match entry.ports {
                None => {}
                Some((low, high)) if low == high => {
                    rule.insert("port".into(), Value::String(format!("^{low}$")));
                }
                Some((low, high)) => {
                    let each: Vec<String> = (low..=high).map(|p| p.to_string()).collect();
                    rule.insert(
                        "port".into(),
                        Value::String(format!("^({})$", each.join("|"))),
                    );
                }
            }
            rule.insert("protocol".into(), Value::String("any".into()));
            Value::Object(rule)
        })
        .collect();
    p.insert(
        "ssl_pass_through".into(),
        json!({
            "apply_to_out_of_scope_items": edits.tls_pass_through_out_of_scope,
            "automatically_add_entries_on_client_ssl_negotiation_failure":
                edits.tls_pass_through_auto_add,
            "rules": rules
        }),
    );
    notes
}

/// What the import says at the first rule that has a port. Measured with
/// Burp Suite Professional 2026.11.3 (#2069): a rule's port changes
/// nothing there, so `^localhost$` with port `^1$` passes localhost on
/// every port, and a rule with a port alone passes every host.
const PORT_APPLIED: &str = "WebProbe keeps to the port of a rule. Burp 2026.11.3 does not apply it, so a host that Burp passed through on another port is intercepted here";

/// The most ports of one line that are written into a Burp port rule.
pub const EXPORTED_PORTS: usize = 1000;

/// A host regex as the one host it names. Escaped characters are taken
/// literally. A bare `.` stands for any character in a regex and is read
/// here as the dot of the name, which matches less than the regex did;
/// the second value says that this happened. `None` when the regex holds
/// anything but that.
fn regex_host(pattern: &str) -> Option<(String, bool)> {
    let mut out = String::new();
    let mut narrowed = false;
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(n) if !n.is_ascii_alphanumeric() => out.push(n),
                _ => return None,
            },
            '.' => {
                narrowed = true;
                out.push('.');
            }
            '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' => {
                return None;
            }
            _ => out.push(c),
        }
    }
    Some((out, narrowed))
}

/// The ports a Burp port regex names, as lowest and highest of each run:
/// one number or numbers between `|`, anchored or not, in brackets or
/// not. `None` for any other regex.
fn regex_ports(pattern: &str) -> Option<Vec<(u16, u16)>> {
    let body = pattern.strip_prefix('^').unwrap_or(pattern);
    let body = body.strip_suffix('$').unwrap_or(body);
    let body = body
        .strip_prefix('(')
        .and_then(|b| b.strip_suffix(')'))
        .unwrap_or(body);
    let mut ports = Vec::new();
    for part in body.split('|') {
        let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        ports.push(part.parse::<u16>().ok().filter(|p| digits && *p > 0)?);
    }
    ports.sort_unstable();
    ports.dedup();
    let mut runs: Vec<(u16, u16)> = Vec::new();
    for port in ports {
        match runs.last_mut() {
            Some(run) if run.1 + 1 == port => run.1 = port,
            _ => runs.push((port, port)),
        }
    }
    Some(runs)
}

/// WebProbe's TLS pass through lines from Burp's
/// `proxy.ssl_pass_through.rules` (`proxy` at the top level or under
/// `project_options`); `None` when the section is absent.
///
/// A rule is never read as more than it says. Its host must be an address
/// range, a plain host (`^example\.com$`), one leading wildcard label
/// (`^[^.]+\.example\.com$`, `^.*\.example\.com$`) or empty for every
/// host; its port empty, one number or numbers between `|`. A rule with
/// anything else, or for `http` alone, is named in `notes` and left out
/// whole. Where a rule is read as less than its regex says (`plain.example`
/// as that host alone, `8443` as that port alone), a note says so.
///
/// The port of a rule is applied here. Burp does not apply it (see
/// `PORT_APPLIED`), and the first rule with a port gets a note that says so.
pub fn tls_pass_through_from_options(json: &Value, notes: &mut Vec<String>) -> Option<Vec<String>> {
    use crate::net::tls_pass::{Entry, Who, range};
    let section = json
        .pointer("/proxy/ssl_pass_through")
        .or_else(|| json.pointer("/project_options/proxy/ssl_pass_through"))?;
    let rules = match section.get("rules") {
        Some(Value::Array(r)) => r,
        Some(_) => {
            notes.push("proxy.ssl_pass_through.rules is not a list; ignored".to_string());
            return None;
        }
        None => return None,
    };
    let mut hosts = Vec::new();
    // Said once, at the first rule with a port.
    let mut port_named = false;
    for (i, rule) in rules.iter().enumerate() {
        if rule.get("enabled").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        let at = format!("proxy.ssl_pass_through.rules[{i}]");
        if rule.get("protocol").and_then(Value::as_str) == Some("http") {
            notes.push(format!("{at}: a rule for http alone; not imported"));
            continue;
        }
        let raw = rule.get("host").and_then(Value::as_str).unwrap_or("");
        let mut less = Vec::new();
        let who = if raw.is_empty() {
            Some(Who::Any)
        } else if let Some(found) = range(raw) {
            Some(found)
        } else {
            let body = raw.strip_prefix('^').unwrap_or(raw);
            let body = body.strip_suffix('$').unwrap_or(body);
            let (wild, rest) = match body
                .strip_prefix("[^.]+\\.")
                .or_else(|| body.strip_prefix(".*\\."))
            {
                Some(rest) => (true, rest),
                None => (false, body),
            };
            regex_host(rest).and_then(|(h, narrowed)| {
                let h = if wild { format!("*.{h}") } else { h };
                // Only what the list can hold as a host name.
                let entry = Entry::parse(&h).filter(|e| matches!(e.who, Who::Host(_)))?;
                if narrowed {
                    less.push(format!("host `{raw}` is read as `{h}` alone"));
                }
                Some(entry.who)
            })
        };
        let Some(who) = who else {
            notes.push(format!(
                "{at}: host `{raw}` is not an address range, a plain host or a *.host pattern; not imported"
            ));
            continue;
        };
        let port = rule.get("port").and_then(Value::as_str).unwrap_or("");
        let runs = if port.is_empty() {
            vec![None]
        } else {
            match regex_ports(port) {
                Some(runs) => {
                    if !(port.starts_with('^') && port.ends_with('$')) {
                        less.push(format!("port `{port}` is read as that number alone"));
                    }
                    runs.into_iter().map(Some).collect()
                }
                None => {
                    notes.push(format!(
                        "{at}: port `{port}` is not a number or numbers between `|`; not imported"
                    ));
                    continue;
                }
            }
        };
        for note in less {
            notes.push(format!("{at}: {note}"));
        }
        if !port.is_empty() && !port_named {
            port_named = true;
            notes.push(format!("{at}: {PORT_APPLIED}"));
        }
        for ports in runs {
            let line = Entry {
                who: who.clone(),
                ports,
            }
            .to_string();
            if !hosts.contains(&line) {
                hosts.push(line);
            }
        }
    }
    Some(hosts)
}

/// Writes Burp's `sequencer` section from the Sequencer's token handling
/// and analysis options. The live-capture numbers are written with Burp's
/// defaults here and replaced by `tool_settings::add_options`.
pub fn add_sequencer_options(
    options: &mut Value,
    settings: &webprobe_support::seq_bits::Settings,
    ignore_abnormal_length_tokens: bool,
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    root.insert(
        "sequencer".into(),
        json!({
            "live_capture": {
                "ignore_abnormal_length_tokens": ignore_abnormal_length_tokens,
                "max_length_deviation": 5,
                "num_threads": 5,
                "throttle": 0
            },
            "token_analysis": {
                "compression": settings.compression,
                "correlation": settings.correlation,
                "count": settings.count,
                "fips_long_run": settings.long_run,
                "fips_monobit": settings.monobit,
                "fips_poker": settings.poker,
                "fips_runs": settings.runs,
                "spectral": settings.spectral,
                "transitions": settings.transitions
            },
            "token_handling": {
                "base_64_decode_before_analyzing": settings.base64_decode,
                "pad_short_tokens_at": if settings.pad_at_end { "end" } else { "start" },
                "pad_with": char::from(settings.pad_byte).to_string()
            }
        }),
    );
}

/// Takes Burp's `sequencer` section (top level or under `project_options`).
/// Absent keys keep their value; a value WebProbe cannot use is named in
/// `notes`. Returns whether the section was present.
pub fn apply_sequencer_options(
    json: &Value,
    settings: &mut webprobe_support::seq_bits::Settings,
    ignore_abnormal_length_tokens: &mut bool,
    notes: &mut Vec<String>,
) -> bool {
    let Some(section) = json
        .get("sequencer")
        .or_else(|| json.pointer("/project_options/sequencer"))
    else {
        return false;
    };
    let mut set = |slot: &mut bool, path: &str| match section.pointer(path) {
        Some(Value::Bool(b)) => *slot = *b,
        Some(_) => notes.push(format!(
            "sequencer{} is not true or false; ignored",
            path.replace('/', ".")
        )),
        None => {}
    };
    set(
        ignore_abnormal_length_tokens,
        "/live_capture/ignore_abnormal_length_tokens",
    );
    set(&mut settings.compression, "/token_analysis/compression");
    set(&mut settings.correlation, "/token_analysis/correlation");
    set(&mut settings.count, "/token_analysis/count");
    set(&mut settings.long_run, "/token_analysis/fips_long_run");
    set(&mut settings.monobit, "/token_analysis/fips_monobit");
    set(&mut settings.poker, "/token_analysis/fips_poker");
    set(&mut settings.runs, "/token_analysis/fips_runs");
    set(&mut settings.spectral, "/token_analysis/spectral");
    set(&mut settings.transitions, "/token_analysis/transitions");
    set(
        &mut settings.base64_decode,
        "/token_handling/base_64_decode_before_analyzing",
    );
    match section
        .pointer("/token_handling/pad_short_tokens_at")
        .and_then(Value::as_str)
    {
        Some("start") => settings.pad_at_end = false,
        Some("end") => settings.pad_at_end = true,
        Some(other) => notes.push(format!(
            "sequencer.token_handling.pad_short_tokens_at `{other}` is not start or end; ignored"
        )),
        None => {}
    }
    if let Some(pad) = section
        .pointer("/token_handling/pad_with")
        .and_then(Value::as_str)
    {
        match pad.as_bytes() {
            [b] => settings.pad_byte = *b,
            _ => notes.push(format!(
                "sequencer.token_handling.pad_with `{pad}` is not one single-byte character; ignored"
            )),
        }
    }
    true
}

/// The [`ProxySwitches`] an options tree names (`proxy` at the top level or
/// under `project_options`). Only keys present are set. A wrong type is
/// reported and left alone; so is any other `proxy.miscellaneous` key,
/// which WebProbe does not model.
pub fn proxy_switches_from_options(json: &Value, notes: &mut Vec<String>) -> ProxySwitches {
    let mut out = ProxySwitches::default();
    let Some(proxy) = json
        .get("proxy")
        .or_else(|| json.pointer("/project_options/proxy"))
        .and_then(Value::as_object)
    else {
        return out;
    };
    if let Some(v) = proxy.get("match_replace_disable_out_of_scope") {
        read_switch(
            "match_replace_disable_out_of_scope",
            v,
            &mut out.match_replace_in_scope_only,
            notes,
        );
    }
    if let Some(v) = proxy.get("ws_match_replace_disable_out_of_scope") {
        read_switch(
            "ws_match_replace_disable_out_of_scope",
            v,
            &mut out.ws_match_replace_in_scope_only,
            notes,
        );
    }
    if let Some(v) = proxy
        .get("ssl_pass_through")
        .and_then(|s| s.get(TLS_AUTO_ADD))
    {
        read_switch(
            "ssl_pass_through.automatically_add_entries_on_client_ssl_negotiation_failure",
            v,
            &mut out.tls_auto_add,
            notes,
        );
    }
    if let Some(v) = proxy
        .get("ssl_pass_through")
        .and_then(|s| s.get(TLS_OUT_OF_SCOPE))
    {
        read_switch(
            "ssl_pass_through.apply_to_out_of_scope_items",
            v,
            &mut out.tls_out_of_scope,
            notes,
        );
    }
    match proxy.get("miscellaneous") {
        None => {}
        Some(Value::Object(misc)) => {
            for (key, value) in misc {
                let slot = match key.as_str() {
                    STRIP_WS_EXTENSIONS => Some(&mut out.strip_ws_extensions),
                    STRIP_PROXY_HEADERS => Some(&mut out.strip_proxy_headers),
                    REMOVE_UNSUPPORTED_ENCODINGS => Some(&mut out.remove_unsupported_encodings),
                    SUPPRESS_ERRORS => Some(&mut out.suppress_error_messages),
                    PROXY_KEEP_ALIVE => Some(&mut out.use_http1_keep_alive),
                    CLOSE_ON_RESPONSES => Some(&mut out.connection_close_on_responses),
                    DISABLE_LOGGING => Some(&mut out.disable_logging),
                    DISABLE_OOS_LOGGING => Some(&mut out.disable_out_of_scope_logging),
                    HTTP10_TO_SERVER => Some(&mut out.http10_to_server),
                    HTTP10_TO_CLIENT => Some(&mut out.http10_to_client),
                    UNPACK_RESPONSES => Some(&mut out.unpack_responses),
                    UNPACK_REQUESTS => Some(&mut out.unpack_requests),
                    DISABLE_WEB_INTERFACE => Some(&mut out.disable_web_interface),
                    SET_CONNECTION_HEADER => Some(&mut out.set_connection_header),
                    _ => None,
                };
                if let Some(slot) = slot {
                    read_switch(&format!("miscellaneous.{key}"), value, slot, notes);
                } else {
                    notes.push(format!(
                        "unsupported setting `proxy.miscellaneous.{key}` ignored"
                    ));
                }
            }
        }
        Some(_) => notes.push("proxy.miscellaneous is not an object; ignored".to_string()),
    }
    out
}

/// Burp's `sessions.cookie_jar` "Monitor the following tools' traffic"
/// keys and the WebProbe cookie-jar tool each one names (key names and
/// defaults as a Burp 2026 export writes them,
/// `qa/burp-comparison-2026-12-07/mcp/project-options.json`). WebProbe's own
/// "Target" entry has no Burp key and is not exported.
pub const COOKIE_JAR_MONITORS: [(&str, &str); 6] = [
    ("monitor_proxy", "Proxy"),
    ("monitor_scanner", "Scanner"),
    ("monitor_repeater", "Repeater"),
    ("monitor_intruder", "Intruder"),
    ("monitor_sequencer", "Sequencer"),
    ("monitor_extender", "Extensions"),
];

/// Burp keys for traffic WebProbe never feeds into the jar (Burp AI
/// requests): exported as false; importing true is reported.
const COOKIE_JAR_UNMODELLED: [&str; 1] = ["monitor_burp_ai"];

/// `sessions.cookie_jar`: which tools' traffic updates the cookie jar.
pub fn add_cookie_jar_options(options: &mut Value, update_from: &[String]) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let sessions = root
        .entry("sessions")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(s) = sessions.as_object_mut() else {
        return;
    };
    let mut jar = Map::new();
    for key in COOKIE_JAR_UNMODELLED {
        jar.insert(key.into(), Value::Bool(false));
    }
    for (key, tool) in COOKIE_JAR_MONITORS {
        jar.insert(
            key.into(),
            Value::Bool(update_from.iter().any(|t| t == tool)),
        );
    }
    s.insert("cookie_jar".into(), Value::Object(jar));
}

/// The tools a Burp session handling rule may name that WebProbe's cookie
/// jar can serve.
pub(crate) const COOKIE_JAR_USERS: [&str; 7] = [
    "Target",
    "Scanner",
    "Repeater",
    "Intruder",
    "Sequencer",
    "Extensions",
    "Proxy",
];

/// The tools whose requests get the cookie jar's cookies, read from
/// `sessions.session_handling_rules.rules` (top level or under
/// `project_options`); None when the tree has no such list, or when it
/// has enabled rules and none of them could be read (the tools then stay
/// as they are, not cleared). An enabled rule for all URLs whose only
/// actions are `use_cookies` is the jar's; the others are session rules
/// ([`session_rules`]). A tool the jar does not serve is reported.
pub fn cookie_jar_users_from_options(json: &Value, notes: &mut Vec<String>) -> Option<Vec<String>> {
    const KEY: &str = "sessions.session_handling_rules";
    let section = json
        .pointer("/sessions/session_handling_rules")
        .or_else(|| json.pointer("/project_options/sessions/session_handling_rules"))?;
    let Some(section) = section.as_object() else {
        notes.push(format!("{KEY} is not an object; ignored"));
        return None;
    };
    for key in section.keys().filter(|k| *k != "rules") {
        notes.push(format!("unsupported setting `{KEY}.{key}` ignored"));
    }
    let mut skipped = false;
    let rules = match section.get("rules") {
        Some(Value::Array(a)) => a,
        Some(_) => {
            notes.push(format!("{KEY}.rules is not a list; ignored"));
            return None;
        }
        None => return None,
    };
    let mut tools: Vec<String> = Vec::new();
    for (i, rule) in rules.iter().enumerate() {
        let name = rule
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        if rule.get("enabled").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        if !session_rules::is_jar_rule(rule) {
            let serials = session_rules::macro_serials(json, &[]);
            skipped |= session_rules::rule_from(rule, &serials, &mut Vec::new()).is_empty();
            continue;
        }
        let Some(scope) = rule.get("tools_scope").and_then(Value::as_array) else {
            notes.push(format!(
                "{KEY}.rules[{i}] ({name}): tools_scope is not a list; skipped"
            ));
            skipped = true;
            continue;
        };
        session_rules::jar_rule_notes(&format!("{KEY}.rules[{i}]"), rule, notes);
        if scope.iter().any(|tool| !tool.is_string()) {
            notes.push(format!(
                "{KEY}.rules[{i}].tools_scope: what is not text is left out"
            ));
        }
        let before = tools.len();
        let mut served = false;
        for tool in scope.iter().filter_map(Value::as_str) {
            served |= COOKIE_JAR_USERS.contains(&tool);
            if !COOKIE_JAR_USERS.contains(&tool) {
                notes.push(format!(
                    "{KEY}.rules[{i}] ({name}): WebProbe's cookie jar does not serve {tool}; ignored"
                ));
            } else if !tools.iter().any(|t| t == tool) {
                tools.push(tool.to_string());
            }
        }
        // A rule only for tools the jar does not serve says nothing
        // about the ones it does.
        if !served && !scope.is_empty() && tools.len() == before {
            skipped = true;
        }
    }
    if skipped && tools.is_empty() {
        notes.push(format!(
            "{KEY}: no rule for the cookie jar was read; its tools are left as they were"
        ));
        return None;
    }
    Some(tools)
}

/// The cookie-jar monitor switches an options tree names
/// (`sessions.cookie_jar`, top level or under `project_options`): each
/// WebProbe tool with the value given, only for the keys present. A wrong
/// type, an unknown key, an unmodelled monitor switched on and any other
/// `sessions` section (macros, session handling rules) are reported and
/// left alone.
pub fn cookie_jar_monitors_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<Vec<(&'static str, bool)>> {
    let sessions = json
        .get("sessions")
        .or_else(|| json.pointer("/project_options/sessions"))?;
    let Some(sessions) = sessions.as_object() else {
        notes.push("sessions is not an object; ignored".to_string());
        return None;
    };
    for key in sessions.keys().filter(|k| {
        !matches!(
            k.as_str(),
            "cookie_jar" | "macros" | "session_handling_rules"
        )
    }) {
        notes.push(format!("unsupported setting `sessions.{key}` ignored"));
    }
    let jar = match sessions.get("cookie_jar")? {
        Value::Object(m) => m,
        _ => {
            notes.push("sessions.cookie_jar is not an object; ignored".to_string());
            return None;
        }
    };
    let mut out = Vec::new();
    for (key, value) in jar {
        let Some(b) = value.as_bool() else {
            notes.push(format!(
                "sessions.cookie_jar.{key} is not true or false; ignored"
            ));
            continue;
        };
        if let Some((_, tool)) = COOKIE_JAR_MONITORS.iter().find(|(k, _)| k == key) {
            out.push((*tool, b));
        } else if COOKIE_JAR_UNMODELLED.contains(&key.as_str()) {
            if b {
                notes.push(format!(
                    "sessions.cookie_jar.{key}: WebProbe does not feed that traffic into the cookie jar; ignored"
                ));
            }
        } else {
            notes.push(format!(
                "unsupported setting `sessions.cookie_jar.{key}` ignored"
            ));
        }
    }
    Some(out)
}

/// The out-of-scope request setting in an options file
/// (`connections.out_of_scope_requests`, top level or under
/// `project_options`), or None when the file has none. An unreadable
/// `scope_option` reads as the suite scope, so a drop rule that is on
/// stays on; an unreadable `drop_all_out_of_scope` leaves the section out.
/// `connections.timeouts` of a project options file (top level or under
/// `project_options`), Burp's key names and units (ms; zero or blank is
/// never). None when the file has no such section.
pub fn timeouts_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<webprobe_support::dns::Timeouts> {
    let section = json
        .pointer("/connections/timeouts")
        .or_else(|| json.pointer("/project_options/connections/timeouts"))?;
    let t = webprobe_support::dns::Timeouts::from_json(section);
    if t.is_none() {
        notes.push("connections.timeouts is not an object; ignored".to_string());
    }
    t
}

/// `dns.hostname_resolution` of a project options file (top level or
/// under `project_options`; older files keep it under `connections`):
/// the hostname resolution overrides. None when the file has no such
/// list; a row that is not usable is noted and left out.
pub fn hostname_resolution_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<Vec<webprobe_support::dns::HostnameOverride>> {
    let section = [
        "/dns/hostname_resolution",
        "/project_options/dns/hostname_resolution",
        "/connections/hostname_resolution",
        "/project_options/connections/hostname_resolution",
    ]
    .iter()
    .find_map(|path| json.pointer(path))?;
    let Some(rows) = section.as_array() else {
        notes.push("dns.hostname_resolution is not a list; ignored".to_string());
        return None;
    };
    let mut out = Vec::new();
    for row in rows {
        match serde_json::from_value::<webprobe_support::dns::HostnameOverride>(row.clone()) {
            Ok(r)
                if webprobe_support::dns::HostnameOverride {
                    enabled: true,
                    ..r.clone()
                }
                .address()
                .is_some() =>
            {
                out.push(r);
            }
            Ok(r) => notes.push(format!(
                "dns.hostname_resolution: `{}` -> `{}` is not a host and an IP address; ignored",
                r.hostname, r.ip_address
            )),
            Err(_) => {
                notes.push("dns.hostname_resolution: a row is not an object; ignored".to_string())
            }
        }
    }
    Some(out)
}

/// `misc.logging` of a project options file (top level or under
/// `project_options`): the files traffic is logged to. None when the file
/// has no such section.
pub fn traffic_logging_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<crate::traffic_log::TrafficLogging> {
    let section = json
        .pointer("/misc/logging")
        .or_else(|| json.pointer("/project_options/misc/logging"))?;
    match serde_json::from_value(section.clone()) {
        Ok(logging) => Some(logging),
        Err(e) => {
            notes.push(format!("misc.logging: {e}; ignored"));
            None
        }
    }
}

/// Write `misc.logging` into a project options export.
pub fn add_traffic_logging_options(
    options: &mut Value,
    logging: &crate::traffic_log::TrafficLogging,
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let misc = root
        .entry("misc")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(m) = misc.as_object_mut() {
        m.insert(
            "logging".into(),
            serde_json::to_value(logging).unwrap_or_default(),
        );
    }
}

/// `http.redirections` of a project options file (top level or under
/// `project_options`): which redirections the tools understand. None when
/// the file has no such section, so the current setting stays.
pub fn redirections_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<crate::net::Redirections> {
    let section = json
        .pointer("/http/redirections")
        .or_else(|| json.pointer("/project_options/http/redirections"))?;
    match serde_json::from_value(section.clone()) {
        Ok(r) => Some(r),
        Err(e) => {
            notes.push(format!("http.redirections: {e}; ignored"));
            None
        }
    }
}

/// `ssl.negotiation` of a project options file (top level or under
/// `project_options`): TLS negotiation with destination servers, laid over
/// `current`: a key the section does not name stays as it is, so a file that
/// says nothing about certificate checks does not switch them off. None
/// when the file has no such section. What this build cannot do is noted.
pub fn tls_negotiation_from_options(
    json: &Value,
    current: &webprobe_support::tls::TlsNegotiation,
    notes: &mut Vec<String>,
) -> Option<webprobe_support::tls::TlsNegotiation> {
    let section = json
        .pointer("/ssl/negotiation")
        .or_else(|| json.pointer("/project_options/ssl/negotiation"))?;
    let mut whole = serde_json::to_value(current).unwrap_or_default();
    match (whole.as_object_mut(), section.as_object()) {
        (Some(whole), Some(named)) => {
            whole.extend(named.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        _ => whole = section.clone(),
    }
    match serde_json::from_value::<webprobe_support::tls::TlsNegotiation>(whole) {
        Ok(n) => {
            for line in n.unsupported() {
                notes.push(format!("ssl.negotiation: {line}"));
            }
            Some(n)
        }
        Err(e) => {
            notes.push(format!("ssl.negotiation: {e}; ignored"));
            None
        }
    }
}

/// [`tls_negotiation_from_options`], put in force. Settings that leave
/// nothing this build can negotiate with are noted and not applied.
pub fn apply_tls_negotiation_options(json: &Value, shared: &Shared, notes: &mut Vec<String>) {
    let current = crate::net::tls_negotiation(shared);
    if let Some(n) = tls_negotiation_from_options(json, &current, notes)
        && let Err(e) = crate::net::set_tls_negotiation(shared, n)
    {
        notes.push(format!("ssl.negotiation: {e}; not applied"));
    }
}

/// Write `ssl.negotiation` into a project options export.
pub fn add_tls_negotiation_options(
    options: &mut Value,
    negotiation: &webprobe_support::tls::TlsNegotiation,
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let ssl = root
        .entry("ssl")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(s) = ssl.as_object_mut() {
        s.insert(
            "negotiation".into(),
            serde_json::to_value(negotiation).unwrap_or_default(),
        );
    }
}

/// `dns.lookup_policy` (Burp's key) and `ssl.custom_ca_certificates`
/// (WebProbe's) of a project options file, laid over `current`: a key the
/// file does not name stays as it is. None when the file has neither.
pub fn network_from_options(
    json: &Value,
    current: &crate::net::NetworkOptions,
    notes: &mut Vec<String>,
) -> Option<crate::net::NetworkOptions> {
    let section = |path: &str| {
        json.pointer(path)
            .or_else(|| json.pointer(&format!("/project_options{path}")))
    };
    let mut out = current.clone();
    let mut named = false;
    if let Some(v) = section("/dns/lookup_policy") {
        match serde_json::from_value(v.clone()) {
            Ok(policy) => {
                out.lookup_policy = policy;
                named = true;
            }
            Err(e) => notes.push(format!("dns.lookup_policy: {e}; ignored")),
        }
    }
    if let Some(v) = section("/ssl/custom_ca_certificates") {
        match serde_json::from_value(v.clone()) {
            Ok(list) => {
                out.custom_ca_certificates = list;
                named = true;
            }
            Err(e) => notes.push(format!("ssl.custom_ca_certificates: {e}; ignored")),
        }
    }
    named.then_some(out)
}

/// For an import that the user did not start (an extension's, the API's):
/// it adds no CA certificate, since one of its own would pass every server of
/// its choice through the certificate check. When it names one that is not in
/// force, the list stays as it is.
pub fn keep_authorities(
    imported: &mut crate::net::NetworkOptions,
    now: &crate::net::NetworkOptions,
    notes: &mut Vec<String>,
) {
    let known = |ca: &webprobe_support::tls::CustomCa| {
        (now.custom_ca_certificates.iter()).any(|have| have.pem == ca.pem)
    };
    if !imported.custom_ca_certificates.iter().all(known) {
        imported.custom_ca_certificates = now.custom_ca_certificates.clone();
        notes.push(
            "ssl.custom_ca_certificates is not applied by this import; add the certificate in \
             Settings or with a --config-file"
                .to_string(),
        );
    }
}

/// [`network_from_options`], put in force.
pub fn apply_network_options(json: &Value, shared: &Shared, notes: &mut Vec<String>) {
    if let Some(n) = network_from_options(json, &crate::net::network_options(shared), notes) {
        notes.extend(crate::net::set_network_options(shared, n));
    }
}

/// Write the network options into a project options export.
pub fn add_network_options(options: &mut Value, network: &crate::net::NetworkOptions) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let mut put = |section: &str, key: &str, value: Value| {
        let entry = root
            .entry(section)
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(s) = entry.as_object_mut() {
            s.insert(key.into(), value);
        }
    };
    put(
        "dns",
        "lookup_policy",
        serde_json::to_value(network.lookup_policy).unwrap_or_default(),
    );
    put(
        "ssl",
        "custom_ca_certificates",
        serde_json::to_value(&network.custom_ca_certificates).unwrap_or_default(),
    );
}

/// Write `http.redirections` into a project options export.
pub fn add_redirections_options(options: &mut Value, redirections: &crate::net::Redirections) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let http = root
        .entry("http")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(h) = http.as_object_mut() {
        h.insert(
            "redirections".into(),
            serde_json::to_value(redirections).unwrap_or_default(),
        );
    }
}

/// Write `dns.hostname_resolution` into a project options export.
pub fn add_hostname_resolution_options(
    options: &mut Value,
    rows: &[webprobe_support::dns::HostnameOverride],
) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let dns = root
        .entry("dns")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(d) = dns.as_object_mut() {
        d.insert(
            "hostname_resolution".into(),
            serde_json::to_value(rows).unwrap_or_default(),
        );
    }
}

/// Write `connections.timeouts` into a project options export.
pub fn add_timeouts_options(options: &mut Value, t: &webprobe_support::dns::Timeouts) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let connections = root
        .entry("connections")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(c) = connections.as_object_mut() {
        c.insert("timeouts".into(), t.to_json());
    }
}

pub fn out_of_scope_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<crate::net::OutOfScopeRequests> {
    const KEY: &str = "connections.out_of_scope_requests";
    let section = json
        .pointer("/connections/out_of_scope_requests")
        .or_else(|| json.pointer("/project_options/connections/out_of_scope_requests"))?;
    let Some(section) = section.as_object() else {
        notes.push(format!("{KEY} is not an object; ignored"));
        return None;
    };
    let drop_all = match section.get("drop_all_out_of_scope") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            notes.push(format!(
                "{KEY}.drop_all_out_of_scope is not true or false; ignored"
            ));
            return None;
        }
    };
    let scope = match section.get("scope_option").map(|v| v.as_str()) {
        None => crate::net::OutOfScopeScope::Suite,
        Some(Some(k)) if crate::net::OutOfScopeScope::from_key(k).is_some() => {
            crate::net::OutOfScopeScope::from_key(k).unwrap_or_default()
        }
        Some(_) => {
            notes.push(format!(
                "{KEY}.scope_option is not \"suite\" or \"custom\"; the suite scope is used"
            ));
            crate::net::OutOfScopeScope::Suite
        }
    };
    let mut custom_notes = Vec::new();
    let mut rules = section.clone();
    rules.remove("drop_all_out_of_scope");
    rules.remove("scope_option");
    let custom = scope_from_options(&json!({ "target": { "scope": rules } }), &mut custom_notes)
        .unwrap_or_default();
    // That nothing is in the custom scope matters only when it is in use.
    let in_use = scope == crate::net::OutOfScopeScope::Custom;
    notes.extend(
        (custom_notes.into_iter())
            .filter(|n| in_use || !n.contains(NO_INCLUDE_RULE))
            .map(|n| n.replace("target.scope", KEY)),
    );
    Some(crate::net::OutOfScopeRequests {
        drop_all,
        scope,
        custom,
    })
}

/// The URL scope a `crawler.live_passive_crawl` object gives a live task: its
/// `scope_type` is "suite", or "custom" with the rules of `custom_scope`, which
/// has the form of `target.scope`. None when it names no scope or one that
/// cannot be read; `notes` has what was left out.
pub fn live_crawl_scope(
    crawl: &Value,
    notes: &mut Vec<String>,
) -> Option<crate::net::LiveUrlScope> {
    use crate::net::LiveUrlScope;
    match crawl.get("scope_type")?.as_str()? {
        "suite" => Some(LiveUrlScope::Suite),
        "custom" => {
            let scope = crawl.get("custom_scope")?;
            let as_target = json!({ "target": { "scope": scope } });
            let from = notes.len();
            let scope = scope_from_options(&as_target, notes);
            for note in notes.iter_mut().skip(from) {
                *note = note.replace("target.scope", "custom_scope");
            }
            scope.map(LiveUrlScope::Own)
        }
        _ => None,
    }
}

/// Whether a Burp options file has a scope. When it has one and
/// [`scope_from_options`] gives None, that scope could not be read.
pub fn names_scope(json: &Value) -> bool {
    ["/target/scope", "/project_options/target/scope"]
        .iter()
        .any(|at| json.pointer(at).is_some_and(|v| !v.is_null()))
}

/// The scope a Burp options file gives in `target.scope`, or None when it
/// has no such section. With `advanced_mode` the rules are advanced rules;
/// without it each `prefix` becomes a simple rule that must match from the
/// start of the URL, and `include_subdomains` also admits the host's
/// subdomains. An include that cannot be read is reported in `notes` and left
/// out; one with an unknown protocol is kept, with a protocol that matches no include and every exclude (as in a project file).
///
/// An exclude never gets lost (#1848), which would let WebProbe request what
/// the file leaves out: a field that cannot be read leaves out every value of
/// it, and with a rule that says nothing readable at all the scope is refused.
pub fn scope_from_options(json: &Value, notes: &mut Vec<String>) -> Option<crate::net::ScopeRules> {
    use crate::net::{AdvancedScopeRule, ScopeProtocol, ScopeRule, ScopeRules};
    // A full project file nests the options under `project_options`, as
    // the HTTP settings are read (#877). The first candidate that is an
    // object is used, so a malformed top-level value does not hide a valid
    // nested scope.
    let candidates = [
        json.pointer("/target/scope"),
        json.pointer("/project_options/target/scope"),
    ];
    let scope = match candidates.iter().flatten().find_map(|v| v.as_object()) {
        Some(scope) => scope,
        None if candidates.iter().any(Option::is_some) => {
            notes.push("target.scope is not an object; the scope is ignored".to_string());
            return None;
        }
        None => return None,
    };
    // The scope keys WebProbe applies are exempt from the generic
    // not-applied list (#855); an unknown key still needs its own note
    // (#877).
    for key in scope.keys() {
        if !matches!(key.as_str(), "advanced_mode" | "include" | "exclude") {
            notes.push(format!("target.scope.{key} (not applied by WebProbe)"));
        }
    }
    // A mode that cannot be read would pick the wrong list: take nothing.
    let advanced_mode = match scope.get("advanced_mode") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            notes.push(
                "target.scope.advanced_mode is not true or false; the scope is ignored".to_string(),
            );
            return None;
        }
    };
    let (mut simple, mut advanced) = (Vec::new(), Vec::new());
    // Includes the file listed that could not be read, and includes kept:
    // with the first and not the second, the scope would be "no includes",
    // which means everything, so it is left as it was instead.
    let (mut unread_includes, mut kept_includes) = (false, false);
    let mut unread_excludes = false;
    for (list, include) in [("include", true), ("exclude", false)] {
        let Some(entries) = scope.get(list) else {
            continue;
        };
        let Some(entries) = entries.as_array() else {
            notes.push(format!("target.scope.{list} is not a list; ignored"));
            unread_includes |= include;
            unread_excludes |= !include;
            continue;
        };
        for (i, entry) in entries.iter().enumerate() {
            let Some(entry) = entry.as_object() else {
                notes.push(format!(
                    "target.scope.{list}[{i}] is not an object; ignored"
                ));
                unread_includes |= include;
                unread_excludes |= !include;
                continue;
            };
            let enabled = get_bool(entry, "enabled").unwrap_or(true);
            if advanced_mode {
                // An expression that is there but is not text must not read
                // as empty, which matches anything: the rule is left out.
                if ["protocol", "host", "port", "file"]
                    .iter()
                    .any(|k| entry.get(*k).is_some_and(|v| !v.is_string()))
                {
                    if include {
                        notes.push(format!(
                            "target.scope.{list}[{i}] has a field that is not text; ignored"
                        ));
                        unread_includes = true;
                        continue;
                    }
                    notes.push(format!(
                        "target.scope.{list}[{i}] has a field that is not text; the rule excludes every value of that field"
                    ));
                }
                let text = |key: &str| get_str(entry, key).unwrap_or_default();
                let protocol = ScopeProtocol::from_key(
                    &get_str(entry, "protocol").unwrap_or_else(|| "any".into()),
                );
                if protocol.is_none() {
                    notes.push(format!(
                        "target.scope.{list}[{i}] has an unknown protocol; it matches no include and every exclude"
                    ));
                }
                advanced.push(AdvancedScopeRule {
                    enabled,
                    include,
                    protocol: protocol.unwrap_or(ScopeProtocol::Unknown),
                    host: text("host"),
                    port: text("port"),
                    file: text("file"),
                });
                kept_includes |= include;
                continue;
            }
            let Some(prefix) = get_str(entry, "prefix").filter(|p| !p.trim().is_empty()) else {
                notes.push(format!("target.scope.{list}[{i}] has no prefix; ignored"));
                unread_includes |= include;
                unread_excludes |= !include && enabled;
                continue;
            };
            let subdomains = get_bool(entry, "include_subdomains").unwrap_or(false);
            simple.push(ScopeRule {
                enabled,
                include,
                pattern: prefix_pattern(&prefix, subdomains),
                is_regex: true,
            });
            kept_includes |= include;
        }
    }
    if unread_excludes {
        notes.push(
            "target.scope has an exclude rule that cannot be read; the scope is ignored, as it would be wider than the file asks for"
                .to_string(),
        );
        return None;
    }
    if unread_includes && !kept_includes {
        notes.push(
            "target.scope lists includes and none could be read; the scope is ignored".to_string(),
        );
        return None;
    }
    let mut scope = ScopeRules::with_advanced(simple.clone(), advanced.clone(), advanced_mode);
    if !scope.has_includes() {
        // Burp puts nothing in scope without an enabled include, and so does
        // WebProbe since #909; the file's scope still gets an include that
        // matches nothing (#751 J2), so a project saved from it keeps that
        // meaning in builds that read "no includes" as everything.
        if advanced_mode {
            advanced.push(AdvancedScopeRule {
                enabled: true,
                include: true,
                protocol: ScopeProtocol::Any,
                host: NEVER_MATCHING.to_string(),
                port: String::new(),
                file: String::new(),
            });
        } else {
            simple.push(ScopeRule {
                enabled: true,
                include: true,
                pattern: NEVER_MATCHING.to_string(),
                is_regex: true,
            });
        }
        scope = ScopeRules::with_advanced(simple, advanced, advanced_mode);
        notes.push(format!(
            "target.scope {NO_INCLUDE_RULE}: nothing is in scope, as in Burp"
        ));
    }
    Some(scope)
}

/// What `scope_from_options` says of a scope that lets nothing in.
const NO_INCLUDE_RULE: &str = "has no enabled include rule";

pub use crate::net::{burp_prefix_of, prefix_pattern};

/// The sub-trees of `options` named by dotted `paths` (Burp's
/// `exportProjectOptionsAsJson("proxy.request_listeners")`), nested as in
/// the source. No paths means everything; a path that names nothing is
/// left out.
pub fn select_paths(options: &Value, paths: &[String]) -> Value {
    if paths.is_empty() {
        return options.clone();
    }
    let mut out = Value::Object(serde_json::Map::new());
    for path in paths {
        let keys: Vec<&str> = path.split('.').filter(|k| !k.is_empty()).collect();
        let mut found = options;
        if keys.is_empty()
            || !keys
                .iter()
                .all(|k| found.get(k).map(|v| found = v).is_some())
        {
            continue;
        }
        let mut slot = &mut out;
        for (i, key) in keys.iter().enumerate() {
            let map = slot.as_object_mut().expect("built as objects");
            if i + 1 == keys.len() {
                map.insert((*key).to_string(), found.clone());
                break;
            }
            slot = map
                .entry((*key).to_string())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if !slot.is_object() {
                // A longer path under a value already copied whole.
                break;
            }
        }
    }
    out
}

/// The sections Burp keeps under `project_options` in a project options
/// document (Burp 2026.7.1's export and saved file; golden montoya-runtime).
pub const PROJECT_OPTIONS_SECTIONS: [&str; 8] = [
    "ai",
    "connections",
    "dns",
    "http",
    "misc",
    "resource_pools",
    "sessions",
    "ssl",
];

/// Lay out a project options document as Burp does: the
/// [`PROJECT_OPTIONS_SECTIONS`] found at the top level move under
/// `project_options`, merged with what is already there. The readers take
/// either layout, so files written before this still load.
pub fn nest_project_options(options: &mut Value) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    let moved: Vec<(String, Value)> = PROJECT_OPTIONS_SECTIONS
        .iter()
        .filter_map(|k| root.remove(*k).map(|v| ((*k).to_string(), v)))
        .collect();
    if moved.is_empty() {
        return;
    }
    let nested = root
        .entry("project_options")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    let Some(nested) = nested.as_object_mut() else {
        return;
    };
    for (key, value) in moved {
        match (nested.get_mut(&key), value) {
            (Some(Value::Object(have)), Value::Object(add)) => {
                for (k, v) in add {
                    have.entry(k).or_insert(v);
                }
            }
            (_, value) => {
                nested.insert(key, value);
            }
        }
    }
}

/// [`select_paths`] as Burp's `export*OptionsAsJson` answers: when no
/// path names anything (or none is given) the whole document comes back.
pub fn select_paths_or_all(options: &Value, paths: &[String]) -> Value {
    let chosen = select_paths(options, paths);
    if chosen.as_object().is_some_and(serde_json::Map::is_empty) {
        options.clone()
    } else {
        chosen
    }
}

/// Options JSON as Burp writes it (`exportProjectOptionsAsJson`, golden
/// montoya-runtime): four-space indents, no space after a colon, keys in
/// name order, an empty array or object on one line.
pub fn burp_json(value: &Value) -> String {
    fn write(v: &Value, depth: usize, out: &mut String) {
        let pad = |d: usize| "    ".repeat(d);
        match v {
            Value::Object(m) if !m.is_empty() => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                out.push_str("{\n");
                for (i, k) in keys.iter().enumerate() {
                    out.push_str(&pad(depth + 1));
                    out.push_str(&Value::String((*k).clone()).to_string());
                    out.push(':');
                    write(&m[k.as_str()], depth + 1, out);
                    if i + 1 < keys.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&pad(depth));
                out.push('}');
            }
            Value::Array(a) if !a.is_empty() => {
                out.push_str("[\n");
                for (i, x) in a.iter().enumerate() {
                    out.push_str(&pad(depth + 1));
                    write(x, depth + 1, out);
                    if i + 1 < a.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&pad(depth));
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    write(value, 0, &mut out);
    out
}

/// Read a project options JSON into `listener` and `http`. Unknown sections
/// and keys are ignored with a note in `notes` (like Burp's "not all
/// settings could be restored" note). Scan-configuration sections
/// (`scanner`, `crawler`) are skipped silently here: R-11's scan
/// configuration model owns them, and the binaries route each
/// --config-file through `scan_library` for those keys.
pub fn apply_project_options(
    json: &Value,
    listener: &mut ProxyListener,
    http: &mut HttpOptions,
    notes: &mut Vec<String>,
) {
    let Some(root) = json.as_object() else {
        notes.push("config file is not a JSON object; ignored".to_string());
        return;
    };
    for section in root.keys() {
        if !matches!(
            section.as_str(),
            "proxy"
                | "scanner"
                | "crawler"
                | "http"
                | "project_options"
                | "target"
                | "connections"
                | "dns"
                | "misc"
                | "sessions"
                | "sequencer"
                | "logger"
                | "organiser"
                | "repeater"
        ) {
            notes.push(format!("unsupported section `{section}` ignored"));
        }
    }
    let mut named = NamedHttpOptions::default();
    named.read(json);
    named.set(http);
    let Some(proxy) = root.get("proxy").and_then(Value::as_object) else {
        return;
    };
    let Some(listeners) = proxy.get("request_listeners").and_then(Value::as_array) else {
        return;
    };
    listeners_from_entries(listeners, listener, notes);
}

/// Burp's `proxy.match_replace_rules` `rule_type` for a WebProbe scope.
/// `request_header` and `response_header` and the `category` values
/// `literal` and `regex` are as a live Burp export writes them
/// (qa/burp-comparison-2026-12-07/mcp/project-options.json); the other five
/// follow the same pattern from the editor's labels and are unverified
/// against a Burp export (#633 row 2).
fn mr_rule_type(scope: MrScope) -> &'static str {
    match scope {
        MrScope::RequestHeader => "request_header",
        MrScope::RequestBody => "request_body",
        MrScope::ResponseHeader => "response_header",
        MrScope::ResponseBody => "response_body",
        MrScope::RequestParamName => "request_param_name",
        MrScope::RequestParamValue => "request_param_value",
        MrScope::RequestFirstLine => "request_first_line",
    }
}

fn mr_scope_of(rule_type: &str) -> Option<MrScope> {
    MrScope::ALL
        .into_iter()
        .find(|s| mr_rule_type(*s) == rule_type)
}

/// `proxy.match_replace_rules`: WebProbe's request rules, then its response
/// rules, in Burp's shape. As in a Burp export, an empty match or an empty
/// replacement is left out of its entry.
pub fn add_match_replace_options(options: &mut Value, request: &[MrRule], response: &[MrRule]) {
    let Some(root) = options.as_object_mut() else {
        return;
    };
    // #1191: a Script-mode rule has no captured Burp form, and written as a
    // Settings rule it would be an empty one (on a header scope, "add an
    // empty header"), so the export leaves it out.
    let rules: Vec<Value> = request
        .iter()
        .chain(response)
        .filter(|r| r.script.is_none())
        .map(|r| {
            let mut entry = vec![
                (
                    "category",
                    Value::String(if r.is_regex { "regex" } else { "literal" }.to_string()),
                ),
                ("comment", Value::String(r.comment.clone())),
                ("enabled", Value::Bool(r.enabled)),
                (
                    "rule_type",
                    Value::String(mr_rule_type(r.scope).to_string()),
                ),
            ];
            if !r.match_.is_empty() {
                entry.push(("string_match", Value::String(r.match_.clone())));
            }
            if !r.replacement.is_empty() {
                entry.push(("string_replace", Value::String(r.replacement.clone())));
            }
            obj(entry)
        })
        .collect();
    let proxy = root
        .entry("proxy".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(proxy) = proxy.as_object_mut() {
        proxy.insert("match_replace_rules".to_string(), Value::Array(rules));
    }
}

/// The request and response rule lists from `proxy.match_replace_rules`,
/// or None when the tree has no such list. An entry that is not an object,
/// has an unknown `rule_type` or `category`, or a field of the wrong type
/// is left out with a note; a missing `enabled` reads as on and a missing
/// match, replacement or comment as empty, as Burp leaves empty ones out.
pub fn match_replace_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<(Vec<MrRule>, Vec<MrRule>)> {
    let value = json.get("proxy")?.get("match_replace_rules")?;
    let Some(entries) = value.as_array() else {
        notes.push("proxy.match_replace_rules is not a list; ignored".to_string());
        return None;
    };
    let (mut request, mut response) = (Vec::new(), Vec::new());
    for (i, entry) in entries.iter().enumerate() {
        let Some(entry) = entry.as_object() else {
            notes.push(format!(
                "match and replace rule {} is not an object; skipped",
                i + 1
            ));
            continue;
        };
        let text = |key: &str| match entry.get(key) {
            None => Some(String::new()),
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => None,
        };
        let rule_type = entry.get("rule_type").and_then(Value::as_str).unwrap_or("");
        let Some(scope) = mr_scope_of(rule_type) else {
            notes.push(format!(
                "match and replace rule {} has rule_type \"{rule_type}\", which WebProbe does not know; skipped",
                i + 1
            ));
            continue;
        };
        let is_regex = match entry.get("category").and_then(Value::as_str) {
            Some("regex") => true,
            Some("literal") => false,
            // Older Burp versions have `is_simple_match` in place of the
            // category: true is literal, false is a regex (#1820).
            None => match entry.get("is_simple_match") {
                None => false,
                Some(Value::Bool(simple)) => !simple,
                Some(_) => {
                    notes.push(format!(
                        "match and replace rule {} has an is_simple_match that is not true or false; skipped",
                        i + 1
                    ));
                    continue;
                }
            },
            Some(other) => {
                notes.push(format!(
                    "match and replace rule {} has category \"{other}\"; skipped",
                    i + 1
                ));
                continue;
            }
        };
        let (Some(match_), Some(replacement), Some(comment)) = (
            text("string_match"),
            text("string_replace"),
            text("comment"),
        ) else {
            notes.push(format!(
                "match and replace rule {} has a field that is not text; skipped",
                i + 1
            ));
            continue;
        };
        let enabled = match entry.get("enabled") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                notes.push(format!("match and replace rule {} has an enabled flag that is not true or false; skipped", i + 1));
                continue;
            }
        };
        let rule = MrRule {
            enabled,
            match_,
            replacement,
            is_regex,
            comment,
            scope,
            script: None,
        };
        if !rule.pattern_is_valid() {
            notes.push(format!("match and replace rule {} has an invalid regex; kept, it does not apply until fixed", i + 1));
        }
        if scope.is_request() {
            request.push(rule);
        } else {
            response.push(rule);
        }
    }
    Some((request, response))
}

/// User options JSON: Burp's `user_options.misc.api` (UserDefaults.json).
/// Mirrors Burp > User options > Save user options.
pub fn export_user_options(api: &ApiConfig) -> Value {
    obj(vec![(
        "user_options",
        obj(vec![(
            "misc",
            obj(vec![(
                "api",
                obj(vec![
                    // Burp writes no address as "" (golden montoya-runtime).
                    ("address", json!(api.address.as_deref().unwrap_or_default())),
                    ("enabled", Value::Bool(api.enabled)),
                    ("insecure_mode", Value::Bool(api.insecure_mode)),
                    ("keys", json!(api.keys)),
                    ("listen_mode", json!(api.listen_mode)),
                    ("port", json!(api.port)),
                ]),
            )]),
        )]),
    )])
}

/// User options as an extension sees them: the operator's export with the
/// API keys redacted. An extension must never read the REST API keys.
pub fn export_user_options_for_extension(api: &ApiConfig) -> Value {
    let mut redacted = api.clone();
    redacted.keys.clear();
    export_user_options(&redacted)
}

/// User options imported by an extension. Only the API port is accepted.
/// `enabled`, `insecure_mode`, `listen_mode`, `address` and `keys` change
/// who can reach the REST API and stay with the operator, so they are
/// refused and noted.
pub fn apply_user_options_from_extension(
    json: &Value,
    api: &mut ApiConfig,
    notes: &mut Vec<String>,
) {
    let mut scratch = api.clone();
    apply_user_options(json, &mut scratch, notes);
    api.port = scratch.port;
    let refused = [
        ("enabled", scratch.enabled != api.enabled),
        ("insecure_mode", scratch.insecure_mode != api.insecure_mode),
        ("listen_mode", scratch.listen_mode != api.listen_mode),
        ("address", scratch.address != api.address),
        ("keys", scratch.keys != api.keys),
    ];
    for (name, changed) in refused {
        if changed {
            notes.push(format!("api `{name}` change from an extension refused"));
        }
    }
}

/// Burp writes these in place of a secret in an exported configuration
/// (burp.Zm95): the user is asked for the password on load, or it is stored
/// encrypted with a key WebProbe does not have.
pub const PROMPT_FOR_PASSWORD: &str = "***[PROMPT_FOR_PASSWORD]***";
pub const ENCRYPTED_PREFIX: &str = "***[ENCRYPTED]***";
/// A password read from a Burp configuration: Burp's placeholders become an
/// empty password and a note naming `what`, so the user re-enters it in
/// Settings instead of WebProbe sending the placeholder as the password.
pub fn config_password(raw: &str, what: &str, notes: &mut Vec<String>) -> String {
    if raw == PROMPT_FOR_PASSWORD {
        notes.push(format!(
            "{what}: the file asks for the password to be entered; set it in Settings"
        ));
        String::new()
    } else if raw.starts_with(ENCRYPTED_PREFIX) {
        notes.push(format!("{what}: the password is encrypted with Burp's key and was not loaded; set it in Settings"));
        String::new()
    } else {
        raw.to_string()
    }
}
/// Burp's upstream `auth_type` names (burp.Zrrw).
const UPSTREAM_AUTH_TYPES: [(&str, ProxyLogin); 4] = [
    ("basic", ProxyLogin::Basic),
    ("NTLM_V2", ProxyLogin::Ntlm),
    ("NTLM_V1", ProxyLogin::NtlmV1),
    ("digest", ProxyLogin::Digest),
];
/// Burp's name for a login. It has none for the one that the proxy asks for.
fn upstream_auth_type(login: ProxyLogin) -> &'static str {
    let mut all = UPSTREAM_AUTH_TYPES.iter();
    all.find(|(_, own)| *own == login)
        .map_or("basic", |(name, _)| name)
}
/// WebProbe's own key at a server of Burp's list whose login is the one the
/// proxy asks for: Burp has only "basic" for it, which read back would send the
/// password before it is asked for (#2412).
const LOGIN_AS_ASKED: &str = "webprobe_login_as_asked";
fn upstream_server(
    rule: &webprobe_upstream::upstream::UpstreamRule,
    notes: &mut Vec<String>,
) -> Value {
    let c = &rule.config;
    let direct = c.kind != webprobe_upstream::upstream::UpstreamKind::Http;
    let auth = !direct && !c.username.is_empty();
    // Burp has a field of its own for the domain of an NTLM login.
    let (domain, username) = match c.login {
        ProxyLogin::Ntlm | ProxyLogin::NtlmV1 => webprobe_upstream::ntlm::split_user(&c.username),
        _ => (String::new(), c.username.clone()),
    };
    let mut server = json!({
        "enabled": rule.enabled,
        "destination_host": rule.destination,
        "description": "",
        "proxy_host": if direct { "" } else { c.host.as_str() },
        "proxy_port": if direct { 0 } else { c.port.trim().parse::<u16>().unwrap_or(0) },
        "auth_type": if auth { upstream_auth_type(c.login) } else { "none" },
        "username": if auth { username.as_str() } else { "" },
        "password": if auth { c.password.as_str() } else { "" },
        "domain": if auth { domain.as_str() } else { "" },
        "domain_hostname": ""
    });
    if auth && c.login.is_ask() {
        server[LOGIN_AS_ASKED] = json!(true);
        notes.push(format!(
            "upstream server for {}: Burp has no login \"as the proxy asks\"; with this file it sends the password as basic",
            rule.destination
        ));
    }
    server
}
/// Burp's `user_options.connections` for WebProbe's upstream routing:
/// per-destination rules become `upstream_proxy.servers` in order (a
/// direct rule is a server with no proxy host, as in Burp), a global HTTP
/// proxy is a last `*` server, and a global SOCKS5 proxy is `socks_proxy`
/// (WebProbe resolves hostnames through the proxy, so `dns_over_socks` is
/// true). Per-destination SOCKS rules have no Burp form and are counted in
/// `notes`.
pub fn export_connections(
    rules: &[webprobe_upstream::upstream::UpstreamRule],
    global: &webprobe_upstream::upstream::UpstreamConfig,
    notes: &mut Vec<String>,
) -> Value {
    use webprobe_upstream::upstream::{UpstreamKind, UpstreamRule};
    let mut servers: Vec<Value> = Vec::new();
    for r in rules {
        if r.config.kind == UpstreamKind::Socks5 {
            notes.push(format!(
                "upstream rule for {} uses SOCKS, which Burp only has as one global proxy; not saved",
                r.destination
            ));
        } else {
            servers.push(upstream_server(r, notes));
        }
    }
    if global.kind == UpstreamKind::Http {
        let rule = UpstreamRule {
            enabled: true,
            destination: "*".to_string(),
            config: global.clone(),
        };
        servers.push(upstream_server(&rule, notes));
    }
    let socks = global.kind == UpstreamKind::Socks5;
    let bypass = global.bypass.iter().map(|entry| entry.trim());
    let bypass: Vec<&str> = bypass.filter(|entry| socks && !entry.is_empty()).collect();
    json!({
        "socks_proxy": {
            "dns_over_socks": socks,
            "host": if socks { global.host.as_str() } else { "" },
            "host_bypass_list": bypass,
            "password": if socks { global.password.as_str() } else { "" },
            "port": if socks { global.port.trim().parse::<u16>().unwrap_or(0) } else { 0 },
            "use_proxy": socks,
            "username": if socks { global.username.as_str() } else { "" }
        },
        "upstream_proxy": { "servers": servers }
    })
}
/// An upstream NTLM login's name with its domain, which WebProbe's setting
/// has no field for: `DOMAIN\user`, unless the name has a domain already.
fn ntlm_username(username: String, domain: &str) -> String {
    let named = !webprobe_upstream::ntlm::split_user(&username).0.is_empty();
    if username.is_empty() || named || domain.trim().is_empty() {
        username
    } else {
        format!("{}\\{username}", domain.trim())
    }
}
/// The hosts of `host_bypass_list`. Burp writes each as text, as it was
/// typed; what is not text is named and left out.
fn bypass_list(socks: &Value, notes: &mut Vec<String>) -> Vec<String> {
    const KEY: &str = "socks_proxy.host_bypass_list";
    let entries = match socks.get("host_bypass_list") {
        None | Some(Value::Null) => return Vec::new(),
        Some(Value::Array(entries)) => entries,
        Some(_) => {
            notes.push(format!("{KEY} is not a list; ignored"));
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for (at, entry) in entries.iter().enumerate() {
        match entry.as_str() {
            Some(host) => out.push(host.trim().to_string()),
            None => notes.push(format!("{KEY}[{at}] is not text; ignored")),
        }
    }
    out
}

/// Read Burp's `connections` (user or project options) into WebProbe's
/// upstream rules and global setting. Servers keep Burp's order (the first
/// enabled match wins in both). Local DNS over SOCKS is not supported, which is
/// noted; absent sections leave the current setting.
pub fn apply_connections(
    connections: &Value,
    rules: &mut Vec<webprobe_upstream::upstream::UpstreamRule>,
    global: &mut webprobe_upstream::upstream::UpstreamConfig,
    notes: &mut Vec<String>,
) {
    use webprobe_upstream::upstream::{UpstreamConfig, UpstreamKind, UpstreamRule};
    let s = |v: &Value, k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let port = |v: &Value| {
        v.get("port")
            .or_else(|| v.get("proxy_port"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    if let Some(servers) = connections
        .pointer("/upstream_proxy/servers")
        .and_then(Value::as_array)
    {
        let mut out = Vec::new();
        for sv in servers {
            let host = s(sv, "proxy_host");
            let dest = s(sv, "destination_host");
            let auth = sv
                .get("auth_type")
                .and_then(Value::as_str)
                .unwrap_or("none");
            let known = UPSTREAM_AUTH_TYPES.iter().find(|(name, _)| *name == auth);
            if known.is_none() && auth != "none" {
                notes.push(format!(
                    "upstream server for {dest}: unknown auth_type {auth:?}; the password is sent as the proxy asks for it"
                ));
            }
            let with_auth = auth != "none";
            let config = if host.trim().is_empty() {
                UpstreamConfig::default()
            } else {
                UpstreamConfig {
                    kind: UpstreamKind::Http,
                    host,
                    port: port(sv).to_string(),
                    username: if auth.starts_with("NTLM") {
                        ntlm_username(s(sv, "username"), &s(sv, "domain"))
                    } else if with_auth {
                        s(sv, "username")
                    } else {
                        String::new()
                    },
                    password: if with_auth {
                        config_password(
                            &s(sv, "password"),
                            &format!("upstream server for {dest}"),
                            notes,
                        )
                    } else {
                        String::new()
                    },
                    login: match known {
                        Some((_, login)) if sv.get(LOGIN_AS_ASKED) != Some(&json!(true)) => *login,
                        _ => ProxyLogin::Ask,
                    },
                    ..Default::default()
                }
            };
            out.push(UpstreamRule {
                enabled: sv.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                destination: dest,
                config,
            });
        }
        *rules = out;
        // Burp has no separate global HTTP proxy: a `*` server is it.
        if global.kind == UpstreamKind::Http {
            *global = UpstreamConfig::default();
        }
    }
    if let Some(sp) = connections.get("socks_proxy") {
        if sp.get("use_proxy").and_then(Value::as_bool) == Some(true) {
            *global = UpstreamConfig {
                kind: UpstreamKind::Socks5,
                host: s(sp, "host"),
                port: port(sp).to_string(),
                username: s(sp, "username"),
                password: config_password(&s(sp, "password"), "SOCKS proxy", notes),
                bypass: bypass_list(sp, notes),
                ..Default::default()
            };
            if sp.get("dns_over_socks").and_then(Value::as_bool) == Some(false) {
                notes.push("socks_proxy.dns_over_socks false is not supported; hostnames are resolved by the proxy".to_string());
            }
        } else if global.kind == UpstreamKind::Socks5 {
            *global = UpstreamConfig::default();
        }
    }
}

/// `platform_authentication` of a `connections` section: the credentials
/// WebProbe presents to destination servers. None when the section is
/// absent or unreadable. Burp's password placeholders become empty
/// passwords with a note, and a row of a kind WebProbe does not know is
/// kept and noted.
pub fn platform_auth_from_connections(
    connections: &Value,
    notes: &mut Vec<String>,
) -> Option<crate::net::platform_auth::PlatformAuth> {
    let section = connections.get("platform_authentication")?;
    let mut auth: crate::net::platform_auth::PlatformAuth =
        match serde_json::from_value(section.clone()) {
            Ok(auth) => auth,
            Err(e) => {
                notes.push(format!("platform_authentication: {e}; ignored"));
                return None;
            }
        };
    for c in &mut auth.credentials {
        let what = format!("platform authentication for {}", c.destination_host);
        c.password = config_password(&c.password, &what, notes);
        if !c.applied() {
            notes.push(format!(
                "{what}: {} authentication is not performed; the row is kept and not used",
                c.auth_type
            ));
        }
    }
    Some(auth)
}

/// Put the platform authentication of an options file in force: its
/// `connections` section under `user_options` or `project_options`, or at
/// the top level (the first that has one).
pub fn apply_platform_auth_options(json: &Value, shared: &Shared, notes: &mut Vec<String>) {
    if let Some(auth) = platform_auth_from_options(json, notes) {
        crate::net::platform_auth::set(shared, auth);
    }
}

/// `connections.platform_authentication` of a user or project options
/// file, wherever the file keeps its `connections`. None when it has none.
pub fn platform_auth_from_options(
    json: &Value,
    notes: &mut Vec<String>,
) -> Option<crate::net::platform_auth::PlatformAuth> {
    [
        "/user_options/connections",
        "/project_options/connections",
        "/connections",
    ]
    .iter()
    .filter_map(|path| json.pointer(path))
    .find_map(|conn| platform_auth_from_connections(conn, notes))
}

/// Burp's `connections.platform_authentication` for the settings in force.
pub fn export_platform_auth(auth: &crate::net::platform_auth::PlatformAuth) -> Value {
    serde_json::to_value(auth).unwrap_or_default()
}

/// The one setting of `user_options.ssl` that is read: whether TLS
/// connections name their server.
const USER_SNI: &str = "disable_sni_extension";

fn apply_user_tls(json: &Value, shared: &Shared, notes: &mut Vec<String>) {
    let negotiation = json.pointer("/user_options/ssl/negotiation");
    let Some(off) = negotiation
        .and_then(|section| section.get(USER_SNI))
        .and_then(Value::as_bool)
    else {
        return;
    };
    let mut now = crate::net::tls_negotiation(shared);
    now.disable_sni_extension = off;
    if let Err(e) = crate::net::set_tls_negotiation(shared, now) {
        notes.push(format!("ssl.negotiation.{USER_SNI}: {e}; not applied"));
    }
}

/// Write that setting into a user options export.
pub fn add_user_tls(
    user_options: &mut Map<String, Value>,
    negotiation: &webprobe_support::tls::TlsNegotiation,
) {
    let section = json!({USER_SNI: negotiation.disable_sni_extension});
    user_options.insert("ssl".into(), json!({"negotiation": section}));
}

/// [`apply_connections`] for a whole user options file, straight into
/// `shared`'s upstream routing. Nothing changes when the file has no
/// `user_options.connections`.
pub fn apply_user_connections(json: &Value, shared: &Shared, notes: &mut Vec<String>) {
    apply_platform_auth_options(json, shared, notes);
    apply_user_tls(json, shared, notes);
    let Some(conn) = json.pointer("/user_options/connections") else {
        return;
    };
    let mut rules = shared.egress.rules.lock().clone();
    let mut global = shared.egress.upstream.lock().clone();
    apply_connections(conn, &mut rules, &mut global, notes);
    *shared.egress.rules.lock() = rules;
    *shared.egress.upstream.lock() = global;
}
/// A project options file's own upstream and SOCKS proxies, straight into
/// `shared`'s upstream routing. Burp uses a project's `upstream_proxy` or
/// `socks_proxy` only when that section's `use_user_options` is false;
/// otherwise the user options stay in force and nothing changes here.
/// Returns whether anything was applied.
pub fn apply_project_connections(json: &Value, shared: &Shared, notes: &mut Vec<String>) -> bool {
    let Some(conn) = json
        .pointer("/project_options/connections")
        .or_else(|| json.pointer("/connections"))
    else {
        return false;
    };
    let mut own = serde_json::Map::new();
    for section in ["upstream_proxy", "socks_proxy"] {
        if let Some(v) = conn.get(section)
            && v.get("use_user_options").and_then(Value::as_bool) == Some(false)
        {
            own.insert(section.to_string(), v.clone());
        }
    }
    if own.is_empty() {
        return false;
    }
    // A section with no server list or SOCKS host names nothing to use.
    let names_one = own
        .values()
        .any(|v| v.get("servers").is_some_and(Value::is_array) || v.get("host").is_some());
    let mut rules = shared.egress.rules.lock().clone();
    let mut global = shared.egress.upstream.lock().clone();
    apply_connections(&Value::Object(own), &mut rules, &mut global, notes);
    *shared.egress.rules.lock() = rules;
    *shared.egress.upstream.lock() = global;
    names_one
}
/// A stable positive id for a macro named `name` (Burp writes a random
/// 64-bit `serial_number`; WebProbe keeps none, so one is derived).
pub(crate) fn macro_serial(name: &str) -> i64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    (h >> 1) as i64
}
/// What the `n`th macro of a file is called here.
pub(crate) fn macro_name(m: &Value, n: usize) -> String {
    m.get("description")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| format!("Macro {}", n + 1), str::to_string)
}
/// Request bytes as Burp's macro JSON string: one char per byte.
fn bytes_as_text(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}
/// Burp's `project_options.sessions.macros` for WebProbe's macros (shape from
/// a Burp 2026.7.3 export, `qa/burp-captures-2026-12-09/macro/`): each step
/// is an item with its request, method, URL and the two cookie switches; a
/// derived parameter names its prior response by 0-based index (omitted when
/// 0, as Burp does) and a preset one carries its value. WebProbe keeps no
/// recorded responses, so `response` is absent and `status_code` is 0.
pub fn export_macros(macros: &[crate::net::Macro]) -> Value {
    let list: Vec<Value> = macros
        .iter()
        .map(|m| {
            let items: Vec<Value> = crate::macros::parse(&m.request)
                .iter()
                .enumerate()
                .map(|(i, step)| {
                    let p = webprobe_support::util::parse_http(&step.request);
                    let (scheme, default_port) = match step.https {
                        true => ("https", 443),
                        false => ("http", 80),
                    };
                    let host = match &step.to {
                        Some((host, port)) if *port == default_port => host.clone(),
                        Some((host, port)) => format!("{host}:{port}"),
                        None => webprobe_support::util::get_header(&p.headers, "Host")
                            .unwrap_or_default(),
                    };
                    let mut params: Vec<Value> = Vec::new();
                    for (name, at) in &step.derive {
                        let (kind, original) = crate::macros::param_location(&step.request, name)
                            .unwrap_or(("url", String::new()));
                        let index = at.map_or(i.saturating_sub(1), |n| n - 1);
                        let mut e = json!({
                            "name": name,
                            "original_value": original,
                            "parameter_handling": "derive_from_prior_response",
                            "preset_value": original,
                            "type": kind
                        });
                        if index > 0 {
                            e["prior_response_index"] = json!(index);
                        }
                        params.push(e);
                    }
                    for (name, value) in &step.preset {
                        let (kind, original) = crate::macros::param_location(&step.request, name)
                            .unwrap_or(("url", String::new()));
                        params.push(json!({
                            "name": name,
                            "original_value": original,
                            "parameter_handling": "preset_value",
                            "preset_value": value,
                            "type": kind
                        }));
                    }
                    json!({
                        "accept_response_cookies": step.accept_cookies,
                        "custom_parameters": step
                            .capture
                            .iter()
                            .map(macro_params::capture_json)
                            .collect::<Vec<_>>(),
                        "method": p.method,
                        "request": bytes_as_text(&step.request),
                        "request_parameters": params,
                        "status_code": 0,
                        "url": format!("{scheme}://{host}{}", p.path),
                        "use_request_cookies": step.use_cookies
                    })
                })
                .collect();
            json!({
                "description": m.name,
                "items": items,
                "serial_number": macro_serial(&m.name)
            })
        })
        .collect();
    json!({ "macros": list })
}
/// The server that a macro item's `url` names, which is where Burp sends its
/// request, whatever the Host header says: host, port, and whether over TLS.
fn item_server(item: &Value) -> Option<(String, u16, bool)> {
    let url = item.get("url").and_then(Value::as_str)?;
    let (scheme, rest) = url.split_once("://")?;
    let https = scheme.eq_ignore_ascii_case("https");
    let authority = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let (host, port) = crate::net::split_host_port(authority, if https { 443 } else { 80 });
    Some((host, port, https))
}

/// Read Burp's `sessions.macros` (the object holding the `macros` array)
/// into WebProbe's macros: an existing macro of the same name is replaced,
/// others are added. Parameter types WebProbe cannot substitute (anything but
/// `url`, `body_url_encoded`, `body_multipart` and `json`) and custom parameters that cannot be
/// read are noted.
pub fn apply_macros(json: &Value, macros: &mut Vec<crate::net::Macro>, notes: &mut Vec<String>) {
    let Some(list) = json.get("macros").and_then(Value::as_array) else {
        return;
    };
    for (n, m) in list.iter().enumerate() {
        let name = macro_name(m, n);
        let mut text = String::new();
        for (i, item) in m
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let raw = item
                .get("request")
                .and_then(Value::as_str)
                .unwrap_or_default();
            // One char per byte, as Burp writes it; a char above 0xFF (not
            // Burp's form) keeps its UTF-8 bytes.
            let mut bytes = Vec::with_capacity(raw.len());
            for ch in raw.chars() {
                match u8::try_from(u32::from(ch)) {
                    Ok(b) => bytes.push(b),
                    Err(_) => bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes()),
                }
            }
            if bytes.is_empty() {
                notes.push(format!(
                    "macro {name:?} item {}: it has no request; skipped",
                    i + 1
                ));
                continue;
            }
            let flag = |k: &str| item.get(k).and_then(Value::as_bool).unwrap_or(true);
            let mut step = crate::macros::Step {
                use_cookies: flag("use_request_cookies"),
                accept_cookies: flag("accept_response_cookies"),
                ..crate::macros::plain_step(&bytes)
            };
            if let Some((host, port, https)) = item_server(item) {
                crate::net::aim_step(&mut step, (&host, port, https));
            }
            for p in item
                .get("request_parameters")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let pname = p
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let kind = p.get("type").and_then(Value::as_str).unwrap_or("url");
                if !matches!(kind, "url" | "body_url_encoded" | "body_multipart" | "json") {
                    notes.push(format!(
                        "macro {name:?} item {}: parameter {pname:?} of type {kind} is not supported; it is filled only where it appears as a query, form, multipart or JSON value",
                        i + 1
                    ));
                }
                let handling = p.get("parameter_handling").and_then(Value::as_str);
                if !matches!(
                    handling,
                    Some("preset_value" | "derive_from_prior_response")
                ) {
                    notes.push(format!(
                        "macro {name:?} item {}: `parameter_handling` {:?} of parameter {pname:?} is not known; its value is taken from the response before",
                        i + 1,
                        handling.unwrap_or_default()
                    ));
                }
                match handling {
                    Some("preset_value") => step.preset.push((
                        pname,
                        p.get("preset_value")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    )),
                    _ => {
                        let index = p
                            .get("prior_response_index")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as usize;
                        // The step just before this one reads as a plain name.
                        let at = (index + 1 != i).then_some(index + 1);
                        step.derive.push((pname, at));
                    }
                }
            }
            let custom = item.get("custom_parameters").and_then(Value::as_array);
            for entry in custom.into_iter().flatten() {
                match macro_params::capture_from(entry) {
                    Ok(capture) => step.capture.push(capture),
                    Err(why) => {
                        let which = entry.get("name").and_then(Value::as_str);
                        notes.push(format!(
                            "macro {name:?} item {}: the custom parameter {:?} is not read: \
                             {why}",
                            i + 1,
                            which.unwrap_or_default()
                        ));
                    }
                }
            }
            text.push_str(&crate::macros::step_block(&step));
        }
        let made = crate::net::Macro {
            name: name.clone(),
            request: text,
        };
        match macros.iter_mut().find(|x| x.name == name) {
            Some(existing) => *existing = made,
            None => macros.push(made),
        }
    }
}

/// What of `user_options.misc` WebProbe reads: the REST API's settings
/// ([`apply_user_options`]) and its own tool settings, which the desktop
/// app reads.
const USER_MISC: [&str; 2] = ["api", "webprobe_tools"];
/// The same for `user_options.misc.api`: whether [`apply_user_options`] can
/// take this value for this key.
fn reads_api_setting(key: &str, value: &Value) -> bool {
    match key {
        "address" => value.is_null() || value.is_string(),
        "listen_mode" => value.is_string(),
        "dashboard_only" | "enabled" | "insecure_mode" => value.is_boolean(),
        "keys" => (value.as_array()).is_some_and(|keys| keys.iter().all(Value::is_string)),
        "port" => value.is_u64(),
        _ => false,
    }
}

/// The same for `user_options.connections` ([`apply_user_connections`]).
const USER_CONNECTIONS: [(&str, &[&str]); 3] = [
    ("platform_authentication", &[]),
    (
        "socks_proxy",
        &[
            "dns_over_socks",
            "host",
            "host_bypass_list",
            "password",
            "port",
            "use_proxy",
            "username",
        ],
    ),
    ("upstream_proxy", &["servers"]),
];

/// Name every setting of the user options that nothing reads. Burp has far
/// more of them than any capture shows, so what is known is what is read,
/// not what Burp has.
fn note_unread_user_options(user_options: &Map<String, Value>, notes: &mut Vec<String>) {
    let mut unread = |path: String| {
        notes.push(format!("unsupported setting `user_options.{path}` ignored"));
    };
    for (key, value) in user_options {
        // `webprobe` (the desktop's own settings) is read by the desktop app.
        if !["misc", "connections", "webprobe"].contains(&key.as_str()) {
            let read = format!("ssl.negotiation.{USER_SNI}");
            let paths = setting_paths(value).into_iter();
            for path in paths.map(|path| format!("{key}{path}")) {
                if path != read {
                    unread(path);
                }
            }
        }
    }
    let section = |name: &str| user_options.get(name).and_then(Value::as_object);
    for (key, value) in section("misc").into_iter().flatten() {
        if !USER_MISC.contains(&key.as_str()) {
            for path in setting_paths(value) {
                unread(format!("misc.{key}{path}"));
            }
        }
    }
    let api = section("misc").and_then(|misc| misc.get("api"));
    for (key, value) in api.and_then(Value::as_object).into_iter().flatten() {
        if !reads_api_setting(key, value) {
            unread(format!("misc.api.{key}"));
        }
    }
    for (key, value) in section("connections").into_iter().flatten() {
        match USER_CONNECTIONS.iter().find(|(name, _)| name == key) {
            None => {
                for path in setting_paths(value) {
                    unread(format!("connections.{key}{path}"));
                }
            }
            // Its own reader names what it does not take.
            Some((_, [])) => {}
            Some((_, read)) => {
                let keys = value.as_object().into_iter().flat_map(Map::keys);
                for name in keys.filter(|name| !read.contains(&name.as_str())) {
                    unread(format!("connections.{key}.{name}"));
                }
            }
        }
    }
}

/// The settings below `value`, each as `.key.key`; one empty path when it is
/// a setting itself. A list is one setting.
fn setting_paths(value: &Value) -> Vec<String> {
    match value.as_object().filter(|map| !map.is_empty()) {
        None => vec![String::new()],
        Some(map) => (map.iter())
            .flat_map(|(key, value)| {
                let below = setting_paths(value).into_iter();
                below.map(move |path| format!(".{key}{path}"))
            })
            .collect(),
    }
}

/// Read a user options JSON into `api`; what is not read is named.
pub fn apply_user_options(json: &Value, api: &mut ApiConfig, notes: &mut Vec<String>) {
    let Some(user_options) = json.get("user_options").and_then(Value::as_object) else {
        notes.push("no `user_options` section; ignored".to_string());
        return;
    };
    let root = json.as_object().into_iter().flat_map(Map::keys);
    for section in root.filter(|key| *key != "user_options") {
        notes.push(format!(
            "`{section}` is not a section of user options; ignored"
        ));
    }
    note_unread_user_options(user_options, notes);
    let misc = user_options.get("misc").and_then(Value::as_object).cloned();
    let Some(api_obj) = misc
        .as_ref()
        .and_then(|m| m.get("api"))
        .and_then(Value::as_object)
    else {
        return;
    };
    if let Some(b) = get_bool(api_obj, "enabled") {
        api.enabled = b;
    }
    if let Some(s) = api_obj.get("listen_mode").and_then(Value::as_str) {
        if s == "loopback_only" || s == "all_interfaces" {
            api.listen_mode = s.to_string();
        } else {
            notes.push(format!("unknown listen_mode `{s}` ignored"));
        }
    }
    match api_obj.get("address") {
        Some(Value::Null) => api.address = None,
        Some(Value::String(s)) if s.is_empty() => api.address = None,
        Some(v) => match v.as_str() {
            Some(s) => api.address = Some(s.to_string()),
            None => notes.push("api address must be a string or null; ignored".to_string()),
        },
        None => {}
    }
    if let Some(n) = get_usize(api_obj, "port") {
        if n > 0 && n <= u16::MAX as usize {
            api.port = n as u16;
        } else {
            notes.push(format!("api port {n} out of range; ignored"));
        }
    }
    if let Some(b) = get_bool(api_obj, "insecure_mode") {
        api.insecure_mode = b;
    }
    // WebProbe's own key (F-28): Burp never writes it, so a Burp options
    // file leaves the default. Setting it narrows the surface to GET
    // routes; an options file can also clear it back to the full API,
    // which is the operator's own choice for their own file.
    if let Some(b) = get_bool(api_obj, "dashboard_only") {
        api.dashboard_only = b;
    }
    if let Some(keys) = api_obj.get("keys").and_then(Value::as_array) {
        api.keys = keys
            .iter()
            .filter_map(Value::as_str)
            .filter(|key| valid_api_key(key))
            .map(str::to_string)
            .collect();
        if api.keys.len() != keys.len() {
            notes.push("invalid API keys ignored (keys must be nonempty URL path segments)".into());
        }
    }
}

#[cfg(test)]
mod tls_pass_through_tests {
    use super::*;

    fn lines(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn import(rules: Value) -> (Vec<String>, Vec<String>) {
        let burp = json!({"proxy": {"ssl_pass_through": {"rules": rules}}});
        let mut notes = Vec::new();
        let hosts = tls_pass_through_from_options(&burp, &mut notes).expect("a section");
        (hosts, notes)
    }

    #[test]
    fn hosts_round_trip_through_burp_rules() {
        let hosts = lines(&["bank.example", "*.pinned.example"]);
        let mut out = json!({});
        let notes = add_tls_pass_through_options(&mut out, &hosts, &Default::default());
        assert!(notes.is_empty(), "{notes:?}");
        let rules = &out["proxy"]["ssl_pass_through"]["rules"];
        assert_eq!(rules[0]["host"], "^bank\\.example$");
        assert_eq!(rules[1]["host"], "^[^.]+\\.pinned\\.example$");
        assert!(rules[0].get("port").is_none(), "every port has no port key");
        let mut notes = Vec::new();
        assert_eq!(tls_pass_through_from_options(&out, &mut notes), Some(hosts));
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// Every kind of line comes back from Burp's rules as it went in.
    #[test]
    fn ports_and_ranges_round_trip_through_burp_rules() {
        let hosts = lines(&[
            "shop.example.test:8443",
            "*.shop.test:8000-8003",
            "10.1.0.0/16",
            "10.1.0.0/16:8443",
            "10.1.1-20.1-127",
            "192.0.2.7:443",
            "fd00::/8",
            "[fd00::/8]:8443",
            "*:8443",
        ]);
        let mut out = json!({});
        let notes = add_tls_pass_through_options(&mut out, &hosts, &Default::default());
        assert!(notes.is_empty(), "{notes:?}");
        let rules = &out["proxy"]["ssl_pass_through"]["rules"];
        assert_eq!(rules[0]["host"], "^shop\\.example\\.test$");
        assert_eq!(rules[0]["port"], "^8443$");
        assert_eq!(rules[1]["port"], "^(8000|8001|8002|8003)$");
        assert_eq!(rules[2]["host"], "10.1.0.0/16");
        assert!(rules[2].get("port").is_none());
        assert_eq!(rules[3]["host"], "10.1.0.0/16");
        assert_eq!(rules[3]["port"], "^8443$");
        assert_eq!(rules[4]["host"], "10.1.1-20.1-127");
        assert_eq!(rules[5]["host"], "192.0.2.7");
        assert_eq!(rules[6]["host"], "fd00::/8");
        assert_eq!(rules[7]["host"], "fd00::/8");
        assert!(rules[8].get("host").is_none(), "every host has no host key");
        let mut notes = Vec::new();
        assert_eq!(tls_pass_through_from_options(&out, &mut notes), Some(hosts));
        // Nothing is left out or read as less; only Burp's way with a
        // port is named.
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("does not apply"));
        // A line that cannot be read tunnels nothing and is not written.
        let mut out = json!({});
        let notes =
            add_tls_pass_through_options(&mut out, &lines(&["bank example"]), &Default::default());
        assert_eq!(out["proxy"]["ssl_pass_through"]["rules"], json!([]));
        assert_eq!(notes.len(), 1, "{notes:?}");
    }

    /// A wide range of ports is not written as tens of thousands of
    /// alternatives: all ports are no port rule, and a range past the
    /// limit is left out with a note, not written as more or less.
    #[test]
    fn a_wide_range_of_ports_is_every_port_or_left_out() {
        let hosts = lines(&[
            "*:1-65535",
            "a.example:1-65535",
            "b.example:8000-8999",
            "c.example:8000-9000",
            "d.example:2-65535",
        ]);
        let mut out = json!({});
        let notes = add_tls_pass_through_options(&mut out, &hosts, &Default::default());
        let rules = out["proxy"]["ssl_pass_through"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 3, "{rules:?}");
        assert!(rules[0].get("host").is_none() && rules[0].get("port").is_none());
        assert_eq!(rules[1]["host"], "^a\\.example$");
        assert!(rules[1].get("port").is_none());
        assert_eq!(rules[2]["host"], "^b\\.example$");
        let port = rules[2]["port"].as_str().unwrap();
        assert_eq!(port.split('|').count(), EXPORTED_PORTS);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("c.example:8000-9000"));
        assert!(notes[1].contains("d.example:2-65535"));
        let mut back = Vec::new();
        assert_eq!(
            tls_pass_through_from_options(&out, &mut back),
            Some(lines(&["*", "a.example", "b.example:8000-8999"]))
        );
    }

    /// The three rules Burp 2026.11.3 wrote for #2069.
    #[test]
    fn the_rules_burp_writes_keep_their_port_and_range() {
        let (hosts, notes) = import(json!([
            {"enabled": true, "host": "^shop\\.example\\.test$", "port": "^8443$",
             "file": "^/a/b.*", "protocol": "https"},
            {"enabled": true, "host": "10.1.0.0/16", "protocol": "any"},
            {"enabled": true, "host": "plain.example", "protocol": "any"}
        ]));
        assert_eq!(
            hosts,
            lines(&["shop.example.test:8443", "10.1.0.0/16", "plain.example"])
        );
        // The rule for one port does not open the others.
        use crate::net::tls_pass::passes;
        assert!(passes(&hosts, "shop.example.test", 8443));
        assert!(!passes(&hosts, "shop.example.test", 443));
        assert!(passes(&hosts, "10.1.9.9", 443));
        assert!(!passes(&hosts, "10.2.0.1", 443));
        // The port is kept, which Burp does not do; said once.
        // `plain.example` is a regex in Burp and one host here.
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("rules[0]") && notes[0].contains("does not apply"));
        assert!(notes[1].contains("rules[2]") && notes[1].contains("alone"));
    }

    #[test]
    fn a_rule_is_never_read_as_more_than_it_says() {
        let (hosts, notes) = import(json!([
            {"enabled": true, "host": "^a\\.example$", "port": "^84.*$"},
            {"enabled": true, "host": "^b\\.example$", "port": "^(443|8443|8444)$"},
            {"enabled": true, "host": "^c\\.example$", "port": "8443"},
            {"enabled": true, "host": "^d\\.example$", "port": "^\\d+$"},
            {"enabled": true, "host": "^e\\.example$", "port": "^0$"},
            {"enabled": true, "host": "^f\\.example$", "protocol": "http"},
            {"enabled": true, "host": "", "port": "^9443$"},
            {"enabled": true, "host": "10.1.0.0/40"},
            {"enabled": true, "host": "^g\\.example$", "port": "^443|8443$"}
        ]));
        assert_eq!(
            hosts,
            lines(&[
                "b.example:443",
                "b.example:8443-8444",
                "c.example:8443",
                "*:9443",
                "g.example:443",
                "g.example:8443"
            ])
        );
        let named = |i: usize| {
            notes
                .iter()
                .filter(|n| n.contains(&format!("rules[{i}]")))
                .count()
        };
        assert_eq!(
            [
                named(0),
                named(1),
                named(2),
                named(3),
                named(4),
                named(5),
                named(6),
                named(7)
            ],
            [1, 1, 1, 1, 1, 1, 0, 1],
            "{notes:?}"
        );
        // Burp's way with a port is named once, at the first rule read.
        let said = |n: &&String| n.contains("does not apply");
        assert_eq!(notes.iter().filter(said).count(), 1, "{notes:?}");
        assert!(notes.iter().find(said).unwrap().contains("rules[1]"));
        assert!(notes.iter().all(|n| !n.contains("every port")));
    }

    #[test]
    fn unusable_rules_are_named_and_absent_sections_change_nothing() {
        assert_eq!(
            tls_pass_through_from_options(&json!({"proxy": {}}), &mut Vec::new()),
            None
        );
        let burp = json!({"project_options": {"proxy": {"ssl_pass_through": {
            "apply_to_out_of_scope_items": true,
            "automatically_add_entries_on_client_ssl_negotiation_failure": false,
            "rules": [
                {"enabled": true, "host": "^a\\.example$", "port": "^8443$"},
                {"enabled": false, "host": "^off\\.example$"},
                {"enabled": true, "host": "^(a|b)\\.example$"},
                {"enabled": true, "host": "^.*\\.wide\\.example$"},
                {"enabled": true, "host": "^\\d+\\.example$"},
                {"enabled": true, "host": "^.*$"},
                {"enabled": true, "host": ".*\\.example\\.com.*"}
            ]
        }}}});
        let mut notes = Vec::new();
        assert_eq!(
            tls_pass_through_from_options(&burp, &mut notes),
            Some(lines(&["a.example:8443", "*.wide.example"]))
        );
        assert_eq!(notes.len(), 5, "{notes:?}");
        assert!(notes[0].contains("rules[0]") && notes[0].contains("does not apply"));
        assert!(notes[1].contains("rules[2]"));
        assert!(notes[2].contains("rules[4]"));
        assert!(notes[3].contains("rules[5]"));
        assert!(notes[4].contains("rules[6]"));
    }
}

#[cfg(test)]
mod sequencer_option_tests {
    use super::*;
    use webprobe_support::seq_bits::Settings;

    /// Burp 2026.11.3's default `sequencer` section.
    fn burp_default() -> Value {
        json!({
            "live_capture": {"ignore_abnormal_length_tokens": true, "max_length_deviation": 5, "num_threads": 5, "throttle": 0},
            "token_analysis": {"compression": true, "correlation": true, "count": true, "fips_long_run": true,
                "fips_monobit": true, "fips_poker": true, "fips_runs": true, "spectral": true, "transitions": true},
            "token_handling": {"base_64_decode_before_analyzing": false, "pad_short_tokens_at": "start", "pad_with": "0"}
        })
    }

    #[test]
    fn the_defaults_write_burps_default_section_and_read_back() {
        let mut out = json!({});
        add_sequencer_options(&mut out, &Settings::default(), true);
        assert_eq!(out["sequencer"], burp_default());
        let mut settings = Settings {
            spectral: false,
            pad_at_end: true,
            ..Settings::default()
        };
        let (mut ignore, mut notes) = (false, Vec::new());
        assert!(apply_sequencer_options(
            &out,
            &mut settings,
            &mut ignore,
            &mut notes
        ));
        assert_eq!(settings, Settings::default());
        assert!(ignore && notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn changed_values_apply_and_unusable_ones_are_named() {
        let burp = json!({"project_options": {"sequencer": {
            "live_capture": {"num_threads": 10},
            "token_analysis": {"spectral": false, "count": "yes"},
            "token_handling": {"base_64_decode_before_analyzing": true, "pad_short_tokens_at": "end", "pad_with": "ab"}
        }}});
        let mut settings = Settings::default();
        let (mut ignore, mut notes) = (true, Vec::new());
        assert!(apply_sequencer_options(
            &burp,
            &mut settings,
            &mut ignore,
            &mut notes
        ));
        assert!(
            !settings.spectral && settings.count && settings.base64_decode && settings.pad_at_end
        );
        assert_eq!(settings.pad_byte, b'0');
        // The live capture numbers are `tool_settings`' to read.
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(!apply_sequencer_options(
            &json!({}),
            &mut settings,
            &mut ignore,
            &mut notes
        ));
    }
}

#[cfg(test)]
mod macro_tests {
    use super::*;

    /// #2158: a step is sent to the server of its URL, also when its Host header
    /// names another one, and goes back to Burp with that URL. A word that is
    /// not known and a step without a request are named.
    #[test]
    fn a_macro_item_is_sent_to_the_server_of_its_url() {
        let item = |url: &str, host: &str| json!({"url": url, "request": format!("GET /a HTTP/1.1\r\nHost: {host}\r\n\r\n")});
        let read = |items: Vec<Value>| {
            let (mut macros, mut notes) = (Vec::new(), Vec::new());
            let file = json!({"macros": [{"description": "m", "items": items}]});
            apply_macros(&file, &mut macros, &mut notes);
            let steps = crate::macros::parse(&macros[0].request);
            (steps, notes, export_macros(&macros))
        };
        for (url, host) in [
            ("http://a.test/a", "A.test"),
            ("http://a.test:80/a?b", "a.test"),
            ("https://a.test/a", "a.test:443"),
            ("http://[::1]:8080/a", "[::1]:8080"),
        ] {
            let (steps, notes, _) = read(vec![item(url, host)]);
            assert_eq!((steps.len(), &steps[0].to), (1, &None), "{url}");
            assert!(notes.is_empty(), "{notes:?}");
        }
        for (url, host, port, https) in [
            ("http://a.test:8080/a", "a.test", 8080, false),
            ("https://a.test/a", "b.test", 443, true),
            ("http://a.test:443/a", "a.test:443", 443, false),
        ] {
            let (steps, notes, out) = read(vec![item(url, host)]);
            assert!(notes.is_empty(), "{notes:?}");
            let goes = crate::net::step_target(&steps[0], &steps[0].request);
            assert_eq!(goes, ("a.test".to_string(), port, https));
            assert_eq!(out["macros"][0]["items"][0]["url"], url);
        }
        let mut odd = item("http://a.test/a", "a.test");
        odd["request_parameters"] =
            json!([{"name": "p", "type": "url", "parameter_handling": "moon"}]);
        let (steps, notes, _) = read(vec![odd, json!({"url": "http://a.test/"})]);
        assert_eq!((steps.len(), notes.len()), (1, 2), "{notes:?}");
        assert!(
            notes[0].contains("moon") && notes[1].contains("no request"),
            "{notes:?}"
        );
    }

    /// Burp 2026.7.3's own export: item 2 derives csrf from response 1 and
    /// presets user=bob, and does not use the cookie jar.
    #[test]
    fn burps_macro_export_loads_and_saves_back_in_its_shape() {
        let text = include_str!(
            "../../../qa/burp-captures-2026-12-09/macro/project-options-with-macro.json"
        );
        let json: Value = serde_json::from_str(text).unwrap();
        let burp = json.pointer("/project_options/sessions/macros").unwrap();
        let (mut macros, mut notes) = (Vec::new(), Vec::new());
        apply_macros(burp, &mut macros, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(macros.len(), 1);
        assert_eq!(macros[0].name, "Macro 1");
        let steps = crate::macros::parse(&macros[0].request);
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[1].derive, [("csrf".to_string(), None)]);
        assert_eq!(steps[1].preset, [("user".to_string(), "bob".to_string())]);
        assert!(!steps[1].use_cookies && steps[1].accept_cookies && steps[0].use_cookies);

        let out = export_macros(&macros);
        let (ours, theirs) = (&out["macros"][0]["items"], &burp["macros"][0]["items"]);
        for i in 0..2 {
            for key in [
                "method",
                "url",
                "request",
                "use_request_cookies",
                "accept_response_cookies",
                "request_parameters",
                "custom_parameters",
            ] {
                assert_eq!(ours[i][key], theirs[i][key], "item {i} {key}");
            }
        }
        assert_eq!(out["macros"][0]["description"], "Macro 1");
    }

    /// #1770: custom parameters in all of Burp's forms, from its own export:
    /// they find what Burp's own run of the macro sent
    /// (qa/burp-captures-2026-12-24/macro-custom-params/notes.md).
    #[test]
    fn burps_custom_parameters_load_work_and_save_back() {
        use crate::macros::{Answer, parse, prepare_with};
        let text = include_str!(
            "../../../qa/burp-captures-2026-12-24/macro-custom-params/project-options.json"
        );
        let json: Value = serde_json::from_str(text).unwrap();
        let burp = json.pointer("/project_options/sessions/macros").unwrap();
        let (mut macros, mut notes) = (Vec::new(), Vec::new());
        apply_macros(burp, &mut macros, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");

        let items = &burp["macros"][0]["items"];
        let steps = parse(&macros[0].request);
        let response = items[0]["response"].as_str().unwrap().as_bytes().to_vec();
        let answer = Answer::of(&steps[0], response);
        let (sent, _) = prepare_with(&steps[1], &[Some(&answer)]);
        let sent = String::from_utf8(sent).unwrap();
        // The hex digits' case is the encoder's own.
        assert_eq!(
            sent.split("\r\n\r\n").nth(1).unwrap().to_lowercase(),
            "byexpr=tok-1234-abcd&bypos=ab%2b99&byregex=hdr&plain=hdr-5678"
        );

        // Burp also writes the numbers and texts its chosen modes leave out.
        let used = |entry: &Value| {
            let mut entry = entry.clone();
            if entry["start_at_mode"] == "after_expression" {
                entry["start_af_offset"] = json!(-1);
            }
            if entry["end_mode"] == "at_delimiter" {
                entry["end_at_fixed_length"] = json!(-1);
            }
            entry
        };
        let out = export_macros(&macros);
        let ours = &out["macros"][0]["items"][0]["custom_parameters"];
        let theirs = items[0]["custom_parameters"].as_array().unwrap();
        assert_eq!(theirs.len(), 4);
        for (ours, theirs) in ours.as_array().unwrap().iter().zip(theirs) {
            assert_eq!(ours, &used(theirs));
        }

        // Burp takes no expression without a group.
        let bare = crate::macros::Capture::expression("t", "[0-9]+");
        let entry = macro_params::capture_json(&bare);
        assert_eq!(entry["regular_expression"], "([0-9]+)");
        let mut entry = used(&theirs[2]);
        entry["regular_expression"] = json!("(?<=a)(b)");
        assert!(macro_params::capture_from(&entry).is_err());
        entry["extract_mode"] = json!("moon");
        let why = macro_params::capture_from(&entry).unwrap_err().to_string();
        assert!(why.contains("moon"), "{why}");
    }

    /// The 3-item capture: Response 2 is index 1, Response 1 is index 0
    /// and written without the key.
    #[test]
    fn prior_response_indexes_follow_burp() {
        let text = include_str!(
            "../../../qa/burp-captures-2026-12-09/macro/project-options-macro2-priorindex.json"
        );
        let json: Value = serde_json::from_str(text).unwrap();
        let burp = json.pointer("/project_options/sessions/macros").unwrap();
        let (mut macros, mut notes) = (Vec::new(), Vec::new());
        apply_macros(burp, &mut macros, &mut notes);
        let out = export_macros(&macros);
        for (m, ours) in burp["macros"]
            .as_array()
            .unwrap()
            .iter()
            .zip(out["macros"].as_array().unwrap())
        {
            for (theirs_item, our_item) in m["items"]
                .as_array()
                .unwrap()
                .iter()
                .zip(ours["items"].as_array().unwrap())
            {
                let pick = |v: &Value| -> Vec<(String, Option<u64>)> {
                    v["request_parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|p| p["parameter_handling"] == "derive_from_prior_response")
                        .map(|p| {
                            (
                                p["name"].as_str().unwrap().to_string(),
                                p["prior_response_index"].as_u64(),
                            )
                        })
                        .collect()
                };
                assert_eq!(pick(our_item), pick(theirs_item));
            }
        }
    }
}

#[cfg(test)]
mod connections_tests {
    use super::*;
    use webprobe_upstream::upstream::{UpstreamConfig, UpstreamKind, UpstreamRule};

    /// Not a real credential: a fixture value only.
    const FIXTURE_PASSWORD: &str = "fixture-only";

    fn http(host: &str, port: &str, user: &str) -> UpstreamConfig {
        UpstreamConfig {
            kind: UpstreamKind::Http,
            host: host.into(),
            port: port.into(),
            username: user.into(),
            password: if user.is_empty() {
                String::new()
            } else {
                FIXTURE_PASSWORD.into()
            },
            ..Default::default()
        }
    }

    #[test]
    fn upstream_rules_and_socks_round_trip_in_burps_shape() {
        let rules = vec![
            UpstreamRule {
                enabled: true,
                destination: "*.internal".into(),
                config: UpstreamConfig {
                    login: ProxyLogin::Basic,
                    ..http("10.0.0.1", "3128", "alice")
                },
            },
            UpstreamRule {
                enabled: false,
                destination: "direct.example".into(),
                config: UpstreamConfig::default(),
            },
        ];
        let socks = UpstreamConfig {
            kind: UpstreamKind::Socks5,
            host: "127.0.0.1".into(),
            port: "1080".into(),
            bypass: vec!["localhost".into(), "*.int.test".into()],
            ..Default::default()
        };
        let mut notes = Vec::new();
        let json = export_connections(&rules, &socks, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let first = &json["upstream_proxy"]["servers"][0];
        assert_eq!(first["proxy_port"], 3128);
        assert_eq!(first["auth_type"], "basic");
        assert_eq!(json["upstream_proxy"]["servers"][1]["proxy_host"], "");
        assert_eq!(json["socks_proxy"]["use_proxy"], true);
        assert_eq!(json["socks_proxy"]["dns_over_socks"], true);
        assert_eq!(
            json["socks_proxy"]["host_bypass_list"],
            json!(["localhost", "*.int.test"])
        );

        let (mut r2, mut g2) = (Vec::new(), UpstreamConfig::default());
        apply_connections(&json, &mut r2, &mut g2, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(export_connections(&r2, &g2, &mut notes), json);

        // A global HTTP proxy is Burp's last `*` server.
        let json = export_connections(&[], &http("proxy", "8888", ""), &mut notes);
        let last = &json["upstream_proxy"]["servers"][0];
        assert_eq!(
            (
                last["destination_host"].as_str(),
                last["auth_type"].as_str()
            ),
            (Some("*"), Some("none"))
        );
        apply_connections(&json, &mut r2, &mut g2, &mut notes);
        assert_eq!(r2.len(), 1);
        assert_eq!(g2.kind, UpstreamKind::None);
    }

    /// #2412: a login that waits for the proxy to ask still does after it was
    /// written as Burp's options and read back, and who takes the file to Burp
    /// is told.
    #[test]
    fn a_login_as_the_proxy_asks_comes_back_as_one() {
        for login in ProxyLogin::ALL {
            let config = UpstreamConfig {
                login,
                ..http("proxy", "8888", "alice")
            };
            let rule = UpstreamRule {
                enabled: true,
                destination: "*.a.test".into(),
                config: config.clone(),
            };
            let mut notes = Vec::new();
            let json = export_connections(std::slice::from_ref(&rule), &config, &mut notes);
            // The rule, and the global proxy as a last server.
            assert_eq!(notes.len(), if login.is_ask() { 2 } else { 0 }, "{notes:?}");
            let (mut rules, mut global) = (Vec::new(), UpstreamConfig::default());
            apply_connections(&json, &mut rules, &mut global, &mut Vec::new());
            let logins: Vec<ProxyLogin> = rules.iter().map(|r| r.config.login).collect();
            assert_eq!(logins, [login, login]);
        }
    }

    /// #1862: the domain of an NTLM login is kept, and each server its login.
    #[test]
    fn an_upstream_server_keeps_its_login_and_its_domain() {
        let server = |auth: &str, user: &str, domain: &str| {
            json!({"enabled": true, "destination_host": "*", "proxy_host": "p", "proxy_port": 8080,
                   "auth_type": auth, "username": user, "password": FIXTURE_PASSWORD, "domain": domain})
        };
        let read = |sv: Value| {
            let (mut rules, mut global, mut notes) =
                (Vec::new(), UpstreamConfig::default(), Vec::new());
            let connections = json!({"upstream_proxy": {"servers": [sv]}});
            apply_connections(&connections, &mut rules, &mut global, &mut notes);
            assert!(notes.is_empty(), "{notes:?}");
            // It goes back to Burp as it came.
            let out = export_connections(&rules, &global, &mut notes);
            (
                rules[0].config.clone(),
                out["upstream_proxy"]["servers"][0].clone(),
            )
        };
        let login = |auth: &str, user: &str| read(server(auth, user, "CORP")).0;
        for (auth, own) in [
            ("NTLM_V2", ProxyLogin::Ntlm),
            ("NTLM_V1", ProxyLogin::NtlmV1),
        ] {
            let (config, back) = read(server(auth, "alice", "CORP"));
            assert_eq!(config.login, own);
            assert_eq!(
                webprobe_upstream::ntlm::split_user(&config.username),
                ("CORP".to_string(), "alice".to_string()),
                "the login the proxy's NTLM answer is made from"
            );
            for (key, value) in [
                ("auth_type", auth),
                ("username", "alice"),
                ("domain", "CORP"),
            ] {
                assert_eq!(back[key], value, "{key}");
            }
        }
        // A domain the username has already is not put there twice.
        assert_eq!(login("NTLM_V2", "CORP\\alice").username, "CORP\\alice");
        assert_eq!(login("NTLM_V2", "alice@corp").username, "alice@corp");
        for (auth, own) in [("digest", ProxyLogin::Digest), ("basic", ProxyLogin::Basic)] {
            let (config, back) = read(server(auth, "alice", "CORP"));
            assert_eq!((config.username.as_str(), config.login), ("alice", own));
            assert_eq!(back["auth_type"], auth);
        }
    }

    #[test]
    fn placeholders_and_unsupported_settings_are_reported() {
        let json = serde_json::json!({
            "upstream_proxy": {"servers": [
                {"enabled": true, "destination_host": "*", "proxy_host": "p", "proxy_port": 8080,
                 "auth_type": "NTLM_V2", "username": "u", "password": PROMPT_FOR_PASSWORD}
            ]},
            "socks_proxy": {"use_proxy": true, "host": "s", "port": 1080, "dns_over_socks": false,
                            "username": "u", "password": format!("{ENCRYPTED_PREFIX}abc"),
                            "host_bypass_list": ["x", {"host": "y"}]},
            "platform_authentication": {"credentials": [{"destination_host": "h"}]}
        });
        let (mut rules, mut global, mut notes) =
            (Vec::new(), UpstreamConfig::default(), Vec::new());
        apply_connections(&json, &mut rules, &mut global, &mut notes);
        assert_eq!(rules[0].config.password, "");
        assert_eq!(global.password, "");
        assert_eq!(global.kind, UpstreamKind::Socks5);
        assert_eq!(notes.len(), 4, "{notes:?}");
        // Platform authentication is read on its own: rows are kept, a
        // placeholder password is emptied, an unknown kind is noted.
        let conn = serde_json::json!({"platform_authentication": {"credentials": [
            {"destination_host": "h", "username": "u", "password": PROMPT_FOR_PASSWORD},
            {"destination_host": "n", "auth_type": "NTLM_V2", "username": "u", "password": "p"},
            {"destination_host": "k", "auth_type": "kerberos", "username": "u", "password": "p"}
        ]}});
        let mut auth_notes = Vec::new();
        let auth = platform_auth_from_connections(&conn, &mut auth_notes).unwrap();
        assert_eq!(auth.credentials.len(), 3);
        assert_eq!(auth.credentials[0].password, "");
        assert_eq!(auth_notes.len(), 2, "{auth_notes:?}");
        let out = export_platform_auth(&auth);
        assert_eq!(out["credentials"][1]["auth_type"], "NTLM_V2");
        assert_eq!(out["do_platform_authentication"], true);
        let shared = Shared::in_memory();
        apply_platform_auth_options(
            &serde_json::json!({"project_options": {"connections": conn}}),
            &shared,
            &mut auth_notes,
        );
        assert_eq!(crate::net::platform_auth::settings(&shared), auth);
        assert_eq!(
            config_password(FIXTURE_PASSWORD, "x", &mut notes),
            FIXTURE_PASSWORD
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::ListenerSpec;

    /// `connections.timeouts` is read from either place Burp puts it and
    /// written back in Burp's key names.
    #[test]
    fn traffic_logging_round_trips_through_a_project_options_file() {
        let mut logging = crate::traffic_log::TrafficLogging::default();
        logging.requests.all_tools = "/tmp/requests.log".into();
        logging.responses.scanner = "/tmp/scanner.log".into();
        let mut out = json!({});
        add_traffic_logging_options(&mut out, &logging);
        assert_eq!(
            out["misc"]["logging"]["requests"]["all_tools"],
            "/tmp/requests.log"
        );
        assert_eq!(out["misc"]["logging"]["responses"]["burp_ai"], "");
        let mut notes = Vec::new();
        assert_eq!(
            traffic_logging_from_options(&out, &mut notes),
            Some(logging.clone())
        );
        let nested = json!({"project_options": out});
        assert_eq!(
            traffic_logging_from_options(&nested, &mut notes),
            Some(logging)
        );
        assert_eq!(
            traffic_logging_from_options(&json!({"misc": {}}), &mut notes),
            None
        );
        assert!(notes.is_empty(), "{notes:?}");
        traffic_logging_from_options(&json!({"misc": {"logging": {"requests": 4}}}), &mut notes);
        assert_eq!(notes.len(), 1, "{notes:?}");
    }

    #[test]
    fn hostname_resolution_round_trips_through_a_project_options_file() {
        use webprobe_support::dns::HostnameOverride;
        let rows = vec![
            HostnameOverride {
                enabled: true,
                hostname: "app.example".into(),
                ip_address: "127.0.0.1".into(),
            },
            HostnameOverride {
                enabled: false,
                hostname: "six.example".into(),
                ip_address: "::1".into(),
            },
        ];
        let mut out = json!({});
        add_hostname_resolution_options(&mut out, &rows);
        assert_eq!(
            out["dns"]["hostname_resolution"][0]["ip_address"],
            "127.0.0.1"
        );
        let mut notes = Vec::new();
        assert_eq!(
            hostname_resolution_from_options(&out, &mut notes),
            Some(rows.clone())
        );
        let nested = json!({"project_options": out});
        assert_eq!(
            hostname_resolution_from_options(&nested, &mut notes),
            Some(rows)
        );
        assert!(notes.is_empty(), "{notes:?}");
        // No list: nothing to apply. An unusable row is left out and noted.
        assert_eq!(
            hostname_resolution_from_options(&json!({"dns": {}}), &mut notes),
            None
        );
        let odd = json!({"dns": {"hostname_resolution": [
            {"enabled": true, "hostname": "a.example", "ip_address": "nowhere"},
            {"enabled": true, "hostname": "b.example", "ip_address": "10.0.0.2"}
        ]}});
        let read = hostname_resolution_from_options(&odd, &mut notes).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].hostname, "b.example");
        assert_eq!(notes.len(), 1, "{notes:?}");
    }

    #[test]
    fn connection_timeouts_round_trip_through_a_project_options_file() {
        let mut notes = Vec::new();
        let json = json!({"project_options": {"connections": {"timeouts": {
            "connect_timeout": 15000, "normal_timeout": 0, "open_ended_response_timeout": 2000,
            "domain_name_resolution_timeout": 300000, "failed_domain_name_resolution_timeout": 60000
        }}}});
        let t = timeouts_from_options(&json, &mut notes).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(t.connect_timeout, 15000);
        assert_eq!(t.normal_timeout, 0);
        assert_eq!(t.open_ended_response_timeout, 2000);
        let mut out = json!({});
        add_timeouts_options(&mut out, &t);
        assert_eq!(timeouts_from_options(&out, &mut notes), Some(t));
        assert_eq!(
            timeouts_from_options(&json!({"connections": {}}), &mut notes),
            None
        );
        timeouts_from_options(&json!({"connections": {"timeouts": 5}}), &mut notes);
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn project_options_are_nested_and_printed_as_burp_writes_them() {
        let mut v = json!({"http": {"http2": {"enable_http2": true}}, "sessions": {"cookie_jar": {}},
            "project_options": {"sessions": {"macros": {"macros": []}}}, "proxy": {"x": []}});
        nest_project_options(&mut v);
        assert_eq!(
            v,
            json!({"project_options": {"http": {"http2": {"enable_http2": true}},
                "sessions": {"cookie_jar": {}, "macros": {"macros": []}}}, "proxy": {"x": []}})
        );
        assert_eq!(
            burp_json(&json!({"b": [1, "two"], "a": {"k": ""}, "c": [], "d": {}})),
            "{\n    \"a\":{\n        \"k\":\"\"\n    },\n    \"b\":[\n        1,\n        \"two\"\n    ],\n    \"c\":[],\n    \"d\":{}\n}"
        );
        assert_eq!(
            select_paths_or_all(&v, &["no.such.path".to_string()]),
            v,
            "a path that names nothing gives the whole document, as Burp"
        );
    }

    #[test]
    fn select_paths_keeps_named_sub_trees_nested() {
        let all = export_project_options(&ProxyListener::default(), &HttpOptions::default());
        assert_eq!(select_paths(&all, &[]), all);
        let one = select_paths(&all, &["http.http2.enable_http2".to_string()]);
        assert_eq!(one, json!({"http": {"http2": {"enable_http2": true}}}));
        let two = select_paths(
            &all,
            &[
                "proxy".to_string(),
                "http.http2".to_string(),
                "no.such".to_string(),
            ],
        );
        assert_eq!(two["proxy"], all["proxy"]);
        assert_eq!(two["http"]["http2"], all["http"]["http2"]);
        assert!(two.get("no").is_none());
    }

    /// The API defaults are Burp's: loopback only, port 1337, API key
    /// required (insecure_mode false).
    #[test]
    fn api_defaults_match_burp() {
        let api = ApiConfig::default();
        assert!(!api.enabled);
        assert_eq!(api.listen_mode, "loopback_only");
        assert_eq!(api.port, 1337);
        assert!(!api.insecure_mode);
    }

    /// The proxy listener defaults are Burp's: 127.0.0.1:8080, running.
    #[test]
    fn proxy_listener_defaults_match_burp() {
        let l = ProxyListener::default();
        assert_eq!(l.port, 8080);
        assert!(l.running);
        assert_eq!(l.listen_mode, "loopback_only");
    }

    /// The project options JSON has Burp's proxy.request_listeners and
    /// http.http2 shapes and round-trips.
    #[test]
    fn project_options_round_trip() {
        let listener = ProxyListener {
            port: 8081,
            running: true,
            listen_mode: "all_interfaces".to_string(),
            http2: false,
            others: vec![
                ListenerSpec::new("127.0.0.1", 8082),
                ListenerSpec {
                    enabled: false,
                    http2: false,
                    ..ListenerSpec::new("192.0.2.7", 8083)
                },
            ],
            extras: Vec::new(),
        };
        let http = HttpOptions {
            http2_enabled: false,
            keep_alive: true,
        };
        let json = export_project_options(&listener, &http);
        assert_eq!(
            json["proxy"]["request_listeners"][0]["listener_port"],
            json!(8081)
        );
        assert_eq!(
            json["proxy"]["request_listeners"][0]["running"],
            Value::Bool(true)
        );
        assert_eq!(json["http"]["http2"]["enable_http2"], Value::Bool(false));
        assert_eq!(
            json["http"]["http1"]["enable_keep_alive"],
            Value::Bool(true)
        );
        let mut back = ProxyListener::default();
        let mut back_http = HttpOptions::default();
        let mut notes = Vec::new();
        apply_project_options(&json, &mut back, &mut back_http, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(back, listener);
        assert_eq!(back_http, http);
    }

    /// Burp's project option `http.http2.enable_http2` is read from the
    /// project options JSON (S-05).
    #[test]
    fn http2_enable_setting_is_read_from_project_options() {
        let json = json!({"http": {"http2": {"enable_http2": false}}});
        let mut listener = ProxyListener::default();
        let mut http = HttpOptions::default();
        let mut notes = Vec::new();
        apply_project_options(&json, &mut listener, &mut http, &mut notes);
        assert!(!http.http2_enabled, "off is applied");
        assert!(notes.is_empty(), "http is a supported section: {notes:?}");

        // A file without the key leaves the default (on) alone.
        let mut http = HttpOptions::default();
        apply_project_options(
            &json!({"http": {"http1": {"enable_keep_alive": false}}}),
            &mut listener,
            &mut http,
            &mut notes,
        );
        assert!(http.http2_enabled);
    }

    /// Unknown sections are noted; scan-configuration sections are skipped
    /// without a note (R-11's model owns them).
    #[test]
    fn import_ignores_unknown_and_scan_config_sections() {
        let json = json!({
            "dashboard": {"layout": {}},
            "target": {"scope": {"include": []}},
            "scanner": {"issues_reported": {"SQL injection": false}},
            "crawler": {"crawl_limits": {"maximum_unique_locations": 5}},
            "proxy": {"request_listeners": [{"listener_port": 9090}]},
        });
        let mut listener = ProxyListener::default();
        let mut http = HttpOptions::default();
        let mut notes = Vec::new();
        apply_project_options(&json, &mut listener, &mut http, &mut notes);
        assert_eq!(listener.port, 9090);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("dashboard"));
    }

    /// `target.scope` in Burp's key names: advanced rules as they are, and
    /// a simple prefix as a rule that matches from the start of the URL.
    #[test]
    fn scope_is_read_from_and_written_to_target_scope() {
        let mut notes = Vec::new();
        assert!(scope_from_options(&json!({"proxy": {}}), &mut notes).is_none());
        let advanced = json!({"target": {"scope": {
            "advanced_mode": true,
            "include": [{"enabled": true, "protocol": "https", "host": "^a\\.test$", "port": "^8443$", "file": "^/app.*"}, 7],
            "exclude": [{"enabled": true, "protocol": "any", "host": "", "port": "", "file": "logout"},
                        {"enabled": true, "protocol": "gopher", "host": "x"}],
        }}});
        let scope = scope_from_options(&advanced, &mut notes).unwrap();
        assert!(scope.advanced_mode());
        assert!(scope.in_scope("https://a.test:8443/app/x"));
        assert!(!scope.in_scope("https://a.test:8443/app/logout"));
        assert!(!scope.in_scope("https://a.test/app/x"));
        assert_eq!(scope.advanced_rules().len(), 3);
        assert!(
            scope.advanced_rules()[2].enabled,
            "unknown protocol: kept, not dropped"
        );
        // With an include that admits everything, the exclude with the
        // unknown protocol still excludes its host over http and https.
        let wide = json!({"target": {"scope": {
            "advanced_mode": true,
            "include": [{"enabled": true, "protocol": "any"}],
            "exclude": [{"enabled": true, "protocol": "gopher", "host": "^x$"}],
        }}});
        let wide = scope_from_options(&wide, &mut Vec::new()).unwrap();
        assert!(wide.in_scope("https://y/") && !wide.in_scope("https://x/"));
        // J1b: includes were listed and none could be read: the section is
        // ignored (the scope stays as it was), never "no includes".
        for bad in [
            json!({"advanced_mode": true, "include": [{"enabled": true, "host": 7}]}),
            json!({"advanced_mode": false, "include": [{"enabled": true}]}),
            json!({"include": [7]}),
            json!({"include": "x"}),
        ] {
            let mut notes = Vec::new();
            let got = scope_from_options(&json!({"target": {"scope": bad}}), &mut notes);
            assert!(got.is_none(), "{bad}");
            assert!(
                notes.iter().any(|n| n.contains("none could be read")),
                "{notes:?}"
            );
        }
        // One readable include next to an unreadable one is kept.
        let mixed = json!({"target": {"scope": {"advanced_mode": true, "include": [
            {"enabled": true, "host": 7}, {"enabled": true, "host": "^a\\.test$"}]}}});
        let mixed = scope_from_options(&mixed, &mut Vec::new()).unwrap();
        assert!(mixed.in_scope("https://a.test/") && !mixed.in_scope("https://other.test/"));
        assert!(!wide.in_scope("http://x/"));
        assert_eq!(notes.len(), 2, "{notes:?}");
        // What is written reads back as the same rules.
        let mut out = json!({});
        add_scope_options(&mut out, &scope);
        let back = scope_from_options(&out, &mut Vec::new()).unwrap();
        assert_eq!(back.advanced_rules(), scope.advanced_rules());
        assert_eq!(out["target"]["scope"]["include"][0]["protocol"], "https");

        let simple = json!({"target": {"scope": {
            "advanced_mode": false,
            "include": [{"enabled": true, "prefix": "https://shop.test/app", "include_subdomains": false},
                        {"enabled": true, "prefix": "http://corp.test/", "include_subdomains": true},
                        {"enabled": true}],
            "exclude": [{"enabled": false, "prefix": "https://shop.test/app/admin"}],
        }}});
        let mut notes = Vec::new();
        let scope = scope_from_options(&simple, &mut notes).unwrap();
        assert!(!scope.advanced_mode());
        assert!(scope.in_scope("https://shop.test/app/cart"));
        assert!(
            !scope.in_scope("https://evil.test/?u=https://shop.test/app"),
            "a prefix, not a substring"
        );
        assert!(scope.in_scope("http://intra.corp.test/x") && scope.in_scope("http://corp.test/x"));
        assert!(!scope.in_scope("http://notcorp.test/x"));
        assert!(
            scope.in_scope("https://shop.test/app/admin"),
            "the exclude is disabled"
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        // Subdomains are host labels only, and a host-only prefix ends at a
        // host boundary.
        for outside in [
            "http://evil.test/?a=.corp.test/",
            "http://evil.test/.corp.test/",
            "http://a@b.corp.test.evil.test/",
        ] {
            assert!(!scope.in_scope(outside), "{outside}");
        }
        let host_only = json!({"target": {"scope": {"include": [
            {"enabled": true, "prefix": "http://corp.test", "include_subdomains": true}]}}});
        let h = scope_from_options(&host_only, &mut Vec::new()).unwrap();
        assert!(h.in_scope("http://corp.test") && h.in_scope("http://a.corp.test:8080/x"));
        assert!(!h.in_scope("http://corp.test.evil.example/"));
        // #1848: a prefix with no protocol is for both, and as strict about
        // the rest: the page the user left out is not requested.
        let bare = json!({"target": {"scope": {
            "include": [{"prefix": "shop.test", "include_subdomains": true}, {"prefix": "127.0.0.1:8080"}],
            "exclude": [{"prefix": "shop.test/admin"}, {"prefix": "shop.test/go?to=http://a.test/"}],
        }}});
        let mut notes = Vec::new();
        let b = scope_from_options(&bare, &mut notes).unwrap();
        assert_eq!(notes, Vec::<String>::new());
        for inside in [
            "http://shop.test/",
            "https://shop.test",
            "https://a.b.shop.test/x",
            "https://shop.test/go?to=http://b.test/",
            "http://127.0.0.1:8080/x",
        ] {
            assert!(b.in_scope(inside), "{inside}");
        }
        for outside in [
            "http://shop.test/admin",
            "https://shop.test/admin/users",
            "https://shop.test/go?to=http://a.test/",
            "http://shop.test.evil.example/",
            "http://evil.example/?u=http://shop.test/",
            "ftp://shop.test/",
            "http://127.0.0.1:80801/",
        ] {
            assert!(!b.in_scope(outside), "{outside}");
        }
        let mut out = json!({});
        add_scope_options(&mut out, &b);
        assert_eq!(out["target"]["scope"]["include"][0]["prefix"], "shop.test");
        assert_eq!(
            out["target"]["scope"]["include"][0]["include_subdomains"],
            true
        );
        let back = scope_from_options(&out, &mut Vec::new()).unwrap();
        assert!(back.rules() == b.rules());

        // What was read is written back as the same prefixes, and reads back the same.
        let mut out = json!({});
        add_scope_options(&mut out, &scope);
        let inc = &out["target"]["scope"]["include"];
        assert_eq!(inc[0]["prefix"], "https://shop.test/app");
        assert_eq!(inc[1]["prefix"], "http://corp.test/");
        assert_eq!(inc[1]["include_subdomains"], true);
        assert_eq!(
            out["target"]["scope"]["exclude"][0]["prefix"],
            "https://shop.test/app/admin"
        );
        let back = scope_from_options(&out, &mut Vec::new()).unwrap();
        assert!(back.rules() == scope.rules());
        // A literal that matches anywhere and a hand-written regex have no
        // Burp form, and any enabled unexportable rule fails the export
        // closed (#768): no scope section at all, not one missing the rules.
        let own = crate::net::ScopeRules::new(vec![
            crate::net::ScopeRule::include("shop.test", false),
            crate::net::ScopeRule::include("^https://x\\.test/(a|b)", true),
            crate::net::ScopeRule::include("https://y.test/", false),
        ]);
        let mut out = json!({});
        add_scope_options(&mut out, &own);
        assert!(
            out.pointer("/target/scope").is_none(),
            "an unexportable include omits the whole section: {out}"
        );
        let notes = scope_export_notes(&own);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes.iter().all(|n| n.contains("the include rule")),
            "{notes:?}"
        );
    }

    /// #893 item 6 (decided 2026-12-09): a literal exclude that is a URL
    /// start would be a Burp prefix, which excludes less there, so the scope
    /// export fails closed (no section) and the note says why. Includes and
    /// rules read from a Burp prefix mean the same there: no note.
    #[test]
    fn an_anchored_literal_exclude_fails_the_scope_export_closed() {
        use crate::net::{ScopeRule, ScopeRules};
        let literal = |include: bool, pattern: &str| ScopeRule {
            enabled: true,
            include,
            pattern: pattern.into(),
            is_regex: false,
        };
        let scope: ScopeRules = vec![
            literal(true, "https://a.test/"),
            literal(false, "https://a.test/logout"),
        ]
        .into();
        let notes = scope_export_notes(&scope);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("https://a.test/logout"), "{notes:?}");
        assert!(notes[0].contains("keeps its own scope"), "{notes:?}");
        let mut out = json!({});
        add_scope_options(&mut out, &scope);
        assert!(out.pointer("/target/scope").is_none(), "{out}");
        // A rule read from a Burp prefix means the same there: no note, and
        // the section is written.
        let read = scope_from_options(
            &json!({"target": {"scope": {"advanced_mode": false,
                "include": [{"enabled": true, "prefix": "https://a.test/", "include_subdomains": false}],
                "exclude": [{"enabled": true, "prefix": "https://a.test/logout", "include_subdomains": false}]}}}),
            &mut Vec::new(),
        )
        .unwrap();
        assert!(scope_export_notes(&read).is_empty());
        let mut out = json!({});
        add_scope_options(&mut out, &read);
        assert!(out.pointer("/target/scope").is_some(), "{out}");
        assert!(scope_export_notes(&ScopeRules::default()).is_empty());
    }

    /// #768, CEO ruling: an enabled rule with no Burp form fails the scope
    /// export closed (no `target.scope` section) and the notes name it; a
    /// disabled rule is inert and changes nothing.
    #[test]
    fn an_unexportable_rule_omits_the_scope_section() {
        use crate::net::{ScopeRule, ScopeRules};
        let rule = |enabled: bool, include: bool, pattern: &str, is_regex: bool| ScopeRule {
            enabled,
            include,
            pattern: pattern.into(),
            is_regex,
        };
        // A literal that is not a URL start, and a hand-written regex.
        for bad in [
            rule(true, false, "/admin", false),
            rule(true, false, "admin|logout", true),
        ] {
            let scope: ScopeRules = vec![rule(true, true, "https://a.test/", false), bad].into();
            let mut out = json!({});
            add_scope_options(&mut out, &scope);
            assert!(out.pointer("/target/scope").is_none(), "{out}");
            let notes = scope_export_notes(&scope);
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(notes[0].contains("the exclude rule"), "{notes:?}");
            assert!(notes[0].contains("keeps its own scope"), "{notes:?}");
        }
        // An unexportable include fails closed too (CEO ruling): as the only
        // include, dropping it would read as "no includes, everything in
        // scope" in Burp. The note says "include".
        let inc_only: ScopeRules = vec![rule(true, true, "/admin", false)].into();
        let mut out = json!({});
        add_scope_options(&mut out, &inc_only);
        assert!(out.pointer("/target/scope").is_none(), "{out}");
        let notes = scope_export_notes(&inc_only);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("the include rule"), "{notes:?}");
        // A disabled unexportable exclude is inert: the section is written.
        let scope: ScopeRules = vec![
            rule(true, true, "https://a.test/", false),
            rule(false, false, "/admin", false),
        ]
        .into();
        let mut out = json!({});
        add_scope_options(&mut out, &scope);
        let written = out.pointer("/target/scope").expect("section written");
        assert_eq!(written["exclude"], json!([]), "{written}");
        let include = written["include"].as_array().expect("include list");
        assert_eq!(include.len(), 1, "{written}");
        assert_eq!(include[0]["enabled"], json!(true), "{written}");
        assert!(scope_export_notes(&scope).is_empty());
    }

    /// #893: each unexportable rule is named by exactly one note; a blank
    /// rule and an invalid regex match nothing, so they neither fail the
    /// export nor get a note.
    #[test]
    fn each_unexportable_rule_has_one_note_and_inert_rules_have_none() {
        use crate::net::{ScopeRule, ScopeRules};
        let rule = |include: bool, pattern: &str, is_regex: bool| ScopeRule {
            enabled: true,
            include,
            pattern: pattern.into(),
            is_regex,
        };
        let scope: ScopeRules = vec![
            rule(true, "https://a.test/", false),
            rule(false, "/admin", false),
            rule(false, "logout|signout", true),
            rule(true, "/api", false),
        ]
        .into();
        let notes = scope_export_notes(&scope);
        assert_eq!(notes.len(), 3, "{notes:?}");
        for (pattern, kind) in [
            ("\"/admin\"", "exclude"),
            ("\"logout|signout\"", "exclude"),
            ("\"/api\"", "include"),
        ] {
            let named: Vec<_> = notes.iter().filter(|n| n.contains(pattern)).collect();
            assert_eq!(named.len(), 1, "{pattern}: {notes:?}");
            assert!(named[0].contains(&format!("the {kind} rule")), "{named:?}");
        }

        let inert: ScopeRules = vec![
            rule(true, "https://a.test/", false),
            rule(false, "   ", false),
            rule(false, "(unclosed", true),
            rule(true, "", false),
        ]
        .into();
        assert!(scope_export_notes(&inert).is_empty());
        let mut out = json!({});
        add_scope_options(&mut out, &inert);
        let written = out.pointer("/target/scope").expect("section written");
        assert_eq!(
            written["include"].as_array().map(Vec::len),
            Some(1),
            "{written}"
        );
        assert_eq!(written["exclude"], json!([]), "{written}");
    }

    /// #893: an imported advanced scope with no enabled include exports an
    /// empty include list, not the internal never-matching marker.
    #[test]
    fn an_imported_empty_advanced_scope_exports_no_marker_rule() {
        let empty = json!({"target": {"scope": {"advanced_mode": true, "include": [],
            "exclude": [{"enabled": true, "protocol": "any", "host": "^x\\.test$", "port": "", "file": ""}]}}});
        let mut notes = Vec::new();
        let scope = scope_from_options(&empty, &mut notes).unwrap();
        assert!(!scope.in_scope("https://a.test/"));
        let mut out = json!({});
        add_scope_options(&mut out, &scope);
        assert_eq!(
            out["target"]["scope"]["advanced_mode"],
            json!(true),
            "{out}"
        );
        assert_eq!(out["target"]["scope"]["include"], json!([]), "{out}");
        assert_eq!(
            out["target"]["scope"]["exclude"].as_array().map(Vec::len),
            Some(1),
            "{out}"
        );
        assert!(!out.to_string().contains(NEVER_MATCHING), "{out}");
    }

    /// #877: a scope nested under `project_options` is read like the HTTP
    /// settings, and a `target.scope` that is not an object gets a note.
    #[test]
    fn a_nested_scope_is_read_and_a_non_object_scope_is_noted() {
        let nested = json!({"project_options": {"target": {"scope": {"advanced_mode": false,
            "include": [{"enabled": true, "prefix": "https://a.test/", "include_subdomains": false}]}}}});
        let mut notes = Vec::new();
        let scope = scope_from_options(&nested, &mut notes).expect("nested scope read");
        assert!(scope.in_scope("https://a.test/x"), "{notes:?}");
        assert!(!scope.in_scope("https://b.test/x"), "{notes:?}");

        for bad in [
            json!({"target": {"scope": "all"}}),
            json!({"target": {"scope": [1]}}),
        ] {
            let mut notes = Vec::new();
            assert!(scope_from_options(&bad, &mut notes).is_none());
            assert_eq!(
                notes,
                ["target.scope is not an object; the scope is ignored"]
            );
        }
        let mut notes = Vec::new();
        assert!(scope_from_options(&json!({"proxy": {}}), &mut notes).is_none());
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn scope_notes_follow_the_paths_that_keep_the_scope() {
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(paths_select_scope(&[]));
        assert!(paths_select_scope(&p(&["target"])));
        assert!(paths_select_scope(&p(&["target.scope"])));
        assert!(paths_select_scope(&p(&[".target.scope."])));
        assert!(paths_select_scope(&p(&["http", "target.scope.include"])));
        assert!(!paths_select_scope(&p(&["target.proxy"])));
        assert!(!paths_select_scope(&p(&["proxy", "targets"])));

        let all = json!({"target": {"scope": {"include": [], "exclude": []}}, "proxy": {}});
        let notes_for = |paths: &[&str], all: &Value| {
            let paths = p(paths);
            scope_notes_apply(all, &select_paths(all, &paths), &paths)
        };
        assert!(notes_for(&["target.scope"], &all));
        assert!(notes_for(&["target.scope.include"], &all));
        assert!(!notes_for(&["target.scope.missing"], &all));
        assert!(!notes_for(&["proxy"], &all));
        // The scope was left out (fail closed): the notes say why.
        let omitted = json!({"proxy": {}});
        assert!(notes_for(&["target.scope"], &omitted));
        assert!(notes_for(&[], &omitted));
    }

    /// #893 review: a malformed top-level scope does not hide a valid scope
    /// nested under project_options.
    #[test]
    fn a_valid_nested_scope_is_used_when_the_top_level_one_is_malformed() {
        let both = json!({"target": {"scope": "bad"}, "project_options": {"target": {"scope": {
            "include": [{"enabled": true, "prefix": "https://a.test/", "include_subdomains": false}]}}}});
        let mut notes = Vec::new();
        let scope = scope_from_options(&both, &mut notes).expect("nested scope used");
        assert!(scope.in_scope("https://a.test/x"), "{notes:?}");
        assert!(!scope.in_scope("https://b.test/x"), "{notes:?}");
    }

    /// Input that cannot be read must not widen the scope.
    #[test]
    fn an_unreadable_scope_rule_gets_its_own_note() {
        // #855 review: the import drops the generic not-applied line for
        // target.scope, so the precise note must always be there.
        let mixed = json!({"target": {"scope": {"advanced_mode": true, "include": [
            {"enabled": true, "host": 7}, {"enabled": true, "host": "^a\\.test$"}]}}});
        let mut notes = Vec::new();
        let scope = scope_from_options(&mixed, &mut notes).unwrap();
        assert!(
            scope.in_scope("https://a.test/"),
            "the readable rule is kept"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("target.scope.include[0]") && n.contains("ignored")),
            "{notes:?}"
        );
    }

    /// #1848: an exclude that cannot be read never makes the scope wider.
    #[test]
    fn an_unreadable_exclude_rule_does_not_widen_the_scope() {
        let read = |scope: Value| {
            let mut notes = Vec::new();
            let doc = json!({"target": {"scope": scope}});
            assert!(names_scope(&doc));
            (scope_from_options(&doc, &mut notes), notes.join("\n"))
        };
        let include = json!([{"prefix": "https://a.test/"}]);
        for exclude in [json!("x"), json!([7]), json!([{"enabled": true}])] {
            let (scope, notes) = read(json!({"include": include, "exclude": exclude}));
            assert!(scope.is_none(), "{exclude}");
            assert!(
                notes.contains("exclude rule that cannot be read"),
                "{notes}"
            );
        }
        // One that is switched off excludes nothing in any case.
        let off = json!({"include": include, "exclude": [{"enabled": false}]});
        assert!(read(off).0.unwrap().in_scope("https://a.test/x"));
        // What can be read of an advanced rule still limits it.
        let (scope, notes) = read(json!({"advanced_mode": true,
            "include": [{"protocol": "any"}],
            "exclude": [{"protocol": "any", "host": "^a\\.test$", "file": 7}]}));
        let scope = scope.unwrap();
        assert!(!scope.in_scope("https://a.test/x") && scope.in_scope("https://b.test/x"));
        assert!(notes.contains("every value of that field"), "{notes}");
        assert!(!names_scope(
            &json!({"target": {"scope": null}, "proxy": {}})
        ));
    }

    #[test]
    fn an_imported_empty_scope_exports_as_an_empty_include_list() {
        // #768 review: the internal "matches nothing" include is not a rule
        // the operator wrote; leaving target.scope out on export would keep
        // the destination's old scope instead of clearing it.
        let empty = json!({"target": {"scope": {"include": []}}});
        let mut notes = Vec::new();
        let scope = scope_from_options(&empty, &mut notes).unwrap();
        assert!(!scope.in_scope("https://a.test/"));
        let mut out = json!({});
        add_scope_options(&mut out, &scope);
        assert_eq!(out["target"]["scope"]["include"], json!([]));
        assert!(scope_export_notes(&scope).is_empty());
    }

    #[test]
    fn malformed_target_scope_is_refused_not_widened() {
        let mut notes = Vec::new();
        let bad_mode = json!({"target": {"scope": {"advanced_mode": "yes", "include": []}}});
        assert!(scope_from_options(&bad_mode, &mut notes).is_none());
        let bad_field = json!({"target": {"scope": {"advanced_mode": true, "include": [
            {"enabled": true, "protocol": "https", "host": 7, "port": "", "file": ""},
            {"enabled": true, "protocol": "https", "host": "^ok\\.test$"}]}}});
        let scope = scope_from_options(&bad_field, &mut notes).unwrap();
        assert_eq!(scope.advanced_rules().len(), 1);
        assert!(scope.in_scope("https://ok.test/") && !scope.in_scope("https://other.test/"));
        let empty =
            json!({"target": {"scope": {"advanced_mode": true, "include": [], "exclude": []}}});
        let mut notes = Vec::new();
        scope_from_options(&empty, &mut notes).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("no enabled include rule")),
            "{notes:?}"
        );
        // J2: nothing is in scope, in both modes and with only excludes.
        for section in [
            json!({"advanced_mode": true, "include": [], "exclude": []}),
            json!({"advanced_mode": false, "include": [], "exclude": []}),
            json!({"advanced_mode": false, "exclude": [{"enabled": true, "prefix": "https://x.test/"}]}),
            json!({"advanced_mode": true, "include": [{"enabled": false, "host": "^a$"}]}),
        ] {
            let doc = json!({"target": {"scope": section}});
            let got = scope_from_options(&doc, &mut Vec::new()).unwrap();
            assert!(
                !got.in_scope("https://a/") && !got.in_scope("http://other.test/"),
                "{section}"
            );
        }
    }

    /// #877 follow-up: unknown keys in the scope that is read get their
    /// own note; they must not disappear behind #855's exemption for the
    /// applied scope keys.
    #[test]
    fn unknown_scope_keys_are_noted() {
        for doc in [
            json!({"target": {"scope": {
                "include": [{"prefix": "https://a.test/"}],
                "excludes": []
            }}}),
            json!({"project_options": {"target": {"scope": {
                "include": [{"prefix": "https://a.test/"}],
                "excludes": []
            }}}}),
        ] {
            let mut notes = Vec::new();
            let scope = scope_from_options(&doc, &mut notes).unwrap();
            assert!(scope.in_scope("https://a.test/x"), "{doc}");
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("target.scope.excludes") && n.contains("not applied")),
                "{doc}: {notes:?}"
            );
        }
        let valid = json!({"target": {"scope": {"include": [{"prefix": "https://a.test/"}]}}});
        let mut notes = Vec::new();
        scope_from_options(&valid, &mut notes).unwrap();
        assert!(
            !notes.iter().any(|n| n.contains("not applied")),
            "a valid scope has no redundant note: {notes:?}"
        );
    }

    /// Issue #506: Burp's `project_options.ssl.client_certificates` is
    /// read, one rule per destination host, with the key file optional
    /// (the key then comes from the certificate file). Entries that cannot
    /// be used are skipped; a file without the section yields none.
    #[test]
    fn client_certificates_are_read_from_project_options() {
        let json = json!({
            "project_options": {
                "ssl": {
                    "client_certificates": [
                        {
                            "destination_hosts": ["api.example.com", "*.mtls.example"],
                            "certificate_file": "/p/client.pem",
                            "private_key_file": "/p/client.key",
                        },
                        {
                            "destination_hosts": ["embedded.example"],
                            "certificate_file": "/p/embedded.p12",
                            "password": "secret",
                        },
                        {"certificate_file": "/p/no-hosts.pem"},
                        {"destination_hosts": ["/p/no-file.pem"]},
                    ]
                }
            }
        });
        let files = client_cert_files(&json);
        assert_eq!(
            files,
            vec![
                ClientCertFile {
                    hosts: vec!["api.example.com".into(), "*.mtls.example".into()],
                    certificate_file: "/p/client.pem".into(),
                    private_key_file: "/p/client.key".into(),
                    password: String::new(),
                },
                ClientCertFile {
                    hosts: vec!["embedded.example".into()],
                    certificate_file: "/p/embedded.p12".into(),
                    private_key_file: String::new(),
                    password: "secret".into(),
                },
            ],
            "entries without a host list or a certificate file are skipped"
        );
        // No ssl section, or an empty one: none.
        assert!(client_cert_files(&json!({})).is_empty());
        assert!(client_cert_files(&json!({"project_options": {"ssl": {}}})).is_empty());
    }

    /// Every listener of a file is read (#1770); the first running one is the
    /// primary.
    #[test]
    fn every_listener_of_a_file_is_read() {
        let read = |list: Value| {
            let mut listener = ProxyListener::default();
            let mut notes = Vec::new();
            apply_project_options(
                &json!({"proxy": {"request_listeners": list}}),
                &mut listener,
                &mut HttpOptions::default(),
                &mut notes,
            );
            (listener, notes)
        };
        let (l, notes) = read(json!([
            {"listener_port": 8080, "listen_mode": "loopback_only", "running": false},
            {"listener_port": 9000, "listen_mode": "all_interfaces", "running": true, "enable_http2": false},
            {"listener_port": 46696, "listen_mode": "loopback_only", "running": true},
        ]));
        assert_eq!((l.port, l.running, l.http2), (9000, true, false));
        assert_eq!(l.listen_mode, "all_interfaces");
        let others: Vec<_> = (l.others.iter())
            .map(|o| (&*o.bind, o.port, o.enabled, o.http2))
            .collect();
        assert_eq!(
            others,
            [
                ("127.0.0.1", 8080, false, true),
                ("127.0.0.1", 46696, true, true)
            ]
        );
        assert!(notes.is_empty(), "{notes:?}");
        // What cannot be used is named, and the rest still counts.
        let (l, notes) = read(json!([
            {"listener_port": 70000},
            {"listener_port": 9001, "listen_mode": "specific_address"},
            {"listener_port": 9002, "listen_mode": "sideways"},
            {"listener_port": 9003},
            {"listener_port": 9003},
        ]));
        assert_eq!((l.port, l.others.len()), (9003, 0));
        assert_eq!(notes.len(), 4, "{notes:?}");
        // Only listeners on one address: the primary is off.
        let one = json!([{"listener_port": 9004, "listen_mode": "specific_address",
                          "listen_specific_address": "127.0.0.2"}]);
        let (l, _) = read(one);
        assert_eq!((l.port, l.running), (8080, false));
        assert_eq!(l.others, [ListenerSpec::new("127.0.0.2", 9004)]);
        // No list changes nothing.
        assert_eq!(read(json!([])).0, ProxyListener::default());
    }

    /// The user options JSON has Burp's user_options.misc.api shape and
    /// round-trips.
    #[test]
    fn match_replace_rules_round_trip_in_burps_shape() {
        let req = vec![
            MrRule {
                enabled: false,
                match_: "^User-Agent.*$".into(),
                replacement: "User-Agent: wp".into(),
                is_regex: true,
                comment: "Emulate".into(),
                scope: MrScope::RequestHeader,
                script: None,
            },
            MrRule {
                replacement: "X-Added: 1".into(),
                ..MrRule::new(MrScope::RequestHeader)
            },
            MrRule {
                match_: "a=1".into(),
                replacement: "a=2".into(),
                ..MrRule::new(MrScope::RequestBody)
            },
        ];
        let resp = vec![MrRule {
            match_: "^Server.*$".into(),
            is_regex: true,
            ..MrRule::new(MrScope::ResponseHeader)
        }];
        let mut tree = json!({});
        add_match_replace_options(&mut tree, &req, &resp);
        let list = tree["proxy"]["match_replace_rules"].as_array().unwrap();
        assert_eq!(list.len(), 4);
        // The first entry is shaped as a live Burp export writes it.
        assert_eq!(
            list[0],
            json!({"category": "regex", "comment": "Emulate", "enabled": false,
                   "rule_type": "request_header", "string_match": "^User-Agent.*$",
                   "string_replace": "User-Agent: wp"})
        );
        // Empty match / replacement are left out, as Burp does.
        assert!(list[1].get("string_match").is_none());
        assert!(list[3].get("string_replace").is_none());
        let mut notes = Vec::new();
        let (r2, s2) = match_replace_from_options(&tree, &mut notes).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!((r2, s2), (req, resp));
    }

    /// Burp's words for a header or body rule say which message is meant.
    #[test]
    fn interception_rules_of_headers_and_bodies_are_read_and_written_as_burp_does() {
        use webprobe_support::intercept_rules::Kind;
        let rule = |kind: &str, relationship: &str| {
            json!({"boolean_operator": "and", "enabled": true, "match_condition": "x",
                "match_relationship": relationship, "match_type": kind})
        };
        for (section, kinds, message, other) in [
            ("a", &Kind::REQUEST[..], "request", "response"),
            ("b", &Kind::RESPONSE[..], "response", "request"),
        ] {
            let burps = [
                rule("any_header", &format!("in_{message}_matches")),
                rule("body", &format!("of_{message}_does_not_match")),
            ];
            let older = [
                rule("any_header", "matches"),
                rule("body", "does_not_match"),
            ];
            for items in [&burps, &older] {
                let mut notes = Vec::new();
                let rules = intercept_rules_from(section, items, kinds, &mut notes);
                assert!(notes.is_empty(), "{notes:?}");
                assert_eq!(
                    [rules[0].kind, rules[1].kind],
                    [Kind::AnyHeader, Kind::Body]
                );
                assert!(!rules[0].negate && rules[1].negate);
                assert_eq!(intercept_rules_json(&rules, message == "response"), burps);
            }
            // Of the other message: a response rule may look at the request,
            // and that is another rule.
            let mut notes = Vec::new();
            let items = [rule("body", &format!("of_{other}_matches"))];
            let rules = intercept_rules_from(section, &items, kinds, &mut notes);
            let found: Vec<Kind> = rules.iter().map(|r| r.kind).collect();
            if message == "request" {
                assert!(found.is_empty() && notes.len() == 1);
            } else {
                assert!(found == [Kind::RequestBody] && notes.is_empty());
            }
        }
    }

    /// #2363: each kind is written so that it is read as itself.
    #[test]
    fn every_interception_rule_survives_an_export_and_an_import() {
        use webprobe_support::intercept_rules::{InterceptRule, Kind, Operator};
        for (kinds, of_responses) in [(&Kind::REQUEST[..], false), (&Kind::RESPONSE[..], true)] {
            let rules: Vec<InterceptRule> = (kinds.iter())
                .flat_map(|&kind| [false, true].map(|negate| (kind, negate)))
                .map(|(kind, negate)| InterceptRule {
                    enabled: true,
                    operator: Operator::Or,
                    kind,
                    negate,
                    condition: match kind {
                        Kind::IpAddress => "10.0.0.0/8".into(),
                        _ if kind.takes_condition() => "x".into(),
                        _ => String::new(),
                    },
                })
                .collect();
            let mut notes = Vec::new();
            let items = intercept_rules_json(&rules, of_responses);
            let again = intercept_rules_from("s", &items, kinds, &mut notes);
            assert_eq!(again, rules);
            assert!(notes.is_empty(), "{notes:?}");
        }
        let mut notes = Vec::new();
        let bad = json!({"boolean_operator": "and", "enabled": true, "match_condition": "here",
            "match_relationship": "is_in_range", "match_type": "ip_address"});
        let rules = intercept_rules_from("s", &[bad], &Kind::REQUEST, &mut notes);
        assert_eq!(rules.len(), 1);
        assert!(notes[0].contains("`here` cannot be used"), "{notes:?}");
    }

    #[test]
    fn match_replace_import_reads_the_older_is_simple_match_key() {
        let rule = |extra: Value| {
            let mut rule = json!({"rule_type": "request_header", "string_match": "^A.*$"});
            let fields = extra.as_object().unwrap().clone();
            rule.as_object_mut().unwrap().extend(fields);
            rule
        };
        let tree = json!({"proxy": {"match_replace_rules": [
            rule(json!({"is_simple_match": false})),
            rule(json!({"is_simple_match": true})),
            rule(json!({"is_simple_match": true, "category": "regex"})),
            rule(json!({})),
            rule(json!({"is_simple_match": "no"})),
        ]}});
        let mut notes = Vec::new();
        let (req, _) = match_replace_from_options(&tree, &mut notes).unwrap();
        let regex: Vec<bool> = req.iter().map(|r| r.is_regex).collect();
        assert_eq!(regex, [true, false, true, false]);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("rule 5"), "{notes:?}");
    }

    #[test]
    fn match_replace_import_reads_burps_export_and_notes_what_it_skips() {
        // Two entries as a live Burp export has them, plus three bad ones.
        let tree = json!({"proxy": {"match_replace_rules": [
            {"category": "regex", "comment": "Emulate Edge", "enabled": false,
             "rule_type": "request_header", "string_match": "^User-Agent.*$",
             "string_replace": "User-Agent: Edge"},
            {"category": "literal", "comment": "", "enabled": true,
             "rule_type": "response_header", "string_replace": "X-Frame-Options: DENY"},
            {"category": "literal", "rule_type": "websocket_message", "string_match": "a"},
            {"category": "glob", "rule_type": "request_body", "string_match": "a"},
            "not an object"
        ]}});
        let mut notes = Vec::new();
        let (req, resp) = match_replace_from_options(&tree, &mut notes).unwrap();
        assert_eq!(req.len(), 1);
        assert!(req[0].is_regex && !req[0].enabled);
        assert_eq!(resp.len(), 1);
        assert!(resp[0].adds_header());
        assert_eq!(notes.len(), 3, "{notes:?}");
        // No list in the tree: nothing to replace.
        assert!(match_replace_from_options(&json!({"proxy": {}}), &mut notes).is_none());
        // A list that is not a list is noted and changes nothing.
        let mut bad = Vec::new();
        assert!(
            match_replace_from_options(&json!({"proxy": {"match_replace_rules": {}}}), &mut bad)
                .is_none()
        );
        assert_eq!(bad.len(), 1);
    }

    /// The server name switch is one of the user options; the rest of their
    /// TLS section is named as unread.
    #[test]
    fn the_server_name_switch_is_a_user_option() {
        let shared = Shared::in_memory();
        let mut notes = Vec::new();
        let file = json!({"user_options": {"ssl": {"negotiation": {
            "disable_sni_extension": true, "other": 1
        }}}});
        apply_user_options(&file, &mut ApiConfig::default(), &mut notes);
        apply_user_connections(&file, &shared, &mut notes);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("ssl.negotiation.other"), "{notes:?}");
        let now = crate::net::tls_negotiation(&shared);
        assert!(now.disable_sni_extension);
        let mut out = Map::new();
        add_user_tls(&mut out, &now);
        assert_eq!(
            out["ssl"]["negotiation"]["disable_sni_extension"],
            json!(true)
        );
        // It is no project option, so a project's file has it only when on.
        let mut project = json!({});
        add_tls_negotiation_options(&mut project, &Default::default());
        assert!(project["ssl"]["negotiation"].get(USER_SNI).is_none());
    }

    #[test]
    fn user_options_round_trip() {
        let api = ApiConfig {
            enabled: true,
            port: 1338,
            listen_mode: "all_interfaces".to_string(),
            insecure_mode: true,
            keys: vec!["abc".to_string()],
            ..Default::default()
        };
        let json = export_user_options(&api);
        assert_eq!(json["user_options"]["misc"]["api"]["port"], json!(1338));
        assert_eq!(
            json["user_options"]["misc"]["api"]["insecure_mode"],
            Value::Bool(true)
        );
        let mut back = ApiConfig::default();
        let mut notes = Vec::new();
        apply_user_options(&json, &mut back, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(back, api);
    }

    /// Unknown user option sections are noted, and a bad listen_mode is
    /// ignored.
    #[test]
    fn user_options_unknown_sections_noted() {
        let json = json!({"user_options": {"display": {"theme": "dark"}, "misc": {"api": {"listen_mode": "everywhere"}}}});
        let mut api = ApiConfig::default();
        let mut notes = Vec::new();
        apply_user_options(&json, &mut api, &mut notes);
        assert_eq!(api.listen_mode, "loopback_only");
        assert_eq!(notes.len(), 2, "{notes:?}");
    }

    #[test]
    fn import_rejects_blank_and_invalid_api_keys_without_echoing_them() {
        let input = json!({"user_options": {"misc": {"api": {
            "keys": ["", "   ", "has/slash", "good-key"]
        }}}});
        let mut api = ApiConfig::default();
        let mut notes = Vec::new();
        apply_user_options(&input, &mut api, &mut notes);
        assert_eq!(api.keys, vec!["good-key"]);
        assert!(!notes.is_empty());
        assert!(!notes.join(" ").contains("good-key"));
    }

    /// API keys import and export, but are never logged: the notes carry
    /// file/section names only.
    #[test]
    fn api_keys_round_trip_without_logging() {
        let json =
            json!({"user_options": {"misc": {"api": {"enabled": true, "keys": ["secret-key-1"]}}}});
        let mut api = ApiConfig::default();
        let mut notes = Vec::new();
        apply_user_options(&json, &mut api, &mut notes);
        assert_eq!(api.keys, vec!["secret-key-1".to_string()]);
        assert!(notes.iter().all(|n| !n.contains("secret-key-1")));
        assert_eq!(
            export_user_options(&api)["user_options"]["misc"]["api"]["keys"],
            json!(["secret-key-1"])
        );
    }
}

#[cfg(test)]
mod keep_alive_setting_tests {
    /// #831: Burp's own section (from a live export) reads as off with the
    /// suite scope; WebProbe's export reads back as written.
    #[test]
    fn out_of_scope_requests_round_trip_in_burps_key_names() {
        let burp = serde_json::json!({"project_options": {"connections": {"out_of_scope_requests": {
            "advanced_mode": false, "drop_all_out_of_scope": false,
            "exclude": [], "include": [], "scope_option": "suite"}}}});
        let mut notes = Vec::new();
        let s = out_of_scope_from_options(&burp, &mut notes).unwrap();
        assert!(
            !s.drop_all && s.scope == crate::net::OutOfScopeScope::Suite,
            "{notes:?}"
        );
        assert!(notes.is_empty(), "{notes:?}");

        let setting = crate::net::OutOfScopeRequests {
            drop_all: true,
            scope: crate::net::OutOfScopeScope::Custom,
            custom: crate::net::ScopeRules::with_advanced(
                Vec::new(),
                vec![
                    crate::net::AdvancedScopeRule::from_url("https://lab.local/app", true).unwrap(),
                ],
                true,
            ),
        };
        let mut json = serde_json::json!({});
        add_out_of_scope_options(&mut json, &setting);
        let section = &json["connections"]["out_of_scope_requests"];
        assert_eq!(section["drop_all_out_of_scope"], true);
        assert_eq!(section["scope_option"], "custom");
        let back = out_of_scope_from_options(&json, &mut notes).unwrap();
        assert!(back.drop_all && back.scope == crate::net::OutOfScopeScope::Custom);
        assert_eq!(back.custom.cache_key(), setting.custom.cache_key());
        assert!(notes.is_empty(), "{notes:?}");

        // A scope option Burp does not have keeps the rule on.
        let odd = serde_json::json!({"connections": {"out_of_scope_requests": {
            "drop_all_out_of_scope": true, "scope_option": "elsewhere"}}});
        let s = out_of_scope_from_options(&odd, &mut notes).unwrap();
        assert!(s.drop_all && s.scope == crate::net::OutOfScopeScope::Suite);
        assert_eq!(notes.len(), 1);
    }

    use super::*;

    /// `http.http1.enable_keep_alive` reaches the engine from a config file
    /// and reads back from it; a file without the key leaves it off.
    #[test]
    fn keep_alive_is_applied_to_and_read_from_the_engine() {
        let shared = crate::net::Shared::in_memory();
        assert!(
            !crate::scan_config::http_options(&shared).keep_alive,
            "off by default"
        );
        let mut listener = ProxyListener::default();
        let mut http = HttpOptions::default();
        let mut notes = Vec::new();
        apply_project_options(
            &json!({"http": {"http1": {"enable_keep_alive": true}}}),
            &mut listener,
            &mut http,
            &mut notes,
        );
        assert!(http.keep_alive && http.http2_enabled);
        crate::scan_config::apply_http_options(&shared, &http);
        assert!(crate::scan_config::keep_alive(&shared));
        assert_eq!(crate::scan_config::http_options(&shared), http);
        let mut other = HttpOptions::default();
        apply_project_options(
            &json!({"http": {"http2": {"enable_http2": true}}}),
            &mut listener,
            &mut other,
            &mut notes,
        );
        assert!(!other.keep_alive);
        // The same keys under `project_options` are read too.
        let mut nested = HttpOptions::default();
        let mut notes = Vec::new();
        apply_project_options(
            &json!({"project_options": {"http": {
                "http1": {"enable_keep_alive": true},
                "http2": {"enable_http2": false}
            }}}),
            &mut listener,
            &mut nested,
            &mut notes,
        );
        assert!(nested.keep_alive && !nested.http2_enabled);
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// #1869: an HTTP option a file leaves out keeps its value.
    #[test]
    fn only_the_http_options_a_file_names_are_put_in_force() {
        let shared = crate::net::Shared::in_memory();
        let before = HttpOptions {
            http2_enabled: false,
            keep_alive: true,
        };
        crate::scan_config::apply_http_options(&shared, &before);
        let mut named = NamedHttpOptions::default();
        named.read(&json!({"proxy": {}}));
        crate::scan_config::apply_named_http_options(&shared, &named);
        assert_eq!(crate::scan_config::http_options(&shared), before);
        named.read(&json!({"http": {"http2": {"enable_http2": true}}}));
        named.read(&json!({"project_options": {"http": {"http1": {"enable_keep_alive": "x"}}}}));
        crate::scan_config::apply_named_http_options(&shared, &named);
        let now = crate::scan_config::http_options(&shared);
        assert!(now.http2_enabled && now.keep_alive, "{now:?}");
        // The later file wins.
        named.read(&json!({"http": {"http2": {"enable_http2": false}}}));
        assert_eq!(named.http2_enabled, Some(false));
    }

    #[test]
    fn repeater_options_round_trip_through_the_export_shape() {
        // #805: every modelled key survives export -> import, and the
        // exported tree matches Burp's top-level `repeater` section.
        let want = RepeaterOptions {
            allow_http2_alpn_override: true,
            enable_http1_keep_alive: true,
            enable_http2_connection_reuse: false,
            enforce_protocol_in_redirections: true,
            follow_redirections: RepeaterFollow::OnSite,
            normalize_line_endings: false,
            process_cookies_in_redirections: true,
            strip_connection_header_over_http2: false,
            streaming_response_timeout_millis: 90_000,
            unpack_gzip_deflate: false,
            update_content_length: false,
        };
        let mut tree = json!({});
        add_repeater_options(&mut tree, &want);
        assert_eq!(tree["repeater"]["follow_redirections"], "on_site");
        assert_eq!(tree["repeater"]["normalize_line_endings"], false);
        let mut got = RepeaterOptions::default();
        let mut notes = Vec::new();
        assert!(apply_repeater_options(&tree, &mut got, &mut notes));
        assert_eq!(got, want);
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn repeater_options_apply_a_live_burp_section() {
        // The section exactly as a live Burp export carries it
        // (qa/burp-comparison-2026-12-07): every key applies.
        let tree = json!({
            "repeater": {
                "allow_http2_alpn_override": true,
                "enable_http1_keep_alive": true,
                "enable_http2_connection_reuse": false,
                "enforce_protocol_in_redirections": true,
                "follow_redirections": "always",
                "normalize_line_endings": false,
                "process_cookies_in_redirections": true,
                "streaming_response_timeout_millis": 1234,
                "strip_connection_header_over_http2": false,
                "unpack_gzip_deflate": false,
                "update_content_length": false
            }
        });
        let mut got = RepeaterOptions::default();
        let mut notes = Vec::new();
        assert!(apply_repeater_options(&tree, &mut got, &mut notes));
        assert_eq!(
            got,
            RepeaterOptions {
                allow_http2_alpn_override: true,
                enable_http1_keep_alive: true,
                enable_http2_connection_reuse: false,
                enforce_protocol_in_redirections: true,
                follow_redirections: RepeaterFollow::Always,
                normalize_line_endings: false,
                process_cookies_in_redirections: true,
                streaming_response_timeout_millis: 1234,
                strip_connection_header_over_http2: false,
                unpack_gzip_deflate: false,
                update_content_length: false,
            }
        );
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn repeater_follow_spellings_bad_values_and_locations() {
        for (spelling, want) in [
            ("never", RepeaterFollow::Never),
            ("on_site", RepeaterFollow::OnSite),
            ("onsite", RepeaterFollow::OnSite),
            ("in-scope", RepeaterFollow::InScope),
            ("always", RepeaterFollow::Always),
        ] {
            let tree = json!({"repeater": {"follow_redirections": spelling}});
            let mut got = RepeaterOptions::default();
            let mut notes = Vec::new();
            assert!(apply_repeater_options(&tree, &mut got, &mut notes));
            assert_eq!(got.follow_redirections, want, "{spelling}");
            assert!(notes.is_empty(), "{spelling}: {notes:?}");
        }
        // The same section under `project_options` is read too.
        let tree = json!({"project_options": {"repeater": {
            "process_cookies_in_redirections": true
        }}});
        let mut got = RepeaterOptions::default();
        let mut notes = Vec::new();
        assert!(apply_repeater_options(&tree, &mut got, &mut notes));
        assert!(got.process_cookies_in_redirections && notes.is_empty());

        // Unknown follow value, wrong-typed bool and a non-object section
        // are noted and leave the options alone.
        let tree = json!({"repeater": {
            "follow_redirections": "sometimes",
            "normalize_line_endings": "yes"
        }});
        let mut got = RepeaterOptions::default();
        let mut notes = Vec::new();
        assert!(apply_repeater_options(&tree, &mut got, &mut notes));
        assert_eq!(got, RepeaterOptions::default());
        assert_eq!(notes.len(), 2, "{notes:?}");

        let mut notes = Vec::new();
        assert!(!apply_repeater_options(
            &json!({"repeater": "nope"}),
            &mut got,
            &mut notes
        ));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(!apply_repeater_options(
            &json!({"http": {}}),
            &mut got,
            &mut notes
        ));
    }

    /// #1191: Script-mode rules are not written to a Burp options file.
    #[test]
    fn script_rules_are_left_out_of_the_burp_export() {
        let settings = MrRule {
            match_: "a".into(),
            replacement: "b".into(),
            ..MrRule::new(MrScope::RequestHeader)
        };
        let script = MrRule {
            script: Some("return requestResponse.request();".into()),
            ..MrRule::new(MrScope::RequestHeader)
        };
        let mut out = json!({});
        add_match_replace_options(&mut out, &[settings, script], &[]);
        let rules = out["proxy"]["match_replace_rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "{out}");
        assert_eq!(rules[0]["string_match"], "a");
    }
}

#[cfg(test)]
mod intercept_rule_tests {
    use super::*;
    use webprobe_support::intercept_rules::{Kind, defaults};

    /// The Burp 2026 project options export's own rule table reads back
    /// as WebProbe's defaults, and WebProbe's defaults export as that table.
    #[test]
    fn request_intercept_rules_round_trip_burps_export() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
        ))
        .unwrap();
        let burp: Value = serde_json::from_str(&text).unwrap();
        let mut notes = Vec::new();
        let rules = request_intercept_rules_from_options(&burp, &mut notes).unwrap();
        assert_eq!(rules, defaults());
        // The edit switches and do_intercept are read by
        // `intercept_edit_switches_from_options`, so nothing is reported.
        assert!(notes.is_empty(), "{notes:?}");
        let switches = intercept_edit_switches_from_options(&burp, &mut notes);
        assert_eq!(
            switches,
            InterceptEditSwitches {
                intercept_requests: Some(true),
                fix_request_newlines: Some(false),
                update_request_length: Some(true),
                update_response_length: Some(true),
            }
        );
        // Written back under Burp's keys, they read the same.
        let mut edits = crate::net::IncomingRequestEdits::default();
        InterceptEditSwitches {
            intercept_requests: Some(false),
            fix_request_newlines: Some(true),
            update_request_length: Some(false),
            update_response_length: Some(false),
        }
        .apply(&mut edits);
        let mut out = json!({});
        add_intercept_edit_switches(&mut out, &edits);
        let back = intercept_edit_switches_from_options(&out, &mut notes);
        assert_eq!(back.intercept_requests, Some(false));
        assert_eq!(back.fix_request_newlines, Some(true));
        assert_eq!(back.update_request_length, Some(false));
        assert_eq!(back.update_response_length, Some(false));
        let mut tree = json!({});
        add_request_intercept_rules(&mut tree, &defaults());
        let burp_rules = burp
            .pointer("/proxy/intercept_client_requests/rules")
            .or_else(|| burp.pointer("/project_options/proxy/intercept_client_requests/rules"))
            .unwrap();
        assert_eq!(
            &tree["proxy"]["intercept_client_requests"]["rules"],
            burp_rules
        );
    }

    #[test]
    fn response_intercept_options_round_trip_burps_export() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
        ))
        .unwrap();
        let burp: Value = serde_json::from_str(&text).unwrap();
        let mut rules = crate::net::ResponseInterceptRules {
            enabled: true,
            rules: Vec::new(),
        };
        let mut notes = Vec::new();
        assert!(apply_response_intercept_options(
            &burp, &mut rules, &mut notes
        ));
        assert_eq!(rules, crate::net::ResponseInterceptRules::default());
        // The edit switch is read by `intercept_edit_switches_from_options`.
        assert!(notes.is_empty(), "{notes:?}");
        let mut tree = json!({});
        add_response_intercept_options(&mut tree, &rules);
        let mut want = burp
            .pointer("/proxy/intercept_server_responses")
            .or_else(|| burp.pointer("/project_options/proxy/intercept_server_responses"))
            .unwrap()
            .clone();
        want.as_object_mut()
            .unwrap()
            .remove("automatically_update_content_length_header_when_the_response_is_edited");
        assert_eq!(tree["proxy"]["intercept_server_responses"], want);
        // A table of the user's own, in their order (#1770). A row that
        // cannot be read is reported and the rest still count.
        let mut own = want.clone();
        let rows = own["rules"].as_array_mut().unwrap();
        rows.swap(0, 3);
        rows.remove(1);
        rows.push(
            json!({"boolean_operator": "or", "enabled": true, "match_type": "http_method",
                         "match_relationship": "does_not_match", "match_condition": "get"}),
        );
        own["do_intercept"] = json!(true);
        let mut file = own.clone();
        file["rules"].as_array_mut().unwrap().push(
            json!({"boolean_operator": "or", "enabled": true, "match_type": "moon_phase",
                   "match_relationship": "matches", "match_condition": "full"}),
        );
        let mut notes = Vec::new();
        assert!(apply_response_intercept_options(
            &json!({"proxy": {"intercept_server_responses": file}}),
            &mut rules,
            &mut notes
        ));
        assert!(rules.enabled);
        assert_eq!(rules.rules.len(), 5);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("moon_phase"), "{notes:?}");
        let mut tree = json!({});
        add_response_intercept_options(&mut tree, &rules);
        assert_eq!(tree["proxy"]["intercept_server_responses"], own);
    }

    /// Burp's own `proxy.response_modification` section applies cleanly
    /// (every key is known) and WebProbe's export has exactly its keys.
    #[test]
    fn response_modification_options_use_burps_keys() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
        ))
        .unwrap();
        let burp: Value = serde_json::from_str(&text).unwrap();
        let mut value = webprobe_analysis::response_mod::ResponseModification {
            remove_object_tags: true,
            ..Default::default()
        };
        let mut notes = Vec::new();
        assert!(apply_response_modification_options(
            &burp, &mut value, &mut notes
        ));
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(value, Default::default());
        let mut tree = json!({});
        add_response_modification_options(&mut tree, &value);
        let want = burp
            .pointer("/proxy/response_modification")
            .or_else(|| burp.pointer("/project_options/proxy/response_modification"))
            .unwrap();
        assert_eq!(&tree["proxy"]["response_modification"], want);
        let mut notes = Vec::new();
        apply_response_modification_options(
            &json!({"proxy": {"response_modification": {
                "remove_all_javascript": true, "remove_object_tags": 1, "other": true}}}),
            &mut value,
            &mut notes,
        );
        assert!(value.remove_all_javascript && !value.remove_object_tags);
        assert_eq!(notes.len(), 2, "{notes:?}");
    }

    /// The cookie jar's users follow the one rule shape WebProbe reads; a
    /// list whose enabled rules are all unreadable leaves them alone.
    #[test]
    fn cookie_jar_users_follow_only_a_readable_rule() {
        let rule = |scope: &str, tools: Value| {
            json!({"description": "r", "url_scope": scope, "tools_scope": tools,
                   "actions": [{"enabled": true, "type": "use_cookies"}]})
        };
        let tree = |rules: Value| json!({"project_options": {"sessions": {"session_handling_rules": {"rules": rules}}}});
        let mut notes = Vec::new();
        // No `enabled` key reads as on; a tool the jar does not serve is
        // reported, not kept.
        assert_eq!(
            cookie_jar_users_from_options(
                &tree(json!([rule(
                    "all",
                    json!(["Repeater", "Proxy", "Burp AI"])
                )])),
                &mut notes
            ),
            Some(vec!["Repeater".to_string(), "Proxy".to_string()])
        );
        assert!(
            notes.iter().any(|n| n.contains("does not serve Burp AI")),
            "{notes:?}"
        );
        // An empty list, or only disabled rules: no tool uses the jar.
        assert_eq!(
            cookie_jar_users_from_options(&tree(json!([])), &mut notes),
            Some(vec![])
        );
        let mut off = rule("all", json!(["Scanner"]));
        off["enabled"] = json!(false);
        assert_eq!(
            cookie_jar_users_from_options(&tree(json!([off])), &mut notes),
            Some(vec![])
        );
        // A rule only for a tool the jar does not serve changes nothing.
        assert_eq!(
            cookie_jar_users_from_options(
                &tree(json!([rule("all", json!(["Burp AI"]))])),
                &mut notes
            ),
            None
        );
        // A narrower rule is a session handling rule of its own (#1770), so
        // no tool uses the jar everywhere.
        let narrow = tree(json!([rule("suite", json!(["Scanner"]))]));
        assert_eq!(
            cookie_jar_users_from_options(&narrow, &mut notes),
            Some(vec![])
        );
        // One that cannot be read: the tools stay as they were.
        let unreadable = tree(json!([rule("moon", json!(["Scanner"]))]));
        notes.clear();
        assert_eq!(cookie_jar_users_from_options(&unreadable, &mut notes), None);
        assert!(
            notes.iter().any(|n| n.contains("left as they were")),
            "{notes:?}"
        );
        // Through the config-file pass.
        let shared = crate::net::Shared::in_memory();
        apply_proxy_message_options(&unreadable, &shared, &mut notes);
        assert_eq!(
            shared.session.cookie_jar.lock().apply_to,
            vec!["Scanner".to_string()]
        );
        // The Scanner still gets the jar's cookies, by the rule.
        apply_proxy_message_options(&narrow, &shared, &mut notes);
        assert!(shared.session.cookie_jar.lock().apply_to.is_empty());
        {
            let rules = shared.session.rules.lock();
            assert_eq!(rules.len(), 1);
            assert_eq!(rules[0].action, "use cookie jar");
            assert_eq!(rules[0].tools, ["Scanner"]);
        }
        apply_proxy_message_options(
            &tree(json!([rule("all", json!(["Intruder"]))])),
            &shared,
            &mut notes,
        );
        assert_eq!(
            shared.session.cookie_jar.lock().apply_to,
            vec!["Intruder".to_string()]
        );
        assert_eq!(
            cookie_jar_users_from_options(&json!({"sessions": {}}), &mut notes),
            None
        );
    }

    /// The headless `--config-file` path: one call applies every proxy
    /// message-handling section a tree carries, and nothing else changes.
    #[test]
    fn a_config_tree_applies_its_proxy_message_sections() {
        let shared = crate::net::Shared::in_memory();
        let mut notes = Vec::new();
        assert!(apply_proxy_message_options(&json!({"proxy": {}}), &shared, &mut notes).is_empty());
        let tree = json!({"proxy": {
            "response_modification": {"remove_all_javascript": true},
            "miscellaneous": {
                "strip_proxy_headers_in_incoming_requests": false,
                "suppress_burp_error_messages_in_browser": true,
                "use_http_10_in_requests_to_server": true,
                "disable_web_interface": true,
                "include_agent_browser_traffic": true
            },
            "intercept_client_requests": {"rules": []},
            "intercept_server_responses": {"do_intercept": true}
        }});
        let applied = apply_proxy_message_options(&tree, &shared, &mut notes);
        assert_eq!(applied.len(), 4, "{applied:?}");
        // The switch WebProbe does not model is named.
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("include_agent_browser_traffic"),
            "{notes:?}"
        );
        assert!(crate::net::incoming_request_edits(&shared).disable_web_interface);
        assert!(crate::net::incoming_request_edits(&shared).http10_to_server);
        assert!(crate::net::response_modification(&shared).remove_all_javascript);
        let edits = crate::net::incoming_request_edits(&shared);
        assert!(!edits.strip_proxy_headers && edits.remove_unsupported_encodings);
        assert!(edits.suppress_error_messages);
        assert!(shared.intercept.rules.lock().rules().is_empty());
        assert!(shared.intercept.response_rules.lock().rules().enabled);
    }

    #[test]
    fn the_connection_header_and_tls_auto_add_switches_round_trip_and_apply() {
        let shared = crate::net::Shared::in_memory();
        crate::net::set_incoming_request_edits(
            &shared,
            crate::net::IncomingRequestEdits {
                set_connection_header_on_requests: false,
                tls_pass_through_auto_add: true,
                tls_pass_through_out_of_scope: false,
                ..Default::default()
            },
        );
        let mut tree = json!({});
        let edits = crate::net::incoming_request_edits(&shared);
        let _ = add_tls_pass_through_options(&mut tree, &[], &edits);
        add_proxy_switches(&mut tree, proxy_switches_in_force(&shared));
        assert_eq!(
            tree["proxy"]["miscellaneous"]["set_connection_header_on_requests"],
            false
        );
        assert_eq!(
            tree["proxy"]["ssl_pass_through"]["automatically_add_entries_on_client_ssl_negotiation_failure"],
            true
        );
        let fresh = crate::net::Shared::in_memory();
        let mut notes = Vec::new();
        apply_proxy_message_options(&tree, &fresh, &mut notes);
        let edits = crate::net::incoming_request_edits(&fresh);
        assert!(!edits.set_connection_header_on_requests);
        assert!(edits.tls_pass_through_auto_add);
        assert!(!edits.tls_pass_through_out_of_scope);
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn unexpressible_request_intercept_rules_are_skipped_with_a_note() {
        let tree = json!({"proxy": {"intercept_client_requests": {"rules": [
            {"boolean_operator": "and", "enabled": true, "match_type": "cookie_name",
             "match_relationship": "matches", "match_condition": "x"},
            {"boolean_operator": "xor", "enabled": true, "match_type": "url",
             "match_relationship": "matches", "match_condition": "x"},
            {"boolean_operator": "or", "enabled": true, "match_type": "body",
             "match_relationship": "matches"},
            {"boolean_operator": "or", "enabled": false, "match_type": "url",
             "match_relationship": "is_not_in_target_scope"}
        ]}}});
        let mut notes = Vec::new();
        let rules = request_intercept_rules_from_options(&tree, &mut notes).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].kind, Kind::InScope);
        assert!(rules[0].negate);
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(request_intercept_rules_from_options(&json!({}), &mut notes).is_none());
    }
}

#[cfg(test)]
mod network_options_tests {
    use super::*;
    use crate::net::NetworkOptions;
    use serde_json::json;

    #[test]
    fn dns_preference_and_custom_cas_round_trip_and_absent_keys_stay() {
        let authority = webprobe_support::tls::MitmAuthority::in_memory().unwrap();
        let set = NetworkOptions {
            lookup_policy: webprobe_support::dns::LookupPolicy::PreferIpv4,
            custom_ca_certificates: vec![webprobe_support::tls::CustomCa {
                name: "lab".into(),
                pem: authority.ca_pem().to_string(),
            }],
        };
        let mut out = json!({});
        add_network_options(&mut out, &set);
        assert_eq!(out["dns"]["lookup_policy"], "prefer_ipv4");
        let mut notes = Vec::new();
        for file in [out.clone(), json!({"project_options": out})] {
            assert_eq!(
                network_from_options(&file, &NetworkOptions::default(), &mut notes),
                Some(set.clone())
            );
        }
        assert_eq!(
            network_from_options(&json!({"dns": {}}), &set, &mut notes),
            None
        );
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// A server whose certificate chains to a CA the user added verifies
    /// with verification on, and is refused without it.
    #[test]
    fn a_server_signed_by_an_added_ca_verifies_with_verification_on() {
        use std::io::{Read, Write};
        let authority = webprobe_support::tls::MitmAuthority::in_memory().unwrap();
        let config = authority.server_config("localhost").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let shared = crate::net::Shared::in_memory();
        crate::net::set_tls_negotiation(
            &shared,
            webprobe_support::tls::TlsNegotiation {
                enforce_upstream_trust: true,
                ..Default::default()
            },
        )
        .unwrap();
        let handshake = || {
            let name: rustls::pki_types::ServerName<'static> = "localhost".try_into().unwrap();
            let conn =
                rustls::ClientConnection::new(crate::net::fallback_tls_config(&shared), name)
                    .unwrap();
            let tcp = std::net::TcpStream::connect(address).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            tls.write_all(b"x").and_then(|()| {
                let mut answer = [0u8; 1];
                tls.read_exact(&mut answer)
            })
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for stream in listener.incoming().take(2).flatten() {
                    let server = rustls::ServerConnection::new(config.clone()).unwrap();
                    let mut tls = rustls::StreamOwned::new(server, stream);
                    let mut byte = [0u8; 1];
                    if tls.read_exact(&mut byte).is_ok() {
                        let _ = tls.write_all(&byte);
                    }
                }
            });
            assert!(handshake().is_err(), "an unknown CA is refused");
            let notes = crate::net::set_network_options(
                &shared,
                NetworkOptions {
                    custom_ca_certificates: vec![webprobe_support::tls::CustomCa {
                        name: "lab".into(),
                        pem: authority.ca_pem().to_string(),
                    }],
                    ..Default::default()
                },
            );
            assert!(notes.is_empty(), "{notes:?}");
            handshake().unwrap();
        });
        assert!(
            webprobe_support::tls::server_certificates()
                .iter()
                .any(|c| c.host == "localhost")
        );
        let notes = crate::net::set_network_options(
            &shared,
            NetworkOptions {
                custom_ca_certificates: vec![webprobe_support::tls::CustomCa {
                    name: "broken".into(),
                    pem: "not a certificate".into(),
                }],
                ..Default::default()
            },
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
    }
}

#[cfg(test)]
mod redirections_options_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redirection_types_round_trip_and_an_absent_section_stays_none() {
        let mut notes = Vec::new();
        assert_eq!(
            redirections_from_options(&json!({"http": {}}), &mut notes),
            None
        );
        let redirections = crate::net::Redirections {
            understand_javascript_driven: true,
            understand_refresh_header: false,
            ..Default::default()
        };
        let mut out = json!({});
        add_redirections_options(&mut out, &redirections);
        assert_eq!(
            out["http"]["redirections"]["understand_javascript_driven"],
            true
        );
        for file in [out.clone(), json!({"project_options": out})] {
            assert_eq!(
                redirections_from_options(&file, &mut notes),
                Some(redirections)
            );
        }
        assert!(notes.is_empty(), "{notes:?}");
        let bad = redirections_from_options(&json!({"http": {"redirections": 3}}), &mut notes);
        assert_eq!(bad, None);
        assert_eq!(notes.len(), 1);
    }
}

#[cfg(test)]
mod tls_negotiation_options_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn negotiation_round_trips_and_notes_what_this_build_lacks() {
        let unset = webprobe_support::tls::TlsNegotiation::default();
        let mut notes = Vec::new();
        assert!(tls_negotiation_from_options(&json!({"ssl": {}}), &unset, &mut notes).is_none());
        let file = json!({"project_options": {"ssl": {"negotiation": {
            "tls_negotiation_behavior": "use_custom",
            "enabled_protocols": [{"enabled": true, "name": "TLSv1.1"},
                                  {"enabled": true, "name": "TLSv1.2"}],
            "enforce_upstream_trust": true
        }}}});
        let n = tls_negotiation_from_options(&file, &unset, &mut notes).unwrap();
        assert!(n.custom() && n.enforce_upstream_trust);
        assert_eq!(
            notes,
            ["ssl.negotiation: protocol TLSv1.1 is not supported"]
        );
        let mut out = json!({});
        add_tls_negotiation_options(&mut out, &n);
        assert_eq!(
            out["ssl"]["negotiation"]["enabled_protocols"][1]["name"],
            "TLSv1.2"
        );
        assert_eq!(
            tls_negotiation_from_options(&out, &unset, &mut Vec::new()).as_ref(),
            Some(&n)
        );
        // A section that names one key changes that key only.
        let one = json!({"ssl": {"negotiation": {"disable_ssl_session_resume": true}}});
        let laid_over = tls_negotiation_from_options(&one, &n, &mut Vec::new()).unwrap();
        assert!(laid_over.enforce_upstream_trust && laid_over.disable_ssl_session_resume);
        assert_eq!(laid_over.enabled_protocols, n.enabled_protocols);
        // Burp's own defaults read as the defaults, and nothing is noted.
        let mut quiet = Vec::new();
        let defaults = tls_negotiation_from_options(
            &json!({"ssl": {"negotiation": {
                "allow_unsafe_renegotiation": false, "disable_ssl_session_resume": false,
                "enabled_ciphers": [], "enabled_protocols": [],
                "tls_negotiation_behavior": "use_all_supported", "enforce_upstream_trust": false
            }}}),
            &unset,
            &mut quiet,
        )
        .unwrap();
        assert!(defaults.is_default() && quiet.is_empty());
        // Unusable settings are noted and leave what is in force.
        let shared = Shared::in_memory();
        let bad = json!({"ssl": {"negotiation": {"tls_negotiation_behavior": "use_custom",
            "enabled_protocols": ["SSLv3"]}}});
        let mut notes = Vec::new();
        apply_tls_negotiation_options(&bad, &shared, &mut notes);
        assert!(notes.iter().any(|n| n.contains("not applied")), "{notes:?}");
        assert!(crate::net::tls_negotiation(&shared).is_default());
    }

    /// A project options file's upstream proxy is used only when the
    /// project does not defer to the user options.
    #[test]
    fn project_connections_apply_only_without_use_user_options() {
        let shared = Shared::in_memory();
        let servers = json!([{
            "destination_host": "*.corp.test", "enabled": true,
            "proxy_host": "10.0.0.1", "proxy_port": 3128, "auth_type": "none"
        }]);
        let defer = json!({"project_options": {"connections": {
            "upstream_proxy": {"use_user_options": true, "servers": servers}
        }}});
        let mut notes = Vec::new();
        assert!(!apply_project_connections(&defer, &shared, &mut notes));
        assert!(shared.egress.rules.lock().is_empty());
        let own = json!({"project_options": {"connections": {
            "upstream_proxy": {"use_user_options": false, "servers": servers}
        }}});
        assert!(apply_project_connections(&own, &shared, &mut notes));
        assert_eq!(shared.egress.rules.lock().len(), 1);
    }
}
