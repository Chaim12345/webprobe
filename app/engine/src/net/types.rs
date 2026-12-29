// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;
use webprobe_support::intercept_rules::{
    CompiledInterceptRules, Facts, InterceptRule, Kind, extension_of, response_defaults,
};

/// Errors from the net area's module-boundary functions (issue #34). Display
/// text matches the previous `String` messages byte for byte;
/// `From<NetError> for String` keeps `?` working in String-typed callers
/// during the gradual conversion. The `Requests` and `Upstream` variants
/// carry still-untyped `String` errors from `intruder::requests` and
/// `upstream.rs`; they become typed `#[from]` wraps when those areas convert.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error(transparent)]
    IntruderTemplate(#[from] webprobe_intruder::intruder::IntruderError),
    #[error("{0}")]
    Requests(String),
    #[error("{0}")]
    Upstream(String),
    #[error("invalid upstream TLS name {host}: {source}")]
    InvalidTlsName {
        host: String,
        source: rustls::pki_types::InvalidDnsNameError,
    },
    #[error("configure upstream TLS: {source}")]
    TlsConfig { source: rustls::Error },
    #[error("browser listener: {source}")]
    BrowserListenerBind { source: std::io::Error },
    #[error("{source}")]
    BrowserListenerAddr { source: std::io::Error },
    #[error("bind address is empty")]
    EmptyBind,
    #[error("port must be 1-65535")]
    InvalidPort,
    #[error("duplicate listener {bind}:{port}")]
    DuplicateListener { bind: String, port: u16 },
}

impl From<NetError> for String {
    fn from(err: NetError) -> Self {
        err.to_string()
    }
}

pub use webprobe_support::dns::{CONNECT_TIMEOUT_MS, DNS_TIMEOUT_MS, READ_TIMEOUT_MS};

pub use webprobe_support::io_traits::OPEN_ENDED_RESPONSE_TIMEOUT_MS;

/// A whole history item, shared.
pub use webprobe_session::history::Entry as HistRow;
pub use webprobe_support::hist::{HistEntry, HistSource, Listed};

/// Host -> resolved-IP cache backing the history "IP" column, so repeated
/// requests to the same host do not re-resolve.
///
/// A cache hit or an IP literal returns immediately. A miss never calls the
/// OS resolver on this thread: at most [`MAX_IN_FLIGHT_DNS`] lookups run in
/// the background, each discarded if it takes longer than
/// [`HIST_DNS_TIMEOUT`], and the result is written back into the cache (and
/// into history rows for that host that still have an empty IP).
pub fn resolve_ip(shared: &Shared, host: &str) -> String {
    match host_ip(shared, host) {
        HostIp::Known(ip) => ip,
        HostIp::Pending => {
            schedule_host_dns(shared, host);
            String::new()
        }
    }
}

/// The address an exchange to `host` goes to, for an extension's
/// destinationIpAddress (#885, #1095 review): an IP literal as it is, else
/// the engine's own answer from the same OS resolver and cache the history
/// "IP" column uses, so the address is the one the upstream connect tries
/// first. A host not in the cache yet starts the usual bounded background
/// lookup and waits for it at most [`HIST_DNS_TIMEOUT`]; empty when there
/// is no answer by then (and for an empty host).
pub(crate) fn destination_ip(shared: &Shared, host: &str) -> String {
    if let HostIp::Known(ip) = host_ip(shared, host) {
        return ip;
    }
    // Tests without a lookup hook do no DNS: nothing would ever answer.
    #[cfg(test)]
    {
        let mode = current_lookup_mode();
        if mode.hook.is_none() && !mode.os {
            return String::new();
        }
    }
    schedule_host_dns(shared, host);
    let deadline = std::time::Instant::now() + HIST_DNS_TIMEOUT;
    // Checked under the arrival lock, so an answer parked between the check
    // and the wait still wakes this thread.
    let (lock, arrived) = dns_arrived();
    let mut generation = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    loop {
        if let HostIp::Known(ip) = host_ip(shared, host) {
            return ip;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return String::new();
        }
        generation = arrived
            .wait_timeout(generation, deadline - now)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0;
    }
}

/// Signalled each time a background lookup parks an answer, for
/// [`destination_ip`]'s bounded wait. The count is only there to hold the
/// lock's place; waiters re-read the cache.
fn dns_arrived() -> &'static (std::sync::Mutex<u64>, std::sync::Condvar) {
    static ARRIVED: std::sync::OnceLock<(std::sync::Mutex<u64>, std::sync::Condvar)> =
        std::sync::OnceLock::new();
    ARRIVED.get_or_init(Default::default)
}

/// An address the history row can store now, or a name that still needs DNS.
pub(crate) enum HostIp {
    Known(String),
    Pending,
}

/// Cache, IP-literal, and empty-host answers. Does not start a lookup.
pub(crate) fn host_ip(shared: &Shared, host: &str) -> HostIp {
    if dns_suppressed() || host.is_empty() {
        return HostIp::Known(String::new());
    }
    if let Some(ip) = ip_literal(host) {
        remember(shared, host, &ip);
        return HostIp::Known(ip);
    }
    // A hostname resolution override is the address the connect uses; it
    // is not cached, so taking the row out shows DNS's answer again.
    if let Some(ip) = webprobe_support::dns::overridden(host) {
        return HostIp::Known(ip.to_string());
    }
    drain_dns(shared);
    let slot = ip_cache(shared);
    let cache = slot.lock();
    match cache.get(host) {
        Some(ip) => HostIp::Known(ip.clone()),
        None => HostIp::Pending,
    }
}

/// How long a history-column lookup may run before its result is discarded.
/// The proxy thread does not wait; this bounds the background helper.
pub(crate) const HIST_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1_000);

/// Background DNS lookups allowed at once. Further misses are skipped until
/// a slot frees, so a stuck resolver cannot create a thread per request.
pub(crate) const MAX_IN_FLIGHT_DNS: usize = 4;

/// Start a background lookup for `host` when one is not already running.
/// The history row is recorded by the caller without waiting.
pub(crate) fn schedule_host_dns(shared: &Shared, host: &str) {
    if dns_suppressed() || host.is_empty() || ip_literal(host).is_some() {
        return;
    }
    let mode = current_lookup_mode();
    #[cfg(test)]
    if mode.hook.is_none() && !mode.os {
        return;
    }
    let key = (std::ptr::from_ref(shared) as usize, host.to_string());
    {
        let mut inflight = dns_inflight().lock();
        if inflight.contains(&key) || inflight.len() >= MAX_IN_FLIGHT_DNS {
            return;
        }
        inflight.insert(key.clone());
    }
    let timeout = job_timeout();
    let host = host.to_string();
    let slot_key = key.clone();
    let spawned = webprobe_support::util::try_spawn_named("hist-dns", move || {
        let _slot = DnsSlot(slot_key);
        let started = std::time::Instant::now();
        let ip = blocking_lookup(&host, mode);
        if started.elapsed() <= timeout {
            dns_results().lock().insert(host, ip);
            let (lock, arrived) = dns_arrived();
            *lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
            arrived.notify_all();
        }
    });
    if spawned.is_err() {
        dns_inflight().lock().remove(&key);
    }
}

fn dns_suppressed() -> bool {
    #[cfg(test)]
    {
        crate::scan_lifecycle::captured().is_some() || super::scanner_io::expected()
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// `host` when it is already an address (optional `[IPv6]` brackets).
fn ip_literal(host: &str) -> Option<String> {
    let bare = match host.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']')?,
        None => host,
    };
    bare.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

crate::net::tool_slot!(
    /// Host -> IP cache for the history "IP" column (was
    /// `Shared::ip_cache`, F-15 #1309).
    pub(crate) IpCache(webprobe_support::sync::Mutex<std::collections::HashMap<String, String>>)
);

/// The host -> IP cache.
pub(crate) fn ip_cache(shared: &Shared) -> IpCache {
    shared.tool_state.get_or_insert()
}

fn remember(shared: &Shared, host: &str, ip: &str) {
    let slot = ip_cache(shared);
    let mut cache = slot.lock();
    if cache.len() > 4096 {
        cache.clear();
    }
    cache.insert(host.to_string(), ip.to_string());
}

fn remember_and_backfill(shared: &Shared, host: &str, ip: &str) {
    remember(shared, host, ip);
    if ip.is_empty() {
        return;
    }
    let ip = ip.to_string();
    shared.history.fill_ip(host, &ip);
}

/// Finished lookups waiting for the next reader of the cache. The
/// background thread holds no handle to the `Shared` — the caller only
/// lends it `&Shared` — so it parks the answer here and the next `host_ip`
/// call delivers it into the cache and the empty history rows. A DNS
/// answer for a host name is a global fact, so a result picked up by a
/// different `Shared` than the one that asked is still the same answer.
/// The mailbox is therefore keyed by host alone, deliberately not
/// per-`Shared`: keying it per-`Shared` would strand answers whose asker
/// has been dropped, and a wrong-`Shared` delivery is harmless because
/// the cached IP for a host is identical either way (issue #568). The
/// in-flight set above IS keyed per-`Shared`, so two projects never
/// share or suppress each other's lookups.
fn dns_results() -> &'static webprobe_support::sync::Mutex<std::collections::HashMap<String, String>>
{
    static RESULTS: std::sync::OnceLock<
        webprobe_support::sync::Mutex<std::collections::HashMap<String, String>>,
    > = std::sync::OnceLock::new();
    RESULTS.get_or_init(|| webprobe_support::sync::Mutex::new(std::collections::HashMap::new()))
}

fn drain_dns(shared: &Shared) {
    // One lock acquisition, `mem::take`: everything currently parked moves
    // into `results`, and anything delivered after the take stays parked for
    // the next drain. The previous clone-then-clear took the lock twice, and
    // a delivery landing between the clone and the clear was wiped without
    // ever being drained (issue #568).
    let results: std::collections::HashMap<String, String> = {
        let mut mail = dns_results().lock();
        std::mem::take(&mut *mail)
    };
    #[cfg(test)]
    drain_dns_hook();
    for (host, ip) in results {
        remember_and_backfill(shared, &host, &ip);
    }
}

fn dns_inflight()
-> &'static webprobe_support::sync::Mutex<std::collections::HashSet<(usize, String)>> {
    static INFLIGHT: std::sync::OnceLock<
        webprobe_support::sync::Mutex<std::collections::HashSet<(usize, String)>>,
    > = std::sync::OnceLock::new();
    INFLIGHT.get_or_init(|| webprobe_support::sync::Mutex::new(std::collections::HashSet::new()))
}

struct DnsSlot((usize, String));

impl Drop for DnsSlot {
    fn drop(&mut self) {
        dns_inflight().lock().remove(&self.0);
    }
}

#[cfg(test)]
type DnsHook = std::sync::Arc<dyn Fn(&str) -> String + Send + Sync>;

#[cfg(test)]
struct LookupMode {
    hook: Option<DnsHook>,
    os: bool,
}

#[cfg(not(test))]
struct LookupMode;

#[cfg(test)]
thread_local! {
    static DNS_HOOK: std::cell::RefCell<Option<DnsHook>> = const { std::cell::RefCell::new(None) };
    static DRAIN_HOOK: std::cell::RefCell<Option<std::sync::Arc<dyn Fn() + Send + Sync>>> =
        const { std::cell::RefCell::new(None) };
    static DNS_TIMEOUT: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
    static DNS_OS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test seam at the point where `drain_dns` has taken the mailbox and has
/// not delivered it yet, so a test can stage a mid-drain mailbox insert
/// deterministically instead of relying on timing.
#[cfg(test)]
fn drain_dns_hook() {
    DRAIN_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow().as_ref() {
            hook();
        }
    });
}

fn current_lookup_mode() -> LookupMode {
    #[cfg(test)]
    let mode = LookupMode {
        hook: DNS_HOOK.with(|hook| hook.borrow().clone()),
        os: DNS_OS.with(|os| os.get()),
    };
    #[cfg(not(test))]
    let mode = LookupMode;
    mode
}

fn job_timeout() -> std::time::Duration {
    #[cfg(test)]
    if let Some(timeout) = DNS_TIMEOUT.with(|cell| cell.get()) {
        return timeout;
    }
    HIST_DNS_TIMEOUT
}

fn blocking_lookup(
    host: &str,
    #[cfg(test)] mode: LookupMode,
    #[cfg(not(test))] _mode: LookupMode,
) -> String {
    #[cfg(test)]
    {
        if let Some(hook) = mode.hook {
            return hook(host);
        }
        if !mode.os {
            return String::new();
        }
    }
    std::net::ToSocketAddrs::to_socket_addrs(&(host, 80u16))
        .ok()
        .and_then(|mut addrs| addrs.next())
        .map(|addr| addr.ip().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
pub(crate) struct ResolveIpTest {
    _priv: (),
}

#[cfg(test)]
impl ResolveIpTest {
    /// Install a lookup hook and optional timeout for this thread. Dropping
    /// the guard clears both, so later tests on the thread resolve nothing.
    pub(crate) fn install(
        hook: Option<DnsHook>,
        timeout: Option<std::time::Duration>,
        os: bool,
    ) -> Self {
        DNS_HOOK.with(|slot| *slot.borrow_mut() = hook);
        DNS_TIMEOUT.with(|slot| slot.set(timeout));
        DNS_OS.with(|slot| slot.set(os));
        Self { _priv: () }
    }
}

#[cfg(test)]
impl Drop for ResolveIpTest {
    fn drop(&mut self) {
        DNS_HOOK.with(|slot| *slot.borrow_mut() = None);
        DNS_TIMEOUT.with(|slot| slot.set(None));
        DNS_OS.with(|slot| slot.set(false));
    }
}

/// What an intercepted message is: an HTTP request on its way upstream, or a
/// WebSocket message in one direction (Burp's intercept table "Type" and
/// "Direction" columns).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterceptKind {
    Request {
        https: bool,
    },
    /// A response held by the response interception rules.
    Response {
        https: bool,
    },
    WebSocket {
        to_server: bool,
    },
}

/// What happened to a request on its way through Intercept, for the
/// response interception rules ("Request was modified / was intercepted").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReqState {
    pub edited: bool,
    pub held: bool,
    /// The user asked for its response to be held as well.
    pub hold_response: bool,
}

/// The request a response answers, for the response interception rules.
#[derive(Clone, Copy, Debug)]
pub struct Asked<'a> {
    pub host: &'a str,
    pub port: u16,
    pub https: bool,
    /// The port of the proxy listener it came in on.
    pub listener_port: u16,
    pub method: &'a str,
    pub url: &'a str,
    pub request: &'a [u8],
    pub state: ReqState,
}

/// The address a request to `host` goes to from the listener on port
/// `listener`. None when it has no answer in time, and behind an upstream
/// proxy, which looks the name up itself.
pub(super) fn target_address(
    shared: &Shared,
    listener: u16,
    host: &str,
    port: u16,
) -> Option<std::net::IpAddr> {
    let (to, _) = super::engine::upstream_target(shared, listener, host, port);
    let to = super::engine::destination_host(shared, &to);
    destination_ip(shared, &to).parse().ok()
}

/// The cookies in the headers of a request.
pub(super) fn cookies_sent(headers: &[(String, String)]) -> Vec<(String, String)> {
    let sent = (headers.iter()).filter(|(name, _)| name.eq_ignore_ascii_case("Cookie"));
    sent.flat_map(|(_, value)| value.split(';'))
        .filter_map(cookie)
        .collect()
}

/// The cookies the headers of a response set.
fn cookies_set(headers: &[(String, String)]) -> Vec<(String, String)> {
    let set = (headers.iter()).filter(|(name, _)| name.eq_ignore_ascii_case("Set-Cookie"));
    set.filter_map(|(_, value)| cookie(value.split(';').next()?))
        .collect()
}

fn cookie(pair: &str) -> Option<(String, String)> {
    let (name, value) = pair.split_once('=')?;
    Some((name.trim().to_string(), value.trim().to_string()))
}

/// Burp's "Response interception rules" (Proxy settings): the master
/// switch, off by default, and the rule table.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(from = "SavedResponseRules")]
pub struct ResponseInterceptRules {
    pub enabled: bool,
    pub rules: Vec<InterceptRule>,
}

impl Default for ResponseInterceptRules {
    fn default() -> Self {
        Self {
            enabled: false,
            rules: response_defaults(),
        }
    }
}

/// The rules as a project file has them. Files from before the table could
/// be edited keep a switch for each of its five rows instead.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct SavedResponseRules {
    enabled: bool,
    rules: Option<Vec<InterceptRule>>,
    content_type_on: Option<bool>,
    content_type: Option<String>,
    was_modified: Option<bool>,
    was_intercepted: Option<bool>,
    status_not_on: Option<bool>,
    status_not: Option<String>,
    in_scope: Option<bool>,
}

impl From<SavedResponseRules> for ResponseInterceptRules {
    fn from(saved: SavedResponseRules) -> Self {
        let old_rows = [
            (saved.content_type_on, saved.content_type),
            (saved.was_modified, None),
            (saved.was_intercepted, None),
            (saved.status_not_on, saved.status_not),
            (saved.in_scope, None),
        ];
        let rules = saved.rules.unwrap_or_else(|| {
            let mut rules = response_defaults();
            for (rule, (on, condition)) in rules.iter_mut().zip(old_rows) {
                rule.enabled = on.unwrap_or(rule.enabled);
                if let Some(condition) = condition {
                    rule.condition = condition;
                }
            }
            rules
        });
        Self {
            enabled: saved.enabled,
            rules,
        }
    }
}

/// [`ResponseInterceptRules`] with the conditions compiled once, when the
/// rules are edited: response handling never compiles a regex.
#[derive(Clone)]
pub struct CompiledResponseInterceptRules {
    enabled: bool,
    table: CompiledInterceptRules,
}

impl Default for CompiledResponseInterceptRules {
    fn default() -> Self {
        Self::new(ResponseInterceptRules::default())
    }
}

impl CompiledResponseInterceptRules {
    pub fn new(rules: ResponseInterceptRules) -> Self {
        Self {
            enabled: rules.enabled,
            table: rules.rules.into(),
        }
    }

    pub fn rules(&self) -> ResponseInterceptRules {
        ResponseInterceptRules {
            enabled: self.enabled,
            rules: self.table.rules().to_vec(),
        }
    }

    /// Edit the rules and recompile in one step.
    pub fn update(&mut self, edit: impl FnOnce(&mut ResponseInterceptRules)) {
        let mut rules = self.rules();
        edit(&mut rules);
        *self = Self::new(rules);
    }

    /// Whether the rules hold this response (its head, when it is passed on
    /// as it arrives) to what was `asked`.
    pub fn hold(&self, shared: &Shared, resp: &[u8], asked: &Asked<'_>) -> bool {
        if !self.enabled {
            return false;
        }
        let p = webprobe_support::util::parse_http(resp);
        let (head, body) = resp.split_at(p.head_len.min(resp.len()));
        let sent = webprobe_support::util::parse_http(asked.request);
        let (sent_head, sent_body) =
            (asked.request).split_at(sent.head_len.min(asked.request.len()));
        let wanted = |kind| self.table.looks_at(kind);
        let text =
            |kind, bytes: &[u8]| wanted(kind).then(|| String::from_utf8_lossy(bytes).into_owned());
        let status = p.status.split_whitespace().next().unwrap_or_default();
        let content_types = (p.headers.iter())
            .filter(|(name, _)| name.eq_ignore_ascii_case("Content-Type"))
            .map(|(_, value)| value.as_str());
        let mime = (wanted(Kind::MimeText) || wanted(Kind::MimeMedia))
            .then(|| webprobe_support::mime::burp_mime_code_all(content_types, body));
        self.table.should_intercept(&Facts {
            domain: asked.host.to_string(),
            url: asked.url.to_string(),
            method: asked.method.to_string(),
            extension: extension_of(asked.url),
            headers: text(Kind::AnyHeader, head).unwrap_or_default(),
            body: text(Kind::Body, body).unwrap_or_default(),
            has_parameters: asked.url.contains('?') || !sent_body.is_empty(),
            in_scope: wanted(Kind::InScope) && in_scope(shared, asked.url),
            content_type: webprobe_support::util::get_header(&p.headers, "Content-Type")
                .unwrap_or_default(),
            status: status.to_string(),
            request_modified: asked.state.edited,
            request_intercepted: asked.state.held,
            request_headers: text(Kind::RequestHeader, sent_head).unwrap_or_default(),
            request_body: text(Kind::RequestBody, sent_body).unwrap_or_default(),
            request_cookies: cookies_sent(&sent.headers),
            // Text and media among Burp's codes for a type.
            is_text: matches!(mime, Some(256..=264)),
            is_media: matches!(mime, Some(512..=518 | 768 | 769 | 1026)),
            title: (wanted(Kind::PageTitle).then(|| webprobe_support::html_forms::title_of(body)))
                .flatten()
                .unwrap_or_default(),
            ip: (wanted(Kind::IpAddress))
                .then(|| target_address(shared, asked.listener_port, asked.host, asked.port))
                .flatten(),
            https: asked.https,
            listener_port: asked.listener_port,
            cookies: cookies_set(&p.headers),
            parameters: if wanted(Kind::ParamName) || wanted(Kind::ParamValue) {
                webprobe_support::parameters::named_values(asked.request)
            } else {
                Vec::new()
            },
        })
    }
}

impl From<ResponseInterceptRules> for CompiledResponseInterceptRules {
    fn from(rules: ResponseInterceptRules) -> Self {
        Self::new(rules)
    }
}

pub struct InterceptItem {
    pub id: u64,
    pub host: String,
    pub port: u16,
    /// The message as it goes out, with the user's edits.
    pub bytes: Vec<u8>,
    /// Its text, with U+FFFD for what is not UTF-8. Changed with
    /// [`Self::set_text`] and [`Self::set_bytes`], which keep the two in step.
    pub edited: String,
    /// The verdict: the bytes to forward, or None to drop the message.
    pub tx: mpsc::Sender<Option<Vec<u8>>>,
    pub kind: InterceptKind,
    /// Unix seconds when the message was held (intercept table "Time").
    pub ts: u64,
    /// For a held response, its request's method and full URL (the
    /// intercept table's "Method" and "URL"); empty for other items, whose
    /// own bytes say them.
    pub method: String,
    pub url: String,
    /// "Do intercept > Response to this request": of a held request, whether
    /// its response is held whatever the rules say. The thread that waits
    /// with the request reads it when the request goes out.
    pub hold_response: Arc<AtomicBool>,
    /// "Edit target": where the user sends a held request instead. The
    /// thread that waits with the request reads it, as `hold_response`.
    pub target: Arc<Mutex<Option<(String, u16)>>>,
}

impl InterceptItem {
    pub fn new(
        id: u64,
        host: &str,
        port: u16,
        message: impl Into<Vec<u8>>,
        tx: mpsc::Sender<Option<Vec<u8>>>,
        kind: InterceptKind,
    ) -> Self {
        let bytes = message.into();
        Self {
            id,
            host: host.to_string(),
            port,
            edited: String::from_utf8_lossy(&bytes).into_owned(),
            bytes,
            tx,
            kind,
            ts: util::now_secs(),
            method: String::new(),
            url: String::new(),
            hold_response: Arc::default(),
            target: Arc::default(),
        }
    }

    /// Send the held request to another host and port. Its bytes stay as
    /// they are, the Host header too.
    pub fn retarget(&mut self, host: &str, port: u16) {
        self.host = host.to_string();
        self.port = port;
        *self.target.lock() = Some((host.to_string(), port));
    }

    /// The user edited the text: the bytes get the same edit, and a file in
    /// the body or a raw byte in the path beside it stays as it is.
    pub fn set_text(&mut self, text: String) {
        if text != self.edited {
            self.bytes = webprobe_support::text_edit::apply(&self.bytes, &text);
            self.edited = text;
        }
    }

    /// The user edited the bytes themselves.
    pub fn set_bytes(&mut self, bytes: Vec<u8>) {
        self.edited = String::from_utf8_lossy(&bytes).into_owned();
        self.bytes = bytes;
    }

    /// A held response's request method and URL.
    pub fn for_request(mut self, method: &str, url: &str) -> Self {
        self.method = method.to_string();
        self.url = url.to_string();
        self
    }
}

/// Remembers the previous exchange's response attributes per request location
/// so each new history entry can report a diff count (Proxy history
/// "Diff count" column, build 52685 burp.Zxwu.java:56). The location is
/// method + host:port + path without query; the first sighting diffs 0.
///
/// It remembers the [`Self::LOCATIONS`] locations used last (DL-6: one entry
/// for every location ever seen had no end). From the first one it forgets,
/// a location it does not know may be new or forgotten, so there is no count
/// for it: the cell is empty, since a 0 would say that nothing changed.
pub struct DiffTracker {
    /// Per location, what its last exchange had.
    prev: std::collections::HashMap<u64, LastSeen>,
    /// The locations in the order they were used, with the turn of that use.
    /// One used again since is in here twice; its older turn no longer counts.
    order: std::collections::VecDeque<(u64, u64)>,
    turn: u64,
    limit: usize,
    forgot: bool,
}

struct LastSeen {
    turn: u64,
    /// The attributes as (name, value) fingerprints: 8 bytes an attribute
    /// and not the strings (#1696: the strings were about 600 bytes of heap
    /// for each new location). Half a hash is enough: one change in four
    /// billion goes uncounted.
    attrs: Box<[(u32, u32)]>,
}

impl Default for DiffTracker {
    fn default() -> Self {
        Self::remembering(Self::LOCATIONS)
    }
}

fn fingerprint(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

impl DiffTracker {
    /// How many request locations are remembered.
    pub const LOCATIONS: usize = 100_000;

    /// A tracker of the last `limit` locations.
    pub fn remembering(limit: usize) -> Self {
        DiffTracker {
            prev: Default::default(),
            order: Default::default(),
            turn: 0,
            limit,
            forgot: false,
        }
    }

    /// Compare ordered name/value attributes against the stored set for
    /// `key`: changed, added and removed attributes all count. The new set
    /// is stored either way. `None` when `key` may have been forgotten.
    pub fn diff(&mut self, key: &str, attrs: Vec<(String, String)>) -> Option<u32> {
        let attrs: Box<[(u32, u32)]> = attrs
            .iter()
            .map(|(n, v)| (fingerprint(n) as u32, fingerprint(v) as u32))
            .collect();
        let key = fingerprint(key);
        let count = match self.prev.get(&key) {
            None => (!self.forgot).then_some(0),
            Some(LastSeen { attrs: prev, .. }) => {
                let changed = attrs
                    .iter()
                    .filter(|(n, v)| prev.iter().any(|(pn, pv)| pn == n && pv != v))
                    .count();
                let added = attrs
                    .iter()
                    .filter(|(n, _)| !prev.iter().any(|(pn, _)| pn == n))
                    .count();
                let removed = prev
                    .iter()
                    .filter(|(pn, _)| !attrs.iter().any(|(n, _)| n == pn))
                    .count();
                u32::try_from(changed + added + removed).ok()
            }
        };
        self.turn += 1;
        let turn = self.turn;
        self.prev.insert(key, LastSeen { turn, attrs });
        self.order.push_back((key, turn));
        self.forget_oldest();
        count
    }

    fn forget_oldest(&mut self) {
        let prev = &mut self.prev;
        while prev.len() > self.limit
            && let Some((key, turn)) = self.order.pop_front()
        {
            if prev.get(&key).is_some_and(|last| last.turn == turn) {
                prev.remove(&key);
                self.forgot = true;
            }
        }
        // The same few locations over and over must not make this long.
        if self.order.len() > 2 * self.limit {
            self.order
                .retain(|(key, turn)| prev.get(key).is_some_and(|last| last.turn == *turn));
        }
    }
}

/// The attribute set a history diff covers: status, length, cookies and every
/// response header, matching what Logger's diff columns surface.
pub fn diff_attrs(e: &HistEntry) -> Vec<(String, String)> {
    let mut attrs = vec![
        ("status".to_string(), e.status.clone()),
        ("length".to_string(), e.resp_len.to_string()),
        ("cookies".to_string(), e.cookies.clone()),
    ];
    if let Some(resp) = &e.resp_raw {
        for (k, v) in &util::parse_http(resp).headers {
            attrs.push((format!("h:{k}"), v.clone()));
        }
    }
    attrs
}

/// Actual request/target which produced one Repeater history response.
#[derive(Clone)]
pub struct RepResponseSource {
    pub request: String,
    pub service: webprobe_support::ext::HttpService,
}

/// One sent request in a tab's history (the < > buttons).
#[derive(Clone)]
pub struct RepHistoryEntry {
    pub request: String,
    /// In the on-disk store, as Proxy history has its messages: a tab keeps
    /// every response, and a long session would fill the memory with them.
    pub response: Option<webprobe_support::body::Body>,
    pub status: String,
    /// AR-09: this entry's own body bytes when `request`'s body is a lossy
    /// text view of a binary body. Two entries can read the same text and
    /// hold different bodies (`ff` and `fe` are both U+FFFD), so saving or
    /// sending by the text alone can store or replay another entry's bytes.
    pub request_body: Option<Vec<u8>>,
}

impl RepHistoryEntry {
    /// A response as an entry keeps it.
    pub fn kept(response: Option<&[u8]>) -> Option<webprobe_support::body::Body> {
        response.map(webprobe_support::body::store_slice)
    }
}

/// The response a tab shows. A pane asks for it on every frame, so handles
/// share the bytes; a streamed one grows where it is while nobody else has it.
#[derive(Clone, Default)]
pub struct TabResponse {
    bytes: Arc<Vec<u8>>,
    /// Its own among all responses of this process, and another one after
    /// every change.
    version: usize,
}

impl TabResponse {
    fn next_version() -> usize {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Add what came in to the end.
    pub fn append(&mut self, more: &[u8]) {
        Arc::make_mut(&mut self.bytes).extend_from_slice(more);
        self.version = Self::next_version();
    }

    /// The version and the length: the same ones are the same bytes, for as
    /// long as the process runs. Known without reading them.
    pub fn identity(&self) -> (usize, usize) {
        (self.version, self.bytes.len())
    }
}

impl std::ops::Deref for TabResponse {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<Vec<u8>> for TabResponse {
    fn from(bytes: Vec<u8>) -> Self {
        TabResponse {
            bytes: Arc::new(bytes),
            version: Self::next_version(),
        }
    }
}

/// By the bytes: the version only says where they came from.
impl std::hash::Hash for TabResponse {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.bytes.hash(h);
    }
}

pub struct RepTab {
    /// Stable identity: sends route by it, never by the (display) name.
    pub id: u64,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
    pub request: String,
    pub response: Option<TabResponse>,
    pub result_line: String,
    /// Burp's per-tab history: every sent request, response and status
    /// line, stepped through with the < > buttons.
    pub history: Vec<Arc<RepHistoryEntry>>,
    /// Position in `history` being shown (len = the live, editable item).
    pub hist_pos: usize,
    /// Parallel to history; kept separate from the editable request so a
    /// manual Follow resolves relative Locations against the last wire hop.
    /// Session-only, like history itself. Older entries may have no source.
    pub response_sources: Vec<Option<RepResponseSource>>,
    /// A WebSocket Repeater tab: its session (in `Shared::tool_state`).
    pub ws: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1827: a tab's old responses are not held in memory.
    #[test]
    fn a_response_in_a_repeater_history_is_in_the_store() {
        let response = vec![b'x'; 100_000];
        let kept = RepHistoryEntry::kept(Some(&response)).unwrap();
        assert!(kept.is_stored());
        assert_eq!(kept, response);
        assert!(RepHistoryEntry::kept(None).is_none());
    }

    /// #1876: a streamed response is not copied for every part that comes
    /// in, and a pane that shows it keeps what it has.
    #[test]
    fn a_tabs_response_grows_in_place_and_says_when_it_changed() {
        let mut response = TabResponse::default();
        response.append(b"HTTP/1.1 200 OK\r\n\r\n");
        response.bytes = Arc::new({
            let mut roomy = Vec::with_capacity(1_000);
            roomy.extend_from_slice(&response);
            roomy
        });
        let at = response.as_ptr();
        let first = response.identity();
        response.append(b"one");
        assert_eq!(response.as_ptr(), at, "nobody else has it");
        assert_ne!(response.identity(), first);

        let shown = response.clone();
        assert_eq!(shown.identity(), response.identity());
        assert_eq!(shown.as_ptr(), response.as_ptr(), "a handle, not a copy");
        response.append(b"two");
        assert!(shown.ends_with(b"one") && response.ends_with(b"onetwo"));
        assert_ne!(shown.identity(), response.identity());

        // The same bytes from somewhere else are another response, and an
        // autosave sees no change in them.
        let again = TabResponse::from(response.to_vec());
        assert_ne!(again.identity(), response.identity());
        let hash = |r: &TabResponse| {
            use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
            BuildHasherDefault::<DefaultHasher>::default().hash_one(r)
        };
        assert_eq!(hash(&again), hash(&response));
    }

    /// A project file from before the table could be edited has a switch for
    /// each of the five rows; it reads as those rows (#1770).
    #[test]
    fn response_rules_of_older_projects_are_read() {
        let old = r#"{"enabled": true, "content_type_on": false, "content_type": "json",
            "was_modified": true, "status_not_on": true, "status_not": "^500$"}"#;
        let read: ResponseInterceptRules = serde_json::from_str(old).unwrap();
        assert!(read.enabled);
        let on: Vec<bool> = read.rules.iter().map(|r| r.enabled).collect();
        assert_eq!(on, [false, true, false, true, false]);
        assert_eq!(read.rules[0].condition, "json");
        assert_eq!(read.rules[3].condition, "^500$");
        let bare: ResponseInterceptRules = serde_json::from_str("{}").unwrap();
        assert_eq!(bare, ResponseInterceptRules::default());
        // A table of the user's own is kept as it is, an empty one included.
        for rules in [read.rules[1..3].to_vec(), Vec::new()] {
            let own = ResponseInterceptRules {
                enabled: true,
                rules,
            };
            let text = serde_json::to_string(&own).unwrap();
            assert_eq!(
                serde_json::from_str::<ResponseInterceptRules>(&text).unwrap(),
                own
            );
        }
    }
}

#[cfg(test)]
mod resolve_ip_tests {
    use super::ResolveIpTest;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    fn wait_until(mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        pred()
    }

    fn hook(
        f: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Arc<dyn Fn(&str) -> String + Send + Sync> {
        Arc::new(f)
    }

    /// An address is returned as itself and does not start a lookup.
    #[test]
    fn destination_ip_gives_literals_and_cached_answers_without_waiting() {
        use super::{HIST_DNS_TIMEOUT, destination_ip, remember};
        let shared = crate::net::Shared::in_memory();
        assert_eq!(destination_ip(&shared, "10.1.2.3"), "10.1.2.3");
        assert_eq!(destination_ip(&shared, "[::1]"), "::1");
        assert_eq!(destination_ip(&shared, ""), "");
        remember(&shared, "cached.test", "192.0.2.7");
        let started = Instant::now();
        assert_eq!(destination_ip(&shared, "cached.test"), "192.0.2.7");
        assert!(started.elapsed() < HIST_DNS_TIMEOUT);
    }

    #[test]
    fn resolve_ip_returns_ip_literals_without_dns() {
        let _serial = serial();
        let called = Arc::new(AtomicBool::new(false));
        let called_hook = Arc::clone(&called);
        let _guard = ResolveIpTest::install(
            Some(hook(move |_| {
                called_hook.store(true, Ordering::SeqCst);
                "198.51.100.1".into()
            })),
            None,
            false,
        );
        let shared = crate::net::Shared::new();
        assert_eq!(
            crate::net::resolve_ip(&shared, "203.0.113.7"),
            "203.0.113.7"
        );
        assert_eq!(crate::net::resolve_ip(&shared, "::1"), "::1");
        assert_eq!(
            crate::net::resolve_ip(&shared, "[2001:db8::2]"),
            "2001:db8::2"
        );
        assert_eq!(crate::net::resolve_ip(&shared, ""), "");
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !called.load(Ordering::SeqCst),
            "literal hosts must not be looked up"
        );
    }

    /// A cache miss returns before the lookup finishes, then the cache and
    /// the history row receive the address.
    #[test]
    fn resolve_ip_does_not_block_and_backfills_history() {
        let _serial = serial();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(Mutex::new(rx));
        let entered = Arc::new(AtomicBool::new(false));
        let entered_hook = Arc::clone(&entered);
        let rx_hook = Arc::clone(&rx);
        let _guard = ResolveIpTest::install(
            Some(hook(move |_| {
                entered_hook.store(true, Ordering::SeqCst);
                let _ = rx_hook.lock().unwrap_or_else(|err| err.into_inner()).recv();
                "203.0.113.10".into()
            })),
            Some(Duration::from_secs(2)),
            false,
        );
        let shared = crate::net::Shared::new();
        shared.scan_cfg.enabled.store(false, Ordering::SeqCst);
        let started = Instant::now();
        assert_eq!(crate::net::resolve_ip(&shared, "slow.example"), "");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "resolve_ip waited on the lookup"
        );
        let req = b"GET /dns HTTP/1.1\r\nHost: slow.example\r\n\r\n";
        crate::net::record(
            &shared,
            req,
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()),
            None,
            80,
            false,
            8080,
            false,
            &Default::default(),
            Default::default(),
        );
        assert_eq!(shared.history.last().unwrap().ip, "");
        assert!(
            wait_until(|| entered.load(Ordering::SeqCst)),
            "lookup never started"
        );
        tx.send(()).unwrap();
        assert!(
            wait_until(|| { crate::net::resolve_ip(&shared, "slow.example") == "203.0.113.10" }),
            "cache was not backfilled"
        );
        assert!(
            shared.history.last().unwrap().ip == "203.0.113.10",
            "history row was not updated"
        );
    }

    /// A lookup that outlives the deadline does not land in the cache.
    #[test]
    fn resolve_ip_discards_lookups_that_exceed_the_timeout() {
        let _serial = serial();
        let _guard = ResolveIpTest::install(
            Some(hook(|_| {
                std::thread::sleep(Duration::from_millis(150));
                "198.51.100.8".into()
            })),
            Some(Duration::from_millis(30)),
            false,
        );
        let shared = crate::net::Shared::new();
        let started = Instant::now();
        assert_eq!(crate::net::resolve_ip(&shared, "late.example"), "");
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "the caller waited for the slow lookup"
        );
        assert!(
            wait_until(|| super::dns_inflight().lock().is_empty()),
            "timed-out lookup held its slot"
        );
        assert!(
            super::ip_cache(&shared)
                .lock()
                .get("late.example")
                .is_none(),
            "a late answer was cached"
        );
    }

    /// Only `MAX_IN_FLIGHT_DNS` lookups run at once.
    #[test]
    fn resolve_ip_caps_in_flight_lookups() {
        let _serial = serial();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new(AtomicUsize::new(0));
        let gate_hook = Arc::clone(&gate);
        let entered_hook = Arc::clone(&entered);
        let _guard = ResolveIpTest::install(
            Some(hook(move |_| {
                entered_hook.fetch_add(1, Ordering::SeqCst);
                let (lock, cv) = &*gate_hook;
                let mut open = lock.lock().unwrap_or_else(|err| err.into_inner());
                while !*open {
                    open = cv.wait(open).unwrap_or_else(|err| err.into_inner());
                }
                "198.51.100.4".into()
            })),
            Some(Duration::from_secs(2)),
            false,
        );
        let shared = crate::net::Shared::new();
        for n in 0..super::MAX_IN_FLIGHT_DNS {
            assert_eq!(
                crate::net::resolve_ip(&shared, &format!("cap{n}.example")),
                ""
            );
        }
        assert_eq!(crate::net::resolve_ip(&shared, "overflow.example"), "");
        assert!(
            wait_until(|| entered.load(Ordering::SeqCst) == super::MAX_IN_FLIGHT_DNS),
            "expected {} lookups, saw {}",
            super::MAX_IN_FLIGHT_DNS,
            entered.load(Ordering::SeqCst)
        );
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(
            entered.load(Ordering::SeqCst),
            super::MAX_IN_FLIGHT_DNS,
            "a lookup past the cap started"
        );
        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap_or_else(|err| err.into_inner()) = true;
            cv.notify_all();
        }
        assert!(
            wait_until(|| super::dns_inflight().lock().is_empty()),
            "capped lookups did not finish"
        );
        assert!(
            super::ip_cache(&shared)
                .lock()
                .get("overflow.example")
                .is_none()
        );
    }

    /// The real resolver runs off the caller. `localhost` is answered from
    /// the hosts file, so this does not depend on a network.
    #[test]
    fn resolve_ip_os_lookup_is_asynchronous() {
        let _serial = serial();
        let _guard = ResolveIpTest::install(None, Some(Duration::from_secs(2)), true);
        let shared = crate::net::Shared::new();
        let started = Instant::now();
        assert_eq!(crate::net::resolve_ip(&shared, "localhost"), "");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "OS lookup ran on the caller"
        );
        assert!(
            wait_until(|| !crate::net::resolve_ip(&shared, "localhost").is_empty()),
            "localhost was not resolved in the background"
        );
        let ip = super::ip_cache(&shared)
            .lock()
            .get("localhost")
            .cloned()
            .unwrap();
        assert!(
            ip == "127.0.0.1" || ip == "::1",
            "unexpected localhost address {ip}"
        );
    }

    /// Run a case on the mailbox until it holds, a few times at most (#1956).
    /// The process has one mailbox, and a test of another module that looks up
    /// an address collects what this case parked there. A drain that loses
    /// answers fails every time.
    fn undisturbed(case: impl Fn() -> Result<(), String>) {
        let _serial = serial();
        let mut failed = String::new();
        for _ in 0..10 {
            match case() {
                Ok(()) => return,
                Err(e) => failed = e,
            }
        }
        panic!("{failed}");
    }

    fn cached(shared: &crate::net::Shared, host: &str) -> Option<String> {
        super::ip_cache(shared).lock().get(host).cloned()
    }

    /// A result parked in the mailbox lands in the cache and leaves the
    /// mailbox (issue #568).
    #[test]
    fn drain_dns_delivers_parked_results() {
        undisturbed(|| {
            let shared = crate::net::Shared::in_memory();
            super::dns_results()
                .lock()
                .insert("parked.example".to_string(), "203.0.113.9".to_string());
            super::drain_dns(&shared);
            if cached(&shared, "parked.example").as_deref() != Some("203.0.113.9") {
                return Err("the parked answer was not delivered".into());
            }
            if super::dns_results().lock().contains_key("parked.example") {
                return Err("the answer is still in the mailbox after the drain".into());
            }
            Ok(())
        });
    }

    /// Regression for #568: deliveries landing while a drain runs must not be
    /// lost. The old clone-then-clear drain wiped anything inserted between
    /// its two lock acquisitions. `mem::take` makes loss impossible at any
    /// interleaving, so this stress must pass deterministically.
    ///
    /// Four producers and three rounds keep the pre-fix failure window
    /// (between the old clone and clear) under near-constant contention.
    /// Measured 2026-12-07 against the pre-fix drain: the original
    /// single-producer version failed 2 of 55 runs (Instinct) — real but
    /// probabilistic; this version failed 20 of 20 runs locally. The
    /// deterministic guard for the race itself is the handshake test in
    /// #621; this stays as high-contention stress coverage.
    #[test]
    fn drain_dns_loses_nothing_while_delivering() {
        for round in 0..3 {
            undisturbed(|| deliver_during_drains(round));
        }
    }

    fn deliver_during_drains(round: usize) -> Result<(), String> {
        const PRODUCERS: usize = 4;
        const PER_PRODUCER: usize = 1000;
        let shared = crate::net::Shared::in_memory();
        let remaining = Arc::new(AtomicUsize::new(PRODUCERS));
        let mut producers = Vec::new();
        for p in 0..PRODUCERS {
            let remaining = Arc::clone(&remaining);
            producers.push(std::thread::spawn(move || {
                for i in 0..PER_PRODUCER {
                    super::dns_results().lock().insert(
                        format!("drain-race-{round}-{p}-{i}.example"),
                        "203.0.113.7".to_string(),
                    );
                }
                remaining.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        while remaining.load(Ordering::SeqCst) > 0 {
            super::drain_dns(&shared);
        }
        for producer in producers {
            producer.join().expect("producer panicked");
        }
        super::drain_dns(&shared);
        for p in 0..PRODUCERS {
            for i in 0..PER_PRODUCER {
                let host = format!("drain-race-{round}-{p}-{i}.example");
                if cached(&shared, &host).as_deref() != Some("203.0.113.7") {
                    return Err(format!("lost delivery for {host}"));
                }
            }
        }
        Ok(())
    }

    /// An answer parked after the mailbox is taken and before the drain
    /// delivers must survive to the next drain - the one interleaving that
    /// still matters under `mem::take`. The drain hook stages the insert
    /// through a channel handshake, never on a timer: this fails every run
    /// on the old clone-then-clear body, where the second lock acquisition
    /// wiped the parked answer (issue #568).
    #[test]
    fn drain_dns_delivers_answers_inserted_during_the_drain() {
        undisturbed(deliver_during_one_drain);
    }

    fn deliver_during_one_drain() -> Result<(), String> {
        let shared = crate::net::Shared::in_memory();
        super::dns_results()
            .lock()
            .insert("a.example".to_string(), "192.0.2.1".to_string());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (inserted_tx, inserted_rx) = std::sync::mpsc::channel::<()>();
        let inserter = std::thread::spawn(move || {
            entered_rx.recv().unwrap();
            super::dns_results()
                .lock()
                .insert("b.example".to_string(), "192.0.2.2".to_string());
            inserted_tx.send(()).unwrap();
        });
        let inserted_rx = Mutex::new(inserted_rx);
        let drain_hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            entered_tx.send(()).unwrap();
            inserted_rx.lock().unwrap().recv().unwrap();
        });
        super::DRAIN_HOOK.with(|slot| *slot.borrow_mut() = Some(drain_hook));
        super::drain_dns(&shared);
        inserter.join().unwrap();
        super::DRAIN_HOOK.with(|slot| *slot.borrow_mut() = None);
        if cached(&shared, "a.example").is_none() {
            return Err("the drained answer was not delivered".into());
        }
        super::drain_dns(&shared);
        if cached(&shared, "b.example").as_deref() != Some("192.0.2.2") {
            return Err("an answer inserted while the drain was in progress was dropped".into());
        }
        Ok(())
    }
}
