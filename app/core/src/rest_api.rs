//! R-15: Burp's REST API (resources/Documentation/rest-api): POST
//! `/v0.1/scan` starts a crawl-and-audit of the given URLs, GET
//! `/v0.1/scan/{task_id}` reports the task status and the issues it has
//! found so far, and GET `/v0.1/knowledge_base/issue_definitions` lists
//! the issue types WebProbe knows.
//!
//! The listener comes from `user_options.misc.api` (see
//! `burp_config::ApiConfig`): Burp's defaults are loopback only
//! (127.0.0.1), port 1337, and an API key required. Unless
//! `insecure_mode` is set the base path carries the key, like Burp:
//! `/{key}/v0.1/scan`. The key is never written to any log or response.
//!
//! F-28 (#1319): the same listener serves the read-only web dashboard,
//! GET-only routes under `/v0.1/dashboard`. The `dashboard_only` flag
//! refuses every non-GET method, and a non-loopback bind without TLS fails
//! closed into GET-only (the F-26 rule). See
//! docs/specs/F-28-read-only-web-dashboard-design.md.

use crate::sync::Mutex;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

#[cfg(feature = "agent")]
use crate::agent_access::{self, Connection};
use crate::burp_config::ApiConfig;
use crate::net;
use crate::scan;

/// One issue definition for GET `/v0.1/knowledge_base/issue_definitions`.
/// Carried as plain data so the core crate does not depend on
/// webprobe-report (which is downstream of core); callers convert from
/// `webprobe_report::report::KnowledgeBase`
/// (`KnowledgeBase::rest_api_definitions`).
#[derive(Clone, Debug, Default)]
pub struct IssueDefinition {
    pub type_index: u64,
    pub name: String,
    pub description: Option<String>,
    pub remediation: Option<String>,
    pub references: Option<String>,
    pub vulnerability_classifications: Option<String>,
}

/// One scan task started over the API.
struct ApiTask {
    /// `running`, `succeeded` or `failed` (Burp's scan_status words).
    status: String,
    /// The issues this task's scan raised, set when it finishes. While it
    /// runs they are read from the scanner's live collection.
    events: Option<Vec<scan::ScanIssue>>,
    /// When the task started and finished (seconds), for the dashboard.
    created: u64,
    finished: Option<u64>,
}

/// The scans this API started, oldest first. Past [`MAX_API_TASKS`] the oldest
/// goes, and its id is unknown from then on.
#[derive(Default)]
struct ApiState {
    tasks: std::collections::VecDeque<ApiTask>,
    /// The id of the first one in `tasks`.
    first: usize,
}

impl ApiState {
    fn task(&mut self, id: usize) -> Option<&mut ApiTask> {
        self.tasks.get_mut(id.checked_sub(self.first)?)
    }
}

const MAX_API_CLIENTS: usize = 32;
const MAX_API_TASKS: usize = 256;
const MAX_SCAN_URLS: usize = 1024;
const MAX_SCAN_URL_LENGTH: usize = 8192;

/// A place and an id for a new scan; none while one runs.
fn reserve_task(state: &mut ApiState) -> Option<usize> {
    if state.tasks.iter().any(|task| task.status == "running") {
        return None;
    }
    if state.tasks.len() >= MAX_API_TASKS {
        state.tasks.pop_front();
        state.first += 1;
    }
    let id = state.first + state.tasks.len();
    state.tasks.push_back(ApiTask {
        status: "running".to_string(),
        events: None,
        created: webprobe_support::util::now_secs(),
        finished: None,
    });
    Some(id)
}

/// Why the REST API did not start. The text is what the user sees.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApiError {
    #[error("user_options.misc.api listen_mode `{0}` is not supported")]
    UnsupportedListenMode(String),
    #[error("REST API cannot resolve {host}: {reason}")]
    CannotResolve { host: String, reason: String },
    #[error("REST API loopback_only address {0} does not resolve to a loopback IP")]
    NotLoopback(String),
    #[error("REST API address {0} did not resolve")]
    Unresolved(String),
    #[error(
        "user_options.misc.api is enabled with no keys and insecure_mode false; refusing to start without an API key"
    )]
    NoKeys,
    #[error("REST API keys must be nonempty, printable URL path segments")]
    InvalidKeys,
    #[error("REST API cannot listen on {address}: {reason}")]
    Listen { address: SocketAddr, reason: String },
    #[error("{0}")]
    LocalAddress(String),
    #[error(
        "REST API refused: {0} is not a loopback address and requests would not be authenticated (insecure_mode is on or no API key is configured); turn insecure_mode off and add a key, or listen on loopback"
    )]
    Unauthenticated(SocketAddr),
}

/// Callers that report text keep working with `?`.
impl From<ApiError> for String {
    fn from(error: ApiError) -> String {
        error.to_string()
    }
}

fn listen_address(api: &ApiConfig) -> Result<SocketAddr, ApiError> {
    let (mode, default_host) = match api.listen_mode.as_str() {
        "loopback_only" => ("loopback_only", "127.0.0.1"),
        "all_interfaces" => ("all_interfaces", "0.0.0.0"),
        other => return Err(ApiError::UnsupportedListenMode(other.to_string())),
    };
    let host = api.address.as_deref().unwrap_or(default_host);
    let addresses = (host, api.port)
        .to_socket_addrs()
        .map_err(|e| ApiError::CannotResolve {
            host: host.to_string(),
            reason: e.to_string(),
        })?;
    let address = if mode == "loopback_only" {
        addresses.into_iter().find(|addr| addr.ip().is_loopback())
    } else {
        addresses.into_iter().next()
    };
    address.ok_or_else(|| {
        if mode == "loopback_only" {
            ApiError::NotLoopback(host.to_string())
        } else {
            ApiError::Unresolved(host.to_string())
        }
    })
}

fn acquire_client_slot(active: &AtomicUsize) -> bool {
    let mut count = active.load(Ordering::Acquire);
    loop {
        if count >= MAX_API_CLIENTS {
            return false;
        }
        match active.compare_exchange_weak(count, count + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(current) => count = current,
        }
    }
}

struct ClientSlot(Arc<AtomicUsize>);

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Start the REST API from the user options. Returns the actual bound socket
/// address so callers do not guess the interface from listen_mode.
/// Refuses to start without a key on a non-loopback address, whatever
/// insecure_mode says, and when a key is required but none is configured: Burp
/// shows the generated key in its UI; a headless process has nowhere safe
/// to show it, and the key is never logged.
pub fn start(
    shared: &Arc<net::Shared>,
    api: &ApiConfig,
    issue_definitions: Vec<IssueDefinition>,
) -> Result<SocketAddr, ApiError> {
    if !api.insecure_mode && api.keys.is_empty() {
        return Err(ApiError::NoKeys);
    }
    // A blank key would authenticate a `//v0.1/...` path; CR/LF or a slash
    // has no place in a path segment.
    if api
        .keys
        .iter()
        .any(|key| !crate::burp_config::valid_api_key(key))
    {
        return Err(ApiError::InvalidKeys);
    }
    let address = listen_address(api)?;
    let listener = TcpListener::bind(address).map_err(|e| ApiError::Listen {
        address,
        reason: e.to_string(),
    })?;
    let bound = listener
        .local_addr()
        .map_err(|e| ApiError::LocalAddress(e.to_string()))?;
    // Decided on the actual socket, including an address override. An
    // options file (imported in the UI or given at startup) must not be able
    // to open a scan-control endpoint to the network with no credential.
    // insecure_mode skips the key check on every request, so it is refused
    // too, even when keys are configured.
    if (api.insecure_mode || api.keys.is_empty()) && !bound.ip().is_loopback() {
        return Err(ApiError::Unauthenticated(bound));
    }
    // F-28 (#1319), the F-26 rule: mutation endpoints require TLS when
    // exposed off loopback. This listener has no TLS yet, so a non-loopback
    // bind fails closed into GET-only, whatever `dashboard_only` says.
    let mutations_allowed = bound.ip().is_loopback();
    if !mutations_allowed {
        tracing::warn!(
            target: "webprobe",
            event_code = "rest_api.get_only_no_tls",
            "REST API on {bound} is not loopback and has no TLS: refusing mutation endpoints; the listener is GET-only until TLS lands"
        );
        // The events log is what an operator watching the app sees; the
        // tracing event alone does not reach them.
        shared.log(
            "REST API: not loopback and no TLS; mutation endpoints are refused, the listener is GET-only until TLS lands",
        );
    }
    // Before the first request: these can be paused though the settings
    // change while the server runs.
    #[cfg(feature = "agent")]
    agent_access::access(shared).serve(agent_access::connections(api));
    let state = Arc::new(Mutex::new(ApiState::default()));
    let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
    *crate::burp_config::api_state(shared).stop.lock() = Some((stopping.clone(), bound));
    let shared = shared.clone();
    let api = api.clone();
    let defs = Arc::new(issue_definitions);
    let active_clients = Arc::new(AtomicUsize::new(0));
    crate::util::spawn_named("rest-api-accept", move || {
        // Keep idle/slow clients from blocking the accept loop, but bound the
        // number of client threads so unauthenticated sockets cannot exhaust it.
        let mut wake = None;
        let mut failing = false;
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(stream) => stream,
                Err(e) => {
                    // Out of file handles, for example: asking again at once
                    // only keeps a processor busy.
                    if !std::mem::replace(&mut failing, true) {
                        shared.log(&format!("REST API: a connection was not accepted: {e}"));
                    }
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::park_timeout(std::time::Duration::from_millis(100));
                    continue;
                }
            };
            failing = false;
            if stopping.load(std::sync::atomic::Ordering::SeqCst) {
                wake = Some(stream);
                break;
            }
            if !acquire_client_slot(&active_clients) {
                drop(stream);
                continue;
            }
            let (shared, state, api, defs) = (
                shared.clone(),
                Arc::clone(&state),
                api.clone(),
                Arc::clone(&defs),
            );
            let slot = Arc::clone(&active_clients);
            crate::util::spawn_named("rest-api-client", move || {
                let _slot = ClientSlot(slot);
                handle(stream, &shared, &state, &api, &defs, mutations_allowed);
            });
        }
        // The port is free before `stop` hears from its connection.
        drop(listener);
        drop(wake);
    });
    Ok(bound)
}

/// Stop the server `start` last made for `shared`; false when none runs.
/// Requests already accepted are still answered.
pub fn stop(shared: &net::Shared) -> bool {
    let state = crate::burp_config::api_state(shared);
    let Some((stopping, mut address)) = state.stop.lock().take() else {
        return false;
    };
    stopping.store(true, std::sync::atomic::Ordering::SeqCst);
    if address.ip().is_unspecified() {
        address.set_ip(match address.ip() {
            std::net::IpAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            std::net::IpAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    // Wakes the accept loop, which closes this connection once the listener
    // is gone.
    let wait = std::time::Duration::from_secs(2);
    if let Ok(mut s) = std::net::TcpStream::connect_timeout(&address, wait) {
        let _ = s.set_read_timeout(Some(wait));
        let _ = std::io::Read::read(&mut s, &mut [0u8; 1]);
    }
    #[cfg(feature = "agent")]
    agent_access::access(shared).serve(Vec::new());
    state
        .started
        .store(false, std::sync::atomic::Ordering::SeqCst);
    true
}

fn handle(
    mut stream: std::net::TcpStream,
    shared: &Arc<net::Shared>,
    state: &Arc<Mutex<ApiState>>,
    api: &ApiConfig,
    defs: &[IssueDefinition],
    mutations_allowed: bool,
) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    let Some(request) = read_request(&mut stream) else {
        return;
    };
    // DNS rebinding: a page loaded from another origin can point this host
    // at the loopback listener. Reject any Host that is not loopback before
    // the request is acted on. All-interfaces mode is authenticated instead.
    if api.listen_mode == "loopback_only" && !host_is_loopback(&request.headers) {
        return respond(
            &mut stream,
            403,
            "Forbidden",
            json!({"error": "the Host header must name a loopback address"}),
        );
    }
    let Some((rest, key)) = authorized(api, &request.path) else {
        // The error never echoes the attempted path: it may carry a key.
        return respond(
            &mut stream,
            403,
            "Forbidden",
            json!({"error": "a valid API key is required"}),
        );
    };
    // F-28 (#1319): the dashboard is read-only. `dashboard_only` refuses
    // every non-GET method, and a non-loopback bind without TLS fails
    // closed the same way (the F-26 rule). Burp-parity POST /v0.1/scan on
    // a loopback listener with the flag off is unchanged.
    if (api.dashboard_only || !mutations_allowed) && !request.method.eq_ignore_ascii_case("GET") {
        return respond(
            &mut stream,
            405,
            "Method Not Allowed",
            json!({"error": "this listener is read-only"}),
        );
    }
    // A cross-origin form POST cannot set application/json. Require it on
    // every POST so insecure_mode on loopback is not a drive-by scan trigger.
    if request.method.eq_ignore_ascii_case("POST") && !content_type_is_json(&request.headers) {
        return respond(
            &mut stream,
            415,
            "Unsupported Media Type",
            json!({"error": "Content-Type must be application/json"}),
        );
    }
    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    #[cfg(feature = "agent")]
    let connection = key.map_or(Connection::Keyless, Connection::of_key);
    #[cfg(not(feature = "agent"))]
    let _ = key;
    // What these routes do, a tool does too: who may not use the tool does
    // not get it here (#2105).
    #[cfg(feature = "agent")]
    for tool in same_as(&segments, &request.method) {
        if let Err(refusal) = agent_access::gate(shared, &connection, tool) {
            return respond(
                &mut stream,
                403,
                "Forbidden",
                json!({"error": refusal.to_string()}),
            );
        }
    }
    match (request.method.as_str(), segments.as_slice()) {
        ("POST", ["v0.1", "scan"]) => start_scan(&mut stream, shared, state, &request.body),
        ("GET", ["v0.1", "scan", id]) => scan_status(&mut stream, shared, state, id),
        ("GET", ["v0.1", "knowledge_base", "issue_definitions"]) => {
            respond(&mut stream, 200, "OK", issue_definitions(defs))
        }
        #[cfg(feature = "agent")]
        ("GET", ["v0.1", "tools"]) => {
            let tools = agent_access::list(shared, &connection);
            respond(&mut stream, 200, "OK", tools)
        }
        #[cfg(feature = "agent")]
        ("POST", ["v0.1", "tools", "call"]) => {
            tools_call(&mut stream, shared, connection, &request.body)
        }
        #[cfg(feature = "agent")]
        ("GET", ["v0.1", "openapi.json"]) => {
            respond(&mut stream, 200, "OK", crate::openapi::document("/"))
        }
        ("GET", ["v0.1", "dashboard"]) => dashboard_shell(&mut stream),
        ("GET", ["v0.1", "dashboard", "data"]) => dashboard_data(&mut stream, shared, state),
        ("GET", ["v0.1", "dashboard", "issue", id]) => dashboard_issue(&mut stream, shared, id),
        _ => respond(
            &mut stream,
            404,
            "Not Found",
            json!({"error": "unknown endpoint"}),
        ),
    }
}

/// The tools that give what the route `segments` gives.
#[cfg(feature = "agent")]
fn same_as(segments: &[&str], method: &str) -> &'static [&'static str] {
    match (method, segments) {
        ("POST", ["v0.1", "scan"]) => &["scan_start"],
        // Its answer holds the issues found, with their evidence.
        ("GET", ["v0.1", "scan", _]) => &["scan_status", "issues_list", "issue_read"],
        ("GET", ["v0.1", "dashboard", "data"]) => &["scan_status", "issues_list"],
        ("GET", ["v0.1", "dashboard", "issue", _]) => &["issue_read"],
        _ => &[],
    }
}

/// POST /v0.1/tools/call: invoke one catalog tool. This is the same
/// dispatch the native agent, the MCP server and the CLI use, so a
/// capability is never gated to the desktop UI.
#[cfg(feature = "agent")]
fn tools_call(
    stream: &mut std::net::TcpStream,
    shared: &Arc<net::Shared>,
    connection: Connection,
    body: &[u8],
) {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return respond(
            stream,
            400,
            "Bad Request",
            json!({"error": "body must be JSON"}),
        );
    };
    let Some(name) = value.get("tool").and_then(Value::as_str) else {
        return respond(
            stream,
            400,
            "Bad Request",
            json!({"error": "tool is required"}),
        );
    };
    let name = name.to_string();
    let args = value.get("args").cloned().unwrap_or_else(|| json!({}));
    let origins: Vec<String> = value
        .get("origins")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let task = value.get("task").and_then(Value::as_u64).unwrap_or(0);
    let project = value
        .get("project")
        .and_then(Value::as_str)
        .unwrap_or("api")
        .to_string();
    let goal = value
        .get("goal")
        .and_then(Value::as_str)
        .unwrap_or("api tool call")
        .to_string();
    // The tool runs beside this thread, which watches the connection: a call
    // nobody waits for any more is stopped (#1842).
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (stop, shared) = (cancel.clone(), shared.clone());
    let (answer, answered) = std::sync::mpsc::channel();
    let started = crate::util::try_spawn_named("rest-api-tool", move || {
        let caller = crate::agent::artex::catalog::Caller {
            task,
            project: &project,
            goal: &goal,
            origins: &origins,
            cancel,
        };
        let result = agent_access::run(&shared, &connection, &caller, &name, args);
        let _ = answer.send(result);
    });
    let failed = json!({"error": "the tool call ended with an internal error"});
    if started.is_err() {
        return respond(stream, 500, "Internal Server Error", failed);
    }
    loop {
        match answered.recv_timeout(std::time::Duration::from_millis(250)) {
            Ok(result) => return respond(stream, 200, "OK", result),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if client_gone(stream) {
                    stop.store(true, Ordering::SeqCst);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return respond(stream, 500, "Internal Server Error", failed);
            }
        }
    }
}

/// Whether the client closed the connection it waits on.
#[cfg(feature = "agent")]
fn client_gone(stream: &std::net::TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return true;
    }
    let seen = stream.peek(&mut [0u8; 1]);
    let _ = stream.set_nonblocking(false);
    match seen {
        Ok(n) => n == 0,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ),
    }
}

/// The key is a path prefix (Burp's API style). Returns the path without
/// the key prefix, and the key, when authorized. With insecure_mode every
/// path passes, without a key.
/// The key bytes are compared with `ring`'s constant-time equality so a
/// timing probe cannot walk the key one byte at a time.
#[expect(
    deprecated,
    reason = "ring 0.17 only offers verify_slices_are_equal on this deprecated module; that is the comparison issue #523 requires"
)]
fn authorized<'a>(api: &'a ApiConfig, path: &str) -> Option<(String, Option<&'a str>)> {
    if api.insecure_mode {
        return Some((path.to_string(), None));
    }
    let rest = path.strip_prefix('/')?;
    let (segment, tail) = rest
        .split_once('/')
        .map(|(segment, tail)| (segment, Some(tail)))
        .unwrap_or((rest, None));
    let mut matched = None;
    for key in &api.keys {
        if !crate::burp_config::valid_api_key(key) {
            continue;
        }
        if ring::constant_time::verify_slices_are_equal(segment.as_bytes(), key.as_bytes()).is_ok()
        {
            matched = Some(key.as_str());
        }
    }
    let key = matched?;
    let path = match tail {
        Some(tail) => format!("/{tail}"),
        None => "/".to_string(),
    };
    Some((path, Some(key)))
}

/// Every `Host` header must be `localhost`, `127.0.0.1` or `[::1]`, with an
/// optional numeric port. A missing header is rejected.
fn host_is_loopback(headers: &[(String, String)]) -> bool {
    let mut saw = false;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("host") {
            continue;
        }
        saw = true;
        if !host_value_is_loopback(value) {
            return false;
        }
    }
    saw
}

fn host_value_is_loopback(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() {
        return false;
    }
    let name = if let Some(rest) = host.strip_prefix('[') {
        let Some((name, after)) = rest.split_once(']') else {
            return false;
        };
        if !(after.is_empty() || port_suffix_ok(after)) {
            return false;
        }
        name
    } else if let Some((name, port)) = host.rsplit_once(':') {
        if name.is_empty() || name.contains(':') || !port_ok(port) {
            return false;
        }
        name
    } else {
        host
    };
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1" || name == "::1"
}

fn port_suffix_ok(after: &str) -> bool {
    let Some(port) = after.strip_prefix(':') else {
        return false;
    };
    port_ok(port)
}

fn port_ok(port: &str) -> bool {
    !port.is_empty() && port.parse::<u16>().is_ok()
}

/// POST bodies must be `application/json`, optionally followed by parameters
/// such as `; charset=utf-8`. A missing header is rejected.
fn content_type_is_json(headers: &[(String, String)]) -> bool {
    let mut saw = false;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-type") {
            continue;
        }
        saw = true;
        let media = value.split(';').next().unwrap_or(value).trim();
        if !media.eq_ignore_ascii_case("application/json") {
            return false;
        }
    }
    saw
}

fn start_scan(
    stream: &mut std::net::TcpStream,
    shared: &Arc<net::Shared>,
    state: &Arc<Mutex<ApiState>>,
    body: &[u8],
) {
    let parsed: Result<Value, _> = serde_json::from_slice(body);
    let urls: Vec<String> = parsed
        .ok()
        .and_then(|v| {
            v.get("urls")?.as_array().map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
        })
        .unwrap_or_default();
    if urls.is_empty() {
        return respond(
            stream,
            400,
            "Bad Request",
            json!({"error": "a non-empty `urls` array is required"}),
        );
    }
    if urls.len() > MAX_SCAN_URLS || urls.iter().any(|url| url.len() > MAX_SCAN_URL_LENGTH) {
        return respond(
            stream,
            413,
            "Payload Too Large",
            json!({
                "error": format!(
                    "scan accepts at most {MAX_SCAN_URLS} URLs, each no longer than {MAX_SCAN_URL_LENGTH} bytes"
                )
            }),
        );
    }
    // A desktop scan holds the same scanner. Starting an API task then would
    // wait for it and, without the generation check below, copy its issues.
    if shared.scan.is_busy() {
        return respond(
            stream,
            409,
            "Conflict",
            json!({"error": "a scan is already running"}),
        );
    }
    let (id, generation) = {
        let mut st = state.lock();
        let Some(id) = reserve_task(&mut st) else {
            return respond(
                stream,
                409,
                "Conflict",
                json!({"error": "a scan is already running"}),
            );
        };
        if shared.scan.is_busy() {
            st.tasks.pop_back();
            return respond(
                stream,
                409,
                "Conflict",
                json!({"error": "a scan is already running"}),
            );
        }
        let generation = shared.scan.begin_collect();
        (id, generation)
    };
    let shared2 = shared.clone();
    let state2 = state.clone();
    crate::util::spawn_named("rest-api-scan", move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            scan::crawl_and_audit_collecting(&shared2, &urls, true, generation);
            shared2.scan.wait_idle(None);
        }));
        let events = shared2.scan.end_collect();
        let mut st = state2.lock();
        if let Some(task) = st.task(id) {
            task.events = Some(events);
            task.finished = Some(webprobe_support::util::now_secs());
            task.status = if result.is_ok() {
                "succeeded".to_string()
            } else {
                "failed".to_string()
            };
        }
    });
    // Burp answers 201 with the task id in the Location header.
    let body = json!({"task_id": id.to_string()}).to_string();
    let head = format!(
        "HTTP/1.1 201 Created\r\ncontent-type: application/json\r\nlocation: /v0.1/scan/{id}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

fn scan_status(
    stream: &mut std::net::TcpStream,
    shared: &Arc<net::Shared>,
    state: &Arc<Mutex<ApiState>>,
    id: &str,
) {
    let Ok(n) = id.parse::<usize>() else {
        return respond(stream, 404, "Not Found", json!({"error": "unknown task"}));
    };
    let mut st = state.lock();
    let Some(task) = st.task(n) else {
        return respond(stream, 404, "Not Found", json!({"error": "unknown task"}));
    };
    let status = task.status.clone();
    // A finished task keeps its own set; the running one reads the
    // scanner's live collection. Either way these are issues this scan
    // raised, in order, so the index is a stable serial number.
    let issues = task
        .events
        .clone()
        .unwrap_or_else(|| shared.scan.collected());
    drop(st);
    let events: Vec<Value> = issues
        .iter()
        .enumerate()
        .map(|(i, issue)| {
            json!({"serial_number": i, "type": "issue_found", "issue": issue_json(issue)})
        })
        .collect();
    respond(
        stream,
        200,
        "OK",
        json!({"task_id": n.to_string(), "scan_status": status, "issue_events": events}),
    )
}

/// Burp's issue object (legacy /v0.1 shape): the name, the capitalized
/// severity and confidence, host, path and the numeric type index.
fn issue_json(i: &scan::ScanIssue) -> Value {
    let severity = match i.sev.as_str() {
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "Information",
    };
    json!({
        "confidence": i.confidence,
        "host": i.host,
        "name": i.name,
        "path": i.path,
        "severity": severity,
        "type_index": i.type_id,
    })
}

/// GET /v0.1/knowledge_base/issue_definitions: Burp returns one entry per
/// issue type. Sorted by name for a stable response.
fn issue_definitions(defs: &[IssueDefinition]) -> Value {
    // Without Burp's knowledge base on this machine there are no
    // descriptions to give, but the issue types WebProbe reports are
    // known: name and type index, so a client can still list them.
    let built_in: Vec<IssueDefinition>;
    let defs = if defs.is_empty() {
        built_in = webprobe_support::issues::KB_ISSUE_TYPES
            .iter()
            .map(|(name, type_index)| IssueDefinition {
                type_index: *type_index,
                name: (*name).to_string(),
                ..Default::default()
            })
            .collect();
        &built_in[..]
    } else {
        defs
    };
    let mut entries: Vec<&IssueDefinition> = defs.iter().collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Value::Array(
        entries
            .into_iter()
            .map(|e| {
                json!({
                    "name": e.name,
                    "type_index": e.type_index,
                    "description": e.description,
                    "remediation": e.remediation,
                    "references": e.references,
                    "vulnerability_classifications": e.vulnerability_classifications,
                })
            })
            .collect(),
    )
}

// F-28 (#1319): the read-only web dashboard, GET routes on this same
// keyed listener. Design: docs/specs/F-28-read-only-web-dashboard-design.md.

/// Evidence messages are cut at 64 KiB for the phone view (owner decision
/// on #1319); the marker tells the reader the full exchange is in the
/// desktop app.
const DASHBOARD_EVIDENCE_MAX: usize = 64 * 1024;
const DASHBOARD_TRUNCATION_MARKER: &str = "\n[truncated; full exchange in the desktop app]";

/// The issues snapshot cap (owner decision on #1319); the response carries
/// the full count so the shell can say "showing 500 of N".
const DASHBOARD_MAX_ISSUES: usize = 500;

/// Severity order for the snapshot: high, medium, low, then info.
fn severity_rank(sev: &str) -> u8 {
    match sev {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    }
}

/// GET /v0.1/dashboard: the shell. One self-contained document with a
/// fresh CSP nonce per response, so an escaping slip in attacker-controlled
/// issue text cannot smuggle an executable script. `connect-src 'self'`
/// lets the page's own fetch of the data and issue routes through its CSP.
fn dashboard_shell(stream: &mut std::net::TcpStream) {
    let nonce = dashboard_nonce();
    let body = DASHBOARD_HTML.replace("{{NONCE}}", &nonce);
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-security-policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; connect-src 'self'\r\nx-content-type-options: nosniff\r\ncache-control: no-store\r\nreferrer-policy: no-referrer\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

/// 128 random bits as hex; hex chars are within the CSP base64-value
/// alphabet, so the nonce is valid with no encoder dependency.
fn dashboard_nonce() -> String {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .expect("system RNG unavailable");
    let mut nonce = String::with_capacity(32);
    for byte in bytes {
        nonce.push_str(&format!("{byte:02x}"));
    }
    nonce
}

/// GET /v0.1/dashboard/data: the snapshot the shell polls. Scans from
/// shared.tasks and the scans this API started (POST /v0.1/scan, which the
/// desktop task list does not hold), issues from shared.issues,
/// severity-then-recency, capped at DASHBOARD_MAX_ISSUES with the full
/// count alongside.
fn dashboard_data(
    stream: &mut std::net::TcpStream,
    shared: &Arc<net::Shared>,
    state: &Arc<Mutex<ApiState>>,
) {
    let mut scans: Vec<Value> = shared
        .tasks
        .lock()
        .iter()
        .map(|task| {
            json!({
                "id": task.id,
                "name": task.name,
                "state": task.state.label(),
                "done": task.done,
                "total": task.total,
                "issues_found": task.issues_found,
                "created": task.created,
                "finished": task.finished,
            })
        })
        .collect();
    // #1319: the REST API's own scans, so the dashboard lists what F-11
    // started. They have no request counts; the shell leaves that part out.
    {
        let st = state.lock();
        for (n, task) in (st.first..).zip(&st.tasks) {
            let issues_found = match &task.events {
                Some(events) => events.len(),
                None => shared.scan.collected().len(),
            };
            scans.push(json!({
                "id": format!("rest-{n}"),
                "name": format!("REST API scan {n}"),
                "state": task.status,
                "done": Value::Null,
                "total": Value::Null,
                "issues_found": issues_found,
                "created": task.created,
                "finished": task.finished,
            }));
        }
    }
    // The lock is let go before the answer is written: a client that reads
    // slowly must not hold up the scanner and the window (#1795).
    let (snapshot, issues_total) = {
        let issues = shared.issues.lock();
        let mut sorted: Vec<&scan::ScanIssue> = issues.iter().collect();
        let by_rank = |a: &&scan::ScanIssue, b: &&scan::ScanIssue| {
            severity_rank(&a.sev)
                .cmp(&severity_rank(&b.sev))
                .then(b.ts.cmp(&a.ts))
        };
        // A poll must not sort the whole issue list under the lock: pick the
        // snapshot's worth by rank first, then order just those.
        if sorted.len() > DASHBOARD_MAX_ISSUES {
            sorted.select_nth_unstable_by(DASHBOARD_MAX_ISSUES - 1, by_rank);
            sorted.truncate(DASHBOARD_MAX_ISSUES);
        }
        sorted.sort_by(by_rank);
        let snapshot: Vec<Value> = sorted.into_iter().map(dashboard_issue_summary).collect();
        (snapshot, issues.len())
    };
    respond_no_store(
        stream,
        200,
        "OK",
        json!({"scans": scans, "issues": snapshot, "issues_total": issues_total}),
    );
}

/// The issue fields the list view needs. The name passes through the #980
/// choke point and the shell renders the sanitizer's output as HTML; host
/// and path travel raw and the shell renders them as text.
fn dashboard_issue_summary(issue: &scan::ScanIssue) -> Value {
    json!({
        "id": issue.id,
        "severity": issue.sev,
        "name": webprobe_support::util::sanitize_issue_html(&issue.name),
        "host": issue.host,
        "path": issue.path,
        "confidence": issue.confidence,
        "ts": issue.ts,
        "type_id": issue.type_id,
    })
}

/// GET /v0.1/dashboard/issue/{id}: one issue in full, with its evidence
/// exchanges for the mobile detail view.
fn dashboard_issue(stream: &mut std::net::TcpStream, shared: &Arc<net::Shared>, id: &str) {
    let Ok(wanted) = id.parse::<u64>() else {
        return respond_no_store(stream, 404, "Not Found", json!({"error": "unknown issue"}));
    };
    // A copy (the evidence bytes are shared), so that the lock is not held
    // while the answer is written.
    let found = shared
        .issues
        .lock()
        .iter()
        .find(|issue| issue.id == wanted)
        .cloned();
    let Some(issue) = found else {
        return respond_no_store(stream, 404, "Not Found", json!({"error": "unknown issue"}));
    };
    let evidence: Vec<Value> = issue
        .evidence
        .iter()
        .map(|exchange| {
            let (request, request_truncated) = dashboard_text(&exchange.request);
            let (response, response_truncated) = match &exchange.response {
                Some(response) => {
                    let (text, truncated) = dashboard_text(response);
                    (Value::String(text), truncated)
                }
                None => (Value::Null, false),
            };
            json!({
                "request": request,
                "request_truncated": request_truncated,
                "response": response,
                "response_truncated": response_truncated,
            })
        })
        .collect();
    respond_no_store(
        stream,
        200,
        "OK",
        json!({
            "id": issue.id,
            "severity": issue.sev,
            "name": webprobe_support::util::sanitize_issue_html(&issue.name),
            "host": issue.host,
            "path": issue.path,
            "detail": webprobe_support::util::sanitize_issue_html(&issue.detail),
            "false_positive": issue.false_positive,
            "confidence": issue.confidence,
            "ts": issue.ts,
            "type_id": issue.type_id,
            "evidence": evidence,
        }),
    );
}

/// One evidence message as display text: UTF-8 lossy, cut at
/// DASHBOARD_EVIDENCE_MAX with the truncation marker appended. Evidence is
/// plain text end to end; the shell renders it via textContent only.
fn dashboard_text(bytes: &[u8]) -> (String, bool) {
    let truncated = bytes.len() > DASHBOARD_EVIDENCE_MAX;
    let mut text =
        String::from_utf8_lossy(&bytes[..bytes.len().min(DASHBOARD_EVIDENCE_MAX)]).into_owned();
    if truncated {
        text.push_str(DASHBOARD_TRUNCATION_MARKER);
    }
    (text, truncated)
}

/// Dashboard JSON carries results that must not linger in a shared browser
/// cache, and the keyed URL must not leak via Referer.
fn respond_no_store(stream: &mut std::net::TcpStream, code: u16, reason: &str, body: Value) {
    let body = body.to_string();
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\ncontent-type: application/json\r\ncache-control: no-store\r\nreferrer-policy: no-referrer\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

fn respond(stream: &mut std::net::TcpStream, code: u16, reason: &str, body: Value) {
    let body = body.to_string();
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

/// The dashboard shell: one self-contained document, no external assets.
/// `{{NONCE}}` is replaced per response with the CSP nonce. Issue text
/// fields arrive sanitized server-side and are inserted as HTML; evidence
/// and everything else goes in as text.
const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebProbe results</title>
<style>
:root { color-scheme: dark; }
body { margin: 0; font-family: system-ui, sans-serif; background: #1e1f24; color: #d7d7db; }
header { padding: 12px 16px; border-bottom: 1px solid #33363f; }
h1 { font-size: 18px; margin: 0; }
h2 { font-size: 15px; margin: 16px 16px 8px; }
#snapshot-note { margin: 4px 0 0; font-size: 12px; color: #9a9aa2; }
ul { list-style: none; margin: 0; padding: 0 16px; }
li { padding: 8px 10px; margin: 6px 0; background: #26272e; border-radius: 6px; }
li.issue { cursor: pointer; }
.sev { display: inline-block; min-width: 62px; font-weight: 600; font-size: 12px; text-transform: uppercase; }
.sev-high { color: #ff6b68; }
.sev-medium { color: #f2a33c; }
.sev-low { color: #e8d44d; }
.sev-info { color: #5aa3e8; }
.meta { display: block; font-size: 12px; color: #9a9aa2; margin-top: 2px; word-break: break-all; }
#detail { padding-bottom: 24px; }
#detail .pad { padding: 0 16px; }
#detail pre { background: #17181c; padding: 10px; margin: 8px 16px; border-radius: 6px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-all; }
#detail .issue-text { background: #26272e; padding: 10px; margin: 8px 16px; border-radius: 6px; }
button { margin: 16px; padding: 8px 14px; background: #2f6db3; color: #fff; border: 0; border-radius: 6px; font-size: 14px; }
@media (max-width: 600px) {
  h1 { font-size: 16px; }
  ul { padding: 0 8px; }
  #detail .pad { padding: 0 8px; }
  #detail pre, #detail .issue-text { margin: 8px; }
}
</style>
</head>
<body>
<header>
<h1>WebProbe results</h1>
<p id="snapshot-note"></p>
</header>
<main>
<section id="scans"><h2>Scans</h2><ul id="scan-list"></ul></section>
<section id="issues"><h2>Issues</h2><ul id="issue-list"></ul></section>
<section id="detail" hidden>
<button id="back" type="button">Back</button>
<div id="detail-body"></div>
</section>
</main>
<script nonce="{{NONCE}}">
"use strict";
var base = location.pathname.replace(/\/v0\.1\/dashboard\/?$/, "");
var inFlight = false;
var timer = null;

function text(node, value) { node.textContent = value == null ? "" : String(value); }

function fmtTime(ts) {
  if (!ts) return "";
  try { return new Date(ts * 1000).toLocaleString(); } catch (e) { return ""; }
}

function sevClass(sev) {
  sev = String(sev || "info").toLowerCase();
  return "sev sev-" + (sev === "high" || sev === "medium" || sev === "low" ? sev : "info");
}

function render(data) {
  var note = document.getElementById("snapshot-note");
  text(note, "showing " + data.issues.length + " of " + data.issues_total + " issues");

  var scans = document.getElementById("scan-list");
  scans.textContent = "";
  data.scans.forEach(function (s) {
    var li = document.createElement("li");
    var title = document.createElement("span");
    text(title, s.name + " (" + s.state + ")");
    li.appendChild(title);
    var meta = document.createElement("span");
    meta.className = "meta";
    var progress = s.done == null ? "" : (s.total == null ? String(s.done) : s.done + "/" + s.total) + " requests, ";
    text(meta, progress + s.issues_found + " issues, started " + fmtTime(s.created) + (s.finished ? ", finished " + fmtTime(s.finished) : ""));
    li.appendChild(meta);
    scans.appendChild(li);
  });

  var list = document.getElementById("issue-list");
  list.textContent = "";
  data.issues.forEach(function (issue) {
    var li = document.createElement("li");
    li.className = "issue";
    var badge = document.createElement("span");
    badge.className = sevClass(issue.severity);
    text(badge, issue.severity);
    li.appendChild(badge);
    var name = document.createElement("span");
    name.innerHTML = issue.name; // sanitized server-side (#980 choke point)
    li.appendChild(name);
    var meta = document.createElement("span");
    meta.className = "meta";
    text(meta, issue.host + issue.path + " (" + issue.confidence + ") " + fmtTime(issue.ts));
    li.appendChild(meta);
    li.addEventListener("click", function () { openIssue(issue.id); });
    list.appendChild(li);
  });
}

function openIssue(id) {
  fetch(base + "/v0.1/dashboard/issue/" + encodeURIComponent(id), { cache: "no-store" })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (issue) {
      if (!issue) return;
      var body = document.getElementById("detail-body");
      body.textContent = "";

      var head = document.createElement("div");
      head.className = "pad";
      var badge = document.createElement("span");
      badge.className = sevClass(issue.severity);
      text(badge, issue.severity + (issue.false_positive ? " (false positive)" : ""));
      head.appendChild(badge);

      var name = document.createElement("h2");
      name.innerHTML = issue.name; // sanitized server-side
      head.appendChild(name);

      var meta = document.createElement("p");
      meta.className = "meta";
      text(meta, issue.confidence + " confidence, " + fmtTime(issue.ts));
      head.appendChild(meta);

      var where = document.createElement("p");
      where.className = "meta";
      text(where, issue.host + issue.path);
      head.appendChild(where);
      body.appendChild(head);

      var detail = document.createElement("div");
      detail.className = "issue-text";
      detail.innerHTML = issue.detail; // sanitized server-side
      body.appendChild(detail);

      issue.evidence.forEach(function (ex) {
        var pre = document.createElement("pre");
        var out = ex.request;
        if (ex.response != null) out += "\n\n---- response ----\n\n" + ex.response;
        text(pre, out);
        body.appendChild(pre);
      });

      document.getElementById("issues").hidden = true;
      document.getElementById("scans").hidden = true;
      document.getElementById("detail").hidden = false;
    })
    .catch(function () {});
}

document.getElementById("back").addEventListener("click", function () {
  document.getElementById("detail").hidden = true;
  document.getElementById("issues").hidden = false;
  document.getElementById("scans").hidden = false;
});

function poll() {
  if (inFlight) return;
  inFlight = true;
  fetch(base + "/v0.1/dashboard/data", { cache: "no-store" })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (data) { if (data) render(data); })
    .catch(function () {})
    .then(function () { inFlight = false; });
}

function arm() {
  if (timer) clearInterval(timer);
  // one fetch in flight at most; connections close per response, so this
  // cadence stays far under the listener's concurrent-client cap
  timer = setInterval(poll, document.hidden ? 30000 : 5000);
}

document.addEventListener("visibilitychange", arm);
arm();
poll();
</script>
</body>
</html>
"##;

struct IncomingRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Read one HTTP/1.1 request: request line, headers, Content-Length body.
/// Chunked bodies are not part of Burp's simple client contract; a client
/// sending one gets no response (the connection closes on the timeout).
/// A body shorter than Content-Length is a truncated request and is rejected.
fn read_request(stream: &mut std::net::TcpStream) -> Option<IncomingRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let mut parts = lines.next()?.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    // a client may claim any length; the API's payloads are scan configs
    // and keys, so anything past this is an error, not a bigger buffer
    const MAX_BODY: usize = 8 * 1024 * 1024;
    if content_length > MAX_BODY {
        return None;
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Some(IncomingRequest {
        method,
        path,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_stopped_api_frees_its_port_and_can_start_again() {
        let shared = crate::net::Shared::in_memory();
        let api = crate::burp_config::ApiConfig {
            port: 0,
            insecure_mode: true,
            ..Default::default()
        };
        assert!(!super::stop(&shared), "nothing runs yet");
        let bound = super::start(&shared, &api, Vec::new()).expect("starts");
        assert!(std::net::TcpStream::connect(bound).is_ok());
        assert!(super::stop(&shared));
        std::net::TcpListener::bind(bound).expect("the port is free");
        assert!(!super::stop(&shared));
    }

    use super::*;
    use crate::burp_config::ApiConfig;

    fn test_defs() -> Vec<IssueDefinition> {
        vec![IssueDefinition {
            type_index: 0x0010_0200,
            name: "SQL injection".to_string(),
            description: Some("bg".to_string()),
            ..Default::default()
        }]
    }

    fn start_test_server(api: &ApiConfig) -> (Arc<net::Shared>, u16) {
        let shared = net::Shared::new();
        let address = start(&shared, api, test_defs()).unwrap();
        (shared, address.port())
    }

    /// One raw request; returns (status code, body as JSON).
    fn request(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, Value) {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let body = body.unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp).to_string();
        let code: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
        let json: Value = serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap_or("{}"))
            .unwrap_or(Value::Null);
        (code, json)
    }

    /// One raw GET; returns (status code, header block, body text).
    fn raw_request(port: u16, method: &str, path: &str) -> (u16, String, String) {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp).to_string();
        let code: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut split = text.splitn(2, "\r\n\r\n");
        let head = split.next().unwrap_or_default().to_string();
        let body = split.next().unwrap_or_default().to_string();
        (code, head, body)
    }

    fn seeded_issue(id: u64, sev: &str, ts: u64) -> webprobe_support::issues::ScanIssue {
        webprobe_support::issues::ScanIssue {
            base_url: None,
            insertion_point: String::new(),
            id,
            sev: sev.to_string(),
            name: format!("Issue {id}"),
            host: "example.test".to_string(),
            path: "/".to_string(),
            detail: "detail".to_string(),
            false_positive: false,
            confidence: "Certain".to_string(),
            ts,
            type_id: 0,
            evidence: Vec::new(),
            ident: String::new(),
        }
    }

    fn seeded_task(id: u64) -> webprobe_support::tasks::ScanTask {
        webprobe_support::tasks::ScanTask {
            id,
            name: format!("Task {id}"),
            kind: webprobe_support::tasks::TaskKind::Audit(Vec::new()),
            state: webprobe_support::tasks::TaskState::Finished,
            done: 3,
            total: Some(3),
            issues_found: 1,
            errors: 0,
            created: 100,
            finished: Some(200),
            config_name: None,
        }
    }

    #[test]
    fn loopback_only_rejects_non_loopback_address_overrides() {
        let mut api = keyed_api();
        api.listen_mode = "loopback_only".to_string();
        api.address = Some("0.0.0.0".to_string());
        assert!(listen_address(&api).is_err());
        api.address = Some("192.0.2.10".to_string());
        assert!(listen_address(&api).is_err());
        api.address = Some("127.0.0.1".to_string());
        assert!(listen_address(&api).unwrap().ip().is_loopback());
    }

    #[test]
    fn api_client_slots_and_scan_tasks_are_bounded() {
        let active = AtomicUsize::new(0);
        for _ in 0..MAX_API_CLIENTS {
            assert!(acquire_client_slot(&active));
        }
        assert!(!acquire_client_slot(&active));
        active.fetch_sub(1, Ordering::AcqRel);
        assert!(acquire_client_slot(&active));

        let mut state = ApiState::default();
        assert_eq!(reserve_task(&mut state), Some(0));
        assert_eq!(reserve_task(&mut state), None, "one runs");
        state.task(0).unwrap().status = "succeeded".to_string();
        // Past the limit the oldest makes room, and ids go on (#1801).
        for id in 1..MAX_API_TASKS + 2 {
            assert_eq!(reserve_task(&mut state), Some(id));
            state.task(id).unwrap().status = "succeeded".to_string();
        }
        assert_eq!(state.tasks.len(), MAX_API_TASKS);
        assert!(state.task(1).is_none() && state.task(2).is_some());
        assert!(state.task(MAX_API_TASKS + 1).is_some());
    }

    #[test]
    fn idle_client_does_not_stall_other_requests() {
        let api = keyed_api();
        let (_shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        // first client connects and sends nothing: before per-connection
        // threads, everyone else queued behind its read timeout
        let _idle = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let started = std::time::Instant::now();
        let (code, _) = request(
            port,
            "GET",
            &format!("/{key}/v0.1/knowledge_base/issue_definitions"),
            None,
        );
        assert_eq!(code, 200);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "request stalled behind the idle client"
        );
    }

    #[test]
    fn oversized_declared_body_is_rejected_without_buffering() {
        let api = keyed_api();
        let (_shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        // claims 64 MB, sends none: the server must close, not buffer
        let req = format!(
            "POST /{key}/v0.1/scan HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: 67108864\r\nconnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let n = s.read_to_end(&mut resp).unwrap();
        assert_eq!(
            n, 0,
            "oversized body should end the connection, got a response"
        );
    }

    fn keyed_api() -> ApiConfig {
        ApiConfig {
            enabled: true,
            port: 0,
            insecure_mode: false,
            keys: vec!["test-key".to_string()],
            ..Default::default()
        }
    }

    /// F-28: the shell is one self-contained HTML document with a fresh CSP
    /// nonce per response, no-store and no-referrer.
    #[test]
    fn dashboard_shell_has_viewport_csp_nonce_and_no_store() {
        let api = keyed_api();
        let (_shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let (code, head, body) = raw_request(port, "GET", &format!("/{key}/v0.1/dashboard"));
        assert_eq!(code, 200);
        assert!(head.contains("content-type: text/html"));
        assert!(head.contains("cache-control: no-store"));
        assert!(head.contains("referrer-policy: no-referrer"));
        assert!(head.contains("x-content-type-options: nosniff"));
        assert!(body.contains("name=\"viewport\""));
        // the CSP header's nonce is the one stamped on the script tag
        let csp = head
            .lines()
            .find(|line| line.starts_with("content-security-policy:"))
            .unwrap();
        // Without this the page's own fetch of the data route is blocked
        // by its CSP and the dashboard renders empty forever.
        assert!(csp.contains("connect-src 'self'"), "{csp}");
        let nonce = csp
            .split("script-src 'nonce-")
            .nth(1)
            .and_then(|rest| rest.split('\'').next())
            .unwrap();
        assert!(!nonce.is_empty());
        assert!(body.contains(&format!("<script nonce=\"{nonce}\">")));
        // two responses never share a nonce
        let (_, head2, _) = raw_request(port, "GET", &format!("/{key}/v0.1/dashboard"));
        assert!(!head2.contains(nonce));
    }

    /// The tool catalog is reachable over the REST API, the same dispatch
    /// the native agent, MCP and CLI use.
    #[cfg(feature = "agent")]
    #[test]
    fn tools_routes_list_and_call_the_catalog() {
        let api = keyed_api();
        let (_shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let (code, body) = request(port, "GET", &format!("/{key}/v0.1/tools"), None);
        assert_eq!(code, 200);
        assert!(
            body["tools"]
                .as_array()
                .expect("tools array")
                .iter()
                .any(|tool| tool["name"] == "project_info")
        );
        let (code, body) = request(
            port,
            "POST",
            &format!("/{key}/v0.1/tools/call"),
            Some(r#"{"tool":"project_info","args":{}}"#),
        );
        assert_eq!(code, 200);
        assert_eq!(body["ok"], true);
        assert_eq!(body["tool"], "project_info");
    }

    /// #1842: a tool call stops when the client that waits for it goes away.
    #[cfg(feature = "agent")]
    #[test]
    fn a_tool_call_ends_with_its_client() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}/", target.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut s in target.incoming().flatten() {
                std::thread::spawn(move || {
                    let _ = s.read(&mut [0u8; 65536]);
                    std::thread::park_timeout(std::time::Duration::from_millis(20));
                    let _ = s.write_all(b"HTTP/1.1 404 X\r\nContent-Length: 0\r\n\r\n");
                });
            }
        });
        let api = keyed_api();
        let (shared, port) = start_test_server(&api);
        let calls = || {
            let args = json!({});
            let out =
                crate::agent::artex::catalog::call(&shared, 0, "t", "g", &[], "scan_status", args);
            let status: Value = serde_json::from_str(out["content"].as_str().unwrap()).unwrap();
            status["calls"].as_array().unwrap().len()
        };
        let wait_for = |n: usize| {
            let started = std::time::Instant::now();
            while calls() != n {
                assert!(started.elapsed().as_secs() < 30, "still {} calls", calls());
                std::thread::yield_now();
            }
        };
        let words: Vec<String> = (0..50_000).map(|i| format!("w{i}")).collect();
        let body = json!({"tool": "discover_content", "origins": [origin],
            "args": {"url": origin, "words": words, "threads": 2}})
        .to_string();
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            client,
            "POST /{}/v0.1/tools/call HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            api.keys[0],
            body.len()
        )
        .unwrap();
        wait_for(1);
        drop(client);
        wait_for(0);
    }

    /// F-28: the snapshot lists scans and issues, severity-then-recency,
    /// capped with the full count alongside.
    #[test]
    fn dashboard_data_lists_scans_and_issues_capped_sorted_and_counted() {
        let api = keyed_api();
        let (shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        shared.tasks.lock().push(seeded_task(1));
        let total = (DASHBOARD_MAX_ISSUES + 20) as u64;
        for i in 0..total {
            let sev = if i % 2 == 0 { "high" } else { "low" };
            shared.issues.lock().push(seeded_issue(i, sev, i));
        }
        let (code, body) = request(port, "GET", &format!("/{key}/v0.1/dashboard/data"), None);
        assert_eq!(code, 200);
        assert_eq!(body["scans"].as_array().unwrap().len(), 1);
        assert_eq!(body["issues_total"].as_u64().unwrap(), total);
        let issues = body["issues"].as_array().unwrap();
        assert_eq!(issues.len(), DASHBOARD_MAX_ISSUES);
        // severity first, then most recent first within a severity
        let first_low = issues.iter().position(|i| i["severity"] == "low").unwrap();
        assert!(issues[..first_low].iter().all(|i| i["severity"] == "high"));
        assert!(issues[0]["ts"].as_u64() >= issues[1]["ts"].as_u64());
    }

    /// #1319: a scan started through POST /v0.1/scan is listed on the
    /// dashboard too, though the desktop task list does not hold it.
    #[test]
    fn dashboard_data_lists_scans_the_rest_api_started() {
        let api = keyed_api();
        let (_shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let (code, _) = request(
            port,
            "POST",
            &format!("/{key}/v0.1/scan"),
            Some(r#"{"urls":["http://127.0.0.1:9/"]}"#),
        );
        assert_eq!(code, 201);
        let (code, body) = request(port, "GET", &format!("/{key}/v0.1/dashboard/data"), None);
        assert_eq!(code, 200);
        let scans = body["scans"].as_array().unwrap();
        let rest = scans
            .iter()
            .find(|s| s["id"] == "rest-0")
            .unwrap_or_else(|| panic!("the REST scan is listed: {body}"));
        assert_eq!(rest["name"], "REST API scan 0");
        assert!(rest["done"].is_null(), "no request count for a REST scan");
        assert!(rest["created"].as_u64().unwrap() > 0);
    }

    /// F-28: issue text reaches the dashboard through the #980 choke point.
    #[test]
    fn dashboard_issue_text_passes_the_sanitizer() {
        let api = keyed_api();
        let (shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let mut issue = seeded_issue(5, "high", 10);
        issue.name = "<script>alert(1)</script><b>Real issue</b>".to_string();
        shared.issues.lock().push(issue);
        let (code, body) = request(port, "GET", &format!("/{key}/v0.1/dashboard/data"), None);
        assert_eq!(code, 200);
        let name = body["issues"][0]["name"].as_str().unwrap();
        assert!(!name.contains("<script>"));
        assert!(name.contains("&lt;script&gt;"));
        assert!(name.contains("<b>Real issue</b>"));
    }

    /// Host and path travel raw: the shell shows them via textContent, so
    /// an `&` in the path must not arrive entity-encoded.
    #[test]
    fn dashboard_host_and_path_are_sent_raw() {
        let api = keyed_api();
        let (shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let mut issue = seeded_issue(9, "low", 20);
        issue.path = "/a?x=1&y=2".to_string();
        shared.issues.lock().push(issue);
        let (code, body) = request(port, "GET", &format!("/{key}/v0.1/dashboard/data"), None);
        assert_eq!(code, 200);
        assert_eq!(body["issues"][0]["path"], "/a?x=1&y=2");
        let (code, body) = request(port, "GET", &format!("/{key}/v0.1/dashboard/issue/9"), None);
        assert_eq!(code, 200);
        assert_eq!(body["path"], "/a?x=1&y=2");
        assert_eq!(body["host"], "example.test");
    }

    /// F-28: the detail view carries evidence, each message cut at 64 KiB
    /// with a marker.
    #[test]
    fn dashboard_issue_detail_truncates_evidence() {
        let api = keyed_api();
        let (shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let mut issue = seeded_issue(7, "medium", 100);
        let big = vec![b'A'; DASHBOARD_EVIDENCE_MAX + 100];
        issue.evidence = vec![webprobe_support::issues::ScanEvidence::new(
            &big,
            Some(b"short response"),
        )];
        shared.issues.lock().push(issue);
        let (code, body) = request(port, "GET", &format!("/{key}/v0.1/dashboard/issue/7"), None);
        assert_eq!(code, 200);
        assert_eq!(body["evidence"][0]["request_truncated"], true);
        let req_text = body["evidence"][0]["request"].as_str().unwrap();
        assert!(req_text.ends_with("[truncated; full exchange in the desktop app]"));
        assert!(req_text.len() > DASHBOARD_EVIDENCE_MAX);
        assert_eq!(body["evidence"][0]["response_truncated"], false);
        assert_eq!(body["evidence"][0]["response"], "short response");
        let (code, _) = request(
            port,
            "GET",
            &format!("/{key}/v0.1/dashboard/issue/999"),
            None,
        );
        assert_eq!(code, 404);
    }

    /// A client that asks and does not read holds no lock (#1795).
    #[test]
    fn a_client_that_does_not_read_leaves_the_issues_free() {
        let api = keyed_api();
        let (shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        // Both answers are about 25 MB, more than the socket buffers take.
        let message = vec![b'A'; DASHBOARD_EVIDENCE_MAX];
        for id in 0..DASHBOARD_MAX_ISSUES as u64 {
            let mut issue = seeded_issue(id, "high", id);
            issue.host = "h".repeat(50_000);
            if id == 0 {
                issue.evidence =
                    vec![webprobe_support::issues::ScanEvidence::new(&message, None); 400];
            }
            shared.issues.lock().push(issue);
        }
        for route in ["data", "issue/0"] {
            let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(30)))
                .unwrap();
            let asked = format!(
                "GET /{key}/v0.1/dashboard/{route} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n"
            );
            client.write_all(asked.as_bytes()).unwrap();
            // The answer has begun, and its end cannot have been written.
            assert_eq!(client.peek(&mut [0u8; 1]).unwrap(), 1, "{route}");
            let (free, seen) = std::sync::mpsc::channel();
            let issues = shared.clone();
            std::thread::spawn(move || {
                drop(issues.issues.lock());
                let _ = free.send(());
            });
            let wait = std::time::Duration::from_secs(10);
            assert!(seen.recv_timeout(wait).is_ok(), "{route}: the list is held");
            drop(client);
        }
    }

    /// F-28: `dashboard_only` refuses every non-GET method; GETs, dashboard
    /// and Burp-parity alike, still serve.
    #[test]
    fn dashboard_only_refuses_mutation_but_serves_gets() {
        let mut api = keyed_api();
        api.dashboard_only = true;
        let (_shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let (code, body) = request(
            port,
            "POST",
            &format!("/{key}/v0.1/scan"),
            Some(r#"{"urls":["http://127.0.0.1/"]}"#),
        );
        assert_eq!(code, 405);
        assert!(body["error"].as_str().unwrap().contains("read-only"));
        let (code, _, _) = raw_request(port, "GET", &format!("/{key}/v0.1/dashboard"));
        assert_eq!(code, 200);
        let (code, _) = request(
            port,
            "GET",
            &format!("/{key}/v0.1/knowledge_base/issue_definitions"),
            None,
        );
        assert_eq!(code, 200);
    }

    /// The F-26 rule: a non-loopback bind without TLS fails closed into
    /// GET-only, whatever `dashboard_only` says. A behavior change to F-11:
    /// POST /v0.1/scan worked on a keyed all_interfaces listener before.
    #[test]
    fn non_loopback_bind_fails_closed_into_get_only() {
        let mut api = keyed_api();
        api.listen_mode = "all_interfaces".to_string();
        let (_shared, port) = start_test_server(&api);
        let key = api.keys[0].clone();
        let (code, _) = request(
            port,
            "POST",
            &format!("/{key}/v0.1/scan"),
            Some(r#"{"urls":["http://127.0.0.1/"]}"#),
        );
        assert_eq!(code, 405);
        let (code, _, _) = raw_request(port, "GET", &format!("/{key}/v0.1/dashboard"));
        assert_eq!(code, 200);
    }

    /// A key is required: no key and a wrong key both get 403, the right
    /// key gets through. The error never echoes the attempted path.
    #[test]
    fn api_key_is_required() {
        let (_shared, port) = start_test_server(&keyed_api());
        let (code, body) = request(port, "GET", "/v0.1/knowledge_base/issue_definitions", None);
        assert_eq!(code, 403);
        assert!(!body.to_string().contains("test-key"));
        let (code, _) = request(
            port,
            "GET",
            "/wrong-key/v0.1/knowledge_base/issue_definitions",
            None,
        );
        assert_eq!(code, 403);
        let (code, _) = request(
            port,
            "GET",
            "/test-key/v0.1/knowledge_base/issue_definitions",
            None,
        );
        assert_eq!(code, 200);
    }

    /// The API refuses to start when a key is required but none is
    /// configured.
    #[test]
    fn refuses_to_start_keyless() {
        let shared = net::Shared::new();
        let api = ApiConfig {
            enabled: true,
            port: 0,
            insecure_mode: false,
            keys: vec![],
            ..Default::default()
        };
        assert!(start(&shared, &api, test_defs()).is_err());
        let api = ApiConfig {
            enabled: true,
            port: 0,
            insecure_mode: true,
            keys: vec![],
            ..Default::default()
        };
        assert!(start(&shared, &api, test_defs()).is_ok());
    }

    /// #250: the import-to-start path (UI "Load user options", also
    /// `--user-config-file`) must not open an unauthenticated scan-control
    /// endpoint to the network. An imported file can turn on insecure_mode and
    /// all_interfaces; `start` has to refuse the bound non-loopback socket.
    #[test]
    fn imported_insecure_all_interfaces_api_is_refused() {
        let json: Value = serde_json::from_str(
            r#"{"user_options":{"misc":{"api":{"enabled":true,"insecure_mode":true,
                "listen_mode":"all_interfaces","keys":[],"port":0}}}}"#,
        )
        .unwrap();
        let mut api = ApiConfig::default();
        let mut notes = Vec::new();
        crate::burp_config::apply_user_options(&json, &mut api, &mut notes);
        assert!(
            api.enabled && api.insecure_mode && api.listen_mode == "all_interfaces",
            "the import applied Burp's insecure all-interfaces settings"
        );
        let err = start(&net::Shared::new(), &api, test_defs())
            .expect_err("an unauthenticated non-loopback API must be refused");
        assert!(matches!(err, ApiError::Unauthenticated(_)), "{err:?}");
        let text = err.to_string();
        assert!(
            text.contains("refused") && text.contains("loopback"),
            "refusal must name the reason: {text}"
        );
    }

    /// #34: the REST API's start failures are typed, with their old text.
    #[test]
    fn rest_api_start_errors_are_typed_and_keep_their_text() {
        let shared = net::Shared::new();
        let mut api = ApiConfig {
            insecure_mode: false,
            keys: Vec::new(),
            ..Default::default()
        };
        assert_eq!(start(&shared, &api, test_defs()), Err(ApiError::NoKeys));
        assert!(
            ApiError::NoKeys
                .to_string()
                .starts_with("user_options.misc.api is enabled with no keys")
        );
        api.keys = vec!["bad/key".into()];
        assert_eq!(
            start(&shared, &api, test_defs()),
            Err(ApiError::InvalidKeys)
        );
        api.keys = vec!["good".into()];
        api.listen_mode = "somewhere".into();
        let error = start(&shared, &api, test_defs()).unwrap_err();
        assert_eq!(error, ApiError::UnsupportedListenMode("somewhere".into()));
        assert_eq!(
            error.to_string(),
            "user_options.misc.api listen_mode `somewhere` is not supported"
        );
        // A port already in use.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        api.listen_mode = "loopback_only".into();
        api.address = Some("127.0.0.1".into());
        api.port = taken.local_addr().unwrap().port();
        let error = start(&shared, &api, test_defs()).unwrap_err();
        assert!(matches!(error, ApiError::Listen { .. }), "{error:?}");
        assert!(
            error
                .to_string()
                .starts_with("REST API cannot listen on 127.0.0.1:")
        );
        assert!(String::from(error).contains("REST API cannot listen on"));
    }

    /// The knowledge base lists issue definitions, sorted by name.
    #[test]
    fn knowledge_base_lists_issue_definitions() {
        let (_shared, port) = start_test_server(&keyed_api());
        let (code, body) = request(
            port,
            "GET",
            "/test-key/v0.1/knowledge_base/issue_definitions",
            None,
        );
        assert_eq!(code, 200);
        let defs = body.as_array().unwrap();
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0]["name"], "SQL injection");
        assert_eq!(defs[0]["type_index"], json!(0x0010_0200u64));
    }

    /// Without Burp's knowledge base the list is WebProbe's own issue
    /// types: every name with its type index, no descriptions.
    #[test]
    fn issue_definitions_fall_back_to_the_built_in_types() {
        let listed = issue_definitions(&[]);
        let listed = listed.as_array().unwrap();
        assert_eq!(listed.len(), webprobe_support::issues::KB_ISSUE_TYPES.len());
        let sqli = listed
            .iter()
            .find(|d| d["name"] == "SQL injection")
            .expect("SQL injection is a built-in type");
        assert_eq!(sqli["type_index"], json!(0x0010_0200u64));
        assert!(sqli["description"].is_null());
        let names: Vec<&str> = listed.iter().filter_map(|d| d["name"].as_str()).collect();
        assert!(names.windows(2).all(|w| w[0] <= w[1]), "sorted by name");
    }

    /// POST /v0.1/scan against a loopback lab: 201 with a task id, the
    /// task reaches a terminal status, and issue_events is an array.
    #[test]
    fn scan_start_status_and_issues() {
        // Lab: one page, nothing interesting; the scan just has to run.
        let lab = TcpListener::bind("127.0.0.1:0").unwrap();
        let lab_port = lab.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in lab.incoming().flatten() {
                let mut s = s;
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 45\r\nconnection: close\r\n\r\n<html><body><p>lab</p></body></html>",
                );
            }
        });
        let (shared, port) = start_test_server(&keyed_api());
        let (code, body) = request(
            port,
            "POST",
            "/test-key/v0.1/scan",
            Some(&format!("{{\"urls\":[\"http://127.0.0.1:{lab_port}/\"]}}")),
        );
        assert_eq!(code, 201, "{body}");
        let task_id = body["task_id"].as_str().unwrap().to_string();
        let mut status = String::new();
        for _ in 0..240 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let (code, body) =
                request(port, "GET", &format!("/test-key/v0.1/scan/{task_id}"), None);
            assert_eq!(code, 200);
            status = body["scan_status"].as_str().unwrap().to_string();
            if status != "running" {
                assert!(body["issue_events"].is_array());
                break;
            }
        }
        assert_eq!(status, "succeeded", "scan did not finish");
        let _ = shared;
    }

    /// A scan task reports the issues its own scan raised. An issue added by
    /// something else while the task runs (live passive auditing of proxied
    /// traffic, a manual issue) is in the project's issue list but never in
    /// the task's events (#249).
    #[test]
    fn scan_task_does_not_report_unrelated_issues() {
        // A lab whose first answer is slow, so the scan is still running when
        // the unrelated issue arrives (the rest answer at once).
        let lab = TcpListener::bind("127.0.0.1:0").unwrap();
        let lab_port = lab.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut first = true;
            for s in lab.incoming().flatten() {
                let mut s = s;
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                if std::mem::take(&mut first) {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 36\r\nconnection: close\r\n\r\n<html><body><p>lab</p></body></html>",
                );
            }
        });
        let (shared, port) = start_test_server(&keyed_api());
        let (code, body) = request(
            port,
            "POST",
            "/test-key/v0.1/scan",
            Some(&format!("{{\"urls\":[\"http://127.0.0.1:{lab_port}/\"]}}")),
        );
        assert_eq!(code, 201, "{body}");
        let task_id = body["task_id"].as_str().unwrap().to_string();
        // The task is running: raise an issue the scan did not.
        crate::scan::add_issues(
            &shared,
            vec![crate::scan::ScanIssue {
                sev: "low".into(),
                name: "Unrelated issue from elsewhere".into(),
                host: "elsewhere.test".into(),
                path: "/".into(),
                ..Default::default()
            }],
        );
        let mut events = Vec::new();
        let mut status = String::new();
        for _ in 0..240 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let (code, body) =
                request(port, "GET", &format!("/test-key/v0.1/scan/{task_id}"), None);
            assert_eq!(code, 200);
            status = body["scan_status"].as_str().unwrap().to_string();
            events = body["issue_events"].as_array().cloned().unwrap_or_default();
            assert!(
                events
                    .iter()
                    .all(|e| e["issue"]["name"] != "Unrelated issue from elsewhere"),
                "the task reported an issue its scan did not raise: {events:?}"
            );
            if status != "running" {
                break;
            }
        }
        assert_eq!(status, "succeeded", "scan did not finish");
        assert!(
            shared
                .issues
                .lock()
                .iter()
                .any(|i| i.name == "Unrelated issue from elsewhere"),
            "the unrelated issue is still in the project's list"
        );
        let _ = events;
    }

    /// Unknown endpoints and tasks are 404; a bad scan body is 400.
    #[test]
    fn error_statuses() {
        let (_shared, port) = start_test_server(&keyed_api());
        let (code, _) = request(port, "GET", "/test-key/v0.1/nope", None);
        assert_eq!(code, 404);
        let (code, _) = request(port, "GET", "/test-key/v0.1/scan/9", None);
        assert_eq!(code, 404);
        let (code, _) = request(port, "POST", "/test-key/v0.1/scan", Some("{}"));
        assert_eq!(code, 400);
    }

    /// The key check accepts only the configured bytes: a same-length
    /// neighbour and a different-length prefix both fail, and a later key
    /// still matches. insecure_mode does not consult the keys.
    #[test]
    fn api_key_match_rejects_near_misses_of_either_length() {
        let mut api = keyed_api();
        api.keys.push("second-key".into());
        assert_eq!(
            authorized(&api, "/test-key/v0.1/scan")
                .map(|(path, _)| path)
                .as_deref(),
            Some("/v0.1/scan")
        );
        assert_eq!(
            authorized(&api, "/second-key")
                .map(|(path, _)| path)
                .as_deref(),
            Some("/")
        );
        assert!(authorized(&api, "/test-kez/v0.1/scan").is_none());
        assert!(authorized(&api, "/test-key-longer/v0.1/scan").is_none());
        assert!(authorized(&api, "/x/v0.1/scan").is_none());
        assert!(authorized(&api, "test-key/v0.1/scan").is_none());
        api.insecure_mode = true;
        assert_eq!(
            authorized(&api, "/v0.1/scan")
                .map(|(path, _)| path)
                .as_deref(),
            Some("/v0.1/scan")
        );
    }

    #[test]
    fn loopback_hosts_are_only_localhost_and_loopback_literals() {
        let host = |value: &str| host_is_loopback(&[("Host".into(), value.into())]);
        assert!(host("localhost"));
        assert!(host("LOCALHOST"));
        assert!(host("localhost:1337"));
        assert!(host("127.0.0.1"));
        assert!(host("127.0.0.1:80"));
        assert!(host("[::1]"));
        assert!(host("[::1]:1337"));
        assert!(!host(""));
        assert!(!host("evil.test"));
        assert!(!host("127.0.0.1.evil.test"));
        assert!(!host("127.0.0.2"));
        assert!(!host("localhost.evil.test"));
        assert!(!host("[::1"));
        assert!(!host("127.0.0.1:99999"));
        assert!(!host_is_loopback(&[]));
        assert!(content_type_is_json(&[(
            "Content-Type".into(),
            "application/json; charset=utf-8".into()
        )]));
        assert!(content_type_is_json(&[(
            "content-type".into(),
            "Application/JSON".into()
        )]));
        assert!(!content_type_is_json(&[(
            "Content-Type".into(),
            "text/plain".into()
        )]));
        assert!(!content_type_is_json(&[(
            "Content-Type".into(),
            "application/jsonp".into()
        )]));
        assert!(!content_type_is_json(&[]));
    }

    /// insecure_mode on loopback still refuses a rebinding Host and a
    /// cross-origin form body. A JSON POST with a charset reaches the
    /// handler (400 here: the body has no urls).
    #[test]
    fn insecure_loopback_rejects_foreign_host_and_non_json_post() {
        let api = ApiConfig {
            enabled: true,
            port: 0,
            insecure_mode: true,
            keys: vec![],
            ..Default::default()
        };
        let (_shared, port) = start_test_server(&api);
        let (code, body) = exchange(
            port,
            "GET /v0.1/knowledge_base/issue_definitions HTTP/1.1\r\nhost: evil.test\r\nconnection: close\r\n\r\n",
        );
        assert_eq!(code, 403, "{body}");
        let (code, _) = exchange(
            port,
            "GET /v0.1/knowledge_base/issue_definitions HTTP/1.1\r\nhost: 127.0.0.1.evil.test\r\nconnection: close\r\n\r\n",
        );
        assert_eq!(code, 403);
        let (code, _) = exchange(
            port,
            "GET /v0.1/knowledge_base/issue_definitions HTTP/1.1\r\nconnection: close\r\n\r\n",
        );
        assert_eq!(code, 403);
        let (code, _) = exchange(
            port,
            "GET /v0.1/knowledge_base/issue_definitions HTTP/1.1\r\nhost: localhost:1337\r\nconnection: close\r\n\r\n",
        );
        assert_eq!(code, 200);
        let (code, _) = exchange(
            port,
            "GET /v0.1/knowledge_base/issue_definitions HTTP/1.1\r\nhost: [::1]\r\nconnection: close\r\n\r\n",
        );
        assert_eq!(code, 200);
        let (code, body) = exchange(
            port,
            "POST /v0.1/scan HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: text/plain\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        );
        assert_eq!(code, 415, "{body}");
        let (code, _) = exchange(
            port,
            "POST /v0.1/scan HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        );
        assert_eq!(code, 415);
        let (code, body) = exchange(
            port,
            "POST /v0.1/scan HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        );
        assert_eq!(code, 400, "{body}");
    }

    /// A desktop scan already holds the scanner: the API must not start a
    /// task that would wait for it and harvest its issues.
    #[test]
    fn post_scan_is_conflict_when_any_scan_is_busy() {
        let (shared, port) = start_test_server(&keyed_api());
        let _guard = crate::scan_run::try_claim(&shared.scan).expect("claim");
        let (code, body) = request(
            port,
            "POST",
            "/test-key/v0.1/scan",
            Some(r#"{"urls":["http://127.0.0.1/"]}"#),
        );
        assert_eq!(code, 409, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("already running"),
            "{body}"
        );
        let (code, _) = request(port, "GET", "/test-key/v0.1/scan/0", None);
        assert_eq!(code, 404, "a refused scan must not reserve a task");
    }

    /// Only the scan that owns the collection generation is recorded.
    /// `end_collect` clears that generation, so a later report is dropped.
    #[test]
    fn api_collection_ignores_another_scans_reports() {
        let shared = net::Shared::new();
        let generation = shared.scan.begin_collect();
        assert_ne!(generation, 0);
        let desktop = scan_context(shared.clone(), 0);
        let other = scan_context(shared.clone(), generation.wrapping_add(1));
        let api = scan_context(shared.clone(), generation);
        desktop.report(vec![sqli("desktop.test")]);
        other.report(vec![sqli("other.test")]);
        shared
            .scan
            .collect(0, std::slice::from_ref(&sqli("direct-zero.test")));
        shared
            .scan
            .collect(generation.wrapping_add(3), &[sqli("direct-other.test")]);
        assert!(
            shared.scan.collected().is_empty(),
            "a report from another generation leaked into the API collection"
        );
        api.report(vec![sqli("api.test")]);
        let live = shared.scan.collected();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].host, "api.test");
        let finished = shared.scan.end_collect();
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].host, "api.test");
        api.report(vec![sqli("after-end.test")]);
        assert!(
            shared.scan.collected().is_empty(),
            "end_collect must clear the generation"
        );
    }

    #[test]
    fn read_request_rejects_a_truncated_body_and_keeps_a_complete_one() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client
            .write_all(b"POST /v0.1/scan HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 20\r\n\r\n{\"urls\":")
            .unwrap();
        client.shutdown(std::net::Shutdown::Both).unwrap();
        drop(client);
        assert!(
            read_request(&mut server).is_none(),
            "a body shorter than Content-Length must be rejected"
        );

        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client
            .write_all(
                b"POST /v0.1/scan HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhello",
            )
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let got = read_request(&mut server).expect("complete body");
        assert_eq!(got.method, "POST");
        assert_eq!(got.path, "/v0.1/scan");
        assert_eq!(got.body, b"hello");
    }

    fn exchange(port: u16, raw: &str) -> (u16, Value) {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp);
        let code = text
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        let json = serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap_or("{}"))
            .unwrap_or(Value::Null);
        (code, json)
    }

    fn sqli(host: &str) -> crate::scan::ScanIssue {
        crate::scan::ScanIssue {
            name: "SQL injection".into(),
            host: host.into(),
            sev: "high".into(),
            path: "/".into(),
            ..Default::default()
        }
    }

    fn scan_context(shared: Arc<net::Shared>, collect_gen: u64) -> crate::scan::ScanCtx {
        let raw = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string();
        crate::scan::ScanCtx {
            silent: Default::default(),
            shared: Arc::clone(&shared),
            entry: net::HistEntry {
                method: "GET".into(),
                host: "127.0.0.1".into(),
                port: 80,
                path: "/".into(),
                ..Default::default()
            },
            req: raw.clone(),
            parts: crate::util::parse_http(raw.as_bytes()),
            host: "127.0.0.1".into(),
            port: 80,
            host_hdr: "127.0.0.1".into(),
            settings: crate::scan::Settings {
                speed: crate::scan::ScanSpeed::from_u8(0),
                accuracy: crate::variations::Accuracy::from_u8(0),
            },
            baseline: std::sync::Arc::new(crate::scan::Baseline {
                resp: None,
                raw: Vec::new(),
                body: String::new(),
                elapsed_ms: 0,
            }),
            oob: Vec::new(),
            smtp: Vec::new(),
            item: 0,
            stored_report: false,
            http2_enabled: false,
            host_scope: crate::host_probe_state::experimental_scope(&shared),
            collect_gen,
            point: String::new(),
        }
    }
}
