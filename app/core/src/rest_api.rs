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

use crate::sync::Mutex;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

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
}

struct ApiState {
    tasks: Vec<ApiTask>,
}

const MAX_API_CLIENTS: usize = 32;
const MAX_API_TASKS: usize = 256;
const MAX_SCAN_URLS: usize = 1024;
const MAX_SCAN_URL_LENGTH: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
enum TaskAdmissionError {
    ScanAlreadyRunning,
    HistoryFull,
}

fn reserve_task(state: &mut ApiState) -> Result<usize, TaskAdmissionError> {
    if state.tasks.iter().any(|task| task.status == "running") {
        return Err(TaskAdmissionError::ScanAlreadyRunning);
    }
    if state.tasks.len() >= MAX_API_TASKS {
        return Err(TaskAdmissionError::HistoryFull);
    }
    let id = state.tasks.len();
    state.tasks.push(ApiTask {
        status: "running".to_string(),
        events: None,
    });
    Ok(id)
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
    let state = Arc::new(Mutex::new(ApiState { tasks: Vec::new() }));
    let shared = shared.clone();
    let api = api.clone();
    let defs = Arc::new(issue_definitions);
    let active_clients = Arc::new(AtomicUsize::new(0));
    crate::util::spawn_named("rest-api-accept", move || {
        // Keep idle/slow clients from blocking the accept loop, but bound the
        // number of client threads so unauthenticated sockets cannot exhaust it.
        for stream in listener.incoming().flatten() {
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
                handle(stream, &shared, &state, &api, &defs);
            });
        }
    });
    Ok(bound)
}

fn handle(
    mut stream: std::net::TcpStream,
    shared: &Arc<net::Shared>,
    state: &Arc<Mutex<ApiState>>,
    api: &ApiConfig,
    defs: &[IssueDefinition],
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
    let Some(rest) = authorized(api, &request.path) else {
        // The error never echoes the attempted path: it may carry a key.
        return respond(
            &mut stream,
            403,
            "Forbidden",
            json!({"error": "a valid API key is required"}),
        );
    };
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
    match (request.method.as_str(), segments.as_slice()) {
        ("POST", ["v0.1", "scan"]) => start_scan(&mut stream, shared, state, &request.body),
        ("GET", ["v0.1", "scan", id]) => scan_status(&mut stream, shared, state, id),
        ("GET", ["v0.1", "knowledge_base", "issue_definitions"]) => {
            respond(&mut stream, 200, "OK", issue_definitions(defs))
        }
        _ => respond(
            &mut stream,
            404,
            "Not Found",
            json!({"error": "unknown endpoint"}),
        ),
    }
}

/// The key is a path prefix (Burp's API style). Returns the path without
/// the key prefix when authorized. With insecure_mode every path passes.
/// The key bytes are compared with `ring`'s constant-time equality so a
/// timing probe cannot walk the key one byte at a time.
#[expect(
    deprecated,
    reason = "ring 0.17 only offers verify_slices_are_equal on this deprecated module; that is the comparison issue #523 requires"
)]
fn authorized(api: &ApiConfig, path: &str) -> Option<String> {
    if api.insecure_mode {
        return Some(path.to_string());
    }
    let rest = path.strip_prefix('/')?;
    let (segment, tail) = rest
        .split_once('/')
        .map(|(segment, tail)| (segment, Some(tail)))
        .unwrap_or((rest, None));
    let mut matched = false;
    for key in &api.keys {
        if !crate::burp_config::valid_api_key(key) {
            continue;
        }
        if ring::constant_time::verify_slices_are_equal(segment.as_bytes(), key.as_bytes()).is_ok()
        {
            matched = true;
        }
    }
    if !matched {
        return None;
    }
    Some(match tail {
        Some(tail) => format!("/{tail}"),
        None => "/".to_string(),
    })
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
        let id = match reserve_task(&mut st) {
            Ok(id) => id,
            Err(TaskAdmissionError::ScanAlreadyRunning) => {
                return respond(
                    stream,
                    409,
                    "Conflict",
                    json!({"error": "a scan is already running"}),
                );
            }
            Err(TaskAdmissionError::HistoryFull) => {
                return respond(
                    stream,
                    429,
                    "Too Many Requests",
                    json!({"error": "scan task history is full; restart webprobe to clear it"}),
                );
            }
        };
        if shared.scan.is_busy() {
            st.tasks.truncate(id);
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
        st.tasks[id].events = Some(events);
        st.tasks[id].status = if result.is_ok() {
            "succeeded".to_string()
        } else {
            "failed".to_string()
        };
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
    let st = state.lock();
    let Some(task) = st.tasks.get(n) else {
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

fn respond(stream: &mut std::net::TcpStream, code: u16, reason: &str, body: Value) {
    let body = body.to_string();
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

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

        let mut state = ApiState { tasks: Vec::new() };
        assert_eq!(reserve_task(&mut state), Ok(0));
        assert_eq!(
            reserve_task(&mut state),
            Err(TaskAdmissionError::ScanAlreadyRunning)
        );
        state.tasks[0].status = "succeeded".to_string();
        for _ in 1..MAX_API_TASKS {
            assert!(reserve_task(&mut state).is_ok());
            let last = state.tasks.last_mut().unwrap();
            last.status = "succeeded".to_string();
        }
        assert_eq!(
            reserve_task(&mut state),
            Err(TaskAdmissionError::HistoryFull)
        );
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
            authorized(&api, "/test-key/v0.1/scan").as_deref(),
            Some("/v0.1/scan")
        );
        assert_eq!(authorized(&api, "/second-key").as_deref(), Some("/"));
        assert!(authorized(&api, "/test-kez/v0.1/scan").is_none());
        assert!(authorized(&api, "/test-key-longer/v0.1/scan").is_none());
        assert!(authorized(&api, "/x/v0.1/scan").is_none());
        assert!(authorized(&api, "test-key/v0.1/scan").is_none());
        api.insecure_mode = true;
        assert_eq!(
            authorized(&api, "/v0.1/scan").as_deref(),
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

    fn scan_context(shared: Arc<net::Shared>, collect_gen: u64) -> crate::scan::checks::ScanCtx {
        let raw = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string();
        crate::scan::checks::ScanCtx {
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
            settings: crate::scan::checks::Settings {
                speed: crate::scan::ScanSpeed::from_u8(0),
                accuracy: crate::variations::Accuracy::from_u8(0),
            },
            baseline: crate::scan::checks::Baseline {
                resp: None,
                raw: Vec::new(),
                body: String::new(),
            },
            oob: Vec::new(),
            smtp: Vec::new(),
            item: 0,
            stored_report: false,
            http2_enabled: false,
            host_scope: crate::host_probe_state::experimental_scope(&shared),
            collect_gen,
        }
    }
}
