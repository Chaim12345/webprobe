//! Target > Scope > "Out-of-scope request handling" (#831): Burp's "Drop
//! all out-of-scope requests", off by default, against the suite scope or a
//! custom scope (`project_options.connections.out_of_scope_requests`).
//!
//! The check sits in the shared send path ([`super::send_to`]), so every
//! tool that sends through it is
//! covered: Proxy, Repeater, Intruder, Scanner, Sequencer and extension
//! HTTP calls. Repeater's groups and the WebSockets and event streams
//! WebProbe opens have senders of their own and ask here themselves.
//! Sockets an extension opens itself are not covered.

use super::*;

/// Which scope the drop rule tests a request against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OutOfScopeScope {
    /// The Target scope ("Use suite scope [defined in Target tab]").
    #[default]
    Suite,
    /// The rule's own include and exclude lists ("Use custom scope").
    Custom,
}

impl OutOfScopeScope {
    /// Burp's `scope_option` value.
    pub const fn key(self) -> &'static str {
        match self {
            OutOfScopeScope::Suite => "suite",
            OutOfScopeScope::Custom => "custom",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "suite" => Some(OutOfScopeScope::Suite),
            "custom" => Some(OutOfScopeScope::Custom),
            _ => None,
        }
    }
}

/// The out-of-scope request setting.
#[derive(Clone, Default)]
pub struct OutOfScopeRequests {
    pub drop_all: bool,
    pub scope: OutOfScopeScope,
    pub custom: ScopeRules,
}

#[derive(Clone, Default)]
struct OutOfScopeSlot(Arc<Mutex<OutOfScopeRequests>>);

fn slot(shared: &Shared) -> Arc<Mutex<OutOfScopeRequests>> {
    shared.tool_state.get_or_insert::<OutOfScopeSlot>().0
}

/// The setting in force now.
pub fn out_of_scope_requests(shared: &Shared) -> OutOfScopeRequests {
    slot(shared).lock().clone()
}

/// Put a setting in force (project load, options import, the Scope tab).
pub fn set_out_of_scope_requests(shared: &Shared, value: OutOfScopeRequests) {
    *slot(shared).lock() = value;
}

/// The path a request line names: origin-form as it is, absolute-form
/// without its scheme and authority.
fn request_path(request: &[u8]) -> String {
    let line_end = request
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(request.len());
    let line = String::from_utf8_lossy(&request[..line_end]);
    let target = line.split_whitespace().nth(1).unwrap_or("/");
    match target.split_once("://") {
        Some((_, rest)) if webprobe_support::util::is_absolute_url(target) => rest
            .find('/')
            .map_or("/".to_string(), |i| rest[i..].to_string()),
        _ => target.to_string(),
    }
}

/// The URL of `request` when it is sent to this server.
pub(crate) fn request_url(https: bool, host: &str, port: u16, request: &[u8]) -> String {
    let scheme = if https { "https" } else { "http" };
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let port = match (https, port) {
        (true, 443) | (false, 80) => String::new(),
        _ => format!(":{port}"),
    };
    format!("{scheme}://{host}{port}{}", request_path(request))
}

/// Why a request to `host:port` must not be sent, or None to send it.
/// Burp's own scope test is used: an include must match and no exclude may,
/// so with the rule on and an empty scope nothing is sent (fail closed).
pub fn out_of_scope_drop(
    shared: &Shared,
    https: bool,
    host: &str,
    port: u16,
    request: &[u8],
) -> Option<String> {
    let setting = slot(shared);
    let setting = setting.lock();
    if !setting.drop_all {
        return None;
    }
    let path = request_path(request);
    let admitted = |scope: &ScopeRules| {
        scope.has_includes() && scope.in_scope_exchange(https, host, port, &path)
    };
    let in_scope = match setting.scope {
        OutOfScopeScope::Suite => {
            drop(setting);
            admitted(&shared.scope.lock())
        }
        OutOfScopeScope::Custom => admitted(&setting.custom),
    };
    (!in_scope).then(|| {
        let scheme = if https { "https" } else { "http" };
        format!("Dropped out-of-scope request to {scheme}://{host}:{port}{path} (Drop all out-of-scope requests is on)")
    })
}

/// [`out_of_scope_drop`] for a request a client sent to the proxy listener
/// `listener`, which can have a check of its own (#1885).
pub(super) fn proxied_drop(
    shared: &Shared,
    listener: u16,
    https: bool,
    host: &str,
    port: u16,
    request: &[u8],
) -> Option<String> {
    let url = request_url(https, host, port, request);
    if super::engine::guard_refuses(shared, listener, &url) {
        return Some(format!(
            "Dropped a request of the crawl's browser to {url}: a scope rule excludes it, or it ends the session"
        ));
    }
    out_of_scope_drop(shared, https, host, port, request)
}

/// The send-path check: None to go on, or the outcome a dropped send
/// returns. The event log gets one line per dropped request.
pub(crate) fn refuse_out_of_scope(
    shared: &Shared,
    https: bool,
    host: &str,
    port: u16,
    request: &[u8],
) -> Option<Upstream> {
    let why = out_of_scope_drop(shared, https, host, port, request)?;
    shared.log(&why);
    Some(Upstream {
        resp: None,
        error: Some(why),
        ..Upstream::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// A local origin that records the request line of every connection.
    fn recording_origin() -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                log.lock().push(line);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        (port, seen)
    }

    fn get(path: &str, port: u16) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .into_bytes()
    }

    /// #831 acceptance: the scope matrix (in, out, advanced rule, custom
    /// scope, setting off) against a recording origin. A dropped request
    /// makes no connection at all.
    #[test]
    fn dropped_requests_never_reach_the_origin() {
        let (port, seen) = recording_origin();
        let shared = Shared::in_memory();
        let send = |path: &str| send_raw(&shared, "127.0.0.1", port, &get(path, port));

        // Off (the default): everything is sent, whatever the scope.
        let inside = format!("http://127.0.0.1:{port}/in");
        *shared.scope.lock() = ScopeRules::new(vec![ScopeRule::include(inside, false)]);
        assert!(send("/off").resp.is_some());

        // Suite scope, simple rules: in is sent, out is dropped.
        set_out_of_scope_requests(
            &shared,
            OutOfScopeRequests {
                drop_all: true,
                ..Default::default()
            },
        );
        assert!(send("/in/a").resp.is_some());
        let out = send("/out");
        assert!(out.resp.is_none());
        assert!(out.error.unwrap_or_default().contains("out-of-scope"));

        // Suite scope, advanced rule for another port: dropped.
        *shared.scope.lock() = ScopeRules::with_advanced(
            Vec::new(),
            vec![AdvancedScopeRule::from_url("http://127.0.0.1:1/", true).unwrap()],
            true,
        );
        assert!(send("/in/advanced").resp.is_none());

        // Custom scope: its own rules decide, not the suite scope.
        *shared.scope.lock() = ScopeRules::default();
        set_out_of_scope_requests(
            &shared,
            OutOfScopeRequests {
                drop_all: true,
                scope: OutOfScopeScope::Custom,
                custom: ScopeRules::with_advanced(
                    Vec::new(),
                    vec![
                        AdvancedScopeRule::from_url(
                            &format!("http://127.0.0.1:{port}/custom"),
                            true,
                        )
                        .unwrap(),
                    ],
                    true,
                ),
            },
        );
        assert!(send("/custom/x").resp.is_some());
        assert!(send("/in/a").resp.is_none());

        // An empty suite scope with the rule on holds nothing: fail closed.
        set_out_of_scope_requests(
            &shared,
            OutOfScopeRequests {
                drop_all: true,
                ..Default::default()
            },
        );
        assert!(send("/anything").resp.is_none());

        std::thread::sleep(std::time::Duration::from_millis(100));
        let lines = seen.lock().clone();
        let paths: Vec<&str> = lines
            .iter()
            .filter_map(|l| l.split_whitespace().nth(1))
            .collect();
        assert_eq!(paths, ["/off", "/in/a", "/custom/x"], "{lines:?}");
    }

    #[test]
    fn the_request_path_reads_origin_and_absolute_form() {
        assert_eq!(request_path(b"GET /a?b HTTP/1.1\r\n"), "/a?b");
        assert_eq!(request_path(b"GET http://h:8/x/y HTTP/1.1\r\n"), "/x/y");
        assert_eq!(request_path(b"GET http://h HTTP/1.1\r\n"), "/");
    }
}
