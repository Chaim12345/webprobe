//! Platform authentication (Burp's Settings > Network > Connections >
//! Platform authentication, `connections.platform_authentication`):
//! credentials WebProbe itself presents to destination web servers.
//!
//! Basic is applied: when a server answers 401 with a Basic challenge and
//! an enabled credential matches its host, the request is sent again with
//! the credential (unless the 401 was itself passed on as a streaming
//! response), and later requests to that server carry it from the start,
//! as a browser does. NTLM and digest rows are kept (they are
//! saved and exported) and not applied. A request that already has an
//! `Authorization` header is never touched.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use webprobe_support::sync::Mutex;

use super::{Shared, Upstream};

fn yes() -> bool {
    true
}

fn basic() -> String {
    "basic".to_string()
}

/// One row of the credentials table, in Burp's key names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Exact host, `*`, or `*.example.com`.
    #[serde(default)]
    pub destination_host: String,
    /// `basic`, `NTLM_V2`, `NTLM_V1` or `digest`.
    #[serde(default = "basic")]
    pub auth_type: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub domain_hostname: String,
}

impl Default for Credential {
    fn default() -> Self {
        Credential {
            enabled: true,
            destination_host: String::new(),
            auth_type: basic(),
            username: String::new(),
            password: String::new(),
            domain: String::new(),
            domain_hostname: String::new(),
        }
    }
}

impl Credential {
    /// Whether this row's kind of authentication is one WebProbe performs.
    pub fn applied(&self) -> bool {
        self.auth_type.eq_ignore_ascii_case("basic")
    }

    fn matches(&self, host: &str) -> bool {
        let pattern = self.destination_host.trim().to_ascii_lowercase();
        let host = host.to_ascii_lowercase();
        match pattern.strip_prefix("*.") {
            _ if pattern == "*" => true,
            Some(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
            None => !pattern.is_empty() && pattern == host,
        }
    }
}

/// `connections.platform_authentication`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAuth {
    #[serde(default = "yes")]
    pub do_platform_authentication: bool,
    #[serde(default)]
    pub credentials: Vec<Credential>,
}

impl Default for PlatformAuth {
    fn default() -> Self {
        PlatformAuth {
            do_platform_authentication: true,
            credentials: Vec::new(),
        }
    }
}

impl PlatformAuth {
    /// The `Authorization` value for a host: the first enabled Basic row
    /// that matches it.
    fn authorization(&self, host: &str) -> Option<String> {
        if !self.do_platform_authentication {
            return None;
        }
        self.credentials
            .iter()
            .find(|c| c.enabled && c.applied() && c.matches(host))
            .map(|c| {
                format!(
                    "Basic {}",
                    webprobe_support::util::b64_encode(
                        format!("{}:{}", c.username, c.password).as_bytes()
                    )
                )
            })
    }
}

#[derive(Default)]
pub struct PlatformAuthState {
    settings: Mutex<PlatformAuth>,
    /// Servers that asked for Basic and were answered: requests to them
    /// carry the credential from the start.
    challenged: Mutex<HashSet<(String, u16)>>,
}

super::tool_slot!(
    /// [`PlatformAuthState`] as a tool-state slot of `Shared`.
    pub PlatformAuthSlot(PlatformAuthState)
);

fn slot(shared: &Shared) -> PlatformAuthSlot {
    shared.tool_state.get_or_insert()
}

/// The platform authentication settings in force.
pub fn settings(shared: &Shared) -> PlatformAuth {
    slot(shared).settings.lock().clone()
}

/// Put platform authentication settings in force. What was learned about
/// servers under the previous settings is forgotten.
pub fn set(shared: &Shared, auth: PlatformAuth) {
    let slot = slot(shared);
    *slot.settings.lock() = auth;
    slot.challenged.lock().clear();
}

fn has_authorization(request: &[u8]) -> bool {
    let end = webprobe_support::util::find_head_end(request).unwrap_or(request.len());
    request[..end]
        .split(|b| *b == b'\n')
        .skip(1)
        .any(|line| line.len() >= 14 && line[..14].eq_ignore_ascii_case(b"authorization:"))
}

/// `request` with an `Authorization` header added after its first line.
fn with_authorization(request: &[u8], value: &str) -> Option<Vec<u8>> {
    let line_end = request.iter().position(|b| *b == b'\n')? + 1;
    let mut out = Vec::with_capacity(request.len() + value.len() + 20);
    out.extend_from_slice(&request[..line_end]);
    out.extend_from_slice(format!("Authorization: {value}\r\n").as_bytes());
    out.extend_from_slice(&request[line_end..]);
    Some(out)
}

/// A request to a server that already asked for Basic, with the credential
/// added; None when the request goes out as it is.
pub(crate) fn preemptive(
    shared: &Shared,
    host: &str,
    port: u16,
    request: &[u8],
) -> Option<Vec<u8>> {
    let slot = slot(shared);
    if !slot
        .challenged
        .lock()
        .contains(&(host.to_ascii_lowercase(), port))
    {
        return None;
    }
    let value = slot.settings.lock().authorization(host)?;
    if has_authorization(request) {
        return None;
    }
    with_authorization(request, &value)
}

/// The request to send again when `up` is a 401 with a Basic challenge the
/// settings can answer; the server is remembered either way. None when
/// there is nothing to answer.
pub(crate) fn answer(
    shared: &Shared,
    host: &str,
    port: u16,
    request: &[u8],
    up: &Upstream,
) -> Option<Vec<u8>> {
    let slot = slot(shared);
    // The common case first: nothing configured, nothing parsed.
    let value = slot.settings.lock().authorization(host)?;
    let resp = up.resp.as_deref()?;
    let end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..end]);
    let mut lines = head.lines();
    if lines.next()?.split_whitespace().nth(1) != Some("401") {
        return None;
    }
    let challenged = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, v)| {
            name.trim().eq_ignore_ascii_case("www-authenticate")
                && v.trim_start().to_ascii_lowercase().starts_with("basic")
        })
    });
    if !challenged || has_authorization(request) {
        return None;
    }
    slot.challenged
        .lock()
        .insert((host.to_ascii_lowercase(), port));
    with_authorization(request, &value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(host: &str, kind: &str) -> PlatformAuth {
        PlatformAuth {
            do_platform_authentication: true,
            credentials: vec![Credential {
                destination_host: host.into(),
                auth_type: kind.into(),
                username: "user".into(),
                password: "pass".into(),
                ..Default::default()
            }],
        }
    }

    fn response(head: &str) -> Upstream {
        Upstream {
            resp: Some(head.as_bytes().to_vec()),
            ..Upstream::default()
        }
    }

    const REQUEST: &[u8] = b"GET /a HTTP/1.1\r\nHost: app.example\r\n\r\n";
    const CHALLENGE: &str =
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\r\n";

    #[test]
    fn a_basic_challenge_is_answered_and_the_server_remembered() {
        let shared = Shared::in_memory();
        // Nothing configured: nothing happens.
        assert!(answer(&shared, "app.example", 80, REQUEST, &response(CHALLENGE)).is_none());
        set(&shared, auth("*.example", "basic"));
        assert!(preemptive(&shared, "app.example", 80, REQUEST).is_none());
        let again = answer(&shared, "app.example", 80, REQUEST, &response(CHALLENGE)).unwrap();
        // user:pass
        assert_eq!(
            String::from_utf8(again).unwrap(),
            "GET /a HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nHost: app.example\r\n\r\n"
        );
        // From now on requests to that server carry it from the start...
        let next = preemptive(&shared, "APP.example", 80, REQUEST).unwrap();
        assert!(has_authorization(&next));
        // ...but not to another port, and never over a header that is there.
        assert!(preemptive(&shared, "app.example", 8080, REQUEST).is_none());
        assert!(preemptive(&shared, "app.example", 80, &next).is_none());
        // New settings forget what was learned.
        set(&shared, auth("*.example", "basic"));
        assert!(preemptive(&shared, "app.example", 80, REQUEST).is_none());
    }

    #[test]
    fn only_a_matching_enabled_basic_row_answers_a_basic_401() {
        let shared = Shared::in_memory();
        let ok = response("HTTP/1.1 200 OK\r\n\r\n");
        let other = response("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\n\r\n");
        set(&shared, auth("app.example", "basic"));
        assert!(answer(&shared, "app.example", 80, REQUEST, &ok).is_none());
        assert!(answer(&shared, "app.example", 80, REQUEST, &other).is_none());
        assert!(answer(&shared, "other.example", 80, REQUEST, &response(CHALLENGE)).is_none());
        let sent = b"GET /a HTTP/1.1\r\nHost: app.example\r\nauthorization: Basic eDp5\r\n\r\n";
        assert!(answer(&shared, "app.example", 80, sent, &response(CHALLENGE)).is_none());
        // A row of a kind that is not applied, a disabled row, the switch off.
        set(&shared, auth("app.example", "NTLM_V2"));
        assert!(answer(&shared, "app.example", 80, REQUEST, &response(CHALLENGE)).is_none());
        let mut off = auth("app.example", "basic");
        off.credentials[0].enabled = false;
        set(&shared, off);
        assert!(answer(&shared, "app.example", 80, REQUEST, &response(CHALLENGE)).is_none());
        let mut off = auth("app.example", "basic");
        off.do_platform_authentication = false;
        set(&shared, off);
        assert!(answer(&shared, "app.example", 80, REQUEST, &response(CHALLENGE)).is_none());
    }

    /// End to end over loopback: a server that wants Basic gets the
    /// credential on a second send, and from the start after that.
    #[test]
    fn a_send_to_a_server_that_wants_basic_is_answered_on_the_wire() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(Mutex::new(Vec::<bool>::new()));
        let log = seen.clone();
        webprobe_support::util::try_spawn_named("platform-auth-test", move || {
            for stream in listener.incoming().take(3) {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let authed = String::from_utf8_lossy(&got)
                    .contains("Authorization: Basic dXNlcjpwYXNz");
                log.lock().push(authed);
                let reply: &[u8] = if authed {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                } else {
                    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                stream.write_all(reply).unwrap();
            }
        })
        .unwrap();
        let shared = Shared::in_memory();
        set(&shared, auth("127.0.0.1", "basic"));
        let request =
            format!("GET /a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        let first = {
            let _tool = super::super::tool_scope("Repeater");
            super::super::send_raw(&shared, "127.0.0.1", port, request.as_bytes())
        };
        let text = String::from_utf8_lossy(first.resp.as_deref().unwrap()).to_string();
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        let second = {
            let _tool = super::super::tool_scope("Repeater");
            super::super::send_raw(&shared, "127.0.0.1", port, request.as_bytes())
        };
        assert!(
            String::from_utf8_lossy(second.resp.as_deref().unwrap()).starts_with("HTTP/1.1 200")
        );
        // Challenge, answer, then the credential from the start.
        assert_eq!(*seen.lock(), vec![false, true, true]);
    }

    #[test]
    fn burps_section_reads_with_its_defaults() {
        let read: PlatformAuth = serde_json::from_value(serde_json::json!({
            "credentials": [{"destination_host": "h", "username": "u", "password": "p"}],
            "prompt_on_authentication_failure": false,
            "use_user_options": true
        }))
        .unwrap();
        assert!(read.do_platform_authentication);
        assert!(read.credentials[0].enabled && read.credentials[0].applied());
    }
}
