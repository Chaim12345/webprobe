//! Platform authentication (Burp's Settings > Network > Connections >
//! Platform authentication, `connections.platform_authentication`):
//! credentials WebProbe itself presents to destination web servers.
//!
//! Basic and digest are applied: when a server answers 401 with a
//! challenge of the kind an enabled credential for its host has, the
//! request is sent again with the answer (unless the 401 was itself passed
//! on as a streaming response), and later requests to that server carry
//! one from the start, as a browser does. A digest nonce the server calls
//! stale is answered again with the new one. NTLM rows are kept (they are
//! saved and exported) and not applied. A request that already has an
//! `Authorization` header of its own is never touched.

use std::collections::HashMap;

use webprobe_support::digest_auth::Challenge;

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
        self.is_basic() || self.is_digest()
    }

    fn is_basic(&self) -> bool {
        self.auth_type.eq_ignore_ascii_case("basic")
    }

    fn is_digest(&self) -> bool {
        self.auth_type.eq_ignore_ascii_case("digest")
    }

    fn basic_value(&self) -> String {
        format!(
            "Basic {}",
            webprobe_support::util::b64_encode(
                format!("{}:{}", self.username, self.password).as_bytes()
            )
        )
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
    /// The credential for a host: the first enabled row of a kind that is
    /// performed and that matches it.
    fn credential(&self, host: &str) -> Option<Credential> {
        if !self.do_platform_authentication {
            return None;
        }
        self.credentials
            .iter()
            .find(|c| c.enabled && c.applied() && c.matches(host))
            .cloned()
    }
}

#[derive(Default)]
pub struct PlatformAuthState {
    settings: Mutex<PlatformAuth>,
    /// Servers that challenged and were answered: requests to them carry
    /// an answer from the start.
    challenged: Mutex<HashMap<(String, u16), Remembered>>,
}

/// What a server asked for.
enum Remembered {
    Basic,
    /// The challenge, and how many requests its nonce has answered.
    Digest(Challenge, u32),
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

/// The value of the request's `Authorization` header, if it has one.
fn authorization_of(request: &[u8]) -> Option<String> {
    let end = webprobe_support::util::find_head_end(request).unwrap_or(request.len());
    request[..end]
        .split(|b| *b == b'\n')
        .skip(1)
        .find(|line| line.len() >= 14 && line[..14].eq_ignore_ascii_case(b"authorization:"))
        .map(|line| String::from_utf8_lossy(&line[14..]).trim().to_string())
}

fn has_authorization(request: &[u8]) -> bool {
    authorization_of(request).is_some()
}

/// `request` with `Authorization: value` after its first line, in place
/// of any it had.
fn with_authorization(request: &[u8], value: &str) -> Option<Vec<u8>> {
    let line_end = request.iter().position(|b| *b == b'\n')? + 1;
    let head_end = webprobe_support::util::find_head_end(request).unwrap_or(request.len());
    let mut out = Vec::with_capacity(request.len() + value.len() + 20);
    out.extend_from_slice(&request[..line_end]);
    out.extend_from_slice(format!("Authorization: {value}\r\n").as_bytes());
    for line in request[line_end..head_end].split_inclusive(|b| *b == b'\n') {
        if !(line.len() >= 14 && line[..14].eq_ignore_ascii_case(b"authorization:")) {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(&request[head_end..]);
    Some(out)
}

/// The method and request target of a request's first line.
fn method_and_target(request: &[u8]) -> Option<(String, String)> {
    let line = request.split(|b| *b == b'\n').next()?;
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_whitespace();
    let (method, target) = (words.next()?, words.next()?);
    // A proxied request names the whole URL; the server sees (and checks
    // the digest against) the path and query alone.
    let lower = target.to_ascii_lowercase();
    let origin_form = if lower.starts_with("http://") || lower.starts_with("https://") {
        let after = &target[target.find("://")? + 3..];
        match after.find('/') {
            Some(i) => &after[i..],
            None => "/",
        }
    } else {
        target
    };
    Some((method.to_string(), origin_form.to_string()))
}

fn cnonce() -> String {
    format!("{:016x}", rand::random::<u64>())
}

fn digest_value(c: &Credential, challenge: &Challenge, nc: u32, request: &[u8]) -> Option<String> {
    let (method, target) = method_and_target(request)?;
    Some(challenge.authorization(&c.username, &c.password, &method, &target, nc, &cnonce()))
}

/// A request to a server that already challenged, with an answer added;
/// None when the request goes out as it is.
pub(crate) fn preemptive(
    shared: &Shared,
    host: &str,
    port: u16,
    request: &[u8],
) -> Option<Vec<u8>> {
    let slot = slot(shared);
    let key = (host.to_ascii_lowercase(), port);
    if !slot.challenged.lock().contains_key(&key) {
        return None;
    }
    let credential = slot.settings.lock().credential(host)?;
    if has_authorization(request) {
        return None;
    }
    let mut challenged = slot.challenged.lock();
    let value = match challenged.get_mut(&key)? {
        Remembered::Basic if credential.is_basic() => credential.basic_value(),
        Remembered::Digest(challenge, nc) if credential.is_digest() => {
            *nc += 1;
            digest_value(&credential, challenge, *nc, request)?
        }
        _ => return None,
    };
    with_authorization(request, &value)
}

/// The request to send again when `up` is a 401 with a challenge the
/// settings can answer; the server is remembered. None when there is
/// nothing to answer: no credential, another kind of challenge, or a
/// request whose own `Authorization` was refused.
pub(crate) fn answer(
    shared: &Shared,
    host: &str,
    port: u16,
    request: &[u8],
    up: &Upstream,
) -> Option<Vec<u8>> {
    let slot = slot(shared);
    // The common case first: nothing configured, nothing parsed.
    let credential = slot.settings.lock().credential(host)?;
    let resp = up.resp.as_deref()?;
    let end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..end]);
    let mut lines = head.lines();
    if lines.next()?.split_whitespace().nth(1) != Some("401") {
        return None;
    }
    let challenges: Vec<&str> = lines
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("www-authenticate"))
        .map(|(_, v)| v.trim())
        .collect();
    let sent = authorization_of(request);
    let key = (host.to_ascii_lowercase(), port);
    if credential.is_basic() {
        let asked = challenges
            .iter()
            .any(|v| v.to_ascii_lowercase().starts_with("basic"));
        if !asked || sent.is_some() {
            return None;
        }
        slot.challenged.lock().insert(key, Remembered::Basic);
        return with_authorization(request, &credential.basic_value());
    }
    let challenge = challenges.iter().find_map(|v| Challenge::parse(v))?;
    // An answer that was refused is tried again only when the server says
    // its nonce was stale; otherwise the password is wrong.
    if let Some(sent) = sent
        && !(challenge.stale && sent.to_ascii_lowercase().starts_with("digest"))
    {
        return None;
    }
    let value = digest_value(&credential, &challenge, 1, request)?;
    slot.challenged
        .lock()
        .insert(key, Remembered::Digest(challenge, 1));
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
        // A digest row does not answer a Basic challenge.
        set(&shared, auth("app.example", "digest"));
        assert!(answer(&shared, "app.example", 80, REQUEST, &response(CHALLENGE)).is_none());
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
    fn a_digest_challenge_is_answered_counted_and_renewed_when_stale() {
        use webprobe_support::digest_auth::verifies;
        let shared = Shared::in_memory();
        set(&shared, auth("app.example", "digest"));
        let digest = |nonce: &str, stale: &str| {
            format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", qop=\"auth\", nonce=\"{nonce}\"{stale}\r\n\r\n"
            )
        };
        let challenge = |nonce: &str| {
            Challenge::parse(&format!(
                "Digest realm=\"r\", qop=\"auth\", nonce=\"{nonce}\""
            ))
            .unwrap()
        };
        let again = answer(
            &shared,
            "app.example",
            80,
            REQUEST,
            &response(&digest("n1", "")),
        )
        .unwrap();
        let sent = authorization_of(&again).unwrap();
        assert!(
            verifies(&sent, &challenge("n1"), "user", "pass", "GET"),
            "{sent}"
        );
        assert!(sent.contains("nc=00000001") && sent.contains("uri=\"/a\""));
        // A proxied request's digest is over the path the server sees.
        let proxied = b"GET http://app.example/a?x=1 HTTP/1.1\r\nHost: app.example\r\n\r\n";
        assert_eq!(
            method_and_target(proxied),
            Some(("GET".to_string(), "/a?x=1".to_string()))
        );
        // The next request carries an answer from the start, counted on.
        let next = preemptive(&shared, "app.example", 80, REQUEST).unwrap();
        let sent = authorization_of(&next).unwrap();
        assert!(sent.contains("nc=00000002"), "{sent}");
        assert!(verifies(&sent, &challenge("n1"), "user", "pass", "GET"));
        // Refused without `stale`: the password is wrong, no second answer.
        assert!(
            answer(
                &shared,
                "app.example",
                80,
                &next,
                &response(&digest("n2", ""))
            )
            .is_none()
        );
        // Refused as stale: answered with the new nonce, in place of the old.
        let renewed = answer(
            &shared,
            "app.example",
            80,
            &next,
            &response(&digest("n2", ", stale=true")),
        )
        .unwrap();
        let text = String::from_utf8_lossy(&renewed).to_string();
        assert_eq!(text.matches("Authorization:").count(), 1, "{text}");
        let sent = authorization_of(&renewed).unwrap();
        assert!(verifies(&sent, &challenge("n2"), "user", "pass", "GET"));
        assert!(sent.contains("nc=00000001"));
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
