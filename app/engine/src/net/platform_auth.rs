//! Platform authentication (Burp's Settings > Network > Connections >
//! Platform authentication, `connections.platform_authentication`):
//! credentials WebProbe itself presents to destination web servers.
//!
//! Basic and digest are applied: when a server answers 401 with a
//! challenge of the kind an enabled credential for its host has, the
//! request is sent again with the answer (unless the 401 was itself passed
//! on as a streaming response), and later requests to that server carry
//! one from the start, as a browser does. A digest nonce the server calls
//! stale is answered again with the new one. NTLM (v1 and v2) logs a
//! connection in rather than a request: `super::ntlm_auth` does that, and
//! this module decides when. A request that already has an `Authorization`
//! header of its own is never touched.

use std::collections::{HashMap, HashSet};

use webprobe_support::digest_auth::Challenge;
use webprobe_upstream::ntlm::{self, Login, Version};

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
        self.is_basic() || self.is_digest() || self.ntlm_login().is_some()
    }

    /// Who logs in with this row, when it is an NTLM one. A domain in the
    /// username (`DOMAIN\user`, `user@domain`) counts when the row has none.
    fn ntlm_login(&self) -> Option<Login> {
        let version = match &*self.auth_type.to_ascii_uppercase() {
            "NTLM_V1" => Version::V1,
            "NTLM_V2" => Version::V2,
            _ => return None,
        };
        let (domain, username) = match self.domain.trim() {
            "" => ntlm::split_user(&self.username),
            domain => (domain.to_string(), self.username.clone()),
        };
        Some(Login {
            domain,
            username,
            password: self.password.clone(),
            workstation: self.domain_hostname.clone(),
            version,
        })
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
    /// Ask the user when a server still answers 401 ([`asked`]).
    #[serde(default)]
    pub prompt_on_authentication_failure: bool,
    #[serde(default)]
    pub credentials: Vec<Credential>,
}

impl Default for PlatformAuth {
    fn default() -> Self {
        PlatformAuth {
            do_platform_authentication: true,
            prompt_on_authentication_failure: false,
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
    challenged: Mutex<HashMap<(String, u16, bool), Remembered>>,
    /// The servers to ask the user a credential for.
    sign_ins: Mutex<SignIns>,
    /// Idle connections logged in with NTLM (`super::ntlm_auth`).
    pub(super) logged_in: Mutex<super::egress_state::IdleConns>,
}

#[derive(Default)]
struct SignIns {
    waiting: Vec<SignIn>,
    /// Asked for already, and the user did not want to: not asked again
    /// until the settings change.
    declined: HashSet<(String, u16, bool)>,
}

/// A server that answered 401, and that the user is to be asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignIn {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// As [`Credential::auth_type`].
    pub auth_type: &'static str,
    /// The username that was refused; empty when none was sent.
    pub username: String,
}

/// More servers than this do not wait for an answer at once.
const SIGN_INS_MAX: usize = 20;

/// What a server asked for.
enum Remembered {
    Basic,
    /// NTLM, which the connection carries and not the request.
    Ntlm,
    /// The challenge, how many requests its nonce has answered, and
    /// whether the server has accepted an answer made with it.
    Digest {
        challenge: Challenge,
        nc: u32,
        accepted: bool,
    },
}

super::tool_slot!(
    /// [`PlatformAuthState`] as a tool-state slot of `Shared`.
    pub PlatformAuthSlot(PlatformAuthState)
);

pub(super) fn slot(shared: &Shared) -> PlatformAuthSlot {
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
    *slot.sign_ins.lock() = SignIns::default();
    // Logged in as someone the settings may no longer name.
    *slot.logged_in.lock() = Default::default();
}

/// The NTLM login to send `request` with: the server asked for NTLM before,
/// or `up`, its answer to this request, asks for it now. None for any other
/// request, which goes out as it is.
pub(crate) fn ntlm_login(
    shared: &Shared,
    to: super::ntlm_auth::Server<'_>,
    request: &[u8],
    up: Option<&Upstream>,
) -> Option<Login> {
    let slot = slot(shared);
    let login = (slot.settings.lock().credential(to.host)).and_then(|c| c.ntlm_login())?;
    let key = key(to.host, to.port, to.tls);
    let mut challenged = slot.challenged.lock();
    let known = matches!(challenged.get(&key), Some(Remembered::Ntlm));
    let asks = up
        .and_then(|up| up.resp.as_deref())
        .is_some_and(super::ntlm_auth::wanted);
    if !(known || asks) || has_authorization(request) {
        return None;
    }
    if !known {
        challenged.insert(key, Remembered::Ntlm);
    }
    Some(login)
}

/// Stop starting requests to this server with a login.
pub(super) fn forget(shared: &Shared, to: super::ntlm_auth::Server<'_>) {
    (slot(shared).challenged.lock()).remove(&key(to.host, to.port, to.tls));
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
pub(super) fn with_authorization(request: &[u8], value: &str) -> Option<Vec<u8>> {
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

/// Where the challenge of `scheme` starts in a `WWW-Authenticate` value:
/// at its start, or after a comma when one line carries several. Text
/// inside a quoted string is not a challenge.
pub(super) fn challenge_at(value: &str, scheme: &str) -> Option<usize> {
    let lower = value.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let (mut quoted, mut escaped, mut boundary) = (false, false, true);
    for (i, b) in bytes.iter().enumerate() {
        if quoted {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => quoted = true,
            b',' => boundary = true,
            b if b.is_ascii_whitespace() => {}
            _ => {
                if boundary
                    && lower[i..].starts_with(scheme)
                    && bytes
                        .get(i + scheme.len())
                        .is_none_or(|c| c.is_ascii_whitespace() || *c == b',')
                {
                    return Some(i);
                }
                boundary = false;
            }
        }
    }
    None
}

/// A server is remembered per scheme as well as host and port: what was
/// learned over TLS is not presented over plain HTTP on the same port.
fn key(host: &str, port: u16, tls: bool) -> (String, u16, bool) {
    (host.to_ascii_lowercase(), port, tls)
}

/// The response to a request [`answer`] sent again: a server that took
/// the answer may have its nonce renewed later.
pub(crate) fn resent(shared: &Shared, host: &str, port: u16, tls: bool, up: &Upstream) {
    let status = up
        .resp
        .as_deref()
        .and_then(|r| r.split(|b| *b == b' ').nth(1).map(<[u8]>::to_vec));
    if status.as_deref().is_some_and(|s| s != b"401")
        && let Some(Remembered::Digest { accepted, .. }) = slot(shared)
            .challenged
            .lock()
            .get_mut(&key(host, port, tls))
    {
        *accepted = true;
    }
}

/// A request to a server that already challenged, with an answer added;
/// None when the request goes out as it is.
pub(crate) fn preemptive(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    request: &[u8],
) -> Option<Vec<u8>> {
    let slot = slot(shared);
    let key = key(host, port, tls);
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
        Remembered::Digest { challenge, nc, .. } if credential.is_digest() => {
            *nc += 1;
            digest_value(&credential, challenge, *nc, request)?
        }
        _ => return None,
    };
    with_authorization(request, &value)
}

/// `up` is what the user of the tool gets to see. When it is a 401 that a
/// credential could answer, and the settings say so, the user is asked for
/// one ([`asked`]); the request is not held up for it. `ours` says that the
/// request's `Authorization` came from the settings: one the user wrote is
/// theirs to change.
pub(crate) fn finished(
    shared: &Shared,
    to: super::ntlm_auth::Server<'_>,
    request: &[u8],
    ours: bool,
    up: &Upstream,
) {
    let slot = slot(shared);
    let username = {
        let settings = slot.settings.lock();
        if !settings.prompt_on_authentication_failure || !settings.do_platform_authentication {
            return;
        }
        (settings.credential(to.host)).map_or_else(String::new, |c| c.username)
    };
    let Some(resp) = up.resp.as_deref() else {
        return;
    };
    let end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..end]);
    let mut lines = head.lines();
    let status = lines.next().and_then(|l| l.split_whitespace().nth(1));
    if status != Some("401") || (!ours && has_authorization(request)) {
        return;
    }
    let challenges: Vec<&str> = lines
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("www-authenticate"))
        .map(|(_, v)| v.trim())
        .collect();
    let offers = |scheme| challenges.iter().any(|v| challenge_at(v, scheme).is_some());
    // The one that shows the password least comes first.
    let auth_type = if offers("digest") {
        "digest"
    } else if super::ntlm_auth::wanted(resp) {
        "NTLM_V2"
    } else if offers("basic") {
        "basic"
    } else {
        return;
    };
    let key = key(to.host, to.port, to.tls);
    let mut sign_ins = slot.sign_ins.lock();
    let known = |s: &SignIn| s.host == key.0 && s.port == to.port && s.tls == to.tls;
    if sign_ins.declined.contains(&key)
        || sign_ins.waiting.iter().any(known)
        || sign_ins.waiting.len() >= SIGN_INS_MAX
    {
        return;
    }
    sign_ins.waiting.push(SignIn {
        host: key.0,
        port: to.port,
        tls: to.tls,
        auth_type,
        username,
    });
    drop(sign_ins);
    shared.wake();
}

/// The server to ask the user a credential for, if one waits.
pub fn asked(shared: &Shared) -> Option<SignIn> {
    slot(shared).sign_ins.lock().waiting.first().cloned()
}

/// The user does not want to sign in to `to` now.
pub fn decline(shared: &Shared, to: &SignIn) {
    let slot = slot(shared);
    let mut sign_ins = slot.sign_ins.lock();
    sign_ins.waiting.retain(|s| s != to);
    sign_ins.declined.insert(key(&to.host, to.port, to.tls));
}

/// Put `credential` in the settings for the host it names, in place of the
/// row for exactly that host, else before the others, so that it is the one
/// used. The next request to the server signs in.
pub fn sign_in(shared: &Shared, credential: Credential) {
    let mut now = settings(shared);
    let host = &credential.destination_host;
    let same = |c: &Credential| c.destination_host.trim().eq_ignore_ascii_case(host);
    now.credentials.retain(|c| !(c.enabled && same(c)));
    now.credentials.insert(0, credential);
    set(shared, now);
}

/// The request to send again when `up` is a 401 with a challenge the
/// settings can answer; the server is remembered. `preempted` says the
/// request's `Authorization` is one [`preemptive`] added. None when there
/// is nothing to answer: no credential, another kind of challenge, a
/// request with an `Authorization` of its own (never touched), or an
/// answer the server refused, which also forgets the server.
pub(crate) fn answer(
    shared: &Shared,
    host: &str,
    port: u16,
    tls: bool,
    request: &[u8],
    preempted: bool,
    up: &Upstream,
) -> Option<Vec<u8>> {
    let slot = slot(shared);
    // The common case first: nothing configured, nothing parsed.
    let credential = slot.settings.lock().credential(host)?;
    if credential.ntlm_login().is_some() {
        // [`ntlm_login`]'s part.
        return None;
    }
    let resp = up.resp.as_deref()?;
    let end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..end]);
    let mut lines = head.lines();
    let key = key(host, port, tls);
    if lines.next()?.split_whitespace().nth(1) != Some("401") {
        // The server took the answer: its nonce may be renewed later.
        if preempted
            && let Some(Remembered::Digest { accepted, .. }) = slot.challenged.lock().get_mut(&key)
        {
            *accepted = true;
        }
        return None;
    }
    if !preempted && has_authorization(request) {
        return None;
    }
    let challenges: Vec<&str> = lines
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("www-authenticate"))
        .map(|(_, v)| v.trim())
        .collect();
    let forget = || {
        slot.challenged.lock().remove(&key);
    };
    if credential.is_basic() {
        if preempted {
            // The password was refused: stop presenting it.
            forget();
            return None;
        }
        if !challenges
            .iter()
            .any(|v| challenge_at(v, "basic").is_some())
        {
            return None;
        }
        slot.challenged.lock().insert(key, Remembered::Basic);
        return with_authorization(request, &credential.basic_value());
    }
    let challenge = challenges
        .iter()
        .find_map(|v| Challenge::parse(&v[challenge_at(v, "digest")?..]));
    let Some(challenge) = challenge else {
        if preempted {
            forget();
        }
        return None;
    };
    let mut challenged = slot.challenged.lock();
    if preempted {
        // The nonce the refused request was answered with.
        let sent = authorization_of(request).unwrap_or_default();
        let used = |nonce: &str| sent.contains(&format!("nonce=\"{nonce}\""));
        match challenged.get_mut(&key) {
            // Another request renewed the nonce while this one was out:
            // answer with the one now remembered.
            Some(Remembered::Digest {
                challenge: current,
                nc,
                ..
            }) if !used(&current.nonce) => {
                *nc += 1;
                let value = digest_value(&credential, current, *nc, request)?;
                return with_authorization(request, &value);
            }
            // Refused with the remembered nonce: answered again only when
            // the server calls it stale, or offers a new one after having
            // accepted this one (a restarted server). Otherwise the
            // password is wrong.
            Some(Remembered::Digest {
                challenge: current,
                accepted,
                ..
            }) if challenge.stale || (*accepted && current.nonce != challenge.nonce) => {}
            _ => {
                challenged.remove(&key);
                return None;
            }
        }
    }
    let value = digest_value(&credential, &challenge, 1, request)?;
    challenged.insert(
        key,
        Remembered::Digest {
            challenge,
            nc: 1,
            accepted: false,
        },
    );
    with_authorization(request, &value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(host: &str, kind: &str) -> PlatformAuth {
        PlatformAuth {
            do_platform_authentication: true,
            prompt_on_authentication_failure: false,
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

    // The plain-HTTP forms the tests below use.
    fn preemptive(shared: &Shared, host: &str, port: u16, request: &[u8]) -> Option<Vec<u8>> {
        super::preemptive(shared, host, port, false, request)
    }

    fn answer(
        shared: &Shared,
        host: &str,
        port: u16,
        request: &[u8],
        up: &Upstream,
    ) -> Option<Vec<u8>> {
        super::answer(shared, host, port, false, request, false, up)
    }

    /// The answer to a response to a request `preemptive` added to.
    fn answer_preempted(shared: &Shared, request: &[u8], up: &Upstream) -> Option<Vec<u8>> {
        super::answer(shared, "app.example", 80, false, request, true, up)
    }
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
        // Refused as stale: answered with the new nonce, in place of the old.
        let renewed =
            answer_preempted(&shared, &next, &response(&digest("n2", ", stale=true"))).unwrap();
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
            "prompt_on_authentication_failure": true,
            "use_user_options": true
        }))
        .unwrap();
        assert!(read.do_platform_authentication && read.prompt_on_authentication_failure);
        assert!(read.credentials[0].enabled && read.credentials[0].applied());
    }

    #[test]
    fn a_401_asks_the_user_once_for_each_server_and_only_when_wanted() {
        let shared = Shared::in_memory();
        let to = |host| super::super::ntlm_auth::Server {
            host,
            port: 80,
            tls: false,
        };
        let refused = response(CHALLENGE);
        finished(&shared, to("app.example"), REQUEST, false, &refused);
        assert_eq!(asked(&shared), None, "off by default");

        let mut on = auth("*.example", "basic");
        on.prompt_on_authentication_failure = true;
        set(&shared, on);
        let ok = response("HTTP/1.1 200 OK\r\n\r\n");
        finished(&shared, to("app.example"), REQUEST, false, &ok);
        let own = with_authorization(REQUEST, "Bearer x").unwrap();
        finished(&shared, to("app.example"), &own, false, &refused);
        assert_eq!(asked(&shared), None, "a header the user wrote is theirs");

        for host in ["APP.example", "app.example", "other.example"] {
            finished(&shared, to(host), &own, true, &refused);
        }
        let first = asked(&shared).unwrap();
        assert_eq!(
            (
                first.host.as_str(),
                first.auth_type,
                first.username.as_str()
            ),
            ("app.example", "basic", "user")
        );
        decline(&shared, &first);
        finished(&shared, to("app.example"), REQUEST, false, &refused);
        let second = asked(&shared).unwrap();
        assert_eq!(second.host, "other.example", "not asked again");

        let with = Credential {
            destination_host: second.host,
            auth_type: second.auth_type.into(),
            username: "admin".into(),
            password: "pass".into(),
            ..Credential::default()
        };
        sign_in(&shared, with.clone());
        sign_in(&shared, with.clone());
        assert_eq!(asked(&shared), None);
        let now = settings(&shared);
        assert_eq!(now.credentials.len(), 2, "one row for the host");
        assert_eq!(now.credential("other.example"), Some(with));
        assert_eq!(now.credential("app.example").unwrap().username, "user");
    }

    #[test]
    fn a_refused_answer_forgets_the_server_and_an_accepted_one_may_renew() {
        let shared = Shared::in_memory();
        set(&shared, auth("app.example", "digest"));
        let digest = |nonce: &str| {
            response(&format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"{nonce}\"\r\n\r\n"
            ))
        };
        let ok = response("HTTP/1.1 200 OK\r\n\r\n");
        // Never accepted, then refused with a new nonce: the password is
        // wrong. No second answer, and nothing is presented afterwards.
        answer(&shared, "app.example", 80, REQUEST, &digest("n1")).unwrap();
        let next = preemptive(&shared, "app.example", 80, REQUEST).unwrap();
        assert!(answer_preempted(&shared, &next, &digest("n2")).is_none());
        assert!(preemptive(&shared, "app.example", 80, REQUEST).is_none());
        // Accepted, then a new nonce without `stale` (a restarted server):
        // answered once with the new nonce.
        answer(&shared, "app.example", 80, REQUEST, &digest("n1")).unwrap();
        let next = preemptive(&shared, "app.example", 80, REQUEST).unwrap();
        assert!(answer_preempted(&shared, &next, &ok).is_none());
        let renewed = answer_preempted(&shared, &next, &digest("n3")).unwrap();
        assert!(authorization_of(&renewed).unwrap().contains("nonce=\"n3\""));
        // A request that was out while the nonce was renewed is answered
        // with the remembered one, and nothing is forgotten.
        let late = answer_preempted(&shared, &next, &digest("n4")).unwrap();
        assert!(authorization_of(&late).unwrap().contains("nonce=\"n3\""));
        // The re-send being accepted counts as acceptance.
        resent(&shared, "app.example", 80, false, &ok);
        let next = preemptive(&shared, "app.example", 80, REQUEST).unwrap();
        let renewed = answer_preempted(&shared, &next, &digest("n5")).unwrap();
        assert!(authorization_of(&renewed).unwrap().contains("nonce=\"n5\""));
        let digest = |_: &str| digest("n5");
        // The same nonce refused again is the password, not the nonce.
        let next = preemptive(&shared, "app.example", 80, REQUEST).unwrap();
        assert!(answer_preempted(&shared, &next, &digest("n3")).is_none());
        assert!(preemptive(&shared, "app.example", 80, REQUEST).is_none());
        // A refused Basic password is not presented again either.
        set(&shared, auth("app.example", "basic"));
        answer(&shared, "app.example", 80, REQUEST, &response(CHALLENGE)).unwrap();
        let next = preemptive(&shared, "app.example", 80, REQUEST).unwrap();
        assert!(answer_preempted(&shared, &next, &response(CHALLENGE)).is_none());
        assert!(preemptive(&shared, "app.example", 80, REQUEST).is_none());
    }

    #[test]
    fn what_tls_learned_is_not_presented_over_plain_http_and_own_headers_stay() {
        let shared = Shared::in_memory();
        set(&shared, auth("app.example", "basic"));
        let up = response(CHALLENGE);
        super::answer(&shared, "app.example", 8443, true, REQUEST, false, &up).unwrap();
        assert!(super::preemptive(&shared, "app.example", 8443, true, REQUEST).is_some());
        assert!(super::preemptive(&shared, "app.example", 8443, false, REQUEST).is_none());
        // The user's own Digest header is never replaced, stale or not.
        set(&shared, auth("app.example", "digest"));
        let own = b"GET /a HTTP/1.1\r\nHost: app.example\r\nAuthorization: Digest username=\"me\"\r\n\r\n";
        let stale = response(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\", stale=true\r\n\r\n",
        );
        assert!(answer(&shared, "app.example", 80, own, &stale).is_none());
    }

    #[test]
    fn several_challenges_on_one_line_are_each_seen() {
        assert_eq!(
            challenge_at("Negotiate, Basic realm=\"x\"", "basic"),
            Some(11)
        );
        assert_eq!(challenge_at("Basic realm=\"x\"", "basic"), Some(0));
        assert_eq!(challenge_at("Digest realm=\"basic stuff\"", "basic"), None);
        assert_eq!(challenge_at("Bearer, BasicPlus x", "basic"), None);
        assert_eq!(
            challenge_at("Digest realm=\"a, Basic b\", nonce=\"n\"", "basic"),
            None
        );
        assert_eq!(
            challenge_at("Digest realm=\"a\\\", Basic b\"", "basic"),
            None
        );
        let shared = Shared::in_memory();
        set(&shared, auth("app.example", "basic"));
        let line = response(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate, Basic realm=\"x\"\r\n\r\n",
        );
        assert!(answer(&shared, "app.example", 80, REQUEST, &line).is_some());
        set(&shared, auth("app.example", "digest"));
        let line = response(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\", Digest realm=\"r\", nonce=\"n\"\r\n\r\n",
        );
        assert!(answer(&shared, "app.example", 80, REQUEST, &line).is_some());
        // Only `auth-int` on offer cannot be answered.
        let int = response(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\"\r\n\r\n",
        );
        assert!(answer(&shared, "app.example", 80, REQUEST, &int).is_none());
    }
}
