// Direct, HTTP-proxy and SOCKS5 routing. ProjectDefaults.json leaves both proxy
// configurations disabled by default; SOCKS remote DNS is used for hostname targets.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};

use serde::{Deserialize, Serialize};

use webprobe_support::dns::{
    PROJECT, TaskOverrides, connect_timeout_ms_for, lookup_wait_ms, read_timeout_ms_for,
    socket_timeout,
};
use webprobe_support::util;

use crate::config::authority;
pub use crate::config::{ProxyLogin, UpstreamConfig, UpstreamKind};
use crate::proxy_login;

/// One row of Burp's "Upstream proxy servers" table: traffic to hosts
/// matching `destination` ([`host_matches`]) goes through
/// `config` (kind None = direct). The first enabled matching rule wins.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamRule {
    #[serde(default)]
    pub enabled: bool,
    pub destination: String,
    pub config: UpstreamConfig,
}

/// Whether `host` is what `pattern` says, in Burp's words for a destination
/// host: "`*` matches zero or more characters, and `?` matches any character
/// except a dot". `*.example.com` is also `example.com` itself.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let plain = |text: &str| {
        let text = text.trim().to_ascii_lowercase();
        let inner = text.strip_prefix('[').and_then(|t| t.strip_suffix(']'));
        inner.map_or(text.clone(), str::to_string)
    };
    let (pattern, host) = (plain(pattern), plain(host));
    let bare = pattern.strip_prefix("*.");
    wildcard(pattern.as_bytes(), host.as_bytes())
        || bare.is_some_and(|bare| wildcard(bare.as_bytes(), host.as_bytes()))
}

/// `*` and `?` as [`host_matches`] has them, in time that grows with the
/// product of the lengths at most.
fn wildcard(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // The last star, and how much of the text it has taken.
    let mut star = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(b'?') if text[t] != b'.' => (p, t) = (p + 1, t + 1),
            Some(c) if *c == text[t] => (p, t) = (p + 1, t + 1),
            _ => {
                let Some((at, taken)) = star else {
                    return false;
                };
                star = Some((at, taken + 1));
                (p, t) = (at + 1, taken + 1);
            }
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

/// The upstream route for `host`: the first enabled rule that matches it,
/// else the global setting, which a SOCKS proxy's bypass list may set aside.
pub fn choose(rules: &[UpstreamRule], default: &UpstreamConfig, host: &str) -> UpstreamConfig {
    let rule = (rules.iter()).find(|r| r.enabled && host_matches(&r.destination, host));
    let bypassed = || {
        default.kind == UpstreamKind::Socks5
            && default.bypass.iter().any(|entry| host_matches(entry, host))
    };
    match rule {
        Some(rule) => rule.config.clone(),
        None if bypassed() => UpstreamConfig::default(),
        // A route is what connections are kept under: the list is no part.
        None => UpstreamConfig {
            bypass: Vec::new(),
            ..default.clone()
        },
    }
}

/// Why a connection to the target, or to the upstream proxy in front of
/// it, could not be made. The text is what the UI and the event log show.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpstreamError {
    /// The destination's name did not resolve, or resolved to no address
    /// (#650: told apart from a refused connection). Only a direct
    /// connection reports it; an upstream proxy's name that does not
    /// resolve is a `Connect`.
    #[error("{0}")]
    Resolve(String),
    /// Every TCP connect attempt failed.
    #[error("{0}")]
    Connect(String),
    /// The upstream proxy settings cannot be used (empty host, bad port).
    #[error("{0}")]
    Config(String),
    /// The SOCKS5 proxy refused, failed authentication or answered badly.
    #[error("{0}")]
    Socks(String),
    /// The HTTP proxy did not open the CONNECT tunnel.
    #[error("{0}")]
    HttpConnect(String),
}

/// Callers that still carry errors as text keep working with `?`.
impl From<UpstreamError> for String {
    fn from(e: UpstreamError) -> String {
        e.to_string()
    }
}

/// A failed lookup: `Resolve` when the name has no address, `Connect` when
/// the lookup itself did not finish (a timeout, or the resolver's "try
/// again"), since the name may well exist (#650 review). The system
/// resolver gives only text, so the text decides.
fn resolve_error(text: String) -> UpstreamError {
    let lower = text.to_ascii_lowercase();
    let transient = ["timed out", "temporary failure", "try again", "eai_again"]
        .iter()
        .any(|t| lower.contains(t));
    if transient {
        UpstreamError::Connect(text)
    } else {
        UpstreamError::Resolve(text)
    }
}

fn connect_socket(host: &str, port: u16, task: TaskOverrides) -> Result<TcpStream, UpstreamError> {
    let addrs =
        webprobe_support::dns::resolve(host, port, lookup_wait_ms()).map_err(resolve_error)?;
    if addrs.is_empty() {
        return Err(UpstreamError::Resolve(format!(
            "no address for {host}:{port}"
        )));
    }
    // Every resolved address in turn: `localhost` often resolves to ::1
    // first, and a server bound to IPv4 only was then unreachable.
    let mut errors = Vec::new();
    let mut connected = None;
    for addr in &addrs {
        // A connect timeout of zero is none (Burp: never time out).
        let connected_to = match socket_timeout(connect_timeout_ms_for(task)) {
            Some(t) => TcpStream::connect_timeout(addr, t),
            None => TcpStream::connect(addr),
        };
        match connected_to {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(e) => errors.push(format!("connect {addr}: {e}")),
        }
    }
    let stream = connected.ok_or_else(|| UpstreamError::Connect(errors.join("; ")))?;
    webprobe_support::connections::opened(&stream);
    // No Nagle delay: a request written in more than one piece (head, then
    // body; TLS records) otherwise waits for the peer's delayed ACK, about
    // 40 ms a time, which a reused connection pays on every request.
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(socket_timeout(read_timeout_ms_for(task)))
        .map_err(|e| UpstreamError::Connect(format!("set read timeout: {e}")))?;
    stream
        .set_write_timeout(socket_timeout(read_timeout_ms_for(task)))
        .map_err(|e| UpstreamError::Connect(format!("set write timeout: {e}")))?;
    Ok(stream)
}

fn socks_negotiate(
    mut stream: TcpStream,
    config: &UpstreamConfig,
    host: &str,
    port: u16,
) -> Result<TcpStream, UpstreamError> {
    let with_auth = !config.username.is_empty();
    stream
        .write_all(&[5, if with_auth { 2 } else { 1 }, 0, 2][..if with_auth { 4 } else { 3 }])
        .map_err(|e| UpstreamError::Socks(format!("SOCKS greeting: {e}")))?;
    let mut choice = [0u8; 2];
    stream
        .read_exact(&mut choice)
        .map_err(|e| UpstreamError::Socks(format!("SOCKS greeting response: {e}")))?;
    if choice[0] != 5 || choice[1] == 255 {
        return Err(UpstreamError::Socks(
            "SOCKS proxy rejected all authentication methods".into(),
        ));
    }
    if choice[1] == 2 {
        let user = config.username.as_bytes();
        let pass = config.password.as_bytes();
        if user.len() > 255 || pass.len() > 255 {
            return Err(UpstreamError::Socks(
                "SOCKS credentials exceed 255 bytes".into(),
            ));
        }
        let mut auth = Vec::with_capacity(user.len() + pass.len() + 3);
        auth.extend_from_slice(&[1, user.len() as u8]);
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        stream
            .write_all(&auth)
            .map_err(|e| UpstreamError::Socks(format!("SOCKS authentication: {e}")))?;
        let mut result = [0u8; 2];
        stream
            .read_exact(&mut result)
            .map_err(|e| UpstreamError::Socks(format!("SOCKS authentication response: {e}")))?;
        if result[1] != 0 {
            return Err(UpstreamError::Socks(
                "SOCKS username/password authentication failed".into(),
            ));
        }
    } else if choice[1] != 0 {
        return Err(UpstreamError::Socks(format!(
            "unsupported SOCKS authentication method {}",
            choice[1]
        )));
    }

    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(UpstreamError::Socks(
                    "SOCKS target hostname exceeds 255 bytes".into(),
                ));
            }
            request.extend_from_slice(&[3, host.len() as u8]);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .map_err(|e| UpstreamError::Socks(format!("SOCKS connect request: {e}")))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| UpstreamError::Socks(format!("SOCKS connect response: {e}")))?;
    if head[0] != 5 {
        return Err(UpstreamError::Socks(
            "invalid SOCKS connect response version".into(),
        ));
    }
    if head[2] != 0 {
        return Err(UpstreamError::Socks(
            "invalid SOCKS connect response: reserved byte is not zero".into(),
        ));
    }
    if head[1] != 0 {
        return Err(UpstreamError::Socks(format!(
            "SOCKS connect failed with code {}",
            head[1]
        )));
    }
    let address_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| UpstreamError::Socks(format!("SOCKS response address: {e}")))?;
            len[0] as usize
        }
        other => {
            return Err(UpstreamError::Socks(format!(
                "invalid SOCKS address type {other}"
            )));
        }
    };
    let mut remainder = vec![0u8; address_len + 2];
    stream
        .read_exact(&mut remainder)
        .map_err(|e| UpstreamError::Socks(format!("SOCKS response remainder: {e}")))?;
    Ok(stream)
}

/// Connect directly or negotiate the configured upstream transport, with
/// the project's timeouts.
pub fn connect_target(
    config: &UpstreamConfig,
    host: &str,
    port: u16,
) -> Result<TcpStream, UpstreamError> {
    connect_target_for(config, host, port, PROJECT)
}

/// [`connect_target`] with a task's own timeout overrides.
pub fn connect_target_for(
    config: &UpstreamConfig,
    host: &str,
    port: u16,
    task: TaskOverrides,
) -> Result<TcpStream, UpstreamError> {
    match config.kind {
        UpstreamKind::None => connect_socket(host, port, task),
        UpstreamKind::Http | UpstreamKind::Socks5 => {
            let proxy_port = config
                .port
                .trim()
                .parse::<u16>()
                .map_err(|_| UpstreamError::Config("invalid upstream proxy port".into()))?;
            if config.host.trim().is_empty() {
                return Err(UpstreamError::Config("upstream proxy host is empty".into()));
            }
            // The destination is resolved by the upstream proxy, so a name
            // that does not resolve here is the proxy's own: not reaching it.
            let stream =
                connect_socket(config.host.trim(), proxy_port, task).map_err(|e| match e {
                    UpstreamError::Resolve(text) => UpstreamError::Connect(text),
                    other => other,
                })?;
            if config.kind == UpstreamKind::Socks5 {
                socks_negotiate(stream, config, host, port)
            } else {
                Ok(stream)
            }
        }
    }
}

/// Upgrade an HTTP proxy connection into a TLS tunnel before starting
/// rustls, with the project's timeouts.
pub fn connect_tls_target(
    config: &UpstreamConfig,
    host: &str,
    port: u16,
) -> Result<TcpStream, UpstreamError> {
    connect_tls_target_for(config, host, port, PROJECT)
}

/// [`connect_tls_target`] with a task's own timeout overrides.
pub fn connect_tls_target_for(
    config: &UpstreamConfig,
    host: &str,
    port: u16,
    task: TaskOverrides,
) -> Result<TcpStream, UpstreamError> {
    let mut stream = connect_target_for(config, host, port, task)?;
    if config.kind != UpstreamKind::Http {
        return Ok(stream);
    }
    let authority = authority(host, port);
    // Once without a login that nobody asked for, once with it, and once more
    // when a Digest nonce had run out.
    for last in [false, false, true] {
        if proxy_login::is_ntlm(config) {
            return ntlm_connect(stream, config, &authority)
                .inspect_err(|_| proxy_login::forget(config));
        }
        let sent = proxy_login::value(config, "CONNECT", &authority);
        let reply = connect_exchange(&mut stream, &authority, sent.as_deref())?;
        if reply.opened() {
            return Ok(stream);
        }
        let offers = reply.proxy_authenticate();
        let again =
            !last && reply.status == "407" && proxy_login::answer(config, &offers, sent.as_deref());
        if !again {
            return Err(UpstreamError::HttpConnect(format!(
                "HTTP CONNECT rejected with status {}",
                reply.status
            )));
        }
        // The proxy may have closed the connection with its answer.
        stream = connect_target_for(config, host, port, task)?;
    }
    Err(UpstreamError::HttpConnect("the proxy took no login".into()))
}

/// Open the tunnel with NTLM (common in corporate networks). It logs a
/// connection in, so the whole handshake runs on this one: negotiate, the
/// proxy's challenge, then the answer.
fn ntlm_connect(
    mut stream: TcpStream,
    config: &UpstreamConfig,
    authority: &str,
) -> Result<TcpStream, UpstreamError> {
    let ntlm = |e: crate::ntlm::NtlmError| UpstreamError::HttpConnect(e.to_string());
    let negotiate = crate::ntlm::negotiate_header().map_err(ntlm)?;
    let challenged = connect_exchange(&mut stream, authority, Some(&negotiate))?;
    if challenged.opened() {
        return Ok(stream);
    }
    let offers = challenged.proxy_authenticate();
    let challenge = offers
        .iter()
        .find_map(|value| crate::ntlm::challenge_of(value))
        .ok_or_else(|| {
            UpstreamError::HttpConnect(format!(
                "the proxy sent no NTLM challenge (status {})",
                challenged.status
            ))
        })?;
    let version = config.login.ntlm_version();
    let answer =
        crate::ntlm::authenticate_header(challenge, &config.username, &config.password, version)
            .map_err(ntlm)?;
    let done = connect_exchange(&mut stream, authority, Some(&answer))?;
    if done.opened() {
        return Ok(stream);
    }
    Err(UpstreamError::HttpConnect(format!(
        "the proxy rejected the NTLM credentials (status {})",
        done.status
    )))
}

/// A proxy's answer to one CONNECT.
struct ConnectReply {
    status: String,
    headers: Vec<(String, String)>,
}

impl ConnectReply {
    /// Any 2xx opens the tunnel, not 200 alone (RFC 9110 9.3.6).
    fn opened(&self) -> bool {
        self.status.len() == 3 && self.status.starts_with('2')
    }

    fn proxy_authenticate(&self) -> Vec<String> {
        self.headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authenticate"))
            .map(|(_, value)| value.clone())
            .collect()
    }
}

/// Largest body of a refused CONNECT that is read off the connection so
/// the next request on it starts clean.
const MAX_CONNECT_ERROR_BODY: usize = 1024 * 1024;

/// Send one CONNECT on `stream` and read the proxy's answer: the head, and
/// the body of a refusal, so the connection can carry the next attempt.
fn connect_exchange(
    stream: &mut TcpStream,
    authority: &str,
    authorization: Option<&str>,
) -> Result<ConnectReply, UpstreamError> {
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth) = authorization {
        request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|e| UpstreamError::HttpConnect(format!("HTTP CONNECT write: {e}")))?;
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream
            .read_exact(&mut byte)
            .map_err(|e| UpstreamError::HttpConnect(format!("HTTP CONNECT response: {e}")))?;
        response.push(byte[0]);
        if response.len() > 64 * 1024 {
            return Err(UpstreamError::HttpConnect(
                "HTTP CONNECT response headers are too large".into(),
            ));
        }
    }
    let parts = util::parse_http(&response);
    let reply = ConnectReply {
        status: parts.status,
        headers: parts.headers,
    };
    if !reply.opened() {
        let length = util::get_header(&reply.headers, "Content-Length")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0)
            .min(MAX_CONNECT_ERROR_BODY);
        let mut body = vec![0u8; length];
        // A proxy that closes instead of sending the body ends the attempt
        // on the next write; that error is the useful one.
        let _ = stream.read_exact(&mut body);
    }
    Ok(reply)
}

/// Have an HTTP proxy say which login it wants, once, before the first plain
/// request goes to it. It is asked for a page of its own, so that no target
/// hears of it.
pub fn settle_login(config: &UpstreamConfig) {
    proxy_login::settle(config, || ask(config));
}

/// The `Proxy-Authenticate` values of the proxy's answer to a request without
/// a login; none when it wants none. None: it did not answer.
fn ask(config: &UpstreamConfig) -> Option<Vec<String>> {
    const LONGEST: std::time::Duration = std::time::Duration::from_secs(10);
    let (host, port) = (config.host.trim(), config.port.trim().parse().ok()?);
    let mut stream = connect_socket(host, port, PROJECT).ok()?;
    stream.set_read_timeout(Some(LONGEST)).ok()?;
    let own = authority(host, port);
    let request = format!("GET http://{own}/ HTTP/1.1\r\nHost: {own}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 64 * 1024 || stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let parts = util::parse_http(&head);
    let offers = parts.headers.into_iter().filter(|(name, _)| {
        parts.status == "407" && name.eq_ignore_ascii_case("proxy-authenticate")
    });
    Some(offers.map(|(_, value)| value).collect())
}

/// HTTP proxies receive absolute-form URIs; direct and SOCKS connections use origin form.
pub fn absolute_form_request(
    config: &UpstreamConfig,
    raw: &[u8],
    host: &str,
    port: u16,
) -> Vec<u8> {
    let request = util::origin_form(raw);
    if config.kind != UpstreamKind::Http {
        return request.into_owned();
    }
    let mut words = util::first_line_words(&request);
    let mut word = || words.next().map_or(&[][..], |at| &request[at]);
    let (method, path) = (word(), word());
    let path = if path.is_empty() { &b"/"[..] } else { path };
    let uri = [format!("http://{}", authority(host, port)).as_bytes(), path].concat();
    // Reuse the original header/body bytes rather than reconstructing each field.
    let line_end = raw
        .iter()
        .position(|b| *b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(raw.len());
    let mut out = [method, b" ", &uri, b" HTTP/1.1\r\n", &raw[line_end..]].concat();
    settle_login(config);
    let method = String::from_utf8_lossy(method);
    if let Some(auth) = proxy_login::value(config, &method, &String::from_utf8_lossy(&uri)) {
        out = util::patch_header(&out, "Proxy-Authorization", &auth);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #650 review: only a name with no address is an unknown host; a
    /// lookup that timed out or asked to try again is a connection failure.
    #[test]
    fn a_lookup_that_did_not_finish_is_not_an_unknown_host() {
        for text in [
            "dns a.test: timed out after 5000 ms",
            "dns a.test: failed to lookup address information: Temporary failure in name resolution",
        ] {
            assert!(
                matches!(resolve_error(text.into()), UpstreamError::Connect(_)),
                "{text}"
            );
        }
        let gone = "dns a.invalid: failed to lookup address information: Name or service not known";
        assert!(matches!(
            resolve_error(gone.into()),
            UpstreamError::Resolve(_)
        ));
    }

    /// Second review, finding 16: an IPv6 target is bracketed in the
    /// absolute-form URI sent to an HTTP upstream proxy.
    #[test]
    fn ipv6_targets_are_bracketed_for_http_proxies() {
        let cfg = UpstreamConfig {
            kind: UpstreamKind::Http,
            host: "proxy".into(),
            port: "3128".into(),
            ..Default::default()
        };
        let out =
            absolute_form_request(&cfg, b"GET /x HTTP/1.1\r\nHost: [::1]\r\n\r\n", "::1", 8080);
        assert!(
            out.starts_with(b"GET http://[::1]:8080/x HTTP/1.1\r\n"),
            "{}",
            String::from_utf8_lossy(&out)
        );
        let out = absolute_form_request(&cfg, b"GET /x HTTP/1.1\r\n\r\n", "[::1]", 80);
        assert!(
            out.starts_with(b"GET http://[::1]:80/x"),
            "already bracketed stays as is"
        );
    }

    /// A server listening on IPv4 only is reached even when the name
    /// resolves to ::1 first.
    #[test]
    fn every_resolved_address_is_tried() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(connect_socket("localhost", port, PROJECT).is_ok());
    }

    #[test]
    fn upstream_rules_pick_the_first_match() {
        let via = |h: &str| UpstreamConfig {
            kind: UpstreamKind::Http,
            host: h.into(),
            port: "8888".into(),
            ..Default::default()
        };
        let rules = vec![
            UpstreamRule {
                enabled: false,
                destination: "*".into(),
                config: via("off"),
            },
            UpstreamRule {
                enabled: true,
                destination: "*.corp.example".into(),
                config: via("corp"),
            },
            UpstreamRule {
                enabled: true,
                destination: "api.example".into(),
                config: UpstreamConfig::default(),
            },
        ];
        let global = via("global");
        assert_eq!(choose(&rules, &global, "app.corp.example").host, "corp");
        assert_eq!(
            choose(&rules, &global, "CORP.EXAMPLE").host,
            "corp",
            "the bare domain matches *.domain"
        );
        assert_eq!(
            choose(&rules, &global, "api.example").kind,
            UpstreamKind::None,
            "direct for this host"
        );
        assert_eq!(choose(&rules, &global, "other.test").host, "global");
    }

    #[test]
    fn a_destination_host_takes_burps_wildcards() {
        for (pattern, host, matches) in [
            ("*", "a.test", true),
            ("a.test", "A.Test", true),
            ("a.test", "b.a.test", false),
            ("*.a.test", "x.y.a.test", true),
            ("*.a.test", "a.test", true),
            ("*.a.test", "ba.test", false),
            ("10.0.*", "10.0.3.4", true),
            ("10.0.*", "10.1.0.4", false),
            ("app?.test", "app1.test", true),
            ("app?.test", "app.test", false),
            ("a?test", "a.test", false),
            ("*int*.test", "my-int-2.test", true),
            ("[::1]", "::1", true),
            ("", "a.test", false),
        ] {
            assert_eq!(host_matches(pattern, host), matches, "{pattern} {host}");
        }
        let long = "a".repeat(20_000);
        assert!(!host_matches(&"*a".repeat(200).replace("a*", "ab*"), &long));
    }

    #[test]
    fn a_socks_bypass_list_goes_direct_and_only_for_socks() {
        let mut global = UpstreamConfig {
            kind: UpstreamKind::Socks5,
            host: "s".into(),
            port: "1080".into(),
            bypass: vec!["localhost".into(), " *.int.test".into(), String::new()],
            ..Default::default()
        };
        let kind = |rules: &[UpstreamRule], global: &UpstreamConfig, host| {
            choose(rules, global, host).kind
        };
        assert_eq!(kind(&[], &global, "a.int.test"), UpstreamKind::None);
        assert_eq!(kind(&[], &global, "localhost"), UpstreamKind::None);
        assert_eq!(kind(&[], &global, "a.test"), UpstreamKind::Socks5);
        // A rule for the host is asked first.
        let rule = UpstreamRule {
            enabled: true,
            destination: "localhost".into(),
            config: UpstreamConfig {
                kind: UpstreamKind::Http,
                ..Default::default()
            },
        };
        assert_eq!(kind(&[rule], &global, "localhost"), UpstreamKind::Http);
        global.kind = UpstreamKind::Http;
        assert_eq!(kind(&[], &global, "localhost"), UpstreamKind::Http);
    }

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    fn read_head(stream: &mut TcpStream, cap: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        while out.len() < cap && !out.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => out.push(byte[0]),
                Err(e) => panic!("read head: {e}"),
            }
        }
        out
    }

    /// #1805: a proxy may open the tunnel with another 2xx than 200. Such an
    /// answer has no body, whatever its length says.
    #[test]
    fn any_2xx_opens_the_tunnel() {
        for status in ["200 OK", "201 Created", "204 No Content"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let proxy = thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                read_head(&mut s, 65536);
                s.write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 4\r\n\r\nfrom").as_bytes(),
                )
                .unwrap();
            });
            let config = UpstreamConfig {
                kind: UpstreamKind::Http,
                host: "127.0.0.1".into(),
                port: port.to_string(),
                ..Default::default()
            };
            let mut tunnel = connect_tls_target(&config, "example.com", 443).expect(status);
            let mut first = [0u8; 4];
            tunnel.read_exact(&mut first).unwrap();
            assert_eq!(&first, b"from", "{status}: the server's first bytes");
            proxy.join().unwrap();
        }
    }

    /// A proxy that answers 407 NTLM gets the three-message handshake on one
    /// new connection, and the tunnel opens when the password is right.
    #[test]
    fn http_proxy_ntlm_handshake_opens_the_tunnel() {
        fn proxy(listener: TcpListener, password: &'static str) -> thread::JoinHandle<Vec<String>> {
            thread::spawn(move || {
                let mut log = Vec::new();
                // First connection: no NTLM yet, refuse and name the scheme.
                let (mut first, _) = listener.accept().unwrap();
                first
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let head = String::from_utf8_lossy(&read_head(&mut first, 65536)).into_owned();
                log.push(format!(
                    "first basic={}",
                    head.contains("Proxy-Authorization: Basic")
                ));
                first
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: NTLM\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied")
                    .unwrap();
                drop(first);
                // Second connection: the handshake.
                let (mut conn, _) = listener.accept().unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let negotiate = String::from_utf8_lossy(&read_head(&mut conn, 65536)).into_owned();
                log.push(format!(
                    "negotiate={}",
                    negotiate.contains("\r\nProxy-Authorization: NTLM TlRMTVNTUAAB")
                ));
                let challenge = format!(
                    "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: {}\r\nContent-Length: 4\r\n\r\nbody",
                    crate::ntlm::testing::challenge_header()
                );
                conn.write_all(challenge.as_bytes()).unwrap();
                let answer = String::from_utf8_lossy(&read_head(&mut conn, 65536)).into_owned();
                let header = answer
                    .lines()
                    .find_map(|l| l.strip_prefix("Proxy-Authorization: "))
                    .unwrap_or_default()
                    .to_string();
                if crate::ntlm::testing::accepts(&header, "CORP\\alice", password) {
                    log.push("accepted".into());
                    conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .unwrap();
                    let mut payload = [0u8; 4];
                    if conn.read_exact(&mut payload).is_ok() {
                        conn.write_all(&payload).unwrap();
                    }
                } else {
                    log.push("rejected".into());
                    conn.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n")
                        .unwrap();
                }
                log
            })
        }
        let config = |port: u16| UpstreamConfig {
            kind: UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            username: "CORP\\alice".into(),
            password: "s3cret".into(),
            ..Default::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = proxy(listener, "s3cret");
        // The task's own limit holds for the connection of the handshake too
        // (#1805).
        let limit = (None, Some(7_000));
        let mut tunnel =
            connect_tls_target_for(&config(port), "example.com", 443, limit).expect("tunnel");
        assert_eq!(tunnel.read_timeout().unwrap(), Some(Duration::from_secs(7)));
        tunnel.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        tunnel.read_exact(&mut echo).unwrap();
        assert_eq!(
            &echo, b"ping",
            "the tunnel carries bytes after the handshake"
        );
        assert_eq!(
            server.join().unwrap(),
            ["first basic=false", "negotiate=true", "accepted"]
        );

        // A wrong password is reported as such.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = proxy(listener, "another");
        let error = connect_tls_target(&config(port), "example.com", 443).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the proxy rejected the NTLM credentials (status 407)"
        );
        assert_eq!(server.join().unwrap().last().unwrap(), "rejected");
    }

    #[test]
    fn http_proxy_connect_tunnel_sends_connect_with_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let head = read_head(&mut stream, 64 * 1024);
            let text = String::from_utf8_lossy(&head);
            assert!(
                text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"),
                "{text}"
            );
            assert!(text.contains("\r\nHost: example.com:443\r\n"), "{text}");
            assert!(
                text.contains("\r\nProxy-Authorization: Basic dTpw\r\n"),
                "{text}"
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            let mut payload = [0u8; 4];
            stream.read_exact(&mut payload).unwrap();
            stream.write_all(&payload).unwrap();
        });

        let config = UpstreamConfig {
            kind: UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            username: "u".into(),
            password: "p".into(),
            login: ProxyLogin::Basic,
            ..Default::default()
        };
        let mut stream = connect_tls_target(&config, "example.com", 443).unwrap();
        stream.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        stream.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"ping");
        server.join().unwrap();
    }

    #[test]
    fn http_proxy_connect_rejects_407() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _ = read_head(&mut stream, 64 * 1024);
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .unwrap();
        });

        let config = UpstreamConfig {
            kind: UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            ..UpstreamConfig::default()
        };
        let err = connect_tls_target(&config, "example.com", 443).unwrap_err();
        assert!(
            matches!(&err, UpstreamError::HttpConnect(text) if text.contains("407")),
            "{err}"
        );
        server.join().unwrap();
    }

    #[test]
    fn http_proxy_plain_traffic_skips_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let head = read_head(&mut stream, 64 * 1024);
            let text = String::from_utf8_lossy(&head);
            assert!(
                text.starts_with("GET http://example.com:80/ HTTP/1.1\r\n"),
                "{text}"
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
        });

        let config = UpstreamConfig {
            kind: UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            ..UpstreamConfig::default()
        };
        let mut stream = connect_target(&config, "example.com", 80).unwrap();
        stream
            .write_all(b"GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .unwrap();
        drop(stream);
        server.join().unwrap();
    }

    #[test]
    fn socks5_tunnel_negotiates_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let mut greeting = [0u8; 4];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5u8, 2, 0, 2]);
            stream.write_all(&[5u8, 2]).unwrap();

            let mut auth = [0u8; 5];
            stream.read_exact(&mut auth).unwrap();
            assert_eq!(auth, [1u8, 1, b'u', 1, b'p']);
            stream.write_all(&[1u8, 0]).unwrap();

            let mut head = [0u8; 5];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[5u8, 1, 0, 3]);
            assert_eq!(head[4], b"example.com".len() as u8);
            let mut host = vec![0u8; head[4] as usize];
            stream.read_exact(&mut host).unwrap();
            assert_eq!(&host, b"example.com");
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes).unwrap();
            assert_eq!(port_bytes, [1u8, 187]); // 443

            stream
                .write_all(&[5u8, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .unwrap();
            let mut payload = [0u8; 4];
            stream.read_exact(&mut payload).unwrap();
            stream.write_all(&payload).unwrap();
        });

        let config = UpstreamConfig {
            kind: UpstreamKind::Socks5,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            username: "u".into(),
            password: "p".into(),
            ..Default::default()
        };
        let mut stream = connect_target(&config, "example.com", 443).unwrap();
        stream.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        stream.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"ping");
        server.join().unwrap();
    }

    #[test]
    fn socks5_tunnel_without_credentials_uses_no_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5u8, 1, 0]);
            stream.write_all(&[5u8, 0]).unwrap();

            let mut head = [0u8; 4];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(&head, &[5u8, 1, 0, 1]);
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).unwrap();
            assert_eq!(address, [127u8, 0, 0, 1]);
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes).unwrap();
            assert_eq!(port_bytes, [0u8, 80]);

            stream
                .write_all(&[5u8, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .unwrap();
        });

        let config = UpstreamConfig {
            kind: UpstreamKind::Socks5,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            ..UpstreamConfig::default()
        };
        let stream = connect_target(&config, "127.0.0.1", 80).unwrap();
        drop(stream);
        server.join().unwrap();
    }

    #[test]
    fn socks5_tunnel_reports_target_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            stream.write_all(&[5u8, 0]).unwrap();

            let mut request = [0u8; 10];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request[..4], &[5u8, 1, 0, 1]);
            stream.write_all(&[5u8, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });

        let config = UpstreamConfig {
            kind: UpstreamKind::Socks5,
            host: "127.0.0.1".into(),
            port: port.to_string(),
            ..UpstreamConfig::default()
        };
        let err = connect_target(&config, "127.0.0.1", 80).unwrap_err();
        assert!(
            matches!(&err, UpstreamError::Socks(text) if text.contains("code 5")),
            "{err}"
        );
        server.join().unwrap();
    }

    #[test]
    fn http_proxy_receives_absolute_uri_and_auth() {
        let config = UpstreamConfig {
            kind: UpstreamKind::Http,
            host: "proxy.local".into(),
            port: "3128".into(),
            username: "u".into(),
            password: "p".into(),
            login: ProxyLogin::Basic,
            ..Default::default()
        };
        let out = absolute_form_request(
            &config,
            b"GET /a?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "example.com",
            80,
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("GET http://example.com:80/a?q=1 HTTP/1.1\r\n"));
        assert!(text.contains("Proxy-Authorization: Basic dTpw\r\n"));
        // Bytes that are not UTF-8 stay as they are (#1821).
        assert_eq!(
            absolute_form_request(
                &config,
                b"GET /\xE9 HTTP/1.1\r\nX: \xFF\r\n\r\n\xE9",
                "h",
                81
            ),
            b"GET http://h:81/\xE9 HTTP/1.1\r\nX: \xFF\r\nProxy-Authorization: Basic dTpw\r\n\r\n\xE9"
        );
    }
}
