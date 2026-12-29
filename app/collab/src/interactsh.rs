//! interactsh client: Collaborator on a public OAST host (oast.pro & co).
//!
//! Burp's Collaborator is a public service the scanner embeds payloads for
//! and later polls. WebProbe's local listeners only see loopback traffic, so
//! a target on the internet can never reach them. This client registers with
//! a public interactsh server (projectdiscovery/interactsh protocol) and polls
//! it, so out-of-band payloads resolve and are observed like Burp's.
//!
//! Protocol (interactsh client, v1):
//! * register: `POST /register` with `{"public-key": b64(PEM(PKIX RSA pub)),
//!   "secret-key": <uuid>, "correlation-id": <20 chars>}`
//! * payload host: `<correlation-id><13-char nonce>.<server>` — any DNS,
//!   HTTP or SMTP interaction naming it is recorded for the correlation id
//! * poll: `GET /poll?id=<cid>&secret=<secret>` -> `{"data": [b64...],
//!   "aes_key": b64(RSA-OAEP-SHA256(key))}`; each data item is
//!   `iv(16) || AES-CTR(json)` with the unwrapped key (CTR, big-endian
//!   128-bit counter; verified live — a CFB decrypt is right only for the
//!   first block, which both modes share)
//! * deregister: `POST /deregister` with `{"correlation-id","secret-key"}`
//!
//! Routing: every control-server connection (register, poll, deregister)
//! follows the effective upstream route for the server's host (per-
//! destination rules, then the global setting) via
//! `upstream::connect_tls_target` — direct only when that route says
//! direct, an HTTP CONNECT or SOCKS5 tunnel when a proxy is configured.
//! A custom OOB server is an intended distinct destination but is not
//! exempt from a configured proxy. A route that cannot be established
//! fails the operation with its diagnostic (registration fails, a poll
//! round errors) — never a silent direct fallback. The TLS verification
//! name and the Host header stay the OOB server, distinct from the
//! transport endpoint the route dials; with a proxy, the proxy resolves
//! the server name (CONNECT authority / SOCKS5 remote DNS).

use std::io::{Read, Write};
#[cfg(test)]
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use rand::Rng;

/// Public interactsh servers run by projectdiscovery.
pub const DEFAULT_SERVERS: [&str; 6] = [
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
];
const CID_LEN: usize = 20;
const NONCE_LEN: usize = 13;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// The alphabet of an interactsh correlation id: an xid in base32hex.
/// interactsh-server (1.4 and later) attributes an interaction only when the
/// id's first 20 characters are all in it.
const XID_ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
/// The alphabet of the nonce after the correlation id: z-base-32, which the
/// server checks the same way.
const ZBASE32_ALPHABET: &[u8] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

fn random_from(alphabet: &[u8], n: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
        .collect()
}

fn random_uuid() -> String {
    let b: [u8; 16] = rand::thread_rng().r#gen();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6] & 0x0f,
        b[7],
        (b[8] & 0x3f) | 0x80,
        b[9],
        b[10..16]
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    )
}

/// One interaction as reported by the server (decrypted JSON).
#[derive(Clone, Debug, Default)]
pub struct RemoteInteraction {
    pub protocol: String,
    pub unique_id: String,
    pub full_id: String,
    pub q_type: String,
    pub raw_request: String,
    pub remote_address: String,
    pub smtp_from: String,
}

/// Parse one decrypted interaction message.
pub fn parse_interaction(json: &str) -> Option<RemoteInteraction> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let s = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let it = RemoteInteraction {
        protocol: s("protocol").to_ascii_lowercase(),
        unique_id: s("unique-id").to_ascii_lowercase(),
        full_id: s("full-id").to_ascii_lowercase(),
        q_type: s("q-type"),
        raw_request: s("raw-request"),
        remote_address: s("remote-address"),
        smtp_from: s("smtp-from"),
    };
    if it.protocol.is_empty() {
        return None;
    }
    Some(it)
}

/// Why a poll's interactions could not be decrypted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecryptError {
    #[error("aes_key base64: {0}")]
    KeyBase64(String),
    #[error("aes_key unwrap: {0}")]
    KeyUnwrap(String),
    #[error("unsupported AES key length {0}")]
    KeyLength(usize),
}

/// Why a poll of the interactsh server failed. The text is what the
/// Collaborator tab shows.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PollError {
    /// The request did not complete (connect, TLS or HTTP framing; its text).
    #[error("{0}")]
    Transport(String),
    #[error("poll on {server} failed: HTTP {status} {body}")]
    Status {
        server: String,
        status: u16,
        body: String,
    },
    #[error("poll json: {0}")]
    Json(String),
    #[error(transparent)]
    Decrypt(#[from] DecryptError),
    #[error(
        "{server} had more interactions waiting than one poll can take (64 MB). It has deleted them, so issues they prove are missing: poll more often"
    )]
    TooLarge { server: String },
}

impl PollError {
    /// The server had handed out interactions, and deleted them, when this went
    /// wrong.
    pub fn lost_interactions(&self) -> bool {
        matches!(self, PollError::TooLarge { .. } | PollError::Decrypt(_))
    }
}

impl From<PollError> for String {
    fn from(error: PollError) -> String {
        error.to_string()
    }
}

/// Unwrap the AES key (RSA-OAEP-SHA256) and decrypt each `iv || AES-CTR`
/// message. Messages that fail to decode are skipped.
pub fn decrypt_messages(
    key: &rsa::PrivateKey,
    aes_key_b64: &str,
    data: &[String],
) -> Result<Vec<String>, DecryptError> {
    use ctr::cipher::{KeyIvInit, StreamCipher};
    let wrapped = B64
        .decode(aes_key_b64.trim())
        .map_err(|e| DecryptError::KeyBase64(e.to_string()))?;
    let aes_key = key
        .oaep_decrypt::<rsa::sha2::Sha256>(&wrapped)
        .map_err(|e| DecryptError::KeyUnwrap(e.to_string()))?;
    let mut out = Vec::new();
    for item in data {
        let Ok(raw) = B64.decode(item.trim()) else {
            continue;
        };
        if raw.len() < 16 {
            continue;
        }
        let (iv, ct) = raw.split_at(16);
        let mut buf = ct.to_vec();
        let ok = match aes_key.len() {
            32 => ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&aes_key, iv)
                .map(|mut c| c.apply_keystream(&mut buf))
                .is_ok(),
            24 => ctr::Ctr128BE::<aes::Aes192>::new_from_slices(&aes_key, iv)
                .map(|mut c| c.apply_keystream(&mut buf))
                .is_ok(),
            16 => ctr::Ctr128BE::<aes::Aes128>::new_from_slices(&aes_key, iv)
                .map(|mut c| c.apply_keystream(&mut buf))
                .is_ok(),
            n => return Err(DecryptError::KeyLength(n)),
        };
        if ok {
            out.push(String::from_utf8_lossy(&buf).into_owned());
        }
    }
    Ok(out)
}

/// Minimal HTTPS/1.1 request to the interactsh server (Connection: close).
/// `auth` is a private server's token, sent as interactsh's `Authorization`
/// header (`interactsh-server -auth` / `-token`).
/// Largest interactsh response read. A poll's holds everything that waited on
/// the server, which deletes it as it answers: there are no pages, and what is
/// not taken is lost (#1785). At about 1 KB for a DNS lookup this is some
/// 60,000 of them.
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
/// The error of a response that is larger.
const OVER_LIMIT: &str = "the interactsh response is too large";

/// What one request is written to and read from: TLS, or the socket itself.
trait Wire: Read + Write {}

impl<T: Read + Write> Wire for T {}

#[expect(
    clippy::too_many_arguments,
    reason = "one request's worth of parameters"
)]
fn https_request(
    host: &str,
    port: u16,
    route: &webprobe_upstream::upstream::UpstreamConfig,
    auth: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
    plain: bool,
) -> Result<(u16, Vec<u8>), String> {
    // "Poll over unencrypted HTTP": no TLS at all, for a server with no
    // certificate. The route is followed as for HTTPS.
    let cfg = if plain {
        None
    } else {
        // Production TLS for our own service: WebPKI roots plus any operator
        // extra roots (WEBPROBE_EXTRA_CA, for a private-server CA; #610).
        let mut cfg =
            (*webprobe_support::tls::verified_service_config().map_err(|e| e.to_string())?).clone();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(Arc::new(cfg))
    };
    https_request_with(host, port, route, cfg, auth, method, path, body)
}

/// `https_request` with the TLS client config supplied (tests inject a
/// fixture root; production uses `verified_service_config`: WebPKI roots
/// plus any `WEBPROBE_EXTRA_CA` file). None sends in clear.
#[expect(
    clippy::too_many_arguments,
    reason = "one request's worth of parameters"
)]
fn https_request_with(
    host: &str,
    port: u16,
    route: &webprobe_upstream::upstream::UpstreamConfig,
    cfg: Option<Arc<rustls::ClientConfig>>,
    auth: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, Vec<u8>), String> {
    let tls = match cfg {
        Some(cfg) => {
            let name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| format!("server name: {e}"))?;
            Some(rustls::ClientConnection::new(cfg, name).map_err(|e| format!("tls: {e}"))?)
        }
        None => None,
    };
    // The transport follows the effective route; a failed route fails the
    // request, it never falls back to a direct connection.
    // scope: the Collaborator server, not a target
    let sock = webprobe_upstream::upstream::connect_tls_target(route, host, port)
        .map_err(|e| format!("route to {host} ({:?}): {e}", route.kind))?;
    sock.set_read_timeout(Some(Duration::from_secs(20))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let (mut stream, default_port): (Box<dyn Wire>, u16) = match tls {
        Some(conn) => (Box::new(rustls::StreamOwned::new(conn, sock)), 443),
        None => (Box::new(sock), 80),
    };
    let body = body.unwrap_or("");
    let host_hdr = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let auth = auth
        .filter(|t| !t.is_empty())
        .map(|t| format!("Authorization: {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: webprobe-interactsh\r\n{auth}Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    // Bounded: a server streaming without end cannot exhaust memory.
    // (Servers that close without close_notify still sent a full response.)
    let resp =
        webprobe_support::util::read_capped(&mut *stream, MAX_RESPONSE, "the interactsh response")
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::InvalidData if e.to_string().contains("exceeded") => {
                    OVER_LIMIT.to_string()
                }
                _ => format!("read: {e}"),
            })?;
    let p = webprobe_support::util::parse_http(&resp);
    let status: u16 = p
        .status
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut payload = resp[p.head_len.min(resp.len())..].to_vec();
    let chunked = webprobe_support::util::get_header(&p.headers, "Transfer-Encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked && let Some((decoded, _)) = webprobe_codec::codec::decode_chunked(&payload) {
        payload = decoded;
    }
    Ok((status, payload))
}

/// What it takes to ask a server again about the ids of a session. The secret
/// and the key read its calls: they are as sensitive as the project.
#[derive(Clone, PartialEq, Eq)]
pub struct SavedSession {
    /// The server setting the session was registered with.
    pub server: String,
    pub correlation_id: String,
    pub secret: String,
    /// The private key, PKCS#8 DER in base64.
    pub private_key: String,
    /// When it was registered, in Unix seconds.
    pub created: u64,
}

impl std::fmt::Debug for SavedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedSession")
            .field("server", &self.server)
            .field("correlation_id", &self.correlation_id)
            .finish_non_exhaustive()
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A registered interactsh session.
pub struct Session {
    /// Payload domain (the server's host name).
    pub server: String,
    /// The host its requests go to: the server's, or the polling location.
    host: String,
    /// API port (443 unless one was given as `host:port`).
    pub port: u16,
    pub cid: String,
    secret: String,
    token: Option<String>,
    key: rsa::PrivateKey,
    /// The upstream route every control-server connection follows,
    /// captured at registration; a route change applies to the next
    /// registration.
    pub(crate) route: webprobe_upstream::upstream::UpstreamConfig,
    /// Talk to the server over unencrypted HTTP.
    plain: bool,
    /// The server setting it was registered with, and when (Unix seconds).
    setting: String,
    created: u64,
}

/// One line of "Run health check ...": what was tried and how it went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthStep {
    pub what: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Check the configured server: register a throw-away session, make a
/// payload and poll once. Stops at the first step that fails.
pub fn health_check(
    server: &str,
    token: Option<&str>,
    route: &webprobe_upstream::upstream::UpstreamConfig,
    control: &Control,
) -> Vec<HealthStep> {
    let step = |what, ok, detail: String| HealthStep { what, ok, detail };
    let session = match Session::register_over(server, token, route, control) {
        Ok(session) => session,
        Err(e) => return vec![step("Register with the server", false, e.to_string())],
    };
    let mut steps = vec![step(
        "Register with the server",
        true,
        format!("{}:{}", session.host, session.port),
    )];
    let (_, host) = session.new_payload();
    steps.push(step("Generate a payload", true, host));
    match session.poll() {
        Ok(found) => steps.push(step(
            "Poll for interactions",
            true,
            format!("answered, {} waiting", found.len()),
        )),
        Err(e) => steps.push(step("Poll for interactions", false, e.to_string())),
    }
    session.deregister();
    steps
}

/// Why an interactsh session could not be registered. The text is what
/// the Collaborator tab and the headless runner show.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegisterError {
    /// The server setting is not a host name with an optional port.
    #[error("{0}")]
    BadServer(String),
    /// The session's key pair could not be made or encoded.
    #[error("{0}")]
    Key(String),
    /// The server could not be reached, or the exchange failed.
    #[error("{0}")]
    Transport(String),
    /// The server answered, but refused the registration.
    #[error("{0}")]
    Rejected(String),
    /// The auth token holds a character that cannot go in an HTTP header.
    #[error("{0}")]
    BadToken(String),
}

/// Refuse a token with a control character (CR, LF, NUL and the like): it
/// is written into the Authorization header as it is, so such a character
/// could end the header and add others to the request (#887).
pub fn check_token(token: &str) -> Result<(), RegisterError> {
    if token.chars().any(char::is_control) {
        return Err(RegisterError::BadToken(
            "the Collaborator token contains a control character (such as CR or LF); it was not used"
                .to_string(),
        ));
    }
    Ok(())
}

/// Callers that still carry errors as text keep working with `?`.
impl From<RegisterError> for String {
    fn from(e: RegisterError) -> String {
        e.to_string()
    }
}

/// Split a server setting (`host`, `host:port`, optionally with `https://`
/// and a trailing slash) into the payload domain and the API port.
pub fn parse_server(server: &str) -> Result<(String, u16), RegisterError> {
    let s = server.trim();
    let s = s
        .strip_prefix("https://")
        .unwrap_or(s)
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if s.is_empty() || s.contains('/') || s.contains(char::is_whitespace) {
        return Err(RegisterError::BadServer(format!(
            "not a server host name: {server:?}"
        )));
    }
    match s.rsplit_once(':') {
        Some((h, p)) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0 && !h.is_empty())
            .map(|p| (h.to_string(), p))
            .ok_or_else(|| RegisterError::BadServer(format!("bad port in {server:?}"))),
        None => Ok((s, 443)),
    }
}

/// How the server is asked for what it saw: a registration, polls and the
/// end of a session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Control {
    /// Unencrypted HTTP.
    pub plain: bool,
    /// `host` or `host:port` to ask instead of the payload domain ("Polling
    /// location"); blank for the server itself.
    pub location: String,
}

impl Control {
    /// Where requests go for the payload domain `server`. With no port given
    /// it is 443, or 80 in clear.
    pub fn address(&self, server: &str) -> Result<(String, u16), RegisterError> {
        let own = self.location.trim();
        let from = if own.is_empty() { server } else { own };
        let (host, port) = parse_server(from)?;
        let from = from.trim().trim_start_matches("https://");
        let named = from.trim_end_matches('/').contains(':');
        Ok((host, if self.plain && !named { 80 } else { port }))
    }
}

impl Session {
    /// Generate an RSA key pair and register a correlation id, dialing
    /// over `route` (direct only when the route says direct).
    pub fn register(
        server: &str,
        route: &webprobe_upstream::upstream::UpstreamConfig,
    ) -> Result<Self, RegisterError> {
        Self::register_with(server, None, route)
    }

    /// Register on a server that may be private: `server` is `host` or
    /// `host:port`, `token` its auth token when it requires one. All
    /// control-server traffic of the session (this registration, polls,
    /// deregistration) transports over `route`.
    pub fn register_with(
        server: &str,
        token: Option<&str>,
        route: &webprobe_upstream::upstream::UpstreamConfig,
    ) -> Result<Self, RegisterError> {
        Self::register_over(server, token, route, &Control::default())
    }

    /// [`register_with`](Self::register_with), with `control` saying where
    /// and how every control-server request of the session is sent.
    pub fn register_over(
        server: &str,
        token: Option<&str>,
        route: &webprobe_upstream::upstream::UpstreamConfig,
        control: &Control,
    ) -> Result<Self, RegisterError> {
        use rsa::pkcs8::EncodePublicKey;
        let setting = server.trim();
        let (host, port) = control.address(server)?;
        let (server, _) = parse_server(server)?;
        if let Some(t) = token {
            check_token(t.trim())?;
        }
        let key = rsa::PrivateKey::new(&mut webprobe_support::tls::OsRandom, 2048)
            .map_err(|e| RegisterError::Key(format!("rsa: {e}")))?;
        let der = key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| RegisterError::Key(format!("pkix: {e}")))?;
        let pem = webprobe_support::tls::pem_armor(der.as_bytes(), "RSA PUBLIC KEY");
        let s = Self {
            server,
            host,
            port,
            token: token
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string),
            cid: random_from(XID_ALPHABET, CID_LEN),
            secret: random_uuid(),
            key,
            route: route.clone(),
            plain: control.plain,
            setting: setting.to_string(),
            created: now_secs(),
        };
        let body = serde_json::json!({
            "public-key": B64.encode(pem.as_bytes()),
            "secret-key": s.secret,
            "correlation-id": s.cid,
        })
        .to_string();
        let (status, resp) = s
            .request("POST", "/register", Some(&body))
            .map_err(RegisterError::Transport)?;
        if status != 200 {
            return Err(RegisterError::Rejected(format!(
                "register on {} failed: HTTP {status} {}",
                s.server,
                String::from_utf8_lossy(&resp)
            )));
        }
        Ok(s)
    }

    /// What a later run needs to ask about this session's ids again.
    pub fn save(&self) -> Option<SavedSession> {
        use rsa::pkcs8::EncodePrivateKey;
        let der = self.key.to_pkcs8_der().ok()?;
        Some(SavedSession {
            server: self.setting.clone(),
            correlation_id: self.cid.clone(),
            secret: self.secret.clone(),
            private_key: B64.encode(der.as_bytes()),
            created: self.created,
        })
    }

    /// The session `saved` kept, to be polled. Nothing is sent.
    pub fn restore(
        saved: &SavedSession,
        token: Option<&str>,
        route: &webprobe_upstream::upstream::UpstreamConfig,
        control: &Control,
    ) -> Result<Self, RegisterError> {
        use rsa::pkcs8::DecodePrivateKey;
        let (host, port) = control.address(&saved.server)?;
        let (server, _) = parse_server(&saved.server)?;
        if let Some(t) = token {
            check_token(t.trim())?;
        }
        // Both go into the request line of a poll.
        let plain_word = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !plain_word(&saved.correlation_id) || !plain_word(&saved.secret) {
            return Err(RegisterError::Key("the saved session is damaged".into()));
        }
        let key = B64
            .decode(&saved.private_key)
            .ok()
            .and_then(|der| rsa::PrivateKey::from_pkcs8_der(&der).ok())
            .ok_or_else(|| RegisterError::Key("the saved session's key is damaged".into()))?;
        Ok(Self {
            server,
            host,
            port,
            token: token
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string),
            cid: saved.correlation_id.clone(),
            secret: saved.secret.clone(),
            key,
            route: route.clone(),
            plain: control.plain,
            setting: saved.server.clone(),
            created: saved.created,
        })
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String> {
        https_request(
            &self.host,
            self.port,
            &self.route,
            self.token.as_deref(),
            method,
            path,
            body,
            self.plain,
        )
    }

    /// A fresh payload id (`cid + nonce`) and host (`id.server`).
    pub fn new_payload(&self) -> (String, String) {
        let id = format!("{}{}", self.cid, random_from(ZBASE32_ALPHABET, NONCE_LEN));
        let host = format!("{id}.{}", self.server);
        (id, host)
    }

    /// Fetch and decrypt pending interactions.
    pub fn poll(&self) -> Result<Vec<RemoteInteraction>, PollError> {
        let path = format!("/poll?id={}&secret={}", self.cid, self.secret);
        let (status, resp) = self
            .request("GET", &path, None)
            .map_err(|e| match e.as_str() {
                OVER_LIMIT => PollError::TooLarge {
                    server: self.server.clone(),
                },
                _ => PollError::Transport(e),
            })?;
        if status != 200 {
            return Err(PollError::Status {
                server: self.server.clone(),
                status,
                body: String::from_utf8_lossy(&resp).into_owned(),
            });
        }
        if std::env::var_os("WB_INTERACTSH_DEBUG").is_some() {
            tracing::debug!(target: "webprobe", event_code = "oast.poll.received",
                status, response_bytes = resp.len(), "Collaborator poll received (body omitted)");
        }
        let v: serde_json::Value =
            serde_json::from_slice(&resp).map_err(|e| PollError::Json(e.to_string()))?;
        let data: Vec<String> = v
            .get("data")
            .and_then(|d| d.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if data.is_empty() {
            return Ok(Vec::new());
        }
        // The server's PollResponse JSON tag is "aes-key" (interactsh
        // server package); accept the snake_case variant too for robustness.
        let aes_key = v
            .get("aes-key")
            .or_else(|| v.get("aes_key"))
            .and_then(|x| x.as_str())
            .unwrap_or_default();
        Ok(decrypt_messages(&self.key, aes_key, &data)?
            .iter()
            .filter_map(|m| parse_interaction(m))
            .collect())
    }

    pub fn deregister(&self) {
        let body = serde_json::json!({ "correlation-id": self.cid, "secret-key": self.secret })
            .to_string();
        let _ = self.request("POST", "/deregister", Some(&body));
    }
}

#[cfg(test)]
mod health_tests {
    use super::*;
    use std::net::TcpListener;

    /// #1785: the batch is gone from the server then, so the user is told.
    #[test]
    fn a_response_over_the_limit_is_an_error_of_its_own() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 1024]);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            // Until the client has had enough and closes.
            let some = vec![b' '; 1 << 20];
            while stream.write_all(&some).is_ok() {}
        });
        let route = webprobe_upstream::upstream::UpstreamConfig::default();
        let got = https_request("127.0.0.1", port, &route, None, "GET", "/poll", None, true);
        assert_eq!(got.unwrap_err(), OVER_LIMIT);
        server.join().unwrap();
        let server = String::from("oast.test");
        assert!(PollError::TooLarge { server }.lost_interactions());
        assert!(!PollError::Transport("read: reset".into()).lost_interactions());
    }

    /// The health check over unencrypted HTTP registers, polls and
    /// deregisters in clear; a server that is not there fails the first step.
    #[test]
    fn the_health_check_reports_each_step() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(3) {
                let mut stream = stream.unwrap();
                let mut got = Vec::new();
                let mut chunk = [0u8; 4096];
                // The head and its whole body, so the answer is not cut off
                // by closing with bytes unread.
                loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    got.extend_from_slice(&chunk[..n]);
                    let p = webprobe_support::util::parse_http(&got);
                    let want = webprobe_support::util::get_header(&p.headers, "Content-Length")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if n == 0 || (p.head_len > 0 && got.len() >= p.head_len + want) {
                        break;
                    }
                }
                let line = String::from_utf8_lossy(&got)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let _ = seen_tx.send(line);
                let body = "{}";
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let route = webprobe_upstream::upstream::UpstreamConfig::default();
        // The payloads' domain is never contacted: only the polling location.
        let control = |location: String| Control {
            plain: true,
            location,
        };
        let at = control(format!("127.0.0.1:{port}"));
        let steps = health_check("payloads.invalid", None, &route, &at);
        assert!(steps[1].detail.ends_with(".payloads.invalid"), "{steps:?}");
        assert_eq!(steps.len(), 3, "{steps:?}");
        assert!(steps.iter().all(|s| s.ok), "{steps:?}");
        let lines: Vec<String> = seen_rx.iter().take(3).collect();
        assert!(lines[0].starts_with("POST /register "), "{lines:?}");
        assert!(lines[1].starts_with("GET /poll?"), "{lines:?}");
        assert!(lines[2].starts_with("POST /deregister "), "{lines:?}");
        let gone = health_check("127.0.0.1:1", None, &route, &control(String::new()));
        assert_eq!(gone.len(), 1);
        assert!(!gone[0].ok);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn a_saved_session_is_restored_with_its_key() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
        });
        let route = webprobe_upstream::upstream::UpstreamConfig::default();
        let control = Control {
            plain: true,
            location: String::new(),
        };
        let setting = format!("127.0.0.1:{port}");
        let session = Session::register_over(&setting, None, &route, &control).unwrap();
        server.join().unwrap();
        let saved = session.save().unwrap();
        let back = Session::restore(&saved, None, &route, &control).unwrap();
        assert_eq!(back.save().unwrap(), saved);
        assert_eq!(
            (back.cid.as_str(), &back.key),
            (session.cid.as_str(), &session.key)
        );
        // What goes into the request line is checked.
        let mut bad = saved.clone();
        bad.secret = "a&id=b".into();
        assert!(Session::restore(&bad, None, &route, &control).is_err());
        bad = saved;
        bad.private_key = "AAAA".into();
        assert!(Session::restore(&bad, None, &route, &control).is_err());
    }

    /// #887: a token with CR, LF or another control character is refused
    /// before anything is sent, so it cannot add headers to the request.
    #[test]
    fn a_token_with_a_control_character_is_refused_before_sending() {
        // A listener nobody accepts on: a connection the refusal let
        // through would already sit in the backlog when register_with
        // returns (the handshake completes in the kernel), so a
        // non-blocking accept sees it with no race against a thread.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        for bad in ["t\r\nX-Evil: 1", "t\nx", "t\u{0}", "t\u{7f}"] {
            let err = Session::register_with(
                &format!("127.0.0.1:{port}"),
                Some(bad),
                &webprobe_upstream::upstream::UpstreamConfig::default(),
            )
            .err()
            .expect("refused");
            assert!(matches!(err, RegisterError::BadToken(_)), "{err:?}");
        }
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("a connection was made: {other:?}"),
        }
        assert!(check_token("plain-token_1.2").is_ok());
        assert!(check_token("").is_ok());
    }

    #[test]
    fn server_settings_parse_host_and_port() {
        assert_eq!(parse_server("oast.pro").unwrap(), ("oast.pro".into(), 443));
        assert_eq!(
            parse_server(" https://OAST.Example.com:8443/ ").unwrap(),
            ("oast.example.com".into(), 8443)
        );
        assert!(parse_server("a.b:0").is_err());
        assert!(parse_server("a.b/x").is_err());
        assert!(parse_server("").is_err());
    }

    #[test]
    fn decrypts_interactsh_messages() {
        use ctr::cipher::{KeyIvInit, StreamCipher};
        let mut rng = rand::thread_rng();
        let key = rsa::PrivateKey::new(&mut webprobe_support::tls::OsRandom, 1024).unwrap();
        let aes_key: [u8; 32] = rng.r#gen();
        let wrapped = key
            .to_public_key()
            .oaep_encrypt::<rsa::sha2::Sha256>(&aes_key)
            .unwrap();
        let msg = r#"{"protocol":"smtp","unique-id":"ABCDEFGHIJKLMNOPQRST1234567890abc","full-id":"abcdefghijklmnopqrst1234567890abc","raw-request":"MAIL FROM:<a@b>","remote-address":"203.0.113.9","smtp-from":"a@b","timestamp":"2026-11-16T00:00:00Z"}"#;
        let iv: [u8; 16] = rng.r#gen();
        let mut ct = msg.as_bytes().to_vec();
        ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&aes_key, &iv)
            .unwrap()
            .apply_keystream(&mut ct);
        let item = B64.encode([iv.to_vec(), ct].concat());
        let out =
            decrypt_messages(&key, &B64.encode(wrapped), &[item, "not-base64!".into()]).unwrap();
        assert_eq!(out, vec![msg.to_string()]);
        let it = parse_interaction(&out[0]).unwrap();
        assert_eq!(it.protocol, "smtp");
        assert_eq!(
            it.unique_id, "abcdefghijklmnopqrst1234567890abc",
            "ids are lower-cased for matching"
        );
        assert_eq!(it.smtp_from, "a@b");
        assert!(parse_interaction("{}").is_none());
    }

    /// #251: a wrapped key that is not a valid RSA-OAEP-SHA256 ciphertext for
    /// this key is an error, not a panic and not an empty success. The move to
    /// `rsa` 0.10 changed the unwrap call; this pins the failure path.
    #[test]
    fn invalid_oaep_ciphertext_is_an_error() {
        use rsa::traits::PublicKeyParts;
        let key = rsa::PrivateKey::new(&mut webprobe_support::tls::OsRandom, 1024).unwrap();
        // A full-size block of zeros cannot carry a valid OAEP encoding.
        let garbage = B64.encode(vec![0u8; key.size()]);
        let err = decrypt_messages(&key, &garbage, &[]).unwrap_err();
        assert!(err.to_string().starts_with("aes_key unwrap:"), "{err}");
        // A block longer than the modulus fails the size check first.
        let oversized = B64.encode(vec![0u8; key.size() + 1]);
        assert!(decrypt_messages(&key, &oversized, &[]).is_err());
        // The key field itself still reports its own base64 errors.
        let err = decrypt_messages(&key, "not base64!", &[]).unwrap_err();
        assert!(err.to_string().starts_with("aes_key base64:"), "{err}");
    }

    /// Live round trip against a public server (network; run with
    /// `cargo test interactsh -- --ignored`).
    #[test]
    #[ignore]
    fn live_round_trip_on_public_server() {
        let s = Session::register(
            DEFAULT_SERVERS[0],
            &webprobe_upstream::upstream::UpstreamConfig::default(),
        )
        .expect("register");
        let (id, host) = s.new_payload();
        // An HTTP hit on the payload host, exactly as a vulnerable target would make.
        let addr = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 80u16))
            .unwrap()
            .next()
            .unwrap();
        let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).unwrap();
        sock.write_all(
            format!("GET /wb-live HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut sink = Vec::new();
        let _ = sock.read_to_end(&mut sink);
        eprintln!(
            "hit {host} ({addr}) -> {}",
            String::from_utf8_lossy(&sink[..sink.len().min(200)])
        );
        let mut seen = Vec::new();
        for _ in 0..10 {
            std::thread::sleep(Duration::from_secs(3));
            seen.extend(s.poll().expect("poll"));
            if seen
                .iter()
                .any(|i| i.protocol == "http" && i.unique_id == id)
            {
                break;
            }
        }
        s.deregister();
        assert!(
            seen.iter().any(|i| i.protocol == "http"
                && i.unique_id == id
                && i.raw_request.contains("/wb-live")),
            "interactions: {seen:?}"
        );
    }

    /// Live: which SMTP recipient form does the server attribute to our id?
    /// Burp's address helper (burp.Zbzl.Zm) uses `<id>@<domain>` by default
    /// and `user@<id>.<domain>` when minimising false negatives.
    #[test]
    #[ignore]
    fn live_smtp_recipient_forms() {
        let s = Session::register(
            DEFAULT_SERVERS[0],
            &webprobe_upstream::upstream::UpstreamConfig::default(),
        )
        .expect("register");
        let (id_a, _) = s.new_payload();
        let (id_b, host_b) = s.new_payload();
        let mut sock = TcpStream::connect((s.server.as_str(), 25)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let line = |sock: &mut TcpStream, cmd: &str| {
            if !cmd.is_empty() {
                sock.write_all(cmd.as_bytes()).unwrap();
            }
            let mut b = [0u8; 512];
            let n = sock.read(&mut b).unwrap_or(0);
            eprintln!(
                "{} -> {}",
                cmd.trim(),
                String::from_utf8_lossy(&b[..n]).trim()
            );
        };
        line(&mut sock, "");
        line(&mut sock, "EHLO webprobe.test\r\n");
        line(&mut sock, "MAIL FROM:<probe@webprobe.test>\r\n");
        line(&mut sock, &format!("RCPT TO:<{id_a}@{}>\r\n", s.server));
        line(&mut sock, &format!("RCPT TO:<user@{host_b}>\r\n"));
        line(&mut sock, "DATA\r\n");
        line(&mut sock, "Subject: t\r\n\r\nhello\r\n.\r\n");
        line(&mut sock, "QUIT\r\n");
        let mut seen = Vec::new();
        for _ in 0..6 {
            std::thread::sleep(Duration::from_secs(3));
            seen.extend(s.poll().expect("poll"));
        }
        s.deregister();
        let smtp: Vec<_> = seen
            .iter()
            .filter(|i| i.protocol == "smtp")
            .map(|i| i.unique_id.clone())
            .collect();
        eprintln!("smtp unique ids: {smtp:?}  a={id_a}  b={id_b}");
        assert!(!smtp.is_empty(), "no SMTP interaction reported");
    }

    // ---- routing fixtures (register/poll over the effective route) ----

    /// The full request helper with an injectable client config, so the
    /// fixture can trust its own root instead of the system roots.
    fn request_with_roots(
        host: &str,
        port: u16,
        route: &webprobe_upstream::upstream::UpstreamConfig,
        root: rustls::pki_types::CertificateDer<'static>,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).map_err(|e| format!("root: {e}"))?;
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        https_request_with(
            host,
            port,
            route,
            Some(Arc::new(cfg)),
            None,
            method,
            path,
            body,
        )
    }

    fn tls_server_config(
        names: &[&str],
    ) -> (
        Arc<rustls::ServerConfig>,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let rcgen::CertifiedKey { cert, key_pair } = rcgen::generate_simple_self_signed(
            names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .unwrap();
        let config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
                )
                .unwrap(),
        );
        (config, cert.der().clone())
    }

    fn read_head(r: &mut impl std::io::Read) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match r.read(&mut byte) {
                Ok(0) | Err(_) => break,
                Ok(_) => head.push(byte[0]),
            }
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    /// A listener that only counts connections: any direct fallback shows
    /// up here.
    fn counting_bait() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits2 = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                hits2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });
        (port, hits)
    }

    /// Register-shaped and poll-shaped requests must travel through the
    /// configured HTTP proxy's CONNECT tunnel (verification name the OOB
    /// server, transport endpoint the proxy); the "target" port counts
    /// direct dials and must stay at zero.
    #[test]
    fn control_requests_route_through_an_http_connect_proxy() {
        let (server_config, cert) = tls_server_config(&["localhost"]);
        let (target_port, bait_hits) = counting_bait();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        let proxy_thread = std::thread::spawn(move || {
            for stream in proxy.incoming().take(2).flatten() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut stream = stream;
                let head = read_head(&mut stream);
                tx.send(head).unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .unwrap();
                let mut server = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(server_config.clone()).unwrap(),
                    stream,
                );
                let req_head = read_head(&mut server);
                let len: usize = req_head
                    .split("\r\n")
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                // Read the body before answering: closing a socket with
                // unread data can RST the response away.
                let mut left = len;
                let mut buf = [0u8; 4096];
                while left > 0 {
                    let take = left.min(buf.len());
                    let n = server.read(&mut buf[..take]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    left -= n;
                }
                let body = if req_head.contains("/register") {
                    "{}"
                } else {
                    "{\"data\":[]}"
                };
                tx.send(req_head).unwrap();
                server
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .unwrap();
                let _ = server.flush();
            }
        });
        let route = webprobe_upstream::upstream::UpstreamConfig {
            kind: webprobe_upstream::upstream::UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: proxy_port.to_string(),
            ..Default::default()
        };
        let (status, _) = request_with_roots(
            "localhost",
            target_port,
            &route,
            cert.clone(),
            "POST",
            "/register",
            Some("{\"public-key\":\"x\"}"),
        )
        .expect("register over the tunnel");
        assert_eq!(status, 200);
        let (status, _) = request_with_roots(
            "localhost",
            target_port,
            &route,
            cert,
            "GET",
            "/poll?id=x&secret=y",
            None,
        )
        .expect("poll over the tunnel");
        assert_eq!(status, 200);
        let connect1 = rx.recv().unwrap();
        let req1 = rx.recv().unwrap();
        let connect2 = rx.recv().unwrap();
        let req2 = rx.recv().unwrap();
        for head in [&connect1, &connect2] {
            assert!(
                head.starts_with(&format!("CONNECT localhost:{target_port} HTTP/1.1\r\n")),
                "{head}"
            );
        }
        assert!(req1.starts_with("POST /register HTTP/1.1\r\n"), "{req1}");
        assert!(
            req1.contains(&format!("\r\nHost: localhost:{target_port}\r\n")),
            "{req1}"
        );
        assert!(
            req2.starts_with("GET /poll?id=x&secret=y HTTP/1.1\r\n"),
            "{req2}"
        );
        proxy_thread.join().unwrap();
        assert_eq!(
            bait_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "zero direct connections to the control server"
        );
    }

    /// Registration fails closed when the route fails (proxy rejects the
    /// CONNECT): the error names the route and the target sees nothing.
    #[test]
    fn register_fails_closed_when_the_route_fails() {
        let (target_port, bait_hits) = counting_bait();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Some(Ok(mut stream)) = proxy.incoming().next() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let _ = read_head(&mut stream);
                stream
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                    )
                    .unwrap();
            }
        });
        let route = webprobe_upstream::upstream::UpstreamConfig {
            kind: webprobe_upstream::upstream::UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: proxy_port.to_string(),
            ..Default::default()
        };
        let err = Session::register_with(&format!("localhost:{target_port}"), None, &route)
            .err()
            .expect("a rejected CONNECT must fail the registration");
        assert!(matches!(&err, RegisterError::Transport(_)), "{err:?}");
        let err = err.to_string();
        assert!(err.contains("407"), "{err}");
        assert!(err.contains("route"), "diagnostic names the route: {err}");
        assert_eq!(
            bait_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "zero direct connections on route failure"
        );
    }

    /// An unusable route (HTTP kind with no proxy configured) also fails
    /// closed before anything is dialed.
    #[test]
    fn register_fails_closed_on_an_unusable_route() {
        let (target_port, bait_hits) = counting_bait();
        let route = webprobe_upstream::upstream::UpstreamConfig {
            kind: webprobe_upstream::upstream::UpstreamKind::Http,
            host: String::new(),
            port: String::new(),
            ..Default::default()
        };
        let err = Session::register_with(&format!("localhost:{target_port}"), None, &route)
            .err()
            .expect("an unusable route must fail closed");
        let err = err.to_string();
        assert!(err.contains("upstream proxy"), "{err}");
        assert_eq!(bait_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn payload_ids_follow_the_interactsh_layout() {
        // interactsh-server drops an interaction whose id strays outside
        // these alphabets (projectdiscovery/interactsh pkg/server/util.go
        // isCorrelationID), so a scan against a current server saw none.
        for _ in 0..200 {
            let cid = random_from(XID_ALPHABET, CID_LEN);
            assert_eq!(cid.len(), 20);
            assert!(
                cid.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'v').contains(&c)),
                "{cid}"
            );
            let nonce = random_from(ZBASE32_ALPHABET, NONCE_LEN);
            assert_eq!(nonce.len(), 13);
            assert!(nonce.bytes().all(|c| !b"0lv2".contains(&c)), "{nonce}");
        }
        let u = random_uuid();
        assert_eq!(u.len(), 36);
        assert_eq!(u.as_bytes()[14], b'4');
    }
}

#[cfg(test)]
#[path = "interactsh_route_tests.rs"]
mod interactsh_route_tests;
