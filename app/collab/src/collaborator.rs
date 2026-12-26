//! Local-only Collaborator-style capture.
//!
//! This module deliberately does not contact or emulate a public Burp
//! Collaborator service. It listens on loopback only and records interactions
//! that reach these local sockets. No public DNS or cloud service is involved.
//!
//! Mapping to the Montoya surface (reference tree build 51467):
//! `CollaboratorClient.generatePayload` -> [`CollaboratorState::generate_payload`],
//! `CollaboratorClient.getAllInteractions` -> [`CollaboratorState::interactions`],
//! and `Interaction.dnsDetails`/`httpDetails` -> [`DnsInteraction`]/
//! [`HttpInteraction`]. The live jar is 52685; behaviour beyond these documented
//! local interactions is not claimed here.
//!
//! HTTP capture binds a loopback `TcpListener` and parses the request line,
//! headers, declared body (Content-Length or chunked), while DNS capture binds a
//! loopback `UdpSocket`, parses the first question, records it, and answers A
//! queries with 127.0.0.1. SMTP capture (F-05, #1299) binds a loopback
//! `TcpListener`, speaks enough SMTP for a mail relay to hand over a message
//! (EHLO/HELO, MAIL, RCPT, DATA, RSET, NOOP, QUIT) and records each message
//! with the payload id from a recipient domain. The workers share state
//! through `Arc`, `Mutex`, and `AtomicBool`, so stopping a listener is
//! explicit and prompt.

mod polling;

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use webprobe_support::sync::Mutex;

/// Avoids the proxy's usual 8080 and the privileged DNS port 53.
pub const DEFAULT_HTTP_PORT: u16 = 8090;
/// A non-privileged DNS port; point a DNS client at this port explicitly.
pub const DEFAULT_DNS_PORT: u16 = 15353;
/// A non-privileged SMTP port (25 needs root); point the relay at it.
pub const DEFAULT_SMTP_PORT: u16 = 2525;
/// Bound on the interactions the table shows, so a noisy probe cannot grow
/// memory forever. What a scan waits for does not depend on it
/// ([`CollaboratorState::take_unmatched`]).
pub const MAX_INTERACTIONS: usize = 500;
/// The server is not polled while this many interactions wait to be matched: it
/// deletes what it hands out, and keeps the rest until the next poll.
const HOLD_POLL_AT: usize = 1_000;
/// Interactions of the local listeners that wait to be matched at most: they
/// cannot be told to wait. A matcher runs ten times a second.
const MAX_LOCAL_UNMATCHED: usize = 10_000;
/// Seconds between polls of an interactsh server unless set otherwise.
pub const DEFAULT_POLL_SECS: u64 = 3;
/// Bound on retained generated payloads.
pub const MAX_PAYLOADS: usize = 32;

const MAX_HTTP_BODY: usize = 64 * 1024;
const MAX_HTTP_REQUEST: usize = MAX_HTTP_BODY + 64 * 1024;
const HTTP_READ_TIMEOUT: Duration = Duration::from_millis(250);
const HTTP_REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const HTTP_ACCEPT_SLEEP: Duration = Duration::from_millis(20);
const DNS_READ_TIMEOUT: Duration = Duration::from_millis(150);
const DNS_TTL_SECS: u32 = 30;
const MAX_DNS_PACKET: usize = 4096;
const DNS_HEADER_LEN: usize = 12;
const SMTP_LINE_MAX: usize = 4096;
const SMTP_CONVERSATION_MAX: usize = 64 * 1024;
const SMTP_READ_TIMEOUT: Duration = Duration::from_millis(250);
const SMTP_SESSION_DEADLINE: Duration = Duration::from_secs(10);
const HTTP_OK_BODY: &str = "Local Collaborator capture: the request was recorded.\n\
     This listener is loopback-only; no public callback service is involved.\n";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock()
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// The two interaction types this local implementation can observe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InteractionKind {
    Http,
    Dns,
    Smtp,
}

impl InteractionKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Dns => "DNS",
            Self::Smtp => "SMTP",
        }
    }
}

/// Details of one HTTP request captured on the loopback listener.
#[derive(Clone, Debug, Default)]
pub struct HttpInteraction {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpInteraction {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Details of one DNS query captured on the loopback listener.
#[derive(Clone, Debug)]
pub struct DnsInteraction {
    pub qname: String,
    pub qtype: u16,
    pub raw_query: Vec<u8>,
}

impl DnsInteraction {
    pub fn qtype_label(&self) -> &'static str {
        dns_qtype_label(self.qtype)
    }
}

/// One SMTP conversation, reported by the public interactsh server or
/// captured by the loopback SMTP listener.
#[derive(Clone, Debug, Default)]
pub struct SmtpInteraction {
    pub from: String,
    pub conversation: String,
}

/// Captured payload, shaped after the local observable parts of the Montoya
/// `Interaction` API. The raw query/request is retained for inspection.
#[derive(Clone, Debug)]
pub enum InteractionDetail {
    Http(HttpInteraction),
    Dns(DnsInteraction),
    Smtp(SmtpInteraction),
}

/// One observed interaction. IDs are assigned locally and monotonically.
#[derive(Clone, Debug)]
pub struct Interaction {
    pub id: u64,
    pub at: u64,
    pub source: String,
    pub token: Option<String>,
    pub detail: InteractionDetail,
}

impl Interaction {
    /// About how much memory it takes.
    pub(crate) fn size(&self) -> usize {
        let detail = match &self.detail {
            InteractionDetail::Http(http) => {
                let headers = http.headers.iter();
                let headers: usize = headers.map(|(name, value)| name.len() + value.len()).sum();
                http.method.len() + http.target.len() + headers + http.body.len()
            }
            InteractionDetail::Dns(dns) => dns.qname.len() + dns.raw_query.len(),
            InteractionDetail::Smtp(smtp) => smtp.from.len() + smtp.conversation.len(),
        };
        let token = self.token.as_ref().map_or(0, String::len);
        std::mem::size_of::<Self>() + self.source.len() + token + detail
    }

    pub fn kind(&self) -> InteractionKind {
        match self.detail {
            InteractionDetail::Http(_) => InteractionKind::Http,
            InteractionDetail::Dns(_) => InteractionKind::Dns,
            InteractionDetail::Smtp(_) => InteractionKind::Smtp,
        }
    }

    pub fn http(&self) -> Option<&HttpInteraction> {
        match &self.detail {
            InteractionDetail::Http(details) => Some(details),
            _ => None,
        }
    }

    pub fn dns(&self) -> Option<&DnsInteraction> {
        match &self.detail {
            InteractionDetail::Dns(details) => Some(details),
            _ => None,
        }
    }

    pub fn headline(&self) -> String {
        match &self.detail {
            InteractionDetail::Http(http) => format!(
                "{} {} ({} body bytes)",
                http.method,
                preview_text(&http.target, 120),
                http.body.len()
            ),
            InteractionDetail::Dns(dns) => format!(
                "{} {} ({})",
                preview_text(&dns.qname, 120),
                dns.qtype_label(),
                dns.qtype
            ),
            InteractionDetail::Smtp(smtp) => format!(
                "MAIL FROM {} ({} bytes)",
                preview_text(&smtp.from, 80),
                smtp.conversation.len()
            ),
        }
    }
}

/// A generated local token plus the URLs that reach the current listeners.
#[derive(Clone, Debug)]
pub struct Payload {
    pub token: String,
    pub http_url: String,
    pub dns_name: String,
    pub created_at: u64,
}

/// The next revision of an interaction log. One count for all logs, so that
/// the revision of one is never taken for that of another.
static REVISIONS: AtomicU64 = AtomicU64::new(1);

struct InteractionLog {
    next_id: AtomicU64,
    entries: Mutex<VecDeque<Interaction>>,
    /// Another number whenever `entries` change, set under their lock.
    revision: AtomicU64,
    /// Those with a payload id that no matcher has seen yet (#1785). The bounds
    /// of the table, its retention and "Clear" do not touch them.
    unmatched: Mutex<Vec<Interaction>>,
    /// It was said that local ones were left out.
    overflowed: AtomicBool,
    /// Drop interactions older than this many seconds (0 keeps them until
    /// the MAX_INTERACTIONS bound pushes them out).
    retention_secs: AtomicU64,
}

impl InteractionLog {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: Mutex::new(VecDeque::new()),
            revision: AtomicU64::new(REVISIONS.fetch_add(1, Ordering::SeqCst)),
            unmatched: Mutex::new(Vec::new()),
            overflowed: AtomicBool::new(false),
            retention_secs: AtomicU64::new(0),
        }
    }

    /// Record what a local listener received.
    fn record(
        &self,
        at: u64,
        source: String,
        token: Option<String>,
        detail: InteractionDetail,
    ) -> u64 {
        self.add(at, source, token, detail, MAX_LOCAL_UNMATCHED)
    }

    /// Record what the server handed out. It has deleted it, so all of it waits
    /// for the matcher; [`Self::poll_unless_behind`] bounds how much that is.
    fn record_remote(
        &self,
        at: u64,
        source: String,
        token: Option<String>,
        detail: InteractionDetail,
    ) -> u64 {
        self.add(at, source, token, detail, usize::MAX)
    }

    fn add(
        &self,
        at: u64,
        source: String,
        token: Option<String>,
        detail: InteractionDetail,
        most_unmatched: usize,
    ) -> u64 {
        let mut entries = lock(&self.entries);
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let interaction = Interaction {
            id,
            at,
            source,
            token,
            detail,
        };
        // Without a payload id there is nothing to match.
        if interaction.token.is_some() {
            let mut unmatched = lock(&self.unmatched);
            if unmatched.len() < most_unmatched {
                unmatched.push(interaction.clone());
            } else if !self.overflowed.swap(true, Ordering::SeqCst) {
                tell(
                    "The local Collaborator listeners receive more than scans can match: some interactions raise no issue",
                );
            }
        }
        self.expire(&mut entries, at);
        while entries.len() >= MAX_INTERACTIONS {
            entries.pop_front();
        }
        entries.push_back(interaction);
        self.changed();
        id
    }

    fn take_unmatched(&self) -> Vec<Interaction> {
        std::mem::take(&mut *lock(&self.unmatched))
    }

    /// Poll the server, or leave what it has there while many interactions wait
    /// to be matched. So at most [`HOLD_POLL_AT`] and one response wait here.
    fn poll_unless_behind<T, E>(
        &self,
        poll: impl FnOnce() -> Result<Vec<T>, E>,
    ) -> Result<Vec<T>, E> {
        if lock(&self.unmatched).len() >= HOLD_POLL_AT {
            return Ok(Vec::new());
        }
        poll()
    }

    fn snapshot(&self) -> Vec<Interaction> {
        let mut entries = lock(&self.entries);
        self.expire(&mut entries, unix_secs());
        entries.iter().cloned().collect()
    }

    fn changed(&self) {
        let next = REVISIONS.fetch_add(1, Ordering::SeqCst);
        self.revision.store(next, Ordering::SeqCst);
    }

    /// The entries and their revision, unless it is `seen`.
    fn changed_since(&self, seen: u64) -> Option<(u64, Vec<Interaction>)> {
        let mut entries = lock(&self.entries);
        self.expire(&mut entries, unix_secs());
        let revision = self.revision.load(Ordering::SeqCst);
        (revision != seen).then(|| (revision, entries.iter().cloned().collect()))
    }

    fn expire(&self, entries: &mut VecDeque<Interaction>, now: u64) {
        let keep = self.retention_secs.load(Ordering::SeqCst);
        if keep > 0 {
            let before = entries.len();
            entries.retain(|e| e.at + keep > now);
            if entries.len() != before {
                self.changed();
            }
        }
    }

    fn clear(&self) {
        let mut entries = lock(&self.entries);
        entries.clear();
        self.changed();
    }

    fn len(&self) -> usize {
        lock(&self.entries).len()
    }
}

/// Tell the user that interactions were lost.
fn tell(text: &str) {
    tracing::error!(target: "webprobe", event_code = "oast.interactions.lost", error = %text, "Collaborator interactions were lost");
    webprobe_support::notice::toast(webprobe_support::notice::Level::Error, text);
}

/// State shared with the listener worker threads.
struct CaptureShared {
    running: AtomicBool,
    error: Mutex<Option<String>>,
    log: Arc<InteractionLog>,
}

impl CaptureShared {
    fn new(log: Arc<InteractionLog>) -> Self {
        Self {
            running: AtomicBool::new(false),
            error: Mutex::new(None),
            log,
        }
    }

    fn set_error(&self, message: String) {
        *lock(&self.error) = Some(message);
    }

    fn clear_error(&self) {
        *lock(&self.error) = None;
    }

    fn last_error(&self) -> Option<String> {
        lock(&self.error).clone()
    }
}

/// Loopback HTTP capture server. It is stopped by default and starts only when
/// the user explicitly calls [`CollaboratorState::start_http`].
/// Why a local Collaborator capture listener (HTTP or DNS) did not start.
/// The text is what the Collaborator tab shows.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ListenerError {
    /// The port could not be bound (in use, or not permitted).
    #[error("{0}")]
    Bind(String),
    /// The socket was bound but could not be configured or inspected.
    #[error("{0}")]
    Setup(String),
    /// The capture thread could not be started.
    #[error("{0}")]
    Thread(String),
}

pub struct HttpCapture {
    pub port: u16,
    shared: Arc<CaptureShared>,
    handle: Option<JoinHandle<()>>,
    bound: Option<SocketAddr>,
}

impl HttpCapture {
    fn new(port: u16) -> Self {
        Self {
            port,
            shared: Arc::new(CaptureShared::new(Arc::new(InteractionLog::new()))),
            handle: None,
            bound: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.shared.running.load(Ordering::SeqCst)
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound
    }

    pub fn last_error(&self) -> Option<String> {
        self.shared.last_error()
    }

    fn set_error(&self, message: String) {
        self.shared.set_error(message);
    }

    fn start(&mut self, log: Arc<InteractionLog>) -> Result<u16, ListenerError> {
        self.stop();
        self.shared = Arc::new(CaptureShared::new(log));

        let requested = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let listener = match TcpListener::bind(requested) {
            Ok(listener) => listener,
            Err(error) => {
                let message = format!("HTTP bind 127.0.0.1:{} failed: {error}", self.port);
                self.set_error(message.clone());
                return Err(ListenerError::Bind(message));
            }
        };
        if let Err(error) = listener.set_nonblocking(true) {
            let message = format!("HTTP listener could not become non-blocking: {error}");
            self.set_error(message.clone());
            return Err(ListenerError::Setup(message));
        }
        let local = match listener.local_addr() {
            Ok(address) => address,
            Err(error) => {
                let message = format!("HTTP listener local address unavailable: {error}");
                self.set_error(message.clone());
                return Err(ListenerError::Setup(message));
            }
        };

        self.port = local.port();
        self.shared.clear_error();
        self.shared.running.store(true, Ordering::SeqCst);
        let shared = Arc::clone(&self.shared);
        match webprobe_support::util::try_spawn_named("collab-http", move || {
            http_loop(listener, shared)
        }) {
            Ok(handle) => {
                self.handle = Some(handle);
                self.bound = Some(local);
                Ok(local.port())
            }
            Err(error) => {
                self.shared.running.store(false, Ordering::SeqCst);
                self.bound = None;
                let message = format!("HTTP worker could not start: {error}");
                self.set_error(message.clone());
                Err(ListenerError::Thread(message))
            }
        }
    }

    fn stop(&mut self) {
        self.shared.running.store(false, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.bound = None;
    }
}

impl Drop for HttpCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Default for HttpCapture {
    fn default() -> Self {
        Self::new(DEFAULT_HTTP_PORT)
    }
}

/// Loopback DNS capture server. It answers A queries with 127.0.0.1 and is
/// stopped by default until explicitly started.
pub struct DnsCapture {
    pub port: u16,
    shared: Arc<CaptureShared>,
    handle: Option<JoinHandle<()>>,
    bound: Option<SocketAddr>,
}

impl DnsCapture {
    fn new(port: u16) -> Self {
        Self {
            port,
            shared: Arc::new(CaptureShared::new(Arc::new(InteractionLog::new()))),
            handle: None,
            bound: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.shared.running.load(Ordering::SeqCst)
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound
    }

    pub fn last_error(&self) -> Option<String> {
        self.shared.last_error()
    }

    fn set_error(&self, message: String) {
        self.shared.set_error(message);
    }

    fn start(&mut self, log: Arc<InteractionLog>) -> Result<u16, ListenerError> {
        self.stop();
        self.shared = Arc::new(CaptureShared::new(log));

        let requested = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let socket = match UdpSocket::bind(requested) {
            Ok(socket) => socket,
            Err(error) => {
                let message = format!("DNS bind 127.0.0.1:{} failed: {error}", self.port);
                self.set_error(message.clone());
                return Err(ListenerError::Bind(message));
            }
        };
        if let Err(error) = socket.set_read_timeout(Some(DNS_READ_TIMEOUT)) {
            let message = format!("DNS listener could not set a read timeout: {error}");
            self.set_error(message.clone());
            return Err(ListenerError::Setup(message));
        }
        let local = match socket.local_addr() {
            Ok(address) => address,
            Err(error) => {
                let message = format!("DNS listener local address unavailable: {error}");
                self.set_error(message.clone());
                return Err(ListenerError::Setup(message));
            }
        };

        self.port = local.port();
        self.shared.clear_error();
        self.shared.running.store(true, Ordering::SeqCst);
        let shared = Arc::clone(&self.shared);
        match webprobe_support::util::try_spawn_named("collab-dns", move || {
            dns_loop(socket, shared)
        }) {
            Ok(handle) => {
                self.handle = Some(handle);
                self.bound = Some(local);
                Ok(local.port())
            }
            Err(error) => {
                self.shared.running.store(false, Ordering::SeqCst);
                self.bound = None;
                let message = format!("DNS worker could not start: {error}");
                self.set_error(message.clone());
                Err(ListenerError::Thread(message))
            }
        }
    }

    fn stop(&mut self) {
        self.shared.running.store(false, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.bound = None;
    }
}

impl Drop for DnsCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Default for DnsCapture {
    fn default() -> Self {
        Self::new(DEFAULT_DNS_PORT)
    }
}

/// Loopback SMTP capture server (F-05, #1299). Stopped by default until
/// explicitly started; it accepts every message and delivers none.
pub struct SmtpCapture {
    pub port: u16,
    shared: Arc<CaptureShared>,
    handle: Option<JoinHandle<()>>,
    bound: Option<SocketAddr>,
}

impl SmtpCapture {
    fn new(port: u16) -> Self {
        Self {
            port,
            shared: Arc::new(CaptureShared::new(Arc::new(InteractionLog::new()))),
            handle: None,
            bound: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.shared.running.load(Ordering::SeqCst)
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound
    }

    pub fn last_error(&self) -> Option<String> {
        self.shared.last_error()
    }

    fn start(&mut self, log: Arc<InteractionLog>) -> Result<u16, ListenerError> {
        self.stop();
        self.shared = Arc::new(CaptureShared::new(log));
        let fail = |shared: &CaptureShared, error: ListenerError| {
            shared.set_error(error.to_string());
            Err(error)
        };
        let requested = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let listener = match TcpListener::bind(requested) {
            Ok(listener) => listener,
            Err(error) => {
                let message = format!("SMTP bind 127.0.0.1:{} failed: {error}", self.port);
                return fail(&self.shared, ListenerError::Bind(message));
            }
        };
        if let Err(error) = listener.set_nonblocking(true) {
            let message = format!("SMTP listener could not become non-blocking: {error}");
            return fail(&self.shared, ListenerError::Setup(message));
        }
        let local = match listener.local_addr() {
            Ok(address) => address,
            Err(error) => {
                let message = format!("SMTP listener local address unavailable: {error}");
                return fail(&self.shared, ListenerError::Setup(message));
            }
        };
        self.port = local.port();
        self.shared.clear_error();
        self.shared.running.store(true, Ordering::SeqCst);
        let shared = Arc::clone(&self.shared);
        match webprobe_support::util::try_spawn_named("collab-smtp", move || {
            smtp_loop(listener, shared)
        }) {
            Ok(handle) => {
                self.handle = Some(handle);
                self.bound = Some(local);
                Ok(local.port())
            }
            Err(error) => {
                self.shared.running.store(false, Ordering::SeqCst);
                self.bound = None;
                let message = format!("SMTP worker could not start: {error}");
                fail(&self.shared, ListenerError::Thread(message))
            }
        }
    }

    fn stop(&mut self) {
        self.shared.running.store(false, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.bound = None;
    }
}

impl Drop for SmtpCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Default for SmtpCapture {
    fn default() -> Self {
        Self::new(DEFAULT_SMTP_PORT)
    }
}

/// Top-level state for the local Collaborator alternative. The UI owns this
/// value; listener threads hold `Arc` clones of their own capture state.
pub struct CollaboratorState {
    pub http: HttpCapture,
    pub dns: DnsCapture,
    pub smtp: SmtpCapture,
    log: Arc<InteractionLog>,
    payloads: Vec<Payload>,
    /// Selected interaction id, shown in the detail pane.
    pub selected: Option<u64>,
    /// Public interactsh session (Collaborator on a public OAST host), when
    /// enabled. Payloads then resolve on the internet like Burp's.
    remote: Option<RemoteCollaborator>,
    /// Sessions a project kept, polled beside the current one.
    resumed: Vec<RemoteCollaborator>,
    /// A registration running in the background (`start_remote_in_background`).
    registering: Option<
        std::sync::mpsc::Receiver<Result<RegisteredSession, crate::interactsh::RegisterError>>,
    >,
    /// Server chosen in the UI for the next `start_remote`: a public
    /// default or a private `host[:port]`.
    pub remote_choice: String,
    /// Auth token for a private server that requires one (empty: none).
    pub remote_token: String,
    /// "Poll over unencrypted HTTP" and "Polling location": how the next
    /// registration talks to the server.
    pub control: crate::interactsh::Control,
    /// Seconds between polls of the server; read by the engine task each
    /// round, so a change applies to a running session.
    poll_secs: Arc<AtomicU64>,
    /// Burp's tab starts on an onboarding screen until "Get started".
    pub ui_started: bool,
    /// Settings panel (server and listeners) shown under the client.
    pub ui_settings: bool,
    /// "Include Collaborator server location" in copied payloads.
    pub include_server: bool,
    /// Detail tab: 0 Description, 1 Request to Collaborator, 2 Response.
    pub detail_tab: usize,
    /// Comment typed against an interaction id. Session-only: the capture
    /// log stays the server's record, and a comment does not go to the server.
    pub comments: std::collections::HashMap<u64, String>,
}

/// Own an unattached registration even after its result enters the channel.
/// Dropping a stopped/replaced registration must deregister off the UI thread,
/// including the race where send succeeded just before the receiver was dropped.
struct RegisteredSession(Option<crate::interactsh::Session>);

impl Drop for RegisteredSession {
    fn drop(&mut self) {
        if let Some(session) = self.0.take() {
            webprobe_rt::rt::engine().spawn(async move {
                let _ = tokio::task::spawn_blocking(move || session.deregister()).await;
            });
        }
    }
}

/// A registered interactsh session and its abortable engine scheduler.
struct RemoteCollaborator {
    session: Arc<crate::interactsh::Session>,
    /// Leave the session at the server when this is dropped: ids made with it
    /// are still waiting.
    keep: Arc<AtomicBool>,
    error: Arc<Mutex<Option<String>>>,
    polling: polling::PollTask,
}

/// Add what a poll returned to the log.
fn record_polled(log: &InteractionLog, items: Vec<crate::interactsh::RemoteInteraction>) {
    for it in items {
        if let Some(detail) = remote_detail(&it) {
            let token = (!it.unique_id.is_empty()).then(|| it.unique_id.clone());
            let source = it.remote_address.clone();
            log.record_remote(unix_secs(), source, token, detail);
        }
    }
}

/// Map one interactsh report onto the local interaction model.
pub fn remote_detail(it: &crate::interactsh::RemoteInteraction) -> Option<InteractionDetail> {
    match it.protocol.as_str() {
        "http" | "https" => {
            let raw = it.raw_request.as_bytes();
            let detail = match parse_http_request(raw) {
                Ok(req) => HttpInteraction {
                    method: req.method,
                    target: req.target,
                    version: req.version,
                    headers: req.headers,
                    body: req.body,
                },
                Err(_) => HttpInteraction {
                    body: raw.to_vec(),
                    ..Default::default()
                },
            };
            Some(InteractionDetail::Http(detail))
        }
        "dns" => Some(InteractionDetail::Dns(DnsInteraction {
            qname: it.full_id.clone(),
            qtype: dns_qtype_from_label(&it.q_type),
            raw_query: it.raw_request.as_bytes().to_vec(),
        })),
        "smtp" => Some(InteractionDetail::Smtp(SmtpInteraction {
            from: it.smtp_from.clone(),
            conversation: it.raw_request.clone(),
        })),
        _ => None,
    }
}

fn dns_qtype_from_label(label: &str) -> u16 {
    match label.to_ascii_uppercase().as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        _ => 0,
    }
}

impl CollaboratorState {
    pub fn new() -> Self {
        let log = Arc::new(InteractionLog::new());
        // Both captures receive the same log so the interaction table shows one
        // chronological stream, like the Montoya client's interaction list.
        let mut http = HttpCapture::new(DEFAULT_HTTP_PORT);
        let mut dns = DnsCapture::new(DEFAULT_DNS_PORT);
        let mut smtp = SmtpCapture::new(DEFAULT_SMTP_PORT);
        http.shared = Arc::new(CaptureShared::new(Arc::clone(&log)));
        dns.shared = Arc::new(CaptureShared::new(Arc::clone(&log)));
        smtp.shared = Arc::new(CaptureShared::new(Arc::clone(&log)));
        Self {
            http,
            dns,
            smtp,
            log,
            payloads: Vec::new(),
            selected: None,
            remote: None,
            resumed: Vec::new(),
            registering: None,
            remote_choice: crate::interactsh::DEFAULT_SERVERS[0].to_string(),
            remote_token: String::new(),
            control: crate::interactsh::Control::default(),
            poll_secs: Arc::new(AtomicU64::new(DEFAULT_POLL_SECS)),
            ui_started: false,
            ui_settings: false,
            include_server: true,
            detail_tab: 0,
            comments: std::collections::HashMap::new(),
        }
    }

    pub fn start_http(&mut self) -> Result<u16, ListenerError> {
        self.start_http_on(self.http.port)
    }

    pub fn start_http_on(&mut self, port: u16) -> Result<u16, ListenerError> {
        self.http.port = port;
        let log = Arc::clone(&self.log);
        let result = self.http.start(log);
        if result.is_ok() {
            self.refresh_payload_urls();
        }
        result
    }

    pub fn stop_http(&mut self) {
        self.http.stop();
    }

    pub fn start_dns(&mut self) -> Result<u16, ListenerError> {
        self.start_dns_on(self.dns.port)
    }

    pub fn start_dns_on(&mut self, port: u16) -> Result<u16, ListenerError> {
        self.dns.port = port;
        let log = Arc::clone(&self.log);
        self.dns.start(log)
    }

    pub fn stop_dns(&mut self) {
        self.dns.stop();
    }

    pub fn start_smtp(&mut self) -> Result<u16, ListenerError> {
        self.start_smtp_on(self.smtp.port)
    }

    pub fn start_smtp_on(&mut self, port: u16) -> Result<u16, ListenerError> {
        self.smtp.port = port;
        let log = Arc::clone(&self.log);
        self.smtp.start(log)
    }

    pub fn stop_smtp(&mut self) {
        self.smtp.stop();
    }

    pub fn stop_all(&mut self) {
        self.stop_http();
        self.stop_dns();
        self.stop_smtp();
        self.stop_remote();
    }

    /// Register with a public interactsh server and start polling it every
    /// few seconds. New payloads then use that server's domain. All
    /// control-server traffic transports over `route` (the effective
    /// upstream route for the server's host); a failed route fails the
    /// registration with its diagnostic, never a direct fallback.
    pub fn start_remote(
        &mut self,
        server: &str,
        route: &webprobe_upstream::upstream::UpstreamConfig,
    ) -> Result<String, crate::interactsh::RegisterError> {
        self.stop_remote();
        let token = self.remote_token.clone();
        let session =
            crate::interactsh::Session::register_over(server, Some(&token), route, &self.control)?;
        Ok(self.attach_session(session))
    }

    /// Register on `server` on a background thread (key generation and the
    /// network round trip can take seconds); `finish_registration` picks up
    /// the outcome. Used by the UI so it never blocks on the server.
    /// `route` is the effective upstream route for the server's host,
    /// captured when registration starts; a route change applies to the
    /// next registration.
    pub fn start_remote_in_background(
        &mut self,
        server: &str,
        route: webprobe_upstream::upstream::UpstreamConfig,
    ) {
        self.stop_remote();
        let (tx, rx) = std::sync::mpsc::channel();
        let (server, token) = (server.to_string(), self.remote_token.clone());
        let control = self.control.clone();
        webprobe_rt::rt::engine().spawn(async move {
            let _ = tokio::task::spawn_blocking(move || {
                let outcome = crate::interactsh::Session::register_over(
                    &server,
                    Some(&token),
                    &route,
                    &control,
                )
                .map(|session| RegisteredSession(Some(session)));
                let _ = tx.send(outcome);
            })
            .await;
        });
        self.registering = Some(rx);
    }

    pub fn is_registering(&self) -> bool {
        self.registering.is_some()
    }

    /// The outcome of a background registration once it is known: the
    /// payload domain, or the error. Cheap to call every frame.
    pub fn finish_registration(
        &mut self,
    ) -> Option<Result<String, crate::interactsh::RegisterError>> {
        let outcome = match self.registering.as_ref()?.try_recv() {
            Ok(r) => r,
            Err(std::sync::mpsc::TryRecvError::Empty) => return None,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Err(crate::interactsh::RegisterError::Transport(
                    "registration thread ended without a result".into(),
                ))
            }
        };
        self.registering = None;
        Some(outcome.map(|mut registered| {
            self.attach_session(
                registered
                    .0
                    .take()
                    .expect("successful registration owns its session"),
            )
        }))
    }

    /// Start polling a registered session; returns its payload domain.
    fn attach_session(&mut self, session: crate::interactsh::Session) -> String {
        let domain = session.server.clone();
        self.remote = Some(self.poller(session, false));
        domain
    }

    /// Poll `session` on a schedule; `keep` leaves it at the server.
    fn poller(&self, session: crate::interactsh::Session, keep: bool) -> RemoteCollaborator {
        let session = Arc::new(session);
        let keep = Arc::new(AtomicBool::new(keep));
        let kept = Arc::clone(&keep);
        let poll_secs = Arc::clone(&self.poll_secs);
        let error = Arc::new(Mutex::new(None));
        let (poll_session, cleanup_session, err, log) = (
            Arc::clone(&session),
            Arc::clone(&session),
            Arc::clone(&error),
            Arc::clone(&self.log),
        );
        let poll_log = Arc::clone(&self.log);
        let polling = polling::PollTask::start(
            move || Duration::from_secs(poll_secs.load(Ordering::SeqCst).clamp(1, 3600)),
            move || poll_log.poll_unless_behind(|| poll_session.poll()),
            move |result| match result {
                Ok(items) => {
                    *lock(&err) = None;
                    record_polled(&log, items);
                }
                Err(e) => {
                    let text = e.to_string();
                    // The next good poll takes the error off the tab.
                    if matches!(&e, polling::PollFailure::Failed(e) if e.lost_interactions()) {
                        tell(&text);
                    }
                    *lock(&err) = Some(text);
                }
            },
            move || {
                if !kept.load(Ordering::SeqCst) {
                    cleanup_session.deregister();
                }
            },
        );
        RemoteCollaborator {
            session,
            keep,
            error,
            polling,
        }
    }

    pub fn stop_remote(&mut self) {
        self.remote = None;
        self.resumed = Vec::new();
        self.registering = None;
    }

    /// What a project keeps of the current session.
    pub fn saved_session(&self) -> Option<crate::interactsh::SavedSession> {
        self.remote.as_ref()?.session.save()
    }

    /// Whether the current session stays at the server when it is dropped.
    pub fn keep_session(&self, keep: bool) {
        if let Some(remote) = &self.remote {
            remote.keep.store(keep, Ordering::SeqCst);
        }
    }

    /// Poll a session a project kept, beside the current one, with the token
    /// and server options in force. New payloads are never made with it.
    pub fn resume(
        &mut self,
        saved: &crate::interactsh::SavedSession,
    ) -> Result<(), crate::interactsh::RegisterError> {
        // The same server as the current session, so the same route to it.
        let Some(route) = self.remote.as_ref().map(|r| r.session.route.clone()) else {
            return Ok(());
        };
        let polled = (self.remote.iter().chain(&self.resumed))
            .any(|r| r.session.cid == saved.correlation_id);
        if !polled {
            let session = crate::interactsh::Session::restore(
                saved,
                Some(&self.remote_token),
                &route,
                &self.control,
            )?;
            let poller = self.poller(session, true);
            self.resumed.push(poller);
        }
        Ok(())
    }

    /// Ask for each resumed session's calls now, waiting for the answers: for
    /// a run that may end before the schedule comes round. Returns the errors.
    pub fn collect_resumed(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for resumed in &self.resumed {
            match self.log.poll_unless_behind(|| resumed.session.poll()) {
                Ok(items) => record_polled(&self.log, items),
                Err(e) => errors.push(e.to_string()),
            }
        }
        errors
    }

    pub fn poll_secs(&self) -> u64 {
        self.poll_secs.load(Ordering::SeqCst)
    }

    /// Set the polling interval (1 s to 1 h), live for a running session.
    pub fn set_poll_secs(&self, secs: u64) {
        self.poll_secs.store(secs.clamp(1, 3600), Ordering::SeqCst);
        for remote in self.remote.iter().chain(&self.resumed) {
            remote.polling.interval_changed();
        }
    }

    /// Interaction retention in seconds (0 = keep until the size bound).
    pub fn retention_secs(&self) -> u64 {
        self.log.retention_secs.load(Ordering::SeqCst)
    }

    pub fn set_retention_secs(&self, secs: u64) {
        self.log.retention_secs.store(secs, Ordering::SeqCst);
    }

    /// The public server domain while an interactsh session is active.
    /// Burp's "Poll now": fetch new interactions from the public server
    /// immediately instead of waiting for the next 3 s poll.
    pub fn poll_now(&self) {
        for remote in self.remote.iter().chain(&self.resumed) {
            remote.polling.poll_now();
        }
    }

    pub fn remote_server(&self) -> Option<String> {
        self.remote.as_ref().map(|r| r.session.server.clone())
    }

    pub fn remote_error(&self) -> Option<String> {
        (self.remote.iter().chain(&self.resumed)).find_map(|r| lock(&r.error).clone())
    }

    pub fn interactions(&self) -> Vec<Interaction> {
        self.log.snapshot()
    }

    /// The interactions and their revision, or `None` when that is still
    /// `seen` (0 is no revision): a table need not copy them at every frame.
    pub fn interactions_since(&self, seen: u64) -> Option<(u64, Vec<Interaction>)> {
        self.log.changed_since(seen)
    }

    /// The interactions with a payload id that were recorded since the last
    /// call, oldest first, whatever the table still shows. For the one matcher
    /// of this Collaborator: they are handed out once.
    pub fn take_unmatched(&self) -> Vec<Interaction> {
        self.log.take_unmatched()
    }

    pub fn interaction_count(&self) -> usize {
        self.log.len()
    }

    pub fn clear_interactions(&self) {
        self.log.clear();
    }

    /// Generate a unique token and URLs for the currently configured ports.
    /// This is local correlation only; the URLs do not resolve via a public
    /// service and are useful only against these loopback listeners.
    pub fn generate_payload(&mut self) -> Payload {
        if let Some(remote) = &self.remote {
            let (token, host) = remote.session.new_payload();
            let payload = Payload {
                http_url: format!("http://{host}/"),
                dns_name: host,
                token,
                created_at: unix_secs(),
            };
            self.payloads.push(payload.clone());
            while self.payloads.len() > MAX_PAYLOADS {
                self.payloads.remove(0);
            }
            return payload;
        }
        let mut token = make_token();
        while self.payloads.iter().any(|payload| payload.token == token) {
            token = make_token();
        }
        let payload = Payload {
            http_url: format!("http://127.0.0.1:{}/{}", self.http.port, token),
            dns_name: format!("{}.local", token),
            token,
            created_at: unix_secs(),
        };
        self.payloads.push(payload.clone());
        while self.payloads.len() > MAX_PAYLOADS {
            self.payloads.remove(0);
        }
        payload
    }

    pub fn payloads(&self) -> &[Payload] {
        &self.payloads
    }

    pub fn latest_payload(&self) -> Option<&Payload> {
        self.payloads.last()
    }

    /// Keep stored URLs aligned with the currently configured HTTP port.
    pub fn refresh_payload_urls(&mut self) {
        let port = self.http.port;
        for payload in self
            .payloads
            .iter_mut()
            .filter(|p| p.http_url.starts_with("http://127.0.0.1:"))
        {
            payload.http_url = format!("http://127.0.0.1:{port}/{}", payload.token);
        }
    }
}

impl Default for CollaboratorState {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// HTTP parsing and listener
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpParseError {
    Incomplete(&'static str),
    Malformed(String),
}

impl std::fmt::Display for HttpParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Incomplete(what) => write!(formatter, "incomplete {what}"),
            Self::Malformed(message) => formatter.write_str(message),
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedHttpRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedHttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(index) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
        return Some((index, index + 4));
    }
    // Tolerate clients that emit bare LF line endings.
    buf.windows(2)
        .position(|window| window == b"\n\n")
        .map(|index| (index, index + 2))
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|window| window == b"\r\n")
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn parse_http_request(buf: &[u8]) -> Result<ParsedHttpRequest, HttpParseError> {
    let (head_end, body_start) =
        find_header_end(buf).ok_or(HttpParseError::Incomplete("HTTP headers"))?;
    let head = &buf[..head_end];
    let mut lines = head.split(|byte| *byte == b'\n').map(|line| {
        if line.ends_with(b"\r") {
            &line[..line.len() - 1]
        } else {
            line
        }
    });

    let request_line = lines
        .next()
        .ok_or_else(|| HttpParseError::Malformed("empty HTTP request".to_string()))?;
    let request_line = std::str::from_utf8(request_line)
        .map_err(|_| HttpParseError::Malformed("request line is not UTF-8".to_string()))?;
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpParseError::Malformed("request line has no method".to_string()))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| HttpParseError::Malformed("request line has no target".to_string()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| HttpParseError::Malformed("request line has no version".to_string()))?
        .to_string();
    if parts.next().is_some() {
        return Err(HttpParseError::Malformed(
            "request line has extra tokens".to_string(),
        ));
    }
    if !method.bytes().all(is_http_token_byte) {
        return Err(HttpParseError::Malformed(
            "invalid HTTP method token".to_string(),
        ));
    }
    if target.is_empty() || target.bytes().any(|byte| byte < 0x21 || byte == 0x7f) {
        return Err(HttpParseError::Malformed(
            "invalid HTTP request target".to_string(),
        ));
    }
    if !version.starts_with("HTTP/") {
        return Err(HttpParseError::Malformed(
            "unsupported HTTP version".to_string(),
        ));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or_else(|| HttpParseError::Malformed("HTTP header without a colon".to_string()))?;
        let (name, value) = line.split_at(colon);
        if name.is_empty() || !name.iter().all(|byte| is_http_token_byte(*byte)) {
            return Err(HttpParseError::Malformed(
                "invalid HTTP header name".to_string(),
            ));
        }
        headers.push((
            String::from_utf8_lossy(name).into_owned(),
            String::from_utf8_lossy(&value[1..]).trim().to_string(),
        ));
    }

    let mut content_length = None;
    let mut chunked = false;
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|encoding| encoding.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            let length: usize = value.parse().map_err(|_| {
                HttpParseError::Malformed(format!("invalid Content-Length value: {value}"))
            })?;
            if let Some(previous) = content_length
                && previous != length
            {
                return Err(HttpParseError::Malformed(
                    "conflicting Content-Length headers".to_string(),
                ));
            }
            content_length = Some(length);
        }
    }

    let body = if chunked {
        if body_start > buf.len() {
            return Err(HttpParseError::Incomplete("chunked HTTP body"));
        }
        decode_chunked_body(&buf[body_start..])?
    } else if let Some(length) = content_length {
        if length > MAX_HTTP_BODY {
            return Err(HttpParseError::Malformed(format!(
                "HTTP body exceeds {MAX_HTTP_BODY} bytes"
            )));
        }
        let end = body_start
            .checked_add(length)
            .ok_or_else(|| HttpParseError::Malformed("HTTP body length overflow".to_string()))?;
        if buf.len() < end {
            return Err(HttpParseError::Incomplete("HTTP body"));
        }
        buf[body_start..end].to_vec()
    } else {
        Vec::new()
    };

    Ok(ParsedHttpRequest {
        method,
        target,
        version,
        headers,
        body,
    })
}

fn decode_chunked_body(data: &[u8]) -> Result<Vec<u8>, HttpParseError> {
    let mut rest = data;
    let mut body = Vec::new();
    loop {
        let line_end = find_crlf(rest).ok_or(HttpParseError::Incomplete("chunk size line"))?;
        let size_line = &rest[..line_end];
        let size_hex = size_line.split(|byte| *byte == b';').next().unwrap_or(&[]);
        let size_text = std::str::from_utf8(size_hex)
            .map_err(|_| HttpParseError::Malformed("chunk size is not ASCII".to_string()))?
            .trim();
        if size_text.is_empty() {
            return Err(HttpParseError::Malformed("empty chunk size".to_string()));
        }
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| HttpParseError::Malformed("invalid chunk size".to_string()))?;
        rest = &rest[line_end + 2..];

        if size == 0 {
            if rest.starts_with(b"\r\n") {
                return Ok(body);
            }
            if rest.windows(4).any(|window| window == b"\r\n\r\n") {
                return Ok(body);
            }
            return Err(HttpParseError::Incomplete("chunk trailers"));
        }
        if size > MAX_HTTP_BODY || body.len().saturating_add(size) > MAX_HTTP_BODY {
            return Err(HttpParseError::Malformed(format!(
                "chunked HTTP body exceeds {MAX_HTTP_BODY} bytes"
            )));
        }
        if rest.len() < size + 2 {
            return Err(HttpParseError::Incomplete("chunk data"));
        }
        body.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Err(HttpParseError::Malformed(
                "chunk data is not followed by CRLF".to_string(),
            ));
        }
        rest = &rest[size + 2..];
    }
}

/// Why the local Collaborator's HTTP listener did not get a request. The
/// text goes to the capture's error line and into the 400 reply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpReadError {
    #[error("connection closed before the request completed")]
    Closed,
    #[error("HTTP request exceeds {0} bytes")]
    TooLarge(usize),
    #[error("malformed HTTP request: {0}")]
    Malformed(String),
    #[error("listener stopped while reading the request")]
    ListenerStopped,
    #[error("timed out waiting for the HTTP request")]
    Timeout,
    #[error("HTTP read failed: {0}")]
    Read(String),
}

fn read_http_request(
    stream: &mut TcpStream,
    shared: &CaptureShared,
) -> Result<ParsedHttpRequest, HttpReadError> {
    let deadline = Instant::now() + HTTP_REQUEST_DEADLINE;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Err(HttpReadError::Closed),
            Ok(read) => {
                buf.extend_from_slice(&chunk[..read]);
                if buf.len() > MAX_HTTP_REQUEST {
                    return Err(HttpReadError::TooLarge(MAX_HTTP_REQUEST));
                }
                match parse_http_request(&buf) {
                    Ok(request) => return Ok(request),
                    Err(HttpParseError::Incomplete(_)) => {}
                    Err(HttpParseError::Malformed(message)) => {
                        return Err(HttpReadError::Malformed(message));
                    }
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                if !shared.running.load(Ordering::Relaxed) {
                    return Err(HttpReadError::ListenerStopped);
                }
                if Instant::now() >= deadline {
                    return Err(HttpReadError::Timeout);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(HttpReadError::Read(error.to_string())),
        }
    }
}

/// What a Collaborator returns in the body of an HTTP interaction for
/// `token`, so the scanner can tell a target that fetched the URL and put
/// the content into its own response (burp.Ze2n.Zt: Burp's Collaborator
/// serves a per-id value, Zwl.Zy, and the scanner searches the response
/// for it). The local Collaborator serves the token reversed, the value an
/// interactsh server reflects for its ids (assumed from interactsh's
/// default HTTP response, not verified against a live server here).
pub fn inband_marker(token: &str) -> String {
    token.chars().rev().collect()
}

fn write_http_response(stream: &mut TcpStream, status: &str, body: &str) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

/// Accepts loopback connections until the listener is stopped, handing
/// each to `serve` on this thread (HTTP and SMTP capture).
fn accept_loop(
    listener: TcpListener,
    shared: &CaptureShared,
    protocol: &str,
    mut serve: impl FnMut(TcpStream, SocketAddr),
) {
    while shared.running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                // BSD and macOS hand the accepted socket the listener's
                // non-blocking mode (Linux does not): without this, a
                // request that arrives just after the connect reads as
                // WouldBlock there and the interaction is lost.
                let _ = stream.set_nonblocking(false);
                serve(stream, peer)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(HTTP_ACCEPT_SLEEP);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                shared.set_error(format!("{protocol} accept failed: {error}"));
                break;
            }
        }
    }
    shared.running.store(false, Ordering::SeqCst);
}

fn http_loop(listener: TcpListener, shared: Arc<CaptureShared>) {
    accept_loop(listener, &shared, "HTTP", |mut stream, peer| {
        let _ = stream.set_read_timeout(Some(HTTP_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_nodelay(true);
        match read_http_request(&mut stream, &shared) {
            Ok(request) => {
                let token = token_from_path(&request.target)
                    .or_else(|| request.header("host").and_then(token_from_host));
                shared.log.record(
                    unix_secs(),
                    peer.to_string(),
                    token.clone(),
                    InteractionDetail::Http(HttpInteraction {
                        method: request.method,
                        target: request.target,
                        version: request.version,
                        headers: request.headers,
                        body: request.body,
                    }),
                );
                // A known id gets its in-band marker back, so a target
                // that fetches the URL and returns the content is
                // seen in-band (Out-of-band resource load, burp.Zsrh).
                let body = match &token {
                    Some(t) => format!("<html><body>{}</body></html>\n", inband_marker(t)),
                    None => HTTP_OK_BODY.to_string(),
                };
                if let Err(error) = write_http_response(&mut stream, "200 OK", &body) {
                    shared.set_error(format!("HTTP response to {peer} failed: {error}"));
                }
            }
            Err(error) => {
                shared.set_error(format!("HTTP request from {peer}: {error}"));
                let message = format!("Local Collaborator: {error}\n");
                if let Err(write_error) =
                    write_http_response(&mut stream, "400 Bad Request", &message)
                {
                    shared.set_error(format!(
                        "HTTP error response to {peer} failed: {write_error}"
                    ));
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// DNS parsing and listener
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsParseError {
    Incomplete(&'static str),
    Malformed(String),
}

impl std::fmt::Display for DnsParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Incomplete(what) => write!(formatter, "incomplete {what}"),
            Self::Malformed(message) => formatter.write_str(message),
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedDnsQuery {
    id: u16,
    flags: u16,
    qname: String,
    labels: Vec<Vec<u8>>,
    qtype: u16,
    qclass: u16,
}

fn dns_qtype_label(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        43 => "DS",
        48 => "DNSKEY",
        65 => "HTTPS",
        255 => "ANY",
        257 => "CAA",
        _ => "OTHER",
    }
}

fn read_dns_name(packet: &[u8], start: usize) -> Result<(Vec<Vec<u8>>, usize), DnsParseError> {
    let mut labels = Vec::new();
    let mut position = start;
    let mut consumed_end = None;
    let mut jumps = 0usize;
    let mut encoded_len = 1usize;

    loop {
        let length = *packet
            .get(position)
            .ok_or(DnsParseError::Incomplete("DNS name"))?;
        if length & 0xC0 == 0xC0 {
            let second = *packet
                .get(position + 1)
                .ok_or(DnsParseError::Incomplete("DNS compression pointer"))?;
            let target = (((length as usize) & 0x3F) << 8) | second as usize;
            if consumed_end.is_none() {
                consumed_end = Some(position + 2);
            }
            if target < DNS_HEADER_LEN || target >= position {
                return Err(DnsParseError::Malformed(
                    "DNS compression pointer is invalid".to_string(),
                ));
            }
            jumps += 1;
            if jumps > 16 {
                return Err(DnsParseError::Malformed(
                    "DNS compression pointer loop".to_string(),
                ));
            }
            position = target;
            continue;
        }
        if length & 0xC0 != 0 {
            return Err(DnsParseError::Malformed(
                "unsupported DNS label type".to_string(),
            ));
        }
        let label_len = length as usize;
        if label_len == 0 {
            position += 1;
            break;
        }
        let end = position
            .checked_add(1)
            .and_then(|offset| offset.checked_add(label_len))
            .ok_or_else(|| DnsParseError::Malformed("DNS label length overflow".to_string()))?;
        if end > packet.len() {
            return Err(DnsParseError::Incomplete("DNS label"));
        }
        labels.push(packet[position + 1..end].to_vec());
        encoded_len += label_len + 1;
        if encoded_len > 255 {
            return Err(DnsParseError::Malformed(
                "DNS name exceeds 255 bytes".to_string(),
            ));
        }
        if labels.len() > 127 {
            return Err(DnsParseError::Malformed(
                "DNS name has too many labels".to_string(),
            ));
        }
        position = end;
    }

    Ok((labels, consumed_end.unwrap_or(position)))
}

fn parse_dns_query(packet: &[u8]) -> Result<ParsedDnsQuery, DnsParseError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsParseError::Incomplete("DNS header"));
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 != 0 {
        return Err(DnsParseError::Malformed(
            "DNS message is a response, not a query".to_string(),
        ));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(DnsParseError::Malformed(
            "DNS query has no question".to_string(),
        ));
    }
    let (labels, question_end) = read_dns_name(packet, DNS_HEADER_LEN)?;
    if packet.len() < question_end.saturating_add(4) {
        return Err(DnsParseError::Incomplete("DNS question"));
    }
    let qtype = u16::from_be_bytes([packet[question_end], packet[question_end + 1]]);
    let qclass = u16::from_be_bytes([packet[question_end + 2], packet[question_end + 3]]);
    let qname = if labels.is_empty() {
        ".".to_string()
    } else {
        let joined = labels
            .iter()
            .map(|label| String::from_utf8_lossy(label))
            .collect::<Vec<_>>()
            .join(".");
        joined.to_ascii_lowercase()
    };
    Ok(ParsedDnsQuery {
        id,
        flags,
        qname,
        labels,
        qtype,
        qclass,
    })
}

fn build_dns_response(query: &ParsedDnsQuery) -> Vec<u8> {
    // A and ANY can be answered with the loopback A record. Other types get a
    // well-formed NOERROR reply with no answers instead of a bogus A record.
    let answer = query.qclass == 1 && matches!(query.qtype, 1 | 255);
    let mut response = Vec::with_capacity(64);
    response.extend_from_slice(&query.id.to_be_bytes());
    let flags = 0x8000u16 // QR
        | (query.flags & 0x7800) // opcode
        | (query.flags & 0x0100) // RD
        | 0x0080; // RA
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    response.extend_from_slice(&(if answer { 1u16 } else { 0u16 }).to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    response.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in &query.labels {
        response.push(label.len() as u8);
        response.extend_from_slice(label);
    }
    response.push(0);
    response.extend_from_slice(&query.qtype.to_be_bytes());
    response.extend_from_slice(&query.qclass.to_be_bytes());
    if answer {
        response.extend_from_slice(&[0xC0, 0x0C]); // pointer to question name
        response.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        response.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        response.extend_from_slice(&DNS_TTL_SECS.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        response.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    }
    response
}

fn dns_token(labels: &[Vec<u8>]) -> Option<String> {
    let first = labels.first()?;
    let text = std::str::from_utf8(first).ok()?;
    if looks_like_token(text) {
        Some(text.to_ascii_lowercase())
    } else {
        None
    }
}

fn dns_loop(socket: UdpSocket, shared: Arc<CaptureShared>) {
    let mut buffer = vec![0u8; MAX_DNS_PACKET];
    while shared.running.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buffer) {
            Ok((size, peer)) => match parse_dns_query(&buffer[..size]) {
                Ok(query) => {
                    let token = dns_token(&query.labels);
                    let detail = DnsInteraction {
                        qname: query.qname.clone(),
                        qtype: query.qtype,
                        raw_query: buffer[..size].to_vec(),
                    };
                    shared.log.record(
                        unix_secs(),
                        peer.to_string(),
                        token,
                        InteractionDetail::Dns(detail),
                    );
                    let response = build_dns_response(&query);
                    if let Err(error) = socket.send_to(&response, peer) {
                        shared.set_error(format!("DNS reply to {peer} failed: {error}"));
                    }
                }
                Err(error) => {
                    shared.set_error(format!("DNS packet from {peer}: {error}"));
                }
            },
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                shared.set_error(format!("DNS receive failed: {error}"));
                break;
            }
        }
    }
    shared.running.store(false, Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// SMTP listener
// ---------------------------------------------------------------------------

/// One message (or an envelope the client abandoned) seen by the SMTP
/// listener.
#[derive(Debug, Default, PartialEq)]
struct SmtpMessage {
    from: String,
    rcpt: Vec<String>,
    conversation: String,
}

/// The address inside `MAIL FROM:<a@b>` / `RCPT TO:<a@b>` (angle brackets
/// optional, ESMTP parameters after them dropped).
fn smtp_path(arg: &str) -> String {
    let arg = arg.trim();
    match (arg.find('<'), arg.find('>')) {
        (Some(open), Some(close)) if open < close => arg[open + 1..close].trim().to_string(),
        _ => arg.split_whitespace().next().unwrap_or("").to_string(),
    }
}

/// The payload id of a message: the first label of a recipient's domain
/// that looks like a generated id (`x@<id>.<server>`), else such a label
/// anywhere in the message (a relay may rewrite the envelope).
fn smtp_token(message: &SmtpMessage) -> Option<String> {
    let from_rcpt = message.rcpt.iter().find_map(|addr| {
        let domain = addr.rsplit_once('@').map(|(_, d)| d)?;
        token_from_host(domain)
    });
    from_rcpt.or_else(|| {
        message
            .conversation
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
            .flat_map(|word| word.split('.'))
            .find(|label| looks_like_token(label))
            .map(str::to_ascii_lowercase)
    })
}

/// Runs one SMTP session over `stream`, calling `deliver` for each message
/// and for an envelope left open when the client goes. Bounded in line
/// length, conversation size and time; never panics on hostile input.
fn smtp_session<S: Read + Write>(
    stream: &mut S,
    running: &AtomicBool,
    mut deliver: impl FnMut(SmtpMessage),
) {
    let started = Instant::now();
    let mut message = SmtpMessage::default();
    let mut in_data = false;
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 2048];
    let say = |stream: &mut S, line: &str| stream.write_all(line.as_bytes()).is_ok();
    if !say(stream, "220 webprobe-collaborator ESMTP\r\n") {
        return;
    }
    let note = |message: &mut SmtpMessage, line: &str| {
        if message.conversation.len() + line.len() + 2 <= SMTP_CONVERSATION_MAX {
            message.conversation.push_str(line);
            message.conversation.push_str("\r\n");
        }
    };
    let open = |m: &SmtpMessage| !m.from.is_empty() || !m.rcpt.is_empty();
    'session: loop {
        if !running.load(Ordering::Relaxed) || started.elapsed() > SMTP_SESSION_DEADLINE {
            break;
        }
        // Serve every complete line already buffered before reading more.
        // A bare LF ends a line too.
        while let Some(end) = pending
            .windows(2)
            .position(|w| w == b"\r\n")
            .or_else(|| pending.iter().position(|b| *b == b'\n'))
        {
            let crlf = pending.get(end..end + 2) == Some(b"\r\n");
            let line = String::from_utf8_lossy(&pending[..end]).into_owned();
            pending.drain(..end + if crlf { 2 } else { 1 });
            note(&mut message, &line);
            if in_data {
                if line == "." {
                    in_data = false;
                    deliver(std::mem::take(&mut message));
                    if !say(stream, "250 OK: message accepted\r\n") {
                        return;
                    }
                }
                continue;
            }
            let (verb, arg) = line.split_at(line.find(' ').unwrap_or(line.len()));
            let verb = verb.to_ascii_uppercase();
            let reply = match verb.as_str() {
                "EHLO" | "HELO" => "250 webprobe-collaborator\r\n",
                "MAIL" => {
                    message.from = smtp_path(arg.trim_start().get(5..).unwrap_or(""));
                    "250 OK\r\n"
                }
                "RCPT" => {
                    message
                        .rcpt
                        .push(smtp_path(arg.trim_start().get(3..).unwrap_or("")));
                    "250 OK\r\n"
                }
                "DATA" => {
                    in_data = true;
                    "354 End data with <CR><LF>.<CR><LF>\r\n"
                }
                "RSET" => {
                    if open(&message) {
                        deliver(std::mem::take(&mut message));
                    }
                    "250 OK\r\n"
                }
                "NOOP" => "250 OK\r\n",
                "QUIT" => {
                    let _ = say(stream, "221 Bye\r\n");
                    break 'session;
                }
                _ => "502 Command not implemented\r\n",
            };
            if !say(stream, reply) {
                break 'session;
            }
        }
        if pending.len() > SMTP_LINE_MAX {
            let _ = say(stream, "500 Line too long\r\n");
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => pending.extend_from_slice(&buf[..n]),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut
                    || error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    if open(&message) {
        deliver(message);
    }
}

fn smtp_loop(listener: TcpListener, shared: Arc<CaptureShared>) {
    accept_loop(listener, &shared, "SMTP", |mut stream, peer| {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(SMTP_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let log = Arc::clone(&shared.log);
        smtp_session(&mut stream, &shared.running, |message| {
            let token = smtp_token(&message);
            log.record(
                unix_secs(),
                peer.to_string(),
                token,
                InteractionDetail::Smtp(SmtpInteraction {
                    from: message.from,
                    conversation: message.conversation,
                }),
            );
        });
    });
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

static TOKEN_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut mixed = value;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^ (mixed >> 31)
}

/// Generate a hostname/path-safe token without a public service or PRNG
/// dependency. Time, process id, and a process-wide counter are mixed; the
/// counter guarantees uniqueness even if the clock repeats.
fn make_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let sequence = TOKEN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let seed = nanos ^ sequence.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ pid.rotate_left(17);
    let high = splitmix64(seed);
    let low = splitmix64(seed ^ 0xD6E8_FEB8_6659_FD93);
    format!("{high:016x}{:08x}", (low >> 32) as u32)
}

fn looks_like_token(text: &str) -> bool {
    (16..=64).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn token_from_path(target: &str) -> Option<String> {
    let target = target.split(['?', '#']).next().unwrap_or(target);
    let path = if let Some(rest) = target.strip_prefix("http://") {
        rest.find('/').map(|index| &rest[index..]).unwrap_or("/")
    } else if let Some(rest) = target.strip_prefix("https://") {
        rest.find('/').map(|index| &rest[index..]).unwrap_or("/")
    } else {
        target
    };
    path.split('/')
        .find(|segment| looks_like_token(segment))
        .map(|segment| segment.to_ascii_lowercase())
}

fn token_from_host(host: &str) -> Option<String> {
    let host = host.trim();
    if host.starts_with('[') {
        return None; // IPv6 literal, not a generated DNS label
    }
    let first = host.split('.').next().unwrap_or(host);
    let first = first.split(':').next().unwrap_or(first);
    if looks_like_token(first) {
        Some(first.to_ascii_lowercase())
    } else {
        None
    }
}

fn preview_text(text: &str, limit: usize) -> String {
    let mut output = String::new();
    for (index, character) in text.chars().enumerate() {
        if index >= limit {
            output.push_str("...");
            break;
        }
        output.push(character);
    }
    output
}

// ---------------------------------------------------------------------------
// Tests: parser and token determinism.
// ---------------------------------------------------------------------------

/// Burp's interaction time (burp.Zukx.ZL, used by the interaction record
/// burp.Zem2): `yyyy-MMM-dd HH:mm:ss.SSS z` in UTC. Interactions are kept
/// to the second, so the milliseconds are `.000`.
pub fn interaction_time(unix_secs: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y}-{}-{d:02} {:02}:{:02}:{:02}.000 UTC",
        MONTHS[(m - 1) as usize],
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// What "Copy to clipboard" copies: the full payload host, or only its
/// first label when the server location is left out.
pub fn payload_text(dns_name: &str, include_server: bool) -> String {
    if include_server {
        dns_name.to_string()
    } else {
        dns_name.split('.').next().unwrap_or("").to_string()
    }
}

/// The "Collaborator server:" label: the polled domain, the loopback
/// listeners, or nothing configured.
pub fn server_label(remote: Option<&str>, listeners_running: bool) -> String {
    match remote {
        Some(d) => format!("*.{d}"),
        None if listeners_running => "loopback listeners (127.0.0.1)".into(),
        None => "not configured".into(),
    }
}

/// The Description tab of one interaction.
pub fn describe(i: &Interaction) -> String {
    let what = match i.kind() {
        InteractionKind::Http => "an HTTP request",
        InteractionKind::Dns => "a DNS lookup",
        InteractionKind::Smtp => "an SMTP connection",
    };
    format!(
        "The Collaborator server received {what} for the payload {}. The request was received from IP address {} at {}.",
        i.token.clone().unwrap_or_default(),
        i.source,
        interaction_time(i.at)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #34: the HTTP listener's read failures are typed and read as they
    /// always did.
    #[test]
    fn http_read_errors_are_typed_and_keep_their_text() {
        use std::io::Write;
        let texts = [
            (
                HttpReadError::Closed,
                "connection closed before the request completed",
            ),
            (HttpReadError::TooLarge(10), "HTTP request exceeds 10 bytes"),
            (
                HttpReadError::Malformed("bad".into()),
                "malformed HTTP request: bad",
            ),
            (
                HttpReadError::ListenerStopped,
                "listener stopped while reading the request",
            ),
            (
                HttpReadError::Timeout,
                "timed out waiting for the HTTP request",
            ),
            (HttpReadError::Read("x".into()), "HTTP read failed: x"),
        ];
        for (error, text) in texts {
            assert_eq!(error.to_string(), text);
        }
        // Over a socket: the peer closes, or sends something that is not HTTP.
        let capture = CaptureShared::new(Arc::new(InteractionLog::new()));
        let read = |bytes: &'static [u8]| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let peer = std::thread::spawn(move || {
                let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
                let _ = client.write_all(bytes);
            });
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let result = read_http_request(&mut stream, &capture);
            peer.join().unwrap();
            result
        };
        assert_eq!(read(b"").err(), Some(HttpReadError::Closed));
        assert!(matches!(
            read(b"\x00\x01 not http\r\n\r\n").err(),
            Some(HttpReadError::Malformed(_))
        ));
        assert!(read(b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n").is_ok());
    }

    /// A hostile DNS client must not be able to panic the listener.
    #[test]
    fn dns_query_parser_never_panics_on_random_packets() {
        bolero::check!().for_each(|packet: &[u8]| {
            if let Ok(query) = parse_dns_query(packet) {
                let _ = build_dns_response(&query);
            }
        });
    }

    /// Nor may a hostile HTTP client panic the HTTP listener's parser.
    #[test]
    fn http_request_parser_never_panics_on_random_bytes() {
        bolero::check!().for_each(|bytes: &[u8]| {
            let _ = parse_http_request(bytes);
            let _ = decode_chunked_body(bytes);
        });
    }

    fn dns_lookup() -> InteractionDetail {
        InteractionDetail::Dns(DnsInteraction {
            qname: "x".into(),
            qtype: 1,
            raw_query: Vec::new(),
        })
    }

    /// Review finding 14: an interaction is matched once.
    #[test]
    fn unmatched_interactions_are_handed_out_once_and_in_order() {
        let log = InteractionLog::new();
        let record = |token: Option<&str>| {
            log.record(1, "s".into(), token.map(str::to_string), dns_lookup())
        };
        let first = [record(Some("a")), record(Some("b"))];
        record(None);
        let ids = |log: &InteractionLog| -> Vec<u64> {
            log.take_unmatched().iter().map(|i| i.id).collect()
        };
        assert_eq!(ids(&log), first);
        assert!(ids(&log).is_empty());
        let next = record(Some("a"));
        assert_eq!(ids(&log), [next]);
        assert_eq!(log.len(), 4, "the table keeps them");
    }

    /// #1785: red while the scanner read the table, which keeps 500.
    #[test]
    fn a_finding_is_raised_however_many_interactions_follow_in_one_poll() {
        for cleared in [false, true] {
            let st = CollaboratorState::new();
            let oob = crate::oob::OobState::default();
            let issue = webprobe_support::issues::ScanIssue::default();
            oob.register("probe".into(), None, issue);
            let record = |token: String| {
                st.log
                    .record_remote(unix_secs(), "192.0.2.1".into(), Some(token), dns_lookup());
            };
            record("probe".into());
            for n in 0..3_000 {
                record(format!("other{n}"));
            }
            assert_eq!(st.interaction_count(), MAX_INTERACTIONS);
            if cleared {
                st.clear_interactions();
            }
            let raised = oob.match_new(&st);
            assert_eq!(raised.len(), 1, "cleared: {cleared}");
            assert_eq!(raised[0].name, "External service interaction (DNS)");
            // An extension's or a BCheck's payload is asked for later.
            assert_eq!(oob.observed_for(&["other0".to_string()]).len(), 1);
            assert!(oob.match_new(&st).is_empty(), "once");
        }
    }

    #[test]
    fn the_server_keeps_its_interactions_while_many_wait_to_be_matched() {
        let log = InteractionLog::new();
        let poll = || log.poll_unless_behind(|| Ok::<_, String>(vec![()]));
        for n in 0..HOLD_POLL_AT {
            assert_eq!(poll().unwrap().len(), 1, "{n} wait");
            log.record_remote(1, "s".into(), Some("t".into()), dns_lookup());
        }
        assert!(poll().unwrap().is_empty(), "not asked");
        assert_eq!(log.take_unmatched().len(), HOLD_POLL_AT);
        assert_eq!(poll().unwrap().len(), 1, "asked again");
    }

    /// Nobody matches: the local listeners cannot fill the memory. One
    /// response of the server is kept whole all the same.
    #[test]
    fn only_local_interactions_are_bounded_while_nobody_matches() {
        let log = InteractionLog::new();
        for _ in 0..MAX_LOCAL_UNMATCHED + 5 {
            log.record(1, "s".into(), Some("t".into()), dns_lookup());
        }
        log.record_remote(1, "s".into(), Some("r".into()), dns_lookup());
        let waiting = log.take_unmatched();
        assert_eq!(waiting.len(), MAX_LOCAL_UNMATCHED + 1);
        assert_eq!(waiting.last().unwrap().token.as_deref(), Some("r"));
    }

    use std::collections::HashSet;

    #[test]
    fn background_registration_reports_failure_without_blocking() {
        let mut st = CollaboratorState::new();
        let t0 = std::time::Instant::now();
        st.start_remote_in_background(
            "127.0.0.1:1",
            webprobe_upstream::upstream::UpstreamConfig::default(),
        );
        assert!(t0.elapsed() < Duration::from_millis(100), "returns at once");
        assert!(st.is_registering());
        let outcome = loop {
            if let Some(o) = st.finish_registration() {
                break o;
            }
            assert!(t0.elapsed() < Duration::from_secs(30), "no outcome");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(
            outcome.unwrap_err().to_string().contains("connect"),
            "a refused port is reported"
        );
        assert!(!st.is_registering() && st.remote_server().is_none());
    }

    #[test]
    fn retention_drops_old_interactions_and_poll_interval_is_clamped() {
        let st = CollaboratorState::new();
        let now = unix_secs();
        let dns = || {
            InteractionDetail::Dns(DnsInteraction {
                qname: "x".into(),
                qtype: 1,
                raw_query: Vec::new(),
            })
        };
        st.log.record(now - 600, "1.1.1.1".into(), None, dns());
        st.log.record(now, "2.2.2.2".into(), None, dns());
        assert_eq!(st.interactions().len(), 2, "kept with no retention");
        let (seen, both) = st.interactions_since(0).expect("not seen yet");
        assert_eq!(both.len(), 2);
        assert!(st.interactions_since(seen).is_none(), "nothing changed");
        st.set_retention_secs(60);
        let (seen, one) = st.interactions_since(seen).expect("one has expired");
        assert_eq!(one.len(), 1);
        st.clear_interactions();
        assert_eq!(st.interactions_since(seen).unwrap().1.len(), 0);
        st.log.record(now, "2.2.2.2".into(), None, dns());
        let left = st.interactions();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].source, "2.2.2.2");
        assert_eq!(st.poll_secs(), DEFAULT_POLL_SECS);
        st.set_poll_secs(0);
        assert_eq!(st.poll_secs(), 1);
        st.set_poll_secs(99_999);
        assert_eq!(st.poll_secs(), 3600);
    }

    #[test]
    fn http_get_captures_method_path_and_headers() {
        let raw = b"GET /abc HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nX-Test: yes\r\n\r\n";
        let parsed = parse_http_request(raw).expect("GET should parse");
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.target, "/abc");
        assert_eq!(parsed.version, "HTTP/1.1");
        assert_eq!(parsed.header("x-test"), Some("yes"));
        assert!(parsed.body.is_empty());
    }

    #[test]
    fn http_post_captures_declared_body() {
        let raw = b"POST /token HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        let parsed = parse_http_request(raw).expect("POST should parse");
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.body, b"hello");
    }

    #[test]
    fn http_incomplete_body_is_incomplete() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc";
        assert!(matches!(
            parse_http_request(raw),
            Err(HttpParseError::Incomplete(_))
        ));
    }

    #[test]
    fn http_chunked_body_is_decoded() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                    5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let parsed = parse_http_request(raw).expect("chunked body should parse");
        assert_eq!(parsed.body, b"hello world");
    }

    #[test]
    fn http_rejects_malformed_request_line_and_oversized_body() {
        assert!(matches!(
            parse_http_request(b"GET\r\n\r\n"),
            Err(HttpParseError::Malformed(_))
        ));
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n";
        assert!(matches!(
            parse_http_request(raw),
            Err(HttpParseError::Malformed(_))
        ));
    }

    #[test]
    fn http_token_can_come_from_path_or_host() {
        let token = "0123456789abcdef01234567";
        assert_eq!(
            token_from_path(&format!("/{token}/callback?x=1")),
            Some(token.to_string())
        );
        assert_eq!(
            token_from_host(&format!("{token}.local:8090")),
            Some(token.to_string())
        );
        assert_eq!(token_from_host("127.0.0.1:8090"), None);
    }

    fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut packet = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.').filter(|label| !label.is_empty()) {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet
    }

    #[test]
    fn dns_query_parses_and_a_query_gets_loopback_answer() {
        let packet = dns_query("0123456789abcdef01234567.local", 1);
        let parsed = parse_dns_query(&packet).expect("DNS query should parse");
        assert_eq!(parsed.qname, "0123456789abcdef01234567.local");
        assert_eq!(parsed.qtype, 1);
        assert_eq!(parsed.qclass, 1);
        assert_eq!(
            dns_token(&parsed.labels),
            Some("0123456789abcdef01234567".to_string())
        );

        let response = build_dns_response(&parsed);
        assert_eq!(&response[0..2], &packet[0..2]);
        assert_eq!(response[2] & 0x80, 0x80);
        assert_eq!(response[3] & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
        assert_eq!(&response[response.len() - 4..], &[127, 0, 0, 1]);
    }

    #[test]
    fn dns_non_a_query_gets_no_answer() {
        let packet = dns_query("0123456789abcdef01234567.local", 28);
        let parsed = parse_dns_query(&packet).expect("AAAA query should parse");
        let response = build_dns_response(&parsed);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(response[3] & 0x0F, 0);
    }

    #[test]
    fn dns_truncation_and_pointer_loops_are_rejected() {
        assert!(matches!(
            parse_dns_query(&[0u8; 5]),
            Err(DnsParseError::Incomplete(_))
        ));

        let mut packet = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        packet.extend_from_slice(&[0xC0, 0x0C]); // points at itself
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        assert!(matches!(
            parse_dns_query(&packet),
            Err(DnsParseError::Malformed(_))
        ));
    }

    #[test]
    fn generated_tokens_are_unique_and_safe() {
        let mut seen = HashSet::new();
        for _ in 0..512 {
            let token = make_token();
            assert_eq!(token.len(), 24);
            assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert!(seen.insert(token));
        }
    }

    #[test]
    fn interaction_rows_show_burp_time_payload_and_description() {
        assert_eq!(interaction_time(0), "1970-Jan-01 00:00:00.000 UTC");
        assert_eq!(
            interaction_time(1_795_000_000),
            "2026-Nov-18 11:06:40.000 UTC"
        );
        assert_eq!(
            interaction_time(951_782_400),
            "2000-Feb-29 00:00:00.000 UTC",
            "leap day"
        );
        assert_eq!(payload_text("abc123.oast.fun", true), "abc123.oast.fun");
        assert_eq!(payload_text("abc123.oast.fun", false), "abc123");
        assert_eq!(server_label(Some("oast.fun"), true), "*.oast.fun");
        assert_eq!(server_label(None, true), "loopback listeners (127.0.0.1)");
        assert_eq!(server_label(None, false), "not configured");
        let i = Interaction {
            id: 1,
            at: 0,
            source: "10.0.0.5".into(),
            token: Some("abc123".into()),
            detail: InteractionDetail::Dns(DnsInteraction {
                qname: "abc123.oast.fun".into(),
                qtype: 1,
                raw_query: Vec::new(),
            }),
        };
        assert_eq!(
            describe(&i),
            "The Collaborator server received a DNS lookup for the payload abc123. The request was received from IP address 10.0.0.5 at 1970-Jan-01 00:00:00.000 UTC."
        );
    }

    /// A scripted client for `smtp_session`: reads come from `input`,
    /// replies collect in `output`.
    struct Script {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn run_smtp(input: &[u8]) -> (Vec<SmtpMessage>, String) {
        let mut script = Script {
            input: std::io::Cursor::new(input.to_vec()),
            output: Vec::new(),
        };
        let mut got = Vec::new();
        smtp_session(&mut script, &AtomicBool::new(true), |m| got.push(m));
        (got, String::from_utf8_lossy(&script.output).into_owned())
    }

    /// F-05 (#1299): one relayed message is one interaction, with the
    /// envelope, the transcript and the payload id of the recipient domain.
    #[test]
    fn smtp_session_records_a_relayed_message_with_its_payload_id() {
        let id = "0123456789abcdef01234567";
        let (got, replies) = run_smtp(
            format!(
                "EHLO relay.test\r\nMAIL FROM:<app@target.test> SIZE=10\r\nRCPT TO:<x@{id}.collab.test>\r\nDATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(got.len(), 1, "{replies}");
        assert_eq!(got[0].from, "app@target.test");
        assert_eq!(got[0].rcpt, [format!("x@{id}.collab.test")]);
        assert!(got[0].conversation.contains("Subject: hi"));
        assert_eq!(smtp_token(&got[0]).as_deref(), Some(id));
        let codes: Vec<&str> = replies.lines().map(|l| &l[..3]).collect();
        assert_eq!(codes, ["220", "250", "250", "250", "354", "250", "221"]);
    }

    /// The id can also come from the message when the envelope does not
    /// carry it; an envelope the client abandons still counts; unknown
    /// verbs get 502; bare LF lines work; garbage never panics.
    #[test]
    fn smtp_session_edge_cases() {
        let id = "fedcba9876543210fedcba98";
        let (got, _) = run_smtp(
            format!(
                "HELO h\nMAIL FROM:<a@b>\nRCPT TO:<root@localhost>\nDATA\nBcc: x@{id}.oob.test\n.\n"
            )
            .as_bytes(),
        );
        assert_eq!(got.len(), 1);
        assert_eq!(smtp_token(&got[0]).as_deref(), Some(id));
        let (got, replies) = run_smtp(b"HELO h\r\nVRFY x\r\nMAIL FROM:<a@b>\r\n");
        assert!(replies.contains("502 "), "{replies}");
        assert_eq!(got.len(), 1, "abandoned envelope");
        assert_eq!(smtp_token(&got[0]), None);
        let (got, _) = run_smtp(b"EHLO h\r\nNOOP\r\nQUIT\r\n");
        assert!(got.is_empty(), "no envelope, no interaction");
        let (_, replies) = run_smtp(&vec![b'a'; SMTP_LINE_MAX + 10]);
        assert!(replies.contains("500 Line too long"), "{replies}");
        bolero::check!().for_each(|bytes: &[u8]| {
            let _ = run_smtp(bytes);
        });
    }

    /// The listener on a real loopback socket feeds the shared log, so the
    /// interaction shows up beside HTTP and DNS ones, and stops on request.
    #[test]
    fn smtp_listener_records_into_the_shared_log() {
        let mut state = CollaboratorState::new();
        let port = state.start_smtp_on(0).expect("binds");
        assert!(state.smtp.is_running());
        let id = state.generate_payload().token;
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut line = [0u8; 256];
        let _ = client.read(&mut line).unwrap();
        client
            .write_all(
                format!("HELO t\r\nMAIL FROM:<a@b>\r\nRCPT TO:<z@{id}.local>\r\nDATA\r\nhi\r\n.\r\nQUIT\r\n")
                    .as_bytes(),
            )
            .unwrap();
        let mut rest = Vec::new();
        let _ = client.read_to_end(&mut rest);
        let deadline = Instant::now() + Duration::from_secs(5);
        while state.interaction_count() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        let all = state.interactions();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].kind(), InteractionKind::Smtp);
        assert_eq!(all[0].token.as_deref(), Some(id.as_str()));
        assert!(all[0].headline().starts_with("MAIL FROM a@b"));
        state.stop_all();
        assert!(!state.smtp.is_running());
    }
}
