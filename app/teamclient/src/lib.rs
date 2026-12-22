//! The team-server client (F-26, design section 9): REST POSTs for
//! mutations, one SSE stream per project for the live feed. A client
//! renders only server-sequenced state (R2): an op takes effect from the
//! server's sequenced record, never from a local guess, and a dropped
//! feed reconnects with `since=<seq>` to replay the gap.
//!
//! Phase 1 is online-only: when the server cannot be reached the calls
//! here fail and the UI disables the annotation controls with the reason
//! shown; there is no offline edit queue.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

// Re-exported so the desktop root crate needs only this crate: the op
// shapes are the server's.
pub use webprobe_teamserver::ops;
use webprobe_teamserver::ops::{Annotation, OpRecord, OpRequest, ProjectRuntime};

/// Loopback connects fail fast; there is no WAN in phase 1.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The server's keepalive comment arrives every 25s; 35s of silence
/// means the feed is stuck and is reopened.
const READ_TIMEOUT: Duration = Duration::from_secs(35);
/// Response head cap, mirroring the server's MAX_HEAD_BYTES.
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// Bodies are project snapshots, bounded by the server's 64 MiB upload
/// cap, plus headroom for the document envelope.
const MAX_RESPONSE_BYTES: usize = 96 * 1024 * 1024;

/// A fresh op id for an OpRequest (the R2 idempotency key). Identity of
/// everything else - comment uuids, sequence numbers - is the server's
/// (section 4, D1).
pub fn new_op_id() -> String {
    webprobe_support::ids::new_item_uuid()
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot reach the team server at {address}: {reason}")]
    Connect { address: String, reason: String },
    #[error("the team server connection failed: {0}")]
    Io(String),
    #[error("the team server answered {status}: {message}")]
    Http { status: u16, message: String },
    #[error("the team server's answer did not parse: {0}")]
    Parse(String),
}

fn io_error(context: &'static str) -> impl Fn(std::io::Error) -> ClientError {
    move |e| ClientError::Io(format!("{context}: {e}"))
}

/// A connection to the server: plain TCP, or TLS over it.
trait Conn: Read + Write + Send {}
impl<T: Read + Write + Send> Conn for T {}

/// One HTTP/1.1 response (`Connection: close`: the server writes and
/// closes, so the body runs to EOF).
struct RawResponse {
    status: u16,
    body: Vec<u8>,
}

/// What follow_events reports: one server-sequenced op, or a wholesale
/// state replacement after the server said the requested range was
/// compacted away (R2).
pub enum Feed {
    Op(OpRecord),
    Resync(ProjectRuntime),
}

/// A bearer-token client of one team server. Cheap to clone: the
/// address and token are the whole state.
#[derive(Clone)]
pub struct TeamClient {
    address: String,
    token: String,
    /// The TLS client config for an `https://` address (default: the
    /// public roots plus WEBPROBE_EXTRA_CA).
    tls_config: Option<std::sync::Arc<rustls::ClientConfig>>,
}

impl TeamClient {
    pub fn new(address: impl Into<String>, token: impl Into<String>) -> Self {
        TeamClient {
            address: address.into(),
            token: token.into(),
            tls_config: None,
        }
    }

    /// Check an `https://` server's certificate with `config` instead of
    /// the public roots and WEBPROBE_EXTRA_CA (a pinned private CA).
    pub fn with_tls_config(mut self, config: std::sync::Arc<rustls::ClientConfig>) -> Self {
        self.tls_config = Some(config);
        self
    }

    /// Whether the address asks for TLS (`https://host:port`).
    fn tls(&self) -> bool {
        self.address.trim().starts_with("https://")
    }

    /// `host:port`, without any scheme or trailing slash: the Host header
    /// and what is connected to.
    fn authority(&self) -> &str {
        let a = self.address.trim();
        a.strip_prefix("https://")
            .or_else(|| a.strip_prefix("http://"))
            .unwrap_or(a)
            .trim_end_matches('/')
    }

    fn socket(&self) -> Result<Box<dyn Conn>, ClientError> {
        let connect_error = |reason: String| ClientError::Connect {
            address: self.address.clone(),
            reason,
        };
        let authority = self.authority();
        let addrs: Vec<std::net::SocketAddr> = authority
            .to_socket_addrs()
            .map(Iterator::collect)
            .unwrap_or_default();
        if addrs.is_empty() {
            return Err(connect_error(
                "expected an address such as 127.0.0.1:8722 or https://team.example:8722"
                    .to_string(),
            ));
        }
        // Every address the name resolves to, in order: "localhost" is often
        // ::1 first while the server listens on 127.0.0.1 only.
        let mut last = None;
        let mut stream = None;
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let stream =
            stream.ok_or_else(|| connect_error(last.map(|e| e.to_string()).unwrap_or_default()))?;
        let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
        if !self.tls() {
            return Ok(Box::new(stream));
        }
        // The server's certificate is checked against the public roots and
        // any private CA in WEBPROBE_EXTRA_CA.
        let host = authority
            .rsplit_once(':')
            .map_or(authority, |(h, _)| h)
            .trim_start_matches('[')
            .trim_end_matches(']');
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| connect_error(format!("bad server name {host}: {e}")))?;
        let config = match &self.tls_config {
            Some(config) => config.clone(),
            None => webprobe_support::tls::verified_service_config()
                .map_err(|e| connect_error(e.to_string()))?,
        };
        let conn = rustls::ClientConnection::new(config, name)
            .map_err(|e| connect_error(e.to_string()))?;
        Ok(Box::new(rustls::StreamOwned::new(conn, stream)))
    }

    /// One request, one response. The server speaks HTTP/1.1 with
    /// `Connection: close`, so the body is everything to EOF.
    fn call(&self, method: &str, path: &str, body: &[u8]) -> Result<RawResponse, ClientError> {
        let mut stream = self.socket()?;
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.authority(),
            self.token,
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .map_err(io_error("write"))?;
        stream.write_all(body).map_err(io_error("write"))?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(ClientError::Io("the answer timed out".to_string()));
                }
                Err(e) => return Err(io_error("read")(e)),
            };
            raw.extend_from_slice(&chunk[..n]);
            if raw.len() > MAX_RESPONSE_BYTES {
                return Err(ClientError::Io(
                    "the answer exceeds the 96 MiB cap".to_string(),
                ));
            }
        }
        let head_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| ClientError::Parse("no header terminator in the answer".to_string()))?;
        if head_end > MAX_HEAD_BYTES {
            return Err(ClientError::Parse(
                "the answer head is oversized".to_string(),
            ));
        }
        let head = String::from_utf8_lossy(&raw[..head_end]);
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| ClientError::Parse(format!("no status line in {head:?}")))?;
        Ok(RawResponse {
            status,
            body: raw[head_end + 4..].to_vec(),
        })
    }

    fn call_json(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<serde_json::Value, ClientError> {
        let response = self.call(method, path, body)?;
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|e| ClientError::Parse(e.to_string()))?;
        if !(200..300).contains(&response.status) {
            let message = value["error"]
                .as_str()
                .unwrap_or("unknown error")
                .to_string();
            return Err(ClientError::Http {
                status: response.status,
                message,
            });
        }
        Ok(value)
    }

    /// `GET /v1/team/projects`: the raw projects value (the server's
    /// listing shape; the chooser reads the fields it needs).
    pub fn list_projects(&self) -> Result<serde_json::Value, ClientError> {
        let value = self.call_json("GET", "/v1/team/projects", &[])?;
        Ok(value["projects"].clone())
    }

    /// `GET /v1/team/projects/{id}/audit` (design section 7): a page of the
    /// project's audit records. `query` is the query string without the
    /// `?` (filters `user`, `op`, `item`; paging `after`, `limit`).
    pub fn audit(&self, project_id: &str, query: &str) -> Result<serde_json::Value, ClientError> {
        let path = if query.is_empty() {
            format!("/v1/team/projects/{project_id}/audit")
        } else {
            format!("/v1/team/projects/{project_id}/audit?{query}")
        };
        self.call_json("GET", &path, &[])
    }

    /// `GET /v1/team/projects/{id}/export?include=audit` (admins): the
    /// export bundle, the stored snapshot plus the full audit log, so a
    /// leaving project takes its history with it (design section 7).
    pub fn export_with_audit(&self, project_id: &str) -> Result<serde_json::Value, ClientError> {
        self.call_json(
            "GET",
            &format!("/v1/team/projects/{project_id}/export?include=audit"),
            &[],
        )
    }

    /// One annotation op, sequenced by the server (R2). The returned
    /// record is the state to render; a retried op_id returns the
    /// sequenced op instead of applying twice.
    /// Post one op and return the server's sequenced record (R2). This is
    /// the thin API for a UI that keeps its own seeded runtime: apply the
    /// returned record to that runtime; the feed's redelivery of the same
    /// record folds idempotently.
    pub fn post_op(&self, project_id: &str, op: &OpRequest) -> Result<OpRecord, ClientError> {
        let body = serde_json::to_vec(op).map_err(|e| ClientError::Parse(e.to_string()))?;
        let value = self.call_json(
            "POST",
            &format!("/v1/team/projects/{project_id}/ops"),
            &body,
        )?;
        serde_json::from_value(value["op"].clone()).map_err(|e| ClientError::Parse(e.to_string()))
    }

    /// Attach to a project (section 9): the server's snapshot replaces
    /// client state wholesale - there is no merge. The caller must have
    /// closed any local project first (R8).
    pub fn attach(&self, project_id: &str) -> Result<Attached, ClientError> {
        let snapshot = self.call(
            "GET",
            &format!("/v1/team/projects/{project_id}/snapshot"),
            &[],
        )?;
        if snapshot.status != 200 {
            let value: serde_json::Value = serde_json::from_slice(&snapshot.body)
                .map_err(|e| ClientError::Parse(e.to_string()))?;
            let message = value["error"]
                .as_str()
                .unwrap_or("unknown error")
                .to_string();
            return Err(ClientError::Http {
                status: snapshot.status,
                message,
            });
        }
        let state = self.call_json(
            "GET",
            &format!("/v1/team/projects/{project_id}/annotations"),
            &[],
        )?;
        let seq = serde_json::from_value(state["seq"].clone())
            .map_err(|e| ClientError::Parse(e.to_string()))?;
        let annotations = serde_json::from_value(state["annotations"].clone())
            .map_err(|e| ClientError::Parse(e.to_string()))?;
        let runtime = ProjectRuntime {
            seq,
            annotations,
            ..Default::default()
        };
        Ok(Attached {
            client: self.clone(),
            project_id: project_id.to_string(),
            runtime,
            snapshot: snapshot.body,
        })
    }
}

/// A team session: the server's snapshot plus the annotation state,
/// kept current by applying sequenced ops from responses and the feed.
pub struct Attached {
    client: TeamClient,
    project_id: String,
    runtime: ProjectRuntime,
    snapshot: Vec<u8>,
}

impl Attached {
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// The sequenced state this session reflects (seq, items,
    /// annotations). A UI seeds its own copy with state_clone() and keeps
    /// it current from the feed and its own posts.
    pub fn runtime(&self) -> &ProjectRuntime {
        &self.runtime
    }

    /// The sequence the local state reflects; the feed reconnects with
    /// `since=` this value (R2).
    pub fn seq(&self) -> u64 {
        self.runtime.seq
    }

    pub fn annotations(&self) -> &std::collections::BTreeMap<String, Annotation> {
        &self.runtime.annotations
    }

    /// The project document as the server stores it (the on-disk
    /// header form): loaded wholesale, never merged (R8).
    pub fn snapshot_bytes(&self) -> &[u8] {
        &self.snapshot
    }

    /// Apply a server-sequenced record. Folding is idempotent on
    /// comment identity, so the same record arriving from a POST
    /// response and again from the feed changes nothing twice.
    pub fn apply(&mut self, record: &OpRecord) {
        ops::commit(&mut self.runtime, record);
    }

    fn send(&mut self, op: OpRequest) -> Result<OpRecord, ClientError> {
        let record = self.client.post_op(&self.project_id, &op)?;
        self.apply(&record);
        Ok(record)
    }

    pub fn add_comment(&mut self, item_uuid: &str, body: &str) -> Result<OpRecord, ClientError> {
        self.send(OpRequest::AddComment {
            item_uuid: item_uuid.to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            body: body.to_string(),
        })
    }

    pub fn edit_comment(
        &mut self,
        item_uuid: &str,
        comment_uuid: &str,
        body: &str,
    ) -> Result<OpRecord, ClientError> {
        self.send(OpRequest::EditComment {
            item_uuid: item_uuid.to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            comment_uuid: comment_uuid.to_string(),
            body: body.to_string(),
        })
    }

    pub fn delete_comment(
        &mut self,
        item_uuid: &str,
        comment_uuid: &str,
    ) -> Result<OpRecord, ClientError> {
        self.send(OpRequest::DeleteComment {
            item_uuid: item_uuid.to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            comment_uuid: comment_uuid.to_string(),
        })
    }

    pub fn set_highlight(
        &mut self,
        item_uuid: &str,
        highlight: Option<&str>,
    ) -> Result<OpRecord, ClientError> {
        self.send(OpRequest::SetHighlight {
            item_uuid: item_uuid.to_string(),
            op_id: webprobe_support::ids::new_item_uuid(),
            highlight: highlight.map(str::to_string),
        })
    }

    /// Replace the local state wholesale from the server: the resync
    /// path when the feed says a requested range was compacted away
    /// (R2), and the reconnect baseline after any gap.
    pub fn resync(&mut self) -> Result<(), ClientError> {
        let fresh = self.client.attach(&self.project_id)?;
        self.runtime = fresh.runtime;
        self.snapshot = fresh.snapshot;
        Ok(())
    }

    /// Follow the live feed, applying every op and passing it to
    /// `on_op`; the follow ends when `on_op` returns false. A dropped
    /// connection is reopened with `since=<seq>` (R2); a stuck feed
    /// (35s without even a keepalive) is reopened too. A resync event
    /// reloads wholesale. A refused reconnect ends the follow with
    /// `ClientError::Connect` - the online-only rule (section 9) leaves
    /// retry policy to the caller.
    pub fn follow(&mut self, mut on_op: impl FnMut(&OpRecord) -> bool) -> Result<(), ClientError> {
        self.follow_events(|event| match event {
            Feed::Op(record) => on_op(record),
            Feed::Resync(_) => true,
        })
    }

    /// follow, plus the resync moments: a UI holding its own seeded state
    /// (Sequencer) must replace it wholesale when the server compacts the
    /// requested range away, not just keep following (R2).
    pub fn follow_events(
        &mut self,
        mut on_event: impl FnMut(&Feed) -> bool,
    ) -> Result<(), ClientError> {
        loop {
            if !self.follow_once(&mut on_event)? {
                return Ok(());
            }
        }
    }

    /// One feed connection. Returns Ok(true) to reconnect (a drop, a
    /// stall, or a handled resync) and Ok(false) when `on_event` stopped
    /// the follow.
    fn follow_once(
        &mut self,
        on_event: &mut impl FnMut(&Feed) -> bool,
    ) -> Result<bool, ClientError> {
        let mut stream = self.client.socket()?;
        let request = format!(
            "GET /v1/team/projects/{}/ops?since={} HTTP/1.1\r\nHost: {}\r\n\
             Authorization: Bearer {}\r\n\r\n",
            self.project_id,
            self.seq(),
            self.client.authority(),
            self.client.token
        );
        stream
            .write_all(request.as_bytes())
            .map_err(io_error("write"))?;
        let mut lines = BufReader::new(stream).lines();
        let status = match lines.next() {
            Some(Ok(line)) => line
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse::<u16>().ok())
                .ok_or_else(|| ClientError::Parse(format!("no status line in {line:?}")))?,
            Some(Err(e)) => return Err(io_error("read")(e)),
            None => return Err(ClientError::Parse("the feed closed at once".to_string())),
        };
        if status != 200 {
            // Read the error body to EOF, as in `call`.
            let mut rest = String::new();
            for line in lines.by_ref() {
                match line {
                    Ok(line) => {
                        rest.push_str(&line);
                        rest.push('\n');
                    }
                    Err(_) => break,
                }
            }
            let value: serde_json::Value =
                serde_json::from_str(&rest).map_err(|e| ClientError::Parse(e.to_string()))?;
            let message = value["error"]
                .as_str()
                .unwrap_or("unknown error")
                .to_string();
            return Err(ClientError::Http { status, message });
        }

        let mut event = String::new();
        let mut data = String::new();
        for line in lines {
            let line = match line {
                Ok(line) => line,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    // 35s without even a keepalive: reopen the feed.
                    return Ok(true);
                }
                // The server closed the connection: reopen it. A server
                // going down surfaces as Connect on the reconnect, which
                // ends the follow.
                Err(_) => return Ok(true),
            };
            if let Some(value) = line.strip_prefix("event: ") {
                event = value.to_string();
            } else if let Some(value) = line.strip_prefix("data: ") {
                data = value.to_string();
            } else if line.is_empty() {
                match event.as_str() {
                    "op" => {
                        let record: OpRecord = serde_json::from_str(&data)
                            .map_err(|e| ClientError::Parse(e.to_string()))?;
                        self.apply(&record);
                        if !on_event(&Feed::Op(record)) {
                            return Ok(false);
                        }
                    }
                    // The requested range was compacted: reload wholesale
                    // and reconnect from the fresh sequence (R2). A UI
                    // holding seeded state must be told.
                    "resync" => {
                        self.resync()?;
                        if !on_event(&Feed::Resync(self.runtime.state_clone())) {
                            return Ok(false);
                        }
                        return Ok(true);
                    }
                    // Keepalive comments and unknown events carry no data.
                    _ => {}
                }
                event.clear();
                data.clear();
            }
        }
        Ok(true)
    }
}

/// The one path every server-sequenced record takes into a UI-side
/// runtime (R2): records apply contiguously from seq+1, so a POST
/// response that lands before older feed records buffers instead of
/// applying early and letting the late records roll the state back.
/// Duplicates (seq at or below the current one) are already folded and
/// drop.
#[derive(Default)]
pub struct Sequencer {
    runtime: ProjectRuntime,
    pending: std::collections::BTreeMap<u64, OpRecord>,
}

impl Sequencer {
    /// Wrap a runtime seeded from the one attach
    /// (Attached::runtime().state_clone()).
    pub fn new(runtime: ProjectRuntime) -> Self {
        Sequencer {
            runtime,
            pending: std::collections::BTreeMap::new(),
        }
    }

    /// The state a UI renders.
    pub fn runtime(&self) -> &ProjectRuntime {
        &self.runtime
    }

    /// Offer one record, from the feed or from a POST response.
    pub fn push(&mut self, record: OpRecord) {
        if record.seq <= self.runtime.seq {
            return;
        }
        self.pending.insert(record.seq, record);
        self.drain();
    }

    /// Replace the state wholesale after a resync (R2). Buffered records
    /// at or below the new sequence drop; later ones apply as the feed's
    /// redelivery closes the gap.
    pub fn replace(&mut self, runtime: ProjectRuntime) {
        self.runtime = runtime;
        let floor = self.runtime.seq;
        self.pending.retain(|seq, _| *seq > floor);
        self.drain();
    }

    /// Apply every buffered record that continues the sequence.
    fn drain(&mut self) {
        while let Some(next) = self.pending.remove(&(self.runtime.seq + 1)) {
            ops::commit(&mut self.runtime, &next);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The HTTP plumbing against a canned answer, no server needed.
    #[test]
    fn call_reads_a_response_to_eof() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        webprobe_support::util::spawn_named("teamclient-stub", move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            // Read the request head; this client sends no body on GET.
            loop {
                let n = stream.read(&mut chunk).expect("read");
                request.extend_from_slice(&chunk[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&request).to_string();
            assert!(text.starts_with("GET /v1/team/projects HTTP/1.1"), "{text}");
            assert!(text.contains("Authorization: Bearer tok"), "{text}");
            let body = br#"{"projects": []}"#;
            let head = format!(
                concat!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
                    "Content-Length: {}\r\nConnection: close\r\n\r\n"
                ),
                body.len()
            );
            stream.write_all(head.as_bytes()).expect("write");
            stream.write_all(body).expect("write");
        });
        let client = TeamClient::new(addr.to_string(), "tok");
        let projects = client.list_projects().expect("list");
        assert_eq!(projects, serde_json::json!([]));

        // A stub that never answers trips the read timeout into Io.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        webprobe_support::util::spawn_named("teamclient-stub", move || {
            let (_stream, _) = listener.accept().expect("accept");
            // Hold the socket open without answering.
            let (_tx, rx) = std::sync::mpsc::channel::<()>();
            let _ = rx.recv();
        });
        let client = TeamClient::new(addr.to_string(), "tok");
        assert!(matches!(client.list_projects(), Err(ClientError::Io(_))));
    }

    /// Over TLS (#1466) the server binds a non-loopback-capable listener,
    /// the client checks its certificate against a private CA, and an
    /// attach and a post work; a client that does not trust the CA is
    /// refused at the handshake.
    #[test]
    fn a_client_talks_to_the_server_over_tls() {
        use std::sync::Arc;

        use webprobe_teamserver::{accounts, http, routes};

        let dir = test_dir("tls");
        let ana = accounts::add(&dir.join(accounts::ACCOUNTS_FILE_NAME), "ana").expect("add ana");
        let state = Arc::new(webprobe_teamserver::ServerState::new(dir.clone()));
        let mut data = webprobe_engine::project::ProjectData::new_project();
        let entry = webprobe_support::hist::HistEntry {
            item_uuid: Some("item-a".to_string()),
            ..Default::default()
        };
        data.history
            .push(webprobe_engine::project::ProjectHistory::from_entry(&entry));
        let created = routes::dispatch(
            &routes::IncomingRequest {
                method: "POST".to_string(),
                path: "/v1/team/projects".to_string(),
                headers: vec![
                    ("Host".to_string(), "127.0.0.1".to_string()),
                    ("Authorization".to_string(), format!("Bearer {ana}")),
                ],
                body: serde_json::to_vec(&data).expect("doc"),
            },
            &state,
        );
        let body: serde_json::Value = serde_json::from_slice(&created.body).expect("json");
        let id = body["project_id"].as_str().expect("id").to_string();

        // A private CA and a leaf for "localhost".
        let ca_key = rcgen::KeyPair::generate().expect("ca key");
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("ca");
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("params")
            .signed_by(&leaf_key, &ca, &ca_key)
            .expect("leaf");
        let server_config =
            webprobe_support::tls::server_config_from_pem(&leaf.pem(), &leaf_key.serialize_pem())
                .expect("server config");

        let listener = http::bind_tls("127.0.0.1:0".parse().expect("addr"), &dir).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        webprobe_support::util::spawn_named("teamclient-tls-serve", move || {
            http::accept_loop_tls(listener, state, server_config);
        });
        let trusting = webprobe_support::tls::verified_service_config_from(Some(&ca.pem()))
            .expect("client config");
        let address = format!("https://localhost:{port}");
        let client = TeamClient::new(address.clone(), ana.as_str()).with_tls_config(trusting);
        let listed = client.list_projects().expect("list over TLS");
        assert!(listed.to_string().contains(&id), "{listed}");
        let mut attached = client.attach(&id).expect("attach over TLS");
        attached
            .add_comment("item-a", "over tls")
            .expect("post over TLS");

        let untrusting = webprobe_support::tls::verified_service_config_from(None).expect("config");
        let stranger = TeamClient::new(address, ana.as_str()).with_tls_config(untrusting);
        assert!(matches!(stranger.list_projects(), Err(ClientError::Io(_))));
    }

    fn test_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("webprobe-teamclient-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    /// The phase-1 acceptance test (design section 10.1): a headless
    /// server plus two scripted clients; both annotate the same history
    /// item concurrently; they converge to identical server-sequenced
    /// state, and the audit log records who changed what.
    #[test]
    fn two_clients_annotate_the_same_item_and_converge() {
        use std::sync::{Arc, mpsc};

        use webprobe_teamserver::{accounts, http, routes, store};

        const TOTAL_OPS: u64 = 4;
        let dir = test_dir("accept");
        let ana = accounts::add(&dir.join(accounts::ACCOUNTS_FILE_NAME), "ana").expect("add ana");
        let boaz =
            accounts::add(&dir.join(accounts::ACCOUNTS_FILE_NAME), "boaz").expect("add boaz");
        let state = Arc::new(webprobe_teamserver::ServerState::new(dir.clone()));

        // The fixture upload: one history item, stamped at import (D1).
        let mut data = webprobe_engine::project::ProjectData::new_project();
        let entry = webprobe_support::hist::HistEntry {
            item_uuid: Some("item-a".to_string()),
            ..Default::default()
        };
        data.history
            .push(webprobe_engine::project::ProjectHistory::from_entry(&entry));
        let created = routes::dispatch(
            &routes::IncomingRequest {
                method: "POST".to_string(),
                path: "/v1/team/projects".to_string(),
                headers: vec![
                    ("Host".to_string(), "127.0.0.1".to_string()),
                    ("Authorization".to_string(), format!("Bearer {ana}")),
                ],
                body: serde_json::to_vec(&data).expect("doc"),
            },
            &state,
        );
        assert_eq!(
            created.status,
            201,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
        let body: serde_json::Value = serde_json::from_slice(&created.body).expect("json");
        let id = body["project_id"].as_str().expect("id").to_string();
        store::set_role(&dir, &id, "boaz", store::Role::Annotator).expect("role");

        let listener = http::bind("127.0.0.1:0".parse().expect("addr"), &dir).expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        webprobe_support::util::spawn_named("teamclient-accept-serve", move || {
            http::accept_loop(listener, state);
        });

        // Each user posts from one session and follows the feed from a
        // second; the followers render only server-sequenced state (R2).
        let mut ana_post = TeamClient::new(address.clone(), ana.as_str())
            .attach(&id)
            .expect("ana attach");
        let mut boaz_post = TeamClient::new(address.clone(), boaz.as_str())
            .attach(&id)
            .expect("boaz attach");
        let follow = |token: &str, name: &'static str| {
            let mut session = TeamClient::new(address.clone(), token)
                .attach(&id)
                .expect("follow attach");
            let (tx, rx) = mpsc::channel::<u64>();
            let handle = webprobe_support::util::spawn_named(name, move || {
                session
                    .follow(|record| {
                        let _ = tx.send(record.seq);
                        record.seq < TOTAL_OPS
                    })
                    .expect("follow");
                session
            });
            (handle, rx)
        };
        let (ana_follow, ana_seen) = follow(&ana, "teamclient-accept-ana");
        let (boaz_follow, boaz_seen) = follow(&boaz, "teamclient-accept-boaz");

        // Both annotate the same item concurrently.
        let boaz_ops = webprobe_support::util::spawn_named("teamclient-accept-ops", move || {
            boaz_post.add_comment("item-a", "from boaz").expect("post");
            boaz_post
                .set_highlight("item-a", Some("blue"))
                .expect("post");
        });
        ana_post.add_comment("item-a", "from ana").expect("post");
        ana_post.set_highlight("item-a", Some("red")).expect("post");
        boaz_ops.join().expect("ops");

        // Both followers converge, on the live feed alone.
        for rx in [&ana_seen, &boaz_seen] {
            let mut last = 0;
            while last < TOTAL_OPS {
                last = rx
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .expect("the feed stalls");
            }
        }
        let ana_state = ana_follow.join().expect("ana follow");
        let boaz_state = boaz_follow.join().expect("boaz follow");

        // Converge: identical state - same comments in the same order,
        // same highlight - and identical to the server's own answer.
        assert_eq!(ana_state.seq(), TOTAL_OPS);
        assert_eq!(boaz_state.seq(), TOTAL_OPS);
        assert_eq!(ana_state.annotations(), boaz_state.annotations());
        let server = TeamClient::new(address.clone(), ana.as_str())
            .attach(&id)
            .expect("server read");
        assert_eq!(server.annotations(), ana_state.annotations());
        let annotation = &ana_state.annotations()["item-a"];
        assert_eq!(annotation.comments.len(), 2);
        let mut bodies: Vec<(&str, &str)> = annotation
            .comments
            .iter()
            .map(|c| (c.author.as_str(), c.body.as_str()))
            .collect();
        bodies.sort();
        assert_eq!(bodies, [("ana", "from ana"), ("boaz", "from boaz")]);
        // Highlight is the one LWW field; both clients agree on the winner.
        assert!(matches!(
            annotation.highlight.as_deref(),
            Some("red") | Some("blue")
        ));

        // Audit: who changed what, with before/after values and a
        // monotonic, gap-free sequence (section 10.1.2), read over the wire
        // from the audit endpoint (slice 4) by the other member.
        let page = TeamClient::new(address.clone(), boaz.as_str())
            .audit(&id, "limit=500")
            .expect("audit");
        assert!(page["next"].is_null(), "one page holds it all");
        let records: Vec<serde_json::Value> = page["records"].as_array().expect("records").clone();
        let audit = page.to_string();
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record["seq"], (index + 1) as u64, "gap-free audit sequence");
        }
        assert_eq!(records[0]["op"], "import");
        let ops: Vec<&serde_json::Value> = records
            .iter()
            .filter(|record| record["op_seq"].is_u64())
            .collect();
        assert_eq!(ops.len(), TOTAL_OPS as usize, "{audit}");
        for (index, record) in ops.iter().enumerate() {
            assert_eq!(record["op_seq"], (index + 1) as u64);
            assert_eq!(record["item_uuid"], "item-a");
            assert_eq!(record["result"], "ok");
            let who = record["user"].as_str().expect("user");
            match record["op"].as_str().expect("op") {
                "add_comment" => {
                    let body = record["new"].as_str().expect("the after value");
                    assert_eq!(body, format!("from {who}"));
                }
                "set_highlight" => {
                    assert_eq!(record["field"], "highlight");
                    let new = record["new"].as_str().expect("the after value");
                    assert!(matches!(new, "red" | "blue"));
                }
                other => panic!("unexpected op {other}"),
            }
        }
        // The later highlight records the earlier one as its before value.
        let highlights: Vec<&&serde_json::Value> = ops
            .iter()
            .filter(|record| record["op"] == "set_highlight")
            .collect();
        assert_eq!(highlights.len(), 2);
        let before = highlights[1]["old"].as_str().expect("the before value");
        assert!(matches!(before, "red" | "blue"));
        assert_ne!(before, highlights[1]["new"].as_str().expect("new"));

        // The export bundle carries the same log, plus the export's own
        // record; only the admin (the uploader) may take it.
        let bundle = TeamClient::new(address.clone(), ana.as_str())
            .export_with_audit(&id)
            .expect("export bundle");
        let exported = bundle["audit"].as_array().expect("audit");
        assert_eq!(exported.len(), records.len() + 1);
        assert_eq!(exported.last().expect("last")["op"], "export");
        assert!(bundle["project"].as_str().is_some_and(|p| !p.is_empty()));
        match TeamClient::new(address, boaz.as_str()).export_with_audit(&id) {
            Err(ClientError::Http { status: 403, .. }) => {}
            other => panic!("a member who is not admin exports: {other:?}"),
        }
    }

    /// Regression for the desktop-attach review: the desktop first wired
    /// its UI state and its feed from two separate attaches, and an op
    /// sequenced between them (seq in (S1, S2]) never reached the UI. The
    /// fixed seam attaches ONCE, seeds the UI state from that attach, and
    /// follows the same session; the op posted in what used to be the gap
    /// must still arrive.
    #[test]
    fn an_op_posted_after_attach_reaches_the_seeded_ui_state() {
        use std::sync::{Arc, mpsc};

        use webprobe_teamserver::{accounts, http, routes};

        let dir = test_dir("gap");
        let ana = accounts::add(&dir.join(accounts::ACCOUNTS_FILE_NAME), "ana").expect("add ana");
        let state = Arc::new(webprobe_teamserver::ServerState::new(dir.clone()));
        let mut data = webprobe_engine::project::ProjectData::new_project();
        let entry = webprobe_support::hist::HistEntry {
            item_uuid: Some("item-a".to_string()),
            ..Default::default()
        };
        data.history
            .push(webprobe_engine::project::ProjectHistory::from_entry(&entry));
        let created = routes::dispatch(
            &routes::IncomingRequest {
                method: "POST".to_string(),
                path: "/v1/team/projects".to_string(),
                headers: vec![
                    ("Host".to_string(), "127.0.0.1".to_string()),
                    ("Authorization".to_string(), format!("Bearer {ana}")),
                ],
                body: serde_json::to_vec(&data).expect("doc"),
            },
            &state,
        );
        assert_eq!(
            created.status,
            201,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
        let body: serde_json::Value = serde_json::from_slice(&created.body).expect("json");
        let id = body["project_id"].as_str().expect("id").to_string();

        let listener = http::bind("127.0.0.1:0".parse().expect("addr"), &dir).expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        webprobe_support::util::spawn_named("teamclient-gap-serve", move || {
            http::accept_loop(listener, state);
        });

        // The desktop wiring: ONE attach. The UI state seeds from it and
        // the same session follows the feed; a second attach here is the
        // bug this test guards.
        let mut attached = TeamClient::new(address.clone(), ana.as_str())
            .attach(&id)
            .expect("attach");
        let mut ui = attached.runtime().state_clone();
        let (tx, rx) = mpsc::channel::<OpRecord>();
        let feed = webprobe_support::util::spawn_named("teamclient-gap-feed", move || {
            // Stop after the first op: the assertion below reads it.
            let _ = attached.follow(|record| {
                let _ = tx.send(record.clone());
                false
            });
        });

        // Another session posts right after our attach - the op the
        // double-attach wiring used to drop.
        TeamClient::new(address.clone(), ana.as_str())
            .attach(&id)
            .expect("other attach")
            .add_comment("item-a", "posted in the gap")
            .expect("post");
        let record = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the gap op reaches the feed");
        ops::commit(&mut ui, &record);
        let annotation = ui.annotations.get("item-a").expect("annotation");
        assert_eq!(
            annotation.comments.last().map(|c| c.body.as_str()),
            Some("posted in the gap")
        );
        assert_eq!(ui.seq, record.seq);
        feed.join().expect("feed");
    }

    /// Regression for the POST/feed ordering review: the desktop applies
    /// its own POST answer (seq N) at once; when the feed then delivers
    /// the queued seq N-1 over it, an EditComment or SetHighlight applied
    /// in arrival order rolls the newer value back. The Sequencer must
    /// converge on server order, not arrival order.
    #[test]
    fn an_out_of_order_delivery_converges_on_server_order() {
        let record = |seq: u64, user: &str, highlight: &str| OpRecord {
            seq,
            ts: seq,
            user: user.to_string(),
            op_id: format!("op-{seq}"),
            op: ops::LogOp::SetHighlight {
                item_uuid: "item-a".to_string(),
                highlight: Some(highlight.to_string()),
            },
        };
        let mut ui = Sequencer::new(ProjectRuntime::default());
        // Our POST answer (seq 2, red) lands before the feed's queued
        // seq 1 (the other client's blue).
        ui.push(record(2, "ana", "red"));
        assert_eq!(ui.runtime().seq, 0, "seq 2 buffers until seq 1 arrives");
        assert!(!ui.runtime().annotations.contains_key("item-a"));
        ui.push(record(1, "boaz", "blue"));
        assert_eq!(ui.runtime().seq, 2);
        assert_eq!(
            ui.runtime().annotations["item-a"].highlight.as_deref(),
            Some("red"),
            "server order, not arrival order"
        );
        // The feed's redelivery of our own POST folds away.
        ui.push(record(2, "ana", "red"));
        assert_eq!(ui.runtime().seq, 2);
    }

    /// Regression for the compaction review: the feed reconnects with a
    /// since= range the server has compacted away, the server answers
    /// resync, and the seeded UI state is replaced wholesale - an
    /// annotation deleted while the desktop was away is gone, not just
    /// continued.
    #[test]
    fn a_compacted_range_resyncs_the_seeded_state_wholesale() {
        use std::sync::{Arc, mpsc};

        use webprobe_teamserver::{accounts, http, routes, store};

        let dir = test_dir("resync");
        let ana = accounts::add(&dir.join(accounts::ACCOUNTS_FILE_NAME), "ana").expect("add ana");
        let state = Arc::new(webprobe_teamserver::ServerState::new(dir.clone()));
        let mut data = webprobe_engine::project::ProjectData::new_project();
        let entry = webprobe_support::hist::HistEntry {
            item_uuid: Some("item-a".to_string()),
            ..Default::default()
        };
        data.history
            .push(webprobe_engine::project::ProjectHistory::from_entry(&entry));
        let created = routes::dispatch(
            &routes::IncomingRequest {
                method: "POST".to_string(),
                path: "/v1/team/projects".to_string(),
                headers: vec![
                    ("Host".to_string(), "127.0.0.1".to_string()),
                    ("Authorization".to_string(), format!("Bearer {ana}")),
                ],
                body: serde_json::to_vec(&data).expect("doc"),
            },
            &state,
        );
        assert_eq!(
            created.status,
            201,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
        let body: serde_json::Value = serde_json::from_slice(&created.body).expect("json");
        let id = body["project_id"].as_str().expect("id").to_string();

        let listener = http::bind("127.0.0.1:0".parse().expect("addr"), &dir).expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        let server = Arc::clone(&state);
        webprobe_support::util::spawn_named("teamclient-resync-serve", move || {
            http::accept_loop(listener, server);
        });

        // A comment exists at seq 1; the desktop attaches after it, so
        // its seeded state shows the note and its feed asks since=1.
        let client = TeamClient::new(address.clone(), ana.as_str());
        let added = client
            .post_op(
                &id,
                &OpRequest::AddComment {
                    item_uuid: "item-a".to_string(),
                    op_id: new_op_id(),
                    body: "stale note".to_string(),
                },
            )
            .expect("post");
        let comment_uuid = match &added.op {
            ops::LogOp::AddComment { comment_uuid, .. } => comment_uuid.clone(),
            other => panic!("unexpected op {other:?}"),
        };
        let mut desktop = client.attach(&id).expect("attach");
        let mut ui = Sequencer::new(desktop.runtime().state_clone());
        assert_eq!(
            ui.runtime().annotations["item-a"].comments.len(),
            1,
            "the note shows before the outage"
        );

        // While the desktop's feed is down: the note is deleted (seq 2),
        // then the op log is compacted - simulated by removing the file,
        // which the next commit restarts at seq 3.
        let mut other = TeamClient::new(address.clone(), ana.as_str())
            .attach(&id)
            .expect("other attach");
        other
            .delete_comment("item-a", &comment_uuid)
            .expect("delete");
        let pdir = store::projects_dir(&dir).join(&id);
        std::fs::remove_file(ops::ops_log_path(&pdir)).expect("compact");
        other
            .set_highlight("item-a", Some("blue"))
            .expect("seq 3 restarts the log");
        // The live feed's backlog comes from the in-memory log (#1376), so
        // the compaction drops seq 1 and 2 there too.
        state
            .projects
            .lock()
            .get_mut(&id)
            .expect("loaded")
            .log
            .retain(|record| record.seq >= 3);

        // The desktop's feed reconnects with since=1: the range is
        // compacted, the server answers resync, the UI state is
        // replaced wholesale.
        let (tx, rx) = mpsc::channel::<ProjectRuntime>();
        let feed = webprobe_support::util::spawn_named("teamclient-resync-feed", move || {
            let _ = desktop.follow_events(|event| match event {
                Feed::Resync(runtime) => {
                    let _ = tx.send(runtime.state_clone());
                    false
                }
                Feed::Op(_) => panic!("a compacted range must resync, not replay"),
            });
        });
        let fresh = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the resync event");
        ui.replace(fresh);
        let annotation = &ui.runtime().annotations["item-a"];
        assert!(
            annotation.comments.iter().all(|c| c.deleted),
            "the note deleted while away is gone: {annotation:?}"
        );
        assert_eq!(annotation.highlight.as_deref(), Some("blue"));
        assert_eq!(ui.runtime().seq, 3);
        feed.join().expect("feed");
    }
}
