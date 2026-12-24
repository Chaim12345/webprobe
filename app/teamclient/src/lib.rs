//! The team-server client (F-26, design section 9): REST POSTs for
//! mutations, one SSE stream per project for the live feed. A client
//! renders only server-sequenced state (R2): an op takes effect from the
//! server's sequenced record, never from a local guess, and a dropped
//! feed reconnects with `since=<seq>` to replay the gap.
//!
//! Phase 1 is online-only: when the server cannot be reached the calls
//! here fail and the UI disables the annotation controls with the reason
//! shown; there is no offline edit queue. An op whose answer was lost can be
//! posted again as it was: the server knows its id.
//!
//! # Shared history
//!
//! Traffic recorded after the upload reaches the other members as
//! [`HistoryItem`]s. An item is identified by its `item_uuid`; the server
//! keeps the first item it sees under an identity and drops repeats, so
//! every call here is safe to retry. Wiring it into an application takes
//! three calls:
//!
//! 1. **Send.** When the local history gains rows, convert each with
//!    [`HistoryItem::from_entry`] (it needs the row's `item_uuid`; mint
//!    one with `webprobe_support::ids::new_item_uuid` first) and call
//!    [`TeamClient::push_history_all`]. It splits the rows into batches
//!    that fit the server's caps ([`history::MAX_HISTORY_BATCH_ITEMS`]
//!    items, [`history::MAX_HISTORY_BATCH_BYTES`] bytes a batch,
//!    [`history::MAX_HISTORY_ITEM_BYTES`] bytes an item) and posts them in
//!    order. The role must be annotator or admin; a viewer gets 403. An
//!    item past the per-item cap makes its batch fail with
//!    `ClientError::Http { status: 413, .. }`; the message names the item.
//!
//!    ```ignore
//!    let items: Vec<HistoryItem> =
//!        new_rows.iter().filter_map(HistoryItem::from_entry).collect();
//!    for pushed in client.push_history_all(&project_id, &items)? {
//!        if let Some(record) = pushed.record {
//!            sequencer.push(record); // the same path as any other op
//!        }
//!    }
//!    ```
//!
//! 2. **Catch up at attach.** The snapshot holds only what was uploaded.
//!    After [`TeamClient::attach`], call [`TeamClient::added_history`]
//!    with `after = 0` to receive every batch added since, oldest first,
//!    and append the items to the history table
//!    ([`HistoryItem::to_entry`], under a local row id).
//!
//! 3. **Receive live.** Follow with [`Attached::follow_team_events`]
//!    in place of `follow_events`. A [`TeamEvent::HistoryAdded`] carries
//!    the sequenced `record` (push it into the [`Sequencer`] like any op:
//!    sequences are contiguous, and this op takes one) and the `batch`
//!    with the items to append. `follow_events` still works and reports
//!    the same op as a plain `Feed::Op`, without the items.
//!
//! An item can arrive twice: from step 2 and again from the feed when it
//! was added between the attach and the first page, or as the feed's echo
//! of the application's own push. Skip an item whose `item_uuid` the
//! history table already holds. Annotation ops may name an added item
//! from the sequence of its `history_added` op on.
//!
//! Not carried: notes and highlights (they are annotation ops) and the
//! pre-edit "original" messages. Shared history is append-only; there is
//! no delete.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

// Re-exported so the desktop root crate needs only this crate: the op
// shapes are the server's.
pub use webprobe_teamserver::history;
pub use webprobe_teamserver::history::{HistoryBatch, HistoryItem};
pub use webprobe_teamserver::ops;
use webprobe_teamserver::ops::{Annotation, LogOp, OpRecord, OpRequest, ProjectRuntime};

/// Loopback connects fail fast; there is no WAN in phase 1.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The server's keepalive comment arrives every 25s; 35s of silence
/// means the feed is stuck and is reopened.
const READ_TIMEOUT: Duration = Duration::from_secs(35);
/// The pause before a feed that ended is opened again. It doubles while the
/// feeds end without an op, up to the last one; then the follow ends.
const REOPEN_FIRST: Duration = Duration::from_millis(250);
const REOPEN_LAST: Duration = Duration::from_secs(4);
/// A feed that was open this long was a working one, also without an op.
const FEED_WORKED: Duration = Duration::from_secs(20);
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

/// The server closed the connection before its answer was whole. Whether it did
/// what was asked is not known, as after any other connection error.
fn cut_off() -> ClientError {
    ClientError::Io("the server closed the connection before its answer was whole".to_string())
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

/// What [`Attached::follow_team_events`] reports: [`Feed`], plus the
/// history other members add.
pub enum TeamEvent {
    /// One server-sequenced annotation op.
    Op(OpRecord),
    /// History items were added to the project. `record` is the sequenced
    /// `history_added` op (it takes a sequence like any op, so a
    /// [`Sequencer`] must be given it); `batch.items` are the items, in
    /// the order the server stored them. `batch.items` is empty only when
    /// the server no longer holds the bodies of that op; the identities
    /// are still in `record`.
    HistoryAdded {
        record: OpRecord,
        batch: HistoryBatch,
    },
    /// The requested range was compacted away: replace the state
    /// wholesale (R2).
    Resync(ProjectRuntime),
}

impl TeamEvent {
    /// The sequenced record of an op or a history addition.
    pub fn record(&self) -> Option<&OpRecord> {
        match self {
            TeamEvent::Op(record) | TeamEvent::HistoryAdded { record, .. } => Some(record),
            TeamEvent::Resync(_) => None,
        }
    }
}

/// The server's answer to one pushed batch.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryPushed {
    /// The sequenced `history_added` op; `None` when the project already
    /// held every item of the batch, so nothing was added.
    pub record: Option<OpRecord>,
    /// The identities stored by this push.
    pub added: Vec<String>,
    /// The identities the project already held (or that were repeated
    /// inside the batch); they were dropped.
    pub duplicates: Vec<String>,
}

/// One page of `GET .../history`.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryPage {
    /// Whole batches, oldest first.
    pub batches: Vec<HistoryBatch>,
    /// The `after` of the next page; `None` on the last page.
    pub next: Option<u64>,
    /// The project's op sequence when the page was read.
    pub seq: u64,
}

/// Split `items` into batches that fit the server's caps, keeping their
/// order. An item that alone is past the per-item cap gets a batch of its
/// own, so the server's 413 refuses that item and no other.
pub fn history_batches(items: &[HistoryItem]) -> Vec<&[HistoryItem]> {
    let mut batches = Vec::new();
    let (mut start, mut bytes) = (0usize, 0usize);
    for (index, item) in items.iter().enumerate() {
        let size = item.byte_size();
        let oversize = size > history::MAX_HISTORY_ITEM_BYTES;
        let previous_oversize =
            index > start && items[index - 1].byte_size() > history::MAX_HISTORY_ITEM_BYTES;
        let full = index > start
            && (oversize
                || previous_oversize
                || index - start >= history::MAX_HISTORY_BATCH_ITEMS
                || bytes + size > history::MAX_HISTORY_BATCH_BYTES);
        if full {
            batches.push(&items[start..index]);
            start = index;
            bytes = 0;
        }
        bytes += size;
    }
    if start < items.len() {
        batches.push(&items[start..]);
    }
    batches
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
        let mut addrs: Vec<std::net::SocketAddr> = authority
            .to_socket_addrs()
            .map(Iterator::collect)
            .unwrap_or_default();
        if addrs.is_empty() {
            return Err(connect_error(
                "expected an address such as 127.0.0.1:8722 or https://team.example:8722"
                    .to_string(),
            ));
        }
        // The token and the project go over the wire: without TLS only as far
        // as this machine (where an SSH tunnel may start).
        if !self.tls() {
            addrs.retain(|addr| addr.ip().is_loopback());
            if addrs.is_empty() {
                return Err(connect_error(format!(
                    "a server on another machine needs TLS: use https://{authority}"
                )));
            }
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
            .ok_or_else(cut_off)?;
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
        let body = raw[head_end + 4..].to_vec();
        let promised = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            let named = name.eq_ignore_ascii_case("content-length");
            named.then(|| value.trim().parse::<usize>().ok())?
        });
        if promised.is_some_and(|promised| body.len() < promised) {
            return Err(cut_off());
        }
        Ok(RawResponse { status, body })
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

    /// `POST /v1/team/projects/{id}/history`: share one batch of history
    /// items (annotator or admin). The batch must fit the server's caps;
    /// [`TeamClient::push_history_all`] splits a longer list. Safe to
    /// retry: items the project already holds are dropped by `item_uuid`.
    pub fn push_history(
        &self,
        project_id: &str,
        items: &[HistoryItem],
    ) -> Result<HistoryPushed, ClientError> {
        self.push_history_as(project_id, &new_op_id(), items)
    }

    /// [`TeamClient::push_history`] under a chosen op id, for a caller
    /// that retries a batch and wants the same sequenced op back.
    pub fn push_history_as(
        &self,
        project_id: &str,
        op_id: &str,
        items: &[HistoryItem],
    ) -> Result<HistoryPushed, ClientError> {
        #[derive(serde::Serialize)]
        struct Push<'a> {
            op_id: &'a str,
            items: &'a [HistoryItem],
        }
        let body = serde_json::to_vec(&Push { op_id, items })
            .map_err(|e| ClientError::Parse(e.to_string()))?;
        let value = self.call_json(
            "POST",
            &format!("/v1/team/projects/{project_id}/history"),
            &body,
        )?;
        let parse = |e: serde_json::Error| ClientError::Parse(e.to_string());
        Ok(HistoryPushed {
            record: serde_json::from_value(value["op"].clone()).map_err(parse)?,
            added: serde_json::from_value(value["added"].clone()).map_err(parse)?,
            duplicates: serde_json::from_value(value["duplicates"].clone()).map_err(parse)?,
        })
    }

    /// Share any number of history items: split into batches that fit the
    /// server's caps ([`history_batches`]) and posted in order. Stops at
    /// the first batch the server refuses; the batches before it are
    /// stored, and calling again with the same items is safe.
    pub fn push_history_all(
        &self,
        project_id: &str,
        items: &[HistoryItem],
    ) -> Result<Vec<HistoryPushed>, ClientError> {
        history_batches(items)
            .into_iter()
            .map(|batch| self.push_history(project_id, batch))
            .collect()
    }

    /// `GET /v1/team/projects/{id}/history?after=SEQ&limit=N`: one page of
    /// the history added after the upload. `after` is an op sequence (0:
    /// from the start), `limit` the most items (1 to 500; a page always
    /// holds at least one whole batch).
    pub fn history_page(
        &self,
        project_id: &str,
        after: u64,
        limit: usize,
    ) -> Result<HistoryPage, ClientError> {
        let value = self.call_json(
            "GET",
            &format!("/v1/team/projects/{project_id}/history?after={after}&limit={limit}"),
            &[],
        )?;
        let parse = |e: serde_json::Error| ClientError::Parse(e.to_string());
        Ok(HistoryPage {
            batches: serde_json::from_value(value["batches"].clone()).map_err(parse)?,
            next: serde_json::from_value(value["next"].clone()).map_err(parse)?,
            seq: serde_json::from_value(value["seq"].clone()).map_err(parse)?,
        })
    }

    /// Every batch added after op sequence `after`, oldest first, read
    /// page by page and handed to `on_batch`. Returns the project's op
    /// sequence as of the last page. With `after = 0` this is the catch-up
    /// after an attach (see the crate text).
    pub fn added_history(
        &self,
        project_id: &str,
        after: u64,
        mut on_batch: impl FnMut(HistoryBatch),
    ) -> Result<u64, ClientError> {
        let mut after = after;
        loop {
            let page = self.history_page(project_id, after, history::HISTORY_PAGE_MAX_ITEMS)?;
            for batch in page.batches {
                on_batch(batch);
            }
            match page.next {
                // A cursor that does not move would loop for ever.
                Some(next) if next > after => after = next,
                _ => return Ok(page.seq),
            }
        }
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
        let (runtime, user) = self.annotation_state(project_id)?;
        Ok(Attached {
            client: self.clone(),
            project_id: project_id.to_string(),
            user,
            runtime,
            snapshot: snapshot.body,
            unanswered: Vec::new(),
        })
    }

    /// The annotations as the server has them now, and the account the token
    /// belongs to (`None` from a server that does not say).
    fn annotation_state(
        &self,
        project_id: &str,
    ) -> Result<(ProjectRuntime, Option<String>), ClientError> {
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
        Ok((runtime, state["user"].as_str().map(str::to_string)))
    }
}

/// A team session: the server's snapshot plus the annotation state,
/// kept current by applying sequenced ops from responses and the feed.
pub struct Attached {
    client: TeamClient,
    project_id: String,
    user: Option<String>,
    runtime: ProjectRuntime,
    snapshot: Vec<u8>,
    /// Ops the server may have applied although no answer came. The same
    /// change is sent again under the same id, which applies it once.
    unanswered: Vec<OpRequest>,
}

impl Attached {
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// The account this session acts as: the author of its comments.
    pub fn user(&self) -> Option<&str> {
        self.user.as_deref()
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
        let before = self.unanswered.iter().position(|old| old.same_change(&op));
        let op = match before {
            Some(at) => self.unanswered.remove(at),
            None => op,
        };
        let sent = self.client.post_op(&self.project_id, &op);
        let answered = matches!(
            sent,
            Ok(_)
                | Err(ClientError::Http {
                    status: 400..=499,
                    ..
                })
        );
        if !answered {
            self.unanswered.push(op);
        }
        let record = sent?;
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

    /// Share history items from this session ([`TeamClient::push_history_all`])
    /// and apply the sequenced ops to its state.
    pub fn push_history(
        &mut self,
        items: &[HistoryItem],
    ) -> Result<Vec<HistoryPushed>, ClientError> {
        let pushed = self.client.push_history_all(&self.project_id, items)?;
        for record in pushed.iter().filter_map(|p| p.record.as_ref()) {
            self.apply(record);
        }
        Ok(pushed)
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

    /// Take the server's annotation state again without its snapshot: the
    /// baseline after the server was away.
    pub fn reload_annotations(&mut self) -> Result<(), ClientError> {
        let (runtime, user) = self.client.annotation_state(&self.project_id)?;
        self.runtime = runtime;
        self.user = user.or(self.user.take());
        Ok(())
    }

    /// Follow the live feed, applying every op and passing it to
    /// `on_op`; the follow ends when `on_op` returns false. A dropped
    /// connection is reopened with `since=<seq>` (R2); a stuck feed
    /// (35s without even a keepalive) is reopened too. A resync event
    /// reloads wholesale. A refused reconnect ends the follow with
    /// `ClientError::Connect` - the online-only rule (section 9) leaves
    /// retry policy to the caller. A server that ends every new feed before
    /// it brings anything ends the follow too, with `ClientError::Io`.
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
        self.follow_team_events(|event| match event {
            // Without the items a history addition is an op like any
            // other: it takes a sequence, which a Sequencer must see.
            TeamEvent::Op(record) | TeamEvent::HistoryAdded { record, .. } => {
                on_event(&Feed::Op(record.clone()))
            }
            TeamEvent::Resync(runtime) => on_event(&Feed::Resync(runtime.state_clone())),
        })
    }

    /// follow_events, plus the history other members add: each
    /// `history_added` op arrives as [`TeamEvent::HistoryAdded`] with its
    /// items (see the crate text for the wiring).
    pub fn follow_team_events(
        &mut self,
        on_event: impl FnMut(&TeamEvent) -> bool,
    ) -> Result<(), ClientError> {
        let never = webprobe_support::cancel::CancelToken::new();
        self.follow_with(on_event, |pause| {
            never.sleep(pause);
        })
    }

    /// `follow_team_events` with the wait passed in, for the tests.
    fn follow_with(
        &mut self,
        mut on_event: impl FnMut(&TeamEvent) -> bool,
        mut wait: impl FnMut(Duration),
    ) -> Result<(), ClientError> {
        let mut pause = REOPEN_FIRST;
        loop {
            let (seq, opened) = (self.seq(), std::time::Instant::now());
            if !self.follow_once(&mut on_event)? {
                return Ok(());
            }
            if self.seq() != seq || opened.elapsed() >= FEED_WORKED {
                pause = REOPEN_FIRST;
            } else if pause > REOPEN_LAST {
                return Err(ClientError::Io(
                    "the server ends the live feed as soon as it is opened".to_string(),
                ));
            }
            wait(pause);
            pause *= 2;
        }
    }

    /// One feed connection. Returns Ok(true) to reconnect (a drop, a
    /// stall, or a handled resync) and Ok(false) when `on_event` stopped
    /// the follow.
    fn follow_once(
        &mut self,
        on_event: &mut impl FnMut(&TeamEvent) -> bool,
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
        // The items of a history_added op arrive in a `history` event
        // just before the op itself.
        let mut pending_history: Option<HistoryBatch> = None;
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
                        let event = if matches!(record.op, LogOp::HistoryAdded { .. }) {
                            let batch = pending_history
                                .take()
                                .filter(|batch| batch.seq == record.seq)
                                .unwrap_or_else(|| HistoryBatch {
                                    seq: record.seq,
                                    ts: record.ts,
                                    user: record.user.clone(),
                                    items: Vec::new(),
                                });
                            TeamEvent::HistoryAdded { record, batch }
                        } else {
                            TeamEvent::Op(record)
                        };
                        if !on_event(&event) {
                            return Ok(false);
                        }
                    }
                    "history" => {
                        pending_history = Some(
                            serde_json::from_str(&data)
                                .map_err(|e| ClientError::Parse(e.to_string()))?,
                        );
                    }
                    // The requested range was compacted: reload wholesale
                    // and reconnect from the fresh sequence (R2). A UI
                    // holding seeded state must be told.
                    "resync" => {
                        self.resync()?;
                        if !on_event(&TeamEvent::Resync(self.runtime.state_clone())) {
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

    /// Whether a record waits for an earlier one that has not come yet: the
    /// state lacks something this client already knows of.
    pub fn has_gap(&self) -> bool {
        !self.pending.is_empty()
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

    /// A session with no server behind it but `address`.
    fn attached_to(address: &str) -> Attached {
        Attached {
            client: TeamClient::new(address, "tok"),
            project_id: "p".to_string(),
            user: None,
            runtime: ProjectRuntime::default(),
            snapshot: Vec::new(),
            unanswered: Vec::new(),
        }
    }

    /// Answer each connection with the next of `answers` and close it; the
    /// bodies of the requests come out of the channel.
    fn stub_server(answers: Vec<String>) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        webprobe_support::util::spawn_named("teamclient-stub", move || {
            for answer in answers {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut reader = BufReader::new(&mut stream);
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("head");
                    let line = line.trim_end().to_ascii_lowercase();
                    if let Some(value) = line.strip_prefix("content-length:") {
                        length = value.trim().parse().expect("length");
                    }
                    if line.is_empty() {
                        break;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).expect("body");
                let _ = tx.send(String::from_utf8(body).expect("text"));
                stream.write_all(answer.as_bytes()).expect("answer");
            }
        });
        (address, rx)
    }

    /// A feed that ends at once is opened again after a growing pause, which
    /// starts over when an op arrives, and not for ever (#1787).
    #[test]
    fn a_feed_that_keeps_ending_is_not_asked_without_a_pause() {
        const HEAD: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
        let op = r#"{"seq":1,"ts":1,"user":"ana","op_id":"o","op":"set_highlight","item_uuid":"i","highlight":"red"}"#;
        let mut answers = vec![HEAD.to_string(); 2];
        answers.push(format!("{HEAD}event: op\ndata: {op}\n\n"));
        answers.extend(vec![HEAD.to_string(); 5]);
        let (address, asked) = stub_server(answers);

        let (mut pauses, mut ops) = (Vec::new(), 0);
        let ended = attached_to(&address).follow_with(
            |_| {
                ops += 1;
                true
            },
            |pause| pauses.push(pause.as_millis()),
        );
        assert!(matches!(ended, Err(ClientError::Io(_))), "{ended:?}");
        assert_eq!(ops, 1);
        assert_eq!(pauses, [250, 500, 250, 500, 1000, 2000, 4000]);
        assert_eq!(asked.iter().count(), 8);
    }

    /// A comment whose answer was lost keeps its id for the next try, so the
    /// server adds it once; the comment after that is a new one (#1787).
    #[test]
    fn a_change_without_an_answer_is_sent_again_under_its_id() {
        let ok = |seq: u64| {
            let op = format!(
                r#"{{"op":{{"seq":{seq},"ts":1,"user":"ana","op_id":"o{seq}","op":"add_comment","item_uuid":"i","comment_uuid":"c{seq}","body":"hi"}}}}"#
            );
            format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n{op}",
                op.len()
            )
        };
        let failed = "HTTP/1.1 500 Error\r\nContent-Length: 13\r\n\r\n{\"error\":\"x\"}";
        let (address, asked) = stub_server(vec![String::new(), failed.to_string(), ok(1), ok(2)]);
        let mut session = attached_to(&address);
        let lost = session.add_comment("i", "hi");
        assert!(matches!(lost, Err(ClientError::Io(_))), "{lost:?}");
        assert!(session.set_highlight("i", Some("red")).is_err());
        assert!(session.add_comment("i", "hi").is_ok());
        assert!(session.add_comment("i", "hi").is_ok());
        let ids: Vec<String> = asked
            .iter()
            .map(|body| {
                let op: OpRequest = serde_json::from_str(&body).expect("op");
                op.op_id().to_string()
            })
            .collect();
        assert_eq!(ids.len(), 4);
        assert_eq!(ids[0], ids[2]);
        assert_ne!(ids[2], ids[3]);
        assert_ne!(ids[0], ids[1]);
    }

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

    #[test]
    fn without_tls_only_this_machine_is_connected_to() {
        // An address of the documentation range: nothing is sent to it.
        for address in ["192.0.2.1:8722", "http://192.0.2.1:8722/"] {
            let refused = TeamClient::new(address, "tok").list_projects();
            let Err(ClientError::Connect { reason, .. }) = &refused else {
                panic!("{refused:?}");
            };
            assert!(reason.contains("https://192.0.2.1:8722"), "{reason}");
        }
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
        let posted = attached
            .add_comment("item-a", "over tls")
            .expect("post over TLS");
        assert_eq!(attached.user(), Some(posted.user.as_str()));
        attached.reload_annotations().expect("reload over TLS");
        assert_eq!(attached.seq(), posted.seq);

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
    fn history_item(uuid: &str, request: &[u8], response: Option<&[u8]>) -> HistoryItem {
        HistoryItem {
            item_uuid: uuid.to_string(),
            timestamp: 1_700_000_000,
            method: "GET".to_string(),
            host: "shop.test".to_string(),
            port: 443,
            tls: true,
            path: format!("/{uuid}"),
            status: "200".to_string(),
            request: request.to_vec(),
            response: response.map(<[u8]>::to_vec),
            source: "proxy".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn batches_follow_the_servers_caps_and_keep_the_order() {
        assert!(history_batches(&[]).is_empty());
        let small: Vec<HistoryItem> = (0..250)
            .map(|n| history_item(&format!("s-{n}"), b"x", None))
            .collect();
        let batches = history_batches(&small);
        assert_eq!(
            batches.iter().map(|b| b.len()).collect::<Vec<_>>(),
            [100, 100, 50]
        );
        assert_eq!(batches[1][0].item_uuid, "s-100");
        for batch in &batches {
            assert!(history::validate_batch(batch).is_ok());
        }

        // By bytes: each batch stays within the batch cap, and an item
        // past the item cap travels alone.
        let chunk = vec![0u8; history::MAX_HISTORY_ITEM_BYTES - 1024];
        let mut heavy: Vec<HistoryItem> = (0..9)
            .map(|n| history_item(&format!("h-{n}"), &chunk, None))
            .collect();
        heavy.insert(
            4,
            history_item(
                "too-big",
                &vec![0u8; history::MAX_HISTORY_ITEM_BYTES + 1],
                None,
            ),
        );
        let batches = history_batches(&heavy);
        let order: Vec<&str> = batches
            .iter()
            .flat_map(|b| b.iter().map(|i| i.item_uuid.as_str()))
            .collect();
        assert_eq!(order.len(), 10);
        assert_eq!(order[4], "too-big");
        for batch in &batches {
            let alone = batch.len() == 1 && batch[0].item_uuid == "too-big";
            assert_eq!(history::validate_batch(batch).is_ok(), !alone);
            assert!(!batch.iter().any(|i| i.item_uuid == "too-big") || alone);
        }
    }

    /// Shared history end to end: a server on a loopback port and two
    /// accounts. Ana pushes history items; Boaz, following the feed,
    /// receives them with their exact bytes, and a client that attaches
    /// later reads them from the history endpoint. The audit log names
    /// each batch without its bodies, its hash chain verifies, and a
    /// changed line makes the verification fail.
    #[test]
    fn history_one_member_pushes_reaches_the_other_and_the_audit_chain_verifies() {
        use std::sync::{Arc, mpsc};

        use webprobe_teamserver::{accounts, http, routes, store};

        let dir = test_dir("history");
        let ana = accounts::add(&dir.join(accounts::ACCOUNTS_FILE_NAME), "ana").expect("add ana");
        let boaz =
            accounts::add(&dir.join(accounts::ACCOUNTS_FILE_NAME), "boaz").expect("add boaz");
        let vic = accounts::add(&dir.join(accounts::ACCOUNTS_FILE_NAME), "vic").expect("add vic");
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
        assert_eq!(created.status, 201);
        let body: serde_json::Value = serde_json::from_slice(&created.body).expect("json");
        let id = body["project_id"].as_str().expect("id").to_string();
        store::change_member(
            &dir,
            &id,
            "(operator)",
            "boaz",
            Some(store::Role::Annotator),
        )
        .expect("boaz annotates");
        store::change_member(&dir, &id, "(operator)", "vic", Some(store::Role::Viewer))
            .expect("vic views");

        let listener = http::bind("127.0.0.1:0".parse().expect("addr"), &dir).expect("bind");
        let address = listener.local_addr().expect("addr").to_string();
        webprobe_support::util::spawn_named("teamclient-history-serve", move || {
            http::accept_loop(listener, state);
        });

        // Boaz attaches and follows; what the feed hands him goes to the
        // test through a channel, as a desktop would hand it to its UI.
        enum Seen {
            History(OpRecord, HistoryBatch),
            Op(OpRecord),
        }
        let mut boaz_session = TeamClient::new(address.clone(), boaz.as_str())
            .attach(&id)
            .expect("boaz attach");
        let (tx, rx) = mpsc::channel::<Seen>();
        let follower = webprobe_support::util::spawn_named("teamclient-history-boaz", move || {
            boaz_session
                .follow_team_events(|event| {
                    let seen = match event {
                        TeamEvent::HistoryAdded { record, batch } => {
                            Seen::History(record.clone(), batch.clone())
                        }
                        TeamEvent::Op(record) => Seen::Op(record.clone()),
                        TeamEvent::Resync(_) => panic!("nothing was compacted"),
                    };
                    // The follow ends after the annotation at seq 3.
                    let last = matches!(&seen, Seen::Op(record) if record.seq == 3);
                    let _ = tx.send(seen);
                    !last
                })
                .expect("follow");
            boaz_session
        });

        // Ana pushes 130 items: two batches by the item cap. One body is
        // binary, one request carries a cookie that must not reach a log.
        let secret =
            b"GET /account HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=TOP-SECRET-SID\r\n\r\n";
        let binary: Vec<u8> = (0..=255u8).collect();
        let mut items: Vec<HistoryItem> = (0..130)
            .map(|n| history_item(&format!("new-{n:03}"), b"GET / HTTP/1.1\r\n\r\n", None))
            .collect();
        items[0] = history_item("new-000", secret, Some(&binary));
        // An item the snapshot already holds is dropped, not stored twice.
        items.push(history_item("item-a", b"again", None));
        let ana_client = TeamClient::new(address.clone(), ana.as_str());
        let mut ana_session = ana_client.attach(&id).expect("ana attach");
        let pushed = ana_session.push_history(&items).expect("push");
        assert_eq!(pushed.len(), 2);
        assert_eq!(pushed[0].added.len(), 100);
        assert_eq!(pushed[1].added.len(), 30);
        assert_eq!(pushed[1].duplicates, ["item-a"]);
        assert_eq!(
            pushed
                .iter()
                .map(|p| p.record.as_ref().expect("sequenced").seq)
                .collect::<Vec<_>>(),
            [1, 2]
        );
        assert_eq!(ana_session.seq(), 2, "the pusher's own state moved on");
        // Pushing the same items again adds nothing and takes no sequence.
        let repeat = ana_client.push_history(&id, &items[..3]).expect("repeat");
        assert_eq!(repeat.record, None);
        assert_eq!(repeat.duplicates.len(), 3);
        // The added item is annotated like any other.
        ana_session
            .set_highlight("new-000", Some("red"))
            .expect("annotate an added item");

        // Boaz receives both batches, in order, with the bytes intact.
        let mut received: Vec<HistoryItem> = Vec::new();
        let mut batch_seqs = Vec::new();
        loop {
            match rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("the feed stalls")
            {
                Seen::History(record, batch) => {
                    assert_eq!(record.seq, batch.seq);
                    assert_eq!(record.user, "ana");
                    assert_eq!(batch.user, "ana");
                    let named = match &record.op {
                        LogOp::HistoryAdded { item_uuids } => item_uuids.clone(),
                        other => panic!("unexpected op {other:?}"),
                    };
                    let carried: Vec<String> =
                        batch.items.iter().map(|i| i.item_uuid.clone()).collect();
                    assert_eq!(named, carried, "the op names exactly the items sent");
                    batch_seqs.push(batch.seq);
                    received.extend(batch.items);
                }
                Seen::Op(record) => {
                    assert_eq!(record.seq, 3);
                    break;
                }
            }
        }
        assert_eq!(batch_seqs, [1, 2]);
        assert_eq!(received.len(), 130);
        assert_eq!(received, items[..130], "every field and byte as pushed");
        assert_eq!(received[0].request, secret);
        assert_eq!(received[0].response.as_deref(), Some(&binary[..]));
        assert_eq!(received[0].url(), "https://shop.test/new-000");
        let boaz_state = follower.join().expect("follower");
        assert_eq!(boaz_state.seq(), 3);
        assert_eq!(
            boaz_state.annotations()["new-000"].highlight.as_deref(),
            Some("red")
        );
        // An item converts to the history row a desktop shows.
        let row = received[0].to_entry(77);
        assert_eq!(
            (row.id, row.host.as_str(), row.https),
            (77, "shop.test", true)
        );

        // The older follow call still sees every sequence (as plain ops).
        let mut legacy = TeamClient::new(address.clone(), boaz.as_str())
            .attach(&id)
            .expect("attach");
        assert_eq!(legacy.seq(), 3);

        // Boaz adds one too; a viewer cannot, and reads everything.
        let boaz_client = TeamClient::new(address.clone(), boaz.as_str());
        let from_boaz = boaz_client
            .push_history(
                &id,
                &[history_item("boaz-1", b"GET /b HTTP/1.1\r\n\r\n", None)],
            )
            .expect("an annotator adds history");
        assert_eq!(from_boaz.record.as_ref().expect("sequenced").seq, 4);
        let mut legacy_seen = Vec::new();
        legacy.resync().expect("resync");
        assert_eq!(legacy.seq(), 4);
        let vic_client = TeamClient::new(address.clone(), vic.as_str());
        match vic_client.push_history(&id, &items[..1]) {
            Err(ClientError::Http { status: 403, .. }) => {}
            other => panic!("a viewer adds history: {other:?}"),
        }
        // Past a cap: 413 with a message that names the cap.
        let too_many: Vec<HistoryItem> = (0..101)
            .map(|n| history_item(&format!("m-{n}"), b"x", None))
            .collect();
        match ana_client.push_history(&id, &too_many) {
            Err(ClientError::Http {
                status: 413,
                message,
            }) => {
                assert!(message.contains("100 items per batch"), "{message}");
            }
            other => panic!("an oversize batch: {other:?}"),
        }

        // A member who attaches later catches up from the history endpoint.
        let mut late: Vec<HistoryItem> = Vec::new();
        let seq = vic_client
            .added_history(&id, 0, |batch| {
                legacy_seen.push(batch.seq);
                late.extend(batch.items);
            })
            .expect("catch up");
        assert_eq!(seq, 4);
        assert_eq!(legacy_seen, [1, 2, 4]);
        assert_eq!(late.len(), 131);
        assert_eq!(late[..130], items[..130]);
        assert_eq!(late[130].item_uuid, "boaz-1");
        let page = vic_client.history_page(&id, 1, 30).expect("page");
        assert_eq!(page.batches.len(), 1, "whole batches: 30 items, then full");
        assert_eq!((page.batches[0].seq, page.next), (2, Some(2)));

        // The audit log: one record a batch, with the count and the
        // identities; no body, no cookie, in any encoding.
        let audit = vic_client
            .audit(&id, "op=history_added&limit=500")
            .expect("audit");
        let records = audit["records"].as_array().expect("records");
        let ok: Vec<&serde_json::Value> = records.iter().filter(|r| r["result"] == "ok").collect();
        assert_eq!(ok.len(), 3, "{audit}");
        assert_eq!(
            ok.iter()
                .map(|r| (r["user"].as_str(), r["count"].as_u64()))
                .collect::<Vec<_>>(),
            [
                (Some("ana"), Some(100)),
                (Some("ana"), Some(30)),
                (Some("boaz"), Some(1))
            ]
        );
        assert_eq!(ok[0]["item_uuids"].as_array().expect("uuids").len(), 100);
        assert_eq!(ok[0]["item_uuids"][0], "new-000");
        assert_eq!(
            records.iter().filter(|r| r["result"] == "rejected").count(),
            2
        );
        let pdir = store::projects_dir(&dir).join(&id);
        let log_path = pdir.join("audit.log");
        let log = std::fs::read_to_string(&log_path).expect("audit log");
        assert!(
            !log.contains("TOP-SECRET-SID"),
            "a cookie reached the audit log"
        );
        assert!(!log.contains(&webprobe_support::util::b64_encode(secret)));
        assert!(!log.contains(ana.as_str()) && !log.contains(boaz.as_str()));

        // The exported project holds the added history.
        let bundle = ana_client.export_with_audit(&id).expect("export");
        let project = bundle["project"].as_str().expect("project text");
        assert!(project.contains("new-129") && project.contains("boaz-1"));
        assert!(
            project.contains("TOP-SECRET-SID"),
            "the export carries the bodies"
        );

        // The hash chain verifies, and a head kept now is found later.
        let clean = store::verify_audit(&dir, &id, None).expect("verify");
        assert!(clean.intact(), "{clean:?}");
        assert_eq!(clean.unchained, 0);
        let head = clean.head.clone().expect("head");
        ana_session
            .set_highlight("item-a", Some("blue"))
            .expect("one more record");
        let grown = store::verify_audit(&dir, &id, Some(&head)).expect("verify");
        assert!(grown.intact());
        assert_eq!(grown.records, clean.records + 1);

        // Someone edits one line of the log: who added the first batch.
        let log = std::fs::read_to_string(&log_path).expect("audit log");
        let lines: Vec<&str> = log.lines().collect();
        let target = lines
            .iter()
            .position(|line| line.contains("\"count\":100"))
            .expect("the first batch's record");
        let mut tampered: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
        tampered[target] = tampered[target].replace("\"user\":\"ana\"", "\"user\":\"vic\"");
        assert_ne!(tampered[target], lines[target]);
        std::fs::write(&log_path, tampered.join("\n") + "\n").expect("tamper");
        let report = store::verify_audit(&dir, &id, Some(&head)).expect("verify");
        assert!(!report.intact());
        let broken = report.broken.expect("the first broken link");
        assert_eq!(broken.file, "audit.log");
        assert_eq!(
            broken.line as usize,
            target + 2,
            "the record after the changed one"
        );
        assert!(report.head.is_none());
    }
}
