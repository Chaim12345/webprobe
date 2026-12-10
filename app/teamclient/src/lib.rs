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
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use webprobe_teamserver::ops::{self, Annotation, OpRecord, OpRequest, ProjectRuntime};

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

/// One HTTP/1.1 response (`Connection: close`: the server writes and
/// closes, so the body runs to EOF).
struct RawResponse {
    status: u16,
    body: Vec<u8>,
}

/// A bearer-token client of one team server. Cheap to clone: the
/// address and token are the whole state.
#[derive(Clone)]
pub struct TeamClient {
    address: String,
    token: String,
}

impl TeamClient {
    pub fn new(address: impl Into<String>, token: impl Into<String>) -> Self {
        TeamClient {
            address: address.into(),
            token: token.into(),
        }
    }

    fn socket(&self) -> Result<TcpStream, ClientError> {
        let addr: SocketAddr = self.address.parse().map_err(|_| ClientError::Connect {
            address: self.address.clone(),
            reason: "expected an IP:port address such as 127.0.0.1:8722".to_string(),
        })?;
        let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|e| {
            ClientError::Connect {
                address: self.address.clone(),
                reason: e.to_string(),
            }
        })?;
        let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
        Ok(stream)
    }

    /// One request, one response. The server speaks HTTP/1.1 with
    /// `Connection: close`, so the body is everything to EOF.
    fn call(&self, method: &str, path: &str, body: &[u8]) -> Result<RawResponse, ClientError> {
        let mut stream = self.socket()?;
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.address,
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

    /// One annotation op, sequenced by the server (R2). The returned
    /// record is the state to render; a retried op_id returns the
    /// sequenced op instead of applying twice.
    fn post_op(&self, project_id: &str, op: &OpRequest) -> Result<OpRecord, ClientError> {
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

    /// Follow the live feed until it hard-fails, applying every op and
    /// passing it to `on_op`. A dropped connection is reopened with
    /// `since=<seq>` (R2); a stuck feed (35s without even a keepalive)
    /// is reopened too. A resync event reloads wholesale. A refused
    /// reconnect ends the follow with `ClientError::Connect` - the
    /// online-only rule (section 9) leaves retry policy to the caller.
    pub fn follow(&mut self, mut on_op: impl FnMut(&OpRecord)) -> Result<(), ClientError> {
        loop {
            self.follow_once(&mut on_op)?;
        }
    }

    fn follow_once(&mut self, on_op: &mut impl FnMut(&OpRecord)) -> Result<(), ClientError> {
        let mut stream = self.client.socket()?;
        let request = format!(
            "GET /v1/team/projects/{}/ops?since={} HTTP/1.1\r\nHost: {}\r\n\
             Authorization: Bearer {}\r\n\r\n",
            self.project_id,
            self.seq(),
            self.client.address,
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
                    return Ok(());
                }
                // The server closed the connection: reopen it. A server
                // going down surfaces as Connect on the reconnect, which
                // ends the follow.
                Err(_) => return Ok(()),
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
                        on_op(&record);
                    }
                    // The requested range was compacted: reload wholesale
                    // and reconnect from the fresh sequence (R2).
                    "resync" => {
                        self.resync()?;
                        return Ok(());
                    }
                    // Keepalive comments and unknown events carry no data.
                    _ => {}
                }
                event.clear();
                data.clear();
            }
        }
        Ok(())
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
}
