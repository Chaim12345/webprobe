//! HTTP plumbing for the team server, mirroring `app/core/src/rest_api.rs`:
//! hand-read HTTP/1.1 on a standard listener, one named thread per
//! connection, explicit caps, and a fail-closed loopback posture (design
//! §8: no cleartext network mode; a non-loopback bind without TLS is
//! refused outright in this slice).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use webprobe_support::util::spawn_named;

use crate::ServerState;
use crate::ops;
use crate::routes::{self, IncomingRequest, Response};
use crate::store::MAX_UPLOAD_BYTES;

/// Following the REST API's `MAX_API_CLIENTS` (design §6).
pub const MAX_CLIENTS: usize = 32;
/// Live feeds open at once (#1376 item 3). A feed holds its client slot for
/// as long as it is open, so feeds get their own lower cap: half the
/// client slots always stay free for ordinary requests.
pub const MAX_FEEDS: usize = MAX_CLIENTS / 2;
const _: () = assert!(
    MAX_FEEDS < MAX_CLIENTS,
    "feeds must leave client slots free"
);
const MAX_HEAD_BYTES: usize = 64 * 1024;
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The default listener: loopback only, an unassigned high port that does
/// not collide with the Burp REST API's 1337.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8722";

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("cannot bind {address}: {reason}")]
    Listen { address: SocketAddr, reason: String },
    #[error("cannot read the bound address: {0}")]
    LocalAddress(String),
    #[error(
        "refused to bind {0} without TLS (design §8): a non-loopback bind needs \
         --tls-cert and --tls-key, since cleartext would expose history bodies and bearer tokens"
    )]
    NonLoopback(SocketAddr),
    #[error(
        "no accounts file at {}; create the first account with \
         `webprobe-server account add NAME --data-dir DIR`", .0.display()
    )]
    NoAccountsFile(PathBuf),
}

/// Fail closed (design §8): a listener without TLS serves only on a
/// loopback socket; [`bind_tls`] is the way to any other address.
pub fn check_bound(address: SocketAddr) -> Result<(), ServeError> {
    if address.ip().is_loopback() {
        Ok(())
    } else {
        Err(ServeError::NonLoopback(address))
    }
}

/// Bind and validate. The accounts file must exist before serving: the
/// admin runs `account add` first, which is how the flow teaches itself.
pub fn bind(address: SocketAddr, data_dir: &std::path::Path) -> Result<TcpListener, ServeError> {
    let accounts = data_dir.join(crate::accounts::ACCOUNTS_FILE_NAME);
    if !accounts.exists() {
        return Err(ServeError::NoAccountsFile(accounts));
    }
    let listener = TcpListener::bind(address).map_err(|e| ServeError::Listen {
        address,
        reason: e.to_string(),
    })?;
    let bound = listener
        .local_addr()
        .map_err(|e| ServeError::LocalAddress(e.to_string()))?;
    check_bound(bound)?;
    Ok(listener)
}

pub fn accept_loop(listener: TcpListener, state: Arc<ServerState>) {
    accept_loop_with(listener, state, None);
}

/// Bind for TLS: any address, since TLS protects history bodies and bearer
/// tokens on the wire (design §8). The accounts file must exist, as for
/// [`bind`].
pub fn bind_tls(
    address: SocketAddr,
    data_dir: &std::path::Path,
) -> Result<TcpListener, ServeError> {
    let accounts = data_dir.join(crate::accounts::ACCOUNTS_FILE_NAME);
    if !accounts.exists() {
        return Err(ServeError::NoAccountsFile(accounts));
    }
    TcpListener::bind(address).map_err(|e| ServeError::Listen {
        address,
        reason: e.to_string(),
    })
}

/// [`accept_loop`] over TLS with `config`.
pub fn accept_loop_tls(
    listener: TcpListener,
    state: Arc<ServerState>,
    config: Arc<rustls::ServerConfig>,
) {
    accept_loop_with(listener, state, Some(config));
}

fn accept_loop_with(
    listener: TcpListener,
    state: Arc<ServerState>,
    tls: Option<Arc<rustls::ServerConfig>>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        // Bound the number of client threads so unauthenticated sockets
        // cannot exhaust them (the REST API's client-slot pattern).
        if !acquire_slot(&active, MAX_CLIENTS) {
            drop(stream);
            continue;
        }
        let (state, slot) = (Arc::clone(&state), Arc::clone(&active));
        let tls = tls.clone();
        spawn_named("teamserver-client", move || {
            let _slot = ClientSlot(slot);
            let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
            let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
            match tls {
                None => handle(&mut { stream }, &state, true),
                Some(config) => {
                    let Ok(conn) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    // The handshake runs on the first read; a failed one
                    // reads as a closed connection.
                    let mut tls = rustls::StreamOwned::new(conn, stream);
                    handle(&mut tls, &state, false);
                    // The body runs to the end of the connection, so the
                    // client needs a clean TLS close to tell it from a cut.
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                }
            }
        });
    }
}

/// Take one of `max` slots counted by `active`, or false when all are taken.
fn acquire_slot(active: &AtomicUsize, max: usize) -> bool {
    let mut count = active.load(Ordering::Acquire);
    loop {
        if count >= max {
            return false;
        }
        match active.compare_exchange_weak(count, count + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(current) => count = current,
        }
    }
}

struct ClientSlot(Arc<AtomicUsize>);

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One request per connection (`Connection: close`). The ops feed
/// (serve_event_stream below) is the one long-lived response.
/// `loopback_host` asks for the DNS-rebinding guard, which a plaintext
/// loopback listener needs; over TLS a rebound name fails certificate
/// validation instead.
fn handle<S: Read + Write>(stream: &mut S, state: &ServerState, loopback_host: bool) {
    match read_request(stream) {
        RequestRead::Closed => {}
        RequestRead::TooLarge => respond(
            stream,
            &Response::json_error(413, "the upload exceeds this server's 64 MiB cap"),
        ),
        RequestRead::Request(request) => {
            // DNS rebinding: a page loaded from another origin can point
            // this host at the loopback listener. Reject any Host that is
            // not loopback before anything else (the REST API's rule).
            if loopback_host && !host_is_loopback(&request.headers) {
                respond(
                    stream,
                    &Response::json_error(400, "the Host header must name a loopback address"),
                );
                return;
            }
            match routes::event_stream_target(&request, state) {
                Some(Ok((id, since))) => serve_event_stream(stream, state, &id, since),
                Some(Err(response)) => respond(stream, &response),
                None => respond(stream, &routes::dispatch(&request, state)),
            }
        }
    }
}

enum RequestRead {
    Request(IncomingRequest),
    TooLarge,
    Closed,
}

/// Read one HTTP/1.1 request: request line, headers, Content-Length body
/// (the REST API's reader, with the team server's upload cap). Chunked
/// bodies are not part of the contract. A body shorter than Content-Length
/// is a truncated request and is rejected.
fn read_request(stream: &mut impl Read) -> RequestRead {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return RequestRead::Closed,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return RequestRead::Closed;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = match lines.next() {
        Some(line) => line,
        None => return RequestRead::Closed,
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(path), ..) = (parts.next(), parts.next()) else {
        return RequestRead::Closed;
    };
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    // A client may claim any length; past the cap it is an error, not a
    // bigger buffer. The 413 goes out before the rest of the body arrives.
    if content_length > MAX_UPLOAD_BYTES {
        return RequestRead::TooLarge;
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return RequestRead::Closed,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_length);
    RequestRead::Request(IncomingRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
    })
}

/// DNS-rebinding guard: the Host header must name loopback.
fn host_is_loopback(headers: &[(String, String)]) -> bool {
    let Some((_, host)) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
    else {
        return false;
    };
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((v6, _)) => v6,
            None => return false,
        }
    } else {
        host.split_once(':').map(|(name, _)| name).unwrap_or(host)
    };
    if name.eq_ignore_ascii_case("localhost") {
        return true;
    }
    name.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn respond(stream: &mut impl Write, response: &Response) {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&response.body);
}

/// A keepalive comment line keeps proxies and clients from treating an
/// idle feed as dead; well under the connection's write timeout.
const SSE_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(25);

/// A held live-feed slot, released when the feed ends.
struct FeedSlot<'a>(&'a AtomicUsize);

impl Drop for FeedSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Serve the feed (§9): under one short lock, subscribe and copy every op
/// after `since` from the in-memory log (#1376 item 1), then stream live
/// ops until the client disconnects or falls more than SSE_QUEUE_DEPTH
/// ops behind. Commits broadcast under the same lock, so the copy and the
/// queue meet exactly at the subscribe: nothing is missed and nothing is
/// sent twice. The copy is a memory clone bounded by the op-log cap, not
/// the disk read that r2 finding 1 moved out of the lock.
fn serve_event_stream(stream: &mut impl Write, state: &ServerState, id: &str, since: u64) {
    if !acquire_slot(&state.feeds, MAX_FEEDS) {
        let response = Response::json_error(
            503,
            &format!("this server already serves {MAX_FEEDS} live feeds; retry later"),
        );
        respond(stream, &response);
        return;
    }
    let _slot = FeedSlot(&state.feeds);
    if let Err(response) = routes::ensure_runtime(state, id) {
        respond(stream, &response);
        return;
    }
    let (receiver, backlog) = {
        let mut registry = state.projects.lock();
        let runtime = registry.get_mut(id).expect("loaded above");
        (runtime.subscribe(), runtime.backlog_since(since))
    };
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                Cache-Control: no-store\r\nConnection: close\r\n\r\n";
    let Some(records) = backlog else {
        // Slice 4's compaction can drop a requested range; the client
        // must resync from a fresh snapshot (R2, contract in place).
        if stream.write_all(head.as_bytes()).is_ok() {
            let _ = stream.write_all(
                b"event: resync\ndata: {\"reason\":\"the requested range was compacted\"}\n\n",
            );
        }
        return;
    };
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let tail = records.last().map(|record| record.seq).unwrap_or(since);
    let history = |seq: u64| history_frame_data(state, id, seq);
    for record in &records {
        if write_record_frames(stream, record, &history).is_err() {
            return;
        }
    }
    pump(stream, &receiver, tail, &history);
}

/// The stored items of a `history_added` op, as the JSON the feed sends:
/// `Ok(None)` when the server holds no batch under that sequence.
fn history_frame_data(state: &ServerState, id: &str, seq: u64) -> std::io::Result<Option<Vec<u8>>> {
    let location = {
        let registry = state.projects.lock();
        registry
            .get(id)
            .and_then(|runtime| runtime.history_batches.get(&seq).copied())
    };
    let Some(location) = location else {
        return Ok(None);
    };
    let pdir = crate::store::projects_dir(&state.data_dir).join(id);
    crate::history::read_batch_json(&pdir, seq, location)
        .map(Some)
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// The frames of one record. A `history_added` op is two frames: a
/// `history` event with the items (`{"seq", "ts", "user", "items"}`, the
/// op's sequence in `seq`), then the op itself. The op comes second so a
/// client that has it also has its items; a client that does not know the
/// `history` event skips it and still sees every sequence. When the items
/// cannot be read the feed ends without sending the op: the client
/// reconnects from the sequence before it and the read is tried again.
fn write_record_frames(
    stream: &mut impl Write,
    record: &ops::OpRecord,
    history: &impl Fn(u64) -> std::io::Result<Option<Vec<u8>>>,
) -> std::io::Result<()> {
    if matches!(record.op, ops::LogOp::HistoryAdded { .. })
        && let Some(data) = history(record.seq)?
    {
        stream.write_all(b"event: history\ndata: ")?;
        stream.write_all(&data)?;
        stream.write_all(b"\n\n")?;
    }
    write_op_frame(stream, record)
}

/// Stream queued ops past the replay tail. A commit that raced the disk
/// read lands in the replay AND the queue; skipping seq <= tail keeps
/// delivery exactly-once, and the queue's order is the seq order (§9, R2).
fn pump(
    stream: &mut impl Write,
    receiver: &std::sync::mpsc::Receiver<ops::OpRecord>,
    tail: u64,
    history: &impl Fn(u64) -> std::io::Result<Option<Vec<u8>>>,
) {
    loop {
        match receiver.recv_timeout(SSE_KEEPALIVE) {
            Ok(record) => {
                if record.seq <= tail {
                    continue;
                }
                if write_record_frames(stream, &record, history).is_err() {
                    return;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if stream.write_all(b": keepalive\n\n").is_err() {
                    return;
                }
            }
            // The broadcaster dropped us: a slow consumer past
            // SSE_QUEUE_DEPTH, or shutdown. The client reconnects with
            // since= and replays the gap (R2).
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// One SSE frame per op: `id` is the sequence (the client sends it back
/// as `since` after a reconnect), the data line is the sequenced record.
fn write_op_frame(stream: &mut impl Write, record: &ops::OpRecord) -> std::io::Result<()> {
    let data = serde_json::to_vec(record).expect("a sequenced op serializes");
    stream.write_all(b"id: ")?;
    stream.write_all(record.seq.to_string().as_bytes())?;
    stream.write_all(b"\nevent: op\ndata: ")?;
    stream.write_all(&data)?;
    stream.write_all(b"\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    fn highlight_record(seq: u64) -> ops::OpRecord {
        ops::OpRecord {
            seq,
            ts: seq,
            user: "ana".to_string(),
            op_id: format!("op-{seq}"),
            op: ops::LogOp::SetHighlight {
                item_uuid: "item-1".to_string(),
                highlight: Some("red".to_string()),
            },
        }
    }

    /// r2 finding 1, discriminating test: the disk replay delivered seqs
    /// 1-2 (tail 2); the queue then carries 2 again - it was committed
    /// while the log was being read, so it is in the replay AND the
    /// queue - followed by 3. Exactly-once and in order: only 3 streams.
    #[test]
    fn a_commit_mid_replay_is_delivered_exactly_once_in_order() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        spawn_named("teamserver-pump-test", move || {
            let (mut stream, _) = listener.accept().expect("accept");
            pump(&mut stream, &rx, 2, &|_| Ok(None));
        });
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        tx.send(highlight_record(2)).expect("send");
        tx.send(highlight_record(3)).expect("send");
        drop(tx);
        let mut body = String::new();
        client.read_to_string(&mut body).expect("read");
        assert!(body.contains("\"seq\":3"), "{body}");
        assert!(!body.contains("\"seq\":2"), "{body}");
    }

    #[test]
    fn feeds_have_their_own_cap_below_the_client_cap() {
        let feeds = AtomicUsize::new(0);
        for _ in 0..MAX_FEEDS {
            assert!(acquire_slot(&feeds, MAX_FEEDS));
        }
        assert!(!acquire_slot(&feeds, MAX_FEEDS), "past the cap");
        drop(FeedSlot(&feeds));
        assert!(
            acquire_slot(&feeds, MAX_FEEDS),
            "a closed feed frees its slot"
        );
    }

    #[test]
    fn a_feed_past_the_cap_is_refused_with_503() {
        let state = Arc::new(ServerState::new(crate::test_dir("feed-cap")));
        state.feeds.store(MAX_FEEDS, Ordering::SeqCst);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = Arc::clone(&state);
        let worker = spawn_named("teamserver-feed-cap-test", move || {
            let (stream, _) = listener.accept().expect("accept");
            serve_event_stream(&mut { stream }, &server, "no-such-project", 0);
        });
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        let mut body = String::new();
        client.read_to_string(&mut body).expect("read");
        worker.join().expect("worker");
        assert!(body.starts_with("HTTP/1.1 503"), "{body}");
        assert_eq!(
            state.feeds.load(Ordering::SeqCst),
            MAX_FEEDS,
            "a refused feed takes no slot"
        );
    }

    #[test]
    fn only_loopback_may_bind() {
        assert!(check_bound("127.0.0.1:0".parse().expect("addr")).is_ok());
        assert!(check_bound("[::1]:0".parse().expect("addr")).is_ok());
        assert!(matches!(
            check_bound("0.0.0.0:0".parse().expect("addr")),
            Err(ServeError::NonLoopback(_))
        ));
        assert!(matches!(
            check_bound("10.0.0.8:8722".parse().expect("addr")),
            Err(ServeError::NonLoopback(_))
        ));
    }

    #[test]
    fn the_host_header_must_name_loopback() {
        let cases: &[(&str, bool)] = &[
            ("127.0.0.1:8722", true),
            ("127.0.0.1", true),
            ("localhost", true),
            ("localhost:8722", true),
            ("[::1]:8722", true),
            ("example.com", false),
            ("127.0.0.1.evil.example", false),
            ("10.0.0.8", false),
        ];
        for (host, expected) in cases {
            let headers = vec![("Host".to_string(), host.to_string())];
            assert_eq!(host_is_loopback(&headers), *expected, "{host}");
        }
        assert!(!host_is_loopback(&[]), "no Host header is not loopback");
    }
}
