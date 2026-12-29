//! Uploads larger than the proxy holds in memory (#1826).
//!
//! The limit is on what is held and stored, not on what is passed on: such a
//! request goes to the server as the client sends it, over HTTP/1.1 also for a
//! client that speaks HTTP/2, and history keeps its first part. What would have to see or change the whole
//! body cannot, so then the request is refused with an answer the client can
//! read, never cut. (A response over the limit streams through the proxy's
//! sink, see [`super::engine::ProxySink`].)
//!
//! A known limit: the answer is read once the upload has been passed on. A
//! server that sends a large answer while it still reads the request (an echo)
//! can fill both directions; the write then times out, and what the server
//! answered so far is read and passed on.

use std::io::ErrorKind;

use webprobe_analysis::rules::MrScope;
use webprobe_support::streaming::{BodyError, Dechunker, Fed, Tee};

use super::*;

tool_slot!(
    /// Most body bytes held for one proxied request; 0 is the default.
    BodyLimit(AtomicUsize)
);

/// Most body bytes the proxy holds, and stores, of one request.
pub(super) fn body_limit(shared: &Shared) -> usize {
    let slot: BodyLimit = shared.tool_state.get_or_insert();
    match slot.load(Ordering::SeqCst) {
        0 => webprobe_codec::codec::MAX_BODY,
        n => n,
    }
}

/// Hold at most `bytes` of a request body instead (0: the default again), so
/// that a test needs no transfer of the default's size.
pub fn set_body_limit(shared: &Shared, bytes: usize) {
    let slot: BodyLimit = shared.tool_state.get_or_insert();
    slot.store(bytes, Ordering::SeqCst);
}

/// `bytes` in words: whole MB where it is, else bytes.
fn size(bytes: usize) -> String {
    const MB: usize = 1024 * 1024;
    if bytes >= MB && bytes.is_multiple_of(MB) {
        format!("{} MB", bytes / MB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Answer 413 to a request whose body is over the limit and that `needs`
/// whole. `captured` is the head and what of the body was read. The
/// connection closes after it.
pub(super) fn refuse_request<S: ProxyIo>(
    shared: &Shared,
    client: &mut S,
    captured: &[u8],
    origin: engine::Origin<'_>,
    needs: &str,
) {
    let limit = size(body_limit(shared));
    let why = format!(
        "the request body is over {limit}, more than the proxy holds, and {needs} needs all of it"
    );
    let page = (!incoming_request_edits(shared).suppress_error_messages).then(|| {
        let body = format!("WebProbe: {why}");
        format!(
            "HTTP/1.1 413 Content Too Large\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    });
    let parts = util::parse_http(captured);
    let (host, port) = origin.target(&parts);
    record_entry_verbatim(
        shared,
        captured,
        (page.clone()).map(webprobe_support::body::Body::from),
        Some(format!("Large request: not forwarded, {why}")),
        origin.port,
        origin.https,
        engine::listener_port(&*client, shared),
        false,
        &webprobe_support::ext::Annotations {
            origin: Some((host.clone(), port)),
            ..Default::default()
        },
        false,
        Default::default(),
    );
    shared.log(&format!(
        "Answered 413 to {} {host}:{port}{}: {why}",
        parts.method,
        path_of(&parts)
    ));
    if let Some(page) = page {
        let _ = client.write_all(&page);
        let _ = client.flush();
    }
}

/// How much of an upload is read, and passed on, at a time.
const PART: usize = 64 * 1024;

/// Where the body of a request that is passed on as it arrives ends.
enum Ends {
    /// After this many more bytes.
    After(u64),
    /// Where its chunked coding says.
    Chunks(Box<Dechunker>),
}

/// How a request head says its body is delimited, read as
/// [`read_client_request`] reads it: chunked, and the declared length.
fn framing(head: &[u8]) -> (bool, Option<usize>) {
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    let chunked =
        (text.lines()).any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"));
    (chunked, content_length(head))
}

/// A request whose body is over the limit, on its way to the server while
/// the client still sends it.
pub(super) struct Upload {
    head: Vec<u8>,
    /// Body bytes that were read before they could be passed on.
    held: Vec<u8>,
    ends: Ends,
    /// The part history keeps, without chunked framing.
    kept: Tee,
    /// Body bytes read from the client, without chunked framing.
    passed: u64,
    started: bool,
    complete: bool,
    /// What the client sent behind the body: its next request.
    behind: Vec<u8>,
}

impl Upload {
    /// Take the request as far as it was read, or say what needs its whole
    /// body.
    fn admit(
        shared: &Shared,
        captured: &[u8],
        origin: engine::Origin<'_>,
        listener: u16,
    ) -> Result<Self, &'static str> {
        let head_len = head_end(captured).unwrap_or(captured.len());
        let edits = incoming_request_edits(shared);
        let head = edits.apply(without_proxy_address(captured[..head_len].to_vec()));
        let parts = util::parse_http(&head);
        let header =
            |name: &str| util::get_header(&parts.headers, name).map(|v| v.to_ascii_lowercase());
        if parts.method.eq_ignore_ascii_case("CONNECT") {
            return Err("CONNECT");
        }
        if header("Upgrade").is_some_and(|v| v == "websocket") {
            return Err("a WebSocket upgrade");
        }
        let packed = header("Content-Encoding");
        if edits.unpack_requests
            && packed.is_some_and(|v| v.contains("gzip") || v.contains("deflate"))
        {
            return Err("unpacking gzip and deflate in requests");
        }
        let ((host, port), https) = (origin.target(&parts), origin.https);
        let service = webprobe_support::ext::HttpService::new(&host, port, https);
        if super::intercept::holds_large_request(shared, &head, &service) {
            return Err("request interception");
        }
        // The login takes more than one request on a connection.
        let (up_host, _) = engine::upstream_target(shared, listener, &host, port);
        if super::proxy_ntlm::known(shared, &shared.upstream_for(&up_host)) {
            return Err("the NTLM login at the upstream proxy");
        }
        if super::session::rules_need_body(shared, &head, (&host, port, https)) {
            return Err("a session handling rule");
        }
        if mr_applies(shared, &host, port, https, &head)
            && shared.mr.request.lock().iter().any(|r| {
                r.is_active()
                    && (r.script.is_some()
                        || matches!(
                            r.scope,
                            MrScope::RequestBody
                                | MrScope::RequestParamName
                                | MrScope::RequestParamValue
                        ))
            })
        {
            return Err("a match and replace rule for request bodies or parameters");
        }
        if !shared.ext_hooks.lock().active_hooks().is_empty() {
            return Err("an extension");
        }
        let ends = match framing(&head) {
            (true, _) => Ends::Chunks(Box::default()),
            (false, length) => Ends::After(length.unwrap_or(0) as u64),
        };
        Ok(Upload {
            head,
            held: captured[head_len..].to_vec(),
            ends,
            kept: Tee::with_max(0),
            passed: 0,
            started: false,
            complete: false,
            behind: Vec::new(),
        })
    }

    /// Whether `request`, the head after the proxy's rules, still delimits
    /// the body as the client does.
    pub fn fits(&self, request: &[u8]) -> bool {
        let same = match (&self.ends, framing(request)) {
            (Ends::Chunks(_), (chunked, _)) => chunked,
            (Ends::After(n), (chunked, length)) => !chunked && length.map(|l| l as u64) == Some(*n),
        };
        same && head_end(request) == Some(request.len())
    }

    /// Keep the body's first `limit` bytes for history, behind `head`.
    pub fn keep_under(&mut self, head: &[u8], limit: usize) {
        let head = match self.ends {
            Ends::Chunks(_) => webprobe_support::streaming::unframed_head(head),
            Ends::After(_) => head.to_vec(),
        };
        self.kept = Tee::with_max((head.len() + limit) as u64);
        self.kept.push(&head);
    }

    /// Whether some of the body went out: it is not there to send again.
    pub fn started(&self) -> bool {
        self.started
    }

    /// Pass the body on from `client` to `server`, to its end. Says whether
    /// the server's connection may carry another request: not after a
    /// chunked body, whose end the server may see elsewhere.
    pub fn pass_on(
        &mut self,
        client: &mut impl Read,
        server: &mut dyn Write,
    ) -> Result<bool, BodyError> {
        self.started = true;
        let stopped = |kind, why| Err(BodyError::Client(std::io::Error::new(kind, why)));
        let mut part = std::mem::take(&mut self.held);
        loop {
            let (kept, passed) = (&mut self.kept, &mut self.passed);
            let mut keep = |bytes: &[u8]| {
                kept.push(bytes);
                *passed += bytes.len() as u64;
            };
            let (take, done) = match &mut self.ends {
                Ends::After(left) => {
                    let take = (part.len() as u64).min(*left) as usize;
                    keep(&part[..take]);
                    *left -= take as u64;
                    (take, *left == 0)
                }
                Ends::Chunks(chunks) => match chunks.feed(&part, keep) {
                    Fed::Done(n) => (n, true),
                    Fed::More => (part.len(), false),
                    Fed::Malformed => {
                        return stopped(ErrorKind::InvalidData, "malformed chunked request body");
                    }
                },
            };
            server.write_all(&part[..take]).map_err(BodyError::Server)?;
            if done {
                self.behind = part.split_off(take);
                self.complete = true;
                server.flush().map_err(BodyError::Server)?;
                return Ok(matches!(self.ends, Ends::After(_)));
            }
            // What was held may have been large; the rest needs no more.
            part.clear();
            part.shrink_to(PART);
            part.resize(PART, 0);
            let n = loop {
                match client.read(&mut part) {
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(BodyError::Client(e)),
                    Ok(n) => break n,
                }
            };
            if n == 0 {
                return stopped(
                    ErrorKind::UnexpectedEof,
                    "the client closed before the body ended",
                );
            }
            part.truncate(n);
        }
    }

    /// The request as history keeps it, and the note on its row.
    pub fn stored(&mut self) -> (webprobe_support::body::Body, String) {
        let cut = self.kept.truncated();
        let kept = std::mem::take(&mut self.kept).finish();
        let mut note = String::from("Large request");
        if cut {
            let stored = kept.len() - head_end(&kept).unwrap_or(kept.len());
            note.push_str(&format!(
                ": stored body cut, the first {stored} of {} bytes passed on are kept",
                self.passed
            ));
        }
        if !self.complete {
            note.push_str("; its body was not passed on to the end");
        }
        (kept, note)
    }
}

/// Serve a request whose body is over the limit: `captured` is the head and
/// what of the body was read. It is passed on as it arrives, or refused
/// where something needs the whole of it. `origin`: where the client's
/// requests go. Returns whether the client's connection closes; if not, what it sent behind the body is in `pending`.
pub(super) fn serve<S: ProxyIo>(
    shared: &Shared,
    client: &mut S,
    captured: &[u8],
    origin: engine::Origin<'_>,
    pending: &mut Vec<u8>,
) -> bool {
    let listener = engine::listener_port(&*client, shared);
    let mut upload = match Upload::admit(shared, captured, origin, listener) {
        Ok(upload) => upload,
        Err(needs) => {
            refuse_request(shared, client, captured, origin, needs);
            return true;
        }
    };
    let head = String::from_utf8_lossy(&upload.head).to_ascii_lowercase();
    if upload.held.is_empty()
        && super::http_io::expects_continue(&head)
        && super::http_io::tell_to_go_on(client).is_err()
    {
        return true;
    }
    let head = std::mem::take(&mut upload.head);
    let state = ReqState::default();
    let received = engine::Received::to(origin.target(&util::parse_http(&head)));
    let closes = engine::deliver(
        shared,
        client,
        head,
        (origin.port, origin.https),
        state,
        Some(received),
        Some(&mut upload),
    );
    *pending = std::mem::take(&mut upload.behind);
    closes || !upload.complete
}

/// Take in what the client is still sending after its answer, for a short
/// while: closing on unread bytes resets the connection, which can cost the
/// client the answer.
pub(super) fn drain_client<S: ProxyIo>(client: &mut S) {
    let idle = Duration::from_millis(500);
    if let Some(socket) = client.socket() {
        let _ = socket.set_read_timeout(Some(idle));
    }
    let until = Instant::now() + 10 * idle;
    let mut sink = [0u8; 16 * 1024];
    while Instant::now() < until && client.read(&mut sink).is_ok_and(|n| n > 0) {}
}
