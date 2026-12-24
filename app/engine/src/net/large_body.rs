//! Bodies larger than the proxy holds in memory (#1826).
//!
//! The limit is on what is held and stored, not on what is passed on: a
//! response over it goes to the client as it arrives, through the same
//! reader mode as a streaming response, and history keeps its first part.
//! An upload over it goes to the server as the client sends it, over
//! HTTP/1.1. What would have to see or change the whole body cannot, so then
//! the message is refused with an answer the client can read, never cut.

use std::io::ErrorKind;

use webprobe_analysis::rules::MrScope;
use webprobe_support::streaming::{BodyError, Dechunker, Fed, Tee};

use super::engine::StreamSkips;
use super::*;

tool_slot!(
    /// Most body bytes held for one proxied message; 0 is the default.
    BodyLimit(AtomicUsize)
);

/// Most body bytes the proxy holds, and stores, of one message.
pub fn body_limit(shared: &Shared) -> usize {
    let slot: BodyLimit = shared.tool_state.get_or_insert();
    match slot.load(Ordering::SeqCst) {
        0 => webprobe_codec::codec::MAX_BODY,
        n => n,
    }
}

/// Hold at most `bytes` of a body instead (0: the default again), so that a
/// test needs no transfer of the default's size.
pub fn set_body_limit(shared: &Shared, bytes: usize) {
    let slot: BodyLimit = shared.tool_state.get_or_insert();
    slot.store(bytes, Ordering::SeqCst);
}

/// `bytes` in words: whole MiB where it is, else bytes.
fn size(bytes: usize) -> String {
    const MIB: usize = 1024 * 1024;
    if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Send the client an error of the proxy's own; the connection closes after
/// it. Nothing is sent with "Suppress error messages in browser" on.
fn answer(shared: &Shared, client: &mut impl Write, status: &str, text: &str) {
    if incoming_request_edits(shared).suppress_error_messages {
        return;
    }
    let body = format!("WebProbe: {text}");
    let page = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = client.write_all(page.as_bytes());
    let _ = client.flush();
}

/// A proxied exchange, for the decision on a response body over the limit.
pub(super) struct LargeResponse<'a> {
    pub shared: &'a Shared,
    pub host: &'a str,
    pub method: &'a str,
    pub url: &'a str,
    pub request: ReqState,
    /// The match-and-replace rules apply to this exchange.
    pub rules_apply: bool,
}

impl LargeResponse<'_> {
    /// The head that goes to the client before the body it does not hold,
    /// with the edits that need no body made to it. An error names what
    /// needs the whole body.
    pub fn head_to_pass(&self, head: &[u8]) -> Result<Vec<u8>, &'static str> {
        let shared = self.shared;
        let edits = incoming_request_edits(shared);
        let modification = response_modification(shared);
        let parts = util::parse_http(head);
        let has = |name: &str, value: &str| {
            util::get_header(&parts.headers, name)
                .is_some_and(|v| v.to_ascii_lowercase().contains(value))
        };
        let intercepting = shared.intercept.on.load(Ordering::SeqCst);
        let hold_rules = shared.intercept.response_rules.lock().clone();
        if intercepting
            && (hold_rules.reads_body()
                || hold_rules.hold(shared, head, self.host, self.method, self.url, self.request))
        {
            return Err("response interception");
        }
        let rules = shared.mr.response.lock().clone();
        if self.rules_apply
            && rules
                .iter()
                .any(|r| r.is_active() && (r.script.is_some() || r.scope == MrScope::ResponseBody))
        {
            return Err("a match and replace rule for response bodies");
        }
        if modification.edits_body() && has("Content-Type", "html") {
            return Err("a response modification rule");
        }
        if !shared.ext_hooks.lock().active_hooks().is_empty() {
            return Err("an extension");
        }

        let mut out = if self.rules_apply {
            rules.apply(head)
        } else {
            head.to_vec()
        };
        if modification.any() {
            out = modification.apply(&out);
        }
        if edits.connection_close_on_responses {
            out = set_connection(&out, "close");
        }
        let kind = webprobe_codec::codec::response_body_kind(head, self.method);
        let chunked = kind == webprobe_codec::codec::BodyKind::Chunked;
        if edits.http10_to_client && !chunked {
            out = response_as_http10(&out);
        }
        // The body goes on as the server framed it.
        if webprobe_codec::codec::response_body_kind(&out, self.method) != kind {
            return Err("a rule that changes the length header");
        }
        if edits.http10_to_client && chunked {
            self.skipped("HTTP/1.0 in responses to the client");
        }
        if edits.unpack_responses
            && (has("Content-Encoding", "gzip") || has("Content-Encoding", "deflate"))
        {
            self.skipped("unpacking gzip and deflate");
        }
        Ok(out)
    }

    /// Say once per host that `what` did not apply to its large responses.
    fn skipped(&self, what: &'static str) {
        let skips: StreamSkips = self.shared.tool_state.get_or_insert();
        if skips.lock().insert((self.host.to_string(), what)) {
            self.shared.log(&format!(
                "Large responses from {} are passed on as they arrive: {what} did not apply to them",
                self.host
            ));
        }
    }

    /// Answer 502 in place of a response that `needs` whole and is too
    /// large for it. Returns the note for its history row.
    pub fn refuse(&self, client: &mut impl Write, needs: &str) -> String {
        let limit = size(body_limit(self.shared));
        let why = format!(
            "the response body is over {limit}, more than the proxy holds, and {needs} needs all of it"
        );
        answer(self.shared, client, "502 Bad Gateway", &why);
        self.shared.log(&format!(
            "Answered 502 to {} {}: {why}",
            self.method, self.url
        ));
        format!("Large response: body not passed on or stored, {why}")
    }
}

/// The note on the history row of a large `side` (request or response).
pub(super) fn stored_part(side: &str, stored: usize, passed: u64) -> String {
    format!(
        "Large {side}: stored body cut, the first {stored} of {passed} bytes passed on are kept"
    )
}

/// Answer 413 to a request whose body is over the limit and that `needs`
/// whole. `captured` is the head and what of the body was read.
pub(super) fn refuse_request<S: ProxyIo>(
    shared: &Shared,
    client: &mut S,
    captured: &[u8],
    default_port: u16,
    https: bool,
    needs: &str,
) {
    let limit = size(body_limit(shared));
    let why = format!(
        "the request body is over {limit}, more than the proxy holds, and {needs} needs all of it"
    );
    answer(shared, client, "413 Content Too Large", &why);
    let parts = util::parse_http(captured);
    let (host, port) = host_of(&parts, default_port);
    record_entry_verbatim(
        shared,
        captured,
        None,
        Some(format!(
            "Large request: not forwarded, {why}; the stored body is cut"
        )),
        default_port,
        https,
        engine::listener_port(&*client, shared),
        false,
        &webprobe_support::ext::Annotations::default(),
        false,
        Default::default(),
    );
    shared.log(&format!(
        "Answered 413 to {} {host}:{port}{}: {why}",
        parts.method,
        path_of(&parts)
    ));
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
        default_port: u16,
        https: bool,
    ) -> Result<Self, &'static str> {
        let head_len = head_end(captured).unwrap_or(captured.len());
        let edits = incoming_request_edits(shared);
        let head = edits.apply(captured[..head_len].to_vec());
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
        if super::intercept::holds_large_request(shared, &head, default_port) {
            return Err("request interception");
        }
        if super::session::rules_need_body(shared, &head, default_port, https) {
            return Err("a session handling rule");
        }
        let (host, port) = host_of(&parts, default_port);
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
            note = stored_part("request", stored, self.passed);
        }
        if !self.complete {
            note.push_str("; its body was not passed on to the end");
        }
        (kept, note)
    }
}

/// Whether the client waits for a 100 before it sends its body.
fn waits_for_continue(head: &[u8]) -> bool {
    let parts = util::parse_http(head);
    parts.first.trim_end().ends_with("HTTP/1.1")
        && util::get_header(&parts.headers, "Expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
}

/// Serve a request whose body is over the limit: `captured` is the head and
/// what of the body was read. It is passed on as it arrives, or refused
/// where something needs the whole of it. Returns whether the client's
/// connection closes; if not, what it sent behind the body is in `pending`.
pub(super) fn serve<S: ProxyIo>(
    shared: &Shared,
    client: &mut S,
    captured: &[u8],
    default_port: u16,
    https: bool,
    pending: &mut Vec<u8>,
) -> bool {
    let mut upload = match Upload::admit(shared, captured, default_port, https) {
        Ok(upload) => upload,
        Err(needs) => {
            refuse_request(shared, client, captured, default_port, https, needs);
            return true;
        }
    };
    if upload.held.is_empty() && waits_for_continue(&upload.head) {
        let told = client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        if told.and_then(|()| client.flush()).is_err() {
            return true;
        }
    }
    let head = std::mem::take(&mut upload.head);
    let state = ReqState::default();
    let closes = engine::deliver(
        shared,
        client,
        head,
        default_port,
        https,
        state,
        Some(&mut upload),
    );
    *pending = std::mem::take(&mut upload.behind);
    closes || !upload.complete
}

/// Take in what the client is still sending after its answer, for a short
/// while: closing on unread bytes resets the connection, which can cost the
/// client the answer.
pub(super) fn drain_client<S: ProxyIo>(client: &mut S) {
    let idle = Duration::from_secs(1);
    if let Some(socket) = client.socket() {
        let _ = socket.set_read_timeout(Some(idle));
    }
    let until = Instant::now() + 10 * idle;
    let mut sink = [0u8; 16 * 1024];
    while Instant::now() < until && client.read(&mut sink).is_ok_and(|n| n > 0) {}
}
