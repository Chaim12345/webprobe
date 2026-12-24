//! Bodies larger than the proxy holds in memory (#1826).
//!
//! The limit is on what is held and stored, not on what is passed on: a
//! response over it goes to the client as it arrives, through the same
//! reader mode as a streaming response, and history keeps its first part.
//! What would have to see or change the whole body cannot, so then the
//! message is refused with an answer the client can read, never cut.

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
            && rules.iter().any(|r| {
                r.is_active()
                    && (r.script.is_some()
                        || r.scope == webprobe_analysis::rules::MrScope::ResponseBody)
            })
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

/// The note on a large response's history row.
pub(super) fn stored_part(stored: usize, passed: u64) -> String {
    format!(
        "Large response: stored body cut, the first {stored} of {passed} bytes passed on are kept"
    )
}

/// Answer 413 to a request whose body is over the limit. `captured` is the
/// head and what of the body was read.
pub(super) fn refuse_request<S: ProxyIo>(
    shared: &Shared,
    client: &mut S,
    captured: &[u8],
    default_port: u16,
    https: bool,
) {
    let limit = size(body_limit(shared));
    let why = format!("the request body is over {limit}, more than the proxy holds");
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
