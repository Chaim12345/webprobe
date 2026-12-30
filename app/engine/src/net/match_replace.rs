// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Literal or regex scope/session pattern match. Invalid regexes never match.
pub fn pattern_matches(pattern: &str, is_regex: bool, text: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if is_regex {
        regex::Regex::new(pattern)
            .map(|re| re.is_match(text))
            .unwrap_or(false)
    } else {
        text.contains(pattern)
    }
}

/// True when the URL is in target scope. The compiled rule set is cloned out
/// of the lock and matched after the guard is released.
pub fn in_scope(shared: &Shared, url: &str) -> bool {
    shared.scope.lock().in_scope(url)
}

/// Match and replace > "Only apply to in-scope items" for the HTTP rules
/// (#939; Burp has it above the HTTP table, off by default). Kept in the
/// tool state, as a shared flag.
#[derive(Clone, Default)]
pub struct MrInScopeOnly(pub std::sync::Arc<std::sync::atomic::AtomicBool>);

pub fn mr_in_scope_only(shared: &Shared) -> bool {
    shared
        .tool_state
        .get_or_insert::<MrInScopeOnly>()
        .0
        .load(std::sync::atomic::Ordering::SeqCst)
}

pub fn set_mr_in_scope_only(shared: &Shared, on: bool) {
    shared
        .tool_state
        .get_or_insert::<MrInScopeOnly>()
        .0
        .store(on, std::sync::atomic::Ordering::SeqCst);
}

/// Whether the HTTP match-and-replace rules apply to this request: always,
/// unless they are limited to the scope and the request is out of it. The
/// response follows its request.
pub fn mr_applies(shared: &Shared, host: &str, port: u16, https: bool, request: &[u8]) -> bool {
    !mr_in_scope_only(shared)
        || in_scope(
            shared,
            &super::send::request_url(host, port, https, request),
        )
}

/// The proxy's match and replace rules for requests, applied to a request
/// to `host` that is about to go upstream: an HTTP request or a WebSocket
/// upgrade. Out of the rules' scope it is returned as it is. With conversion
/// tags switched on for the rules, the tags make the replacements, so that a
/// tag never goes to a target as it is written.
pub fn request_rules_applied(
    shared: &Shared,
    host: &str,
    port: u16,
    https: bool,
    request: &[u8],
) -> Vec<u8> {
    if !mr_applies(shared, host, port, https, request) {
        return request.to_vec();
    }
    let rules = shared.mr.request.lock().clone();
    let tags = super::rule_text().and_then(|tags| tags.replacements(shared));
    rules.apply_made(
        request,
        &webprobe_analysis::rules::MessageContext {
            host,
            port,
            secure: https,
            request: None,
        },
        tags.as_deref(),
    )
}

pub fn append_cookie(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let p = util::parse_http(raw);
    if let Some(existing) = util::get_header(&p.headers, "Cookie") {
        let merged = format!("{existing}; {name}={value}");
        webprobe_support::util::replace_or_add_header(raw, "Cookie", &merged)
    } else {
        webprobe_support::util::replace_or_add_header(raw, "Cookie", &format!("{name}={value}"))
    }
}

/// The latest value each cookie was set to by a proxied response, by lower
/// case name: what [`latest_cookie`] answers from. Follows the history from
/// `at`; a response removed, restored or replaced (`rev`) makes it start
/// again.
#[derive(Default)]
struct LatestCookies {
    rev: u64,
    at: webprobe_session::history::Cursor,
    values: std::collections::HashMap<String, String>,
}

super::tool_state::tool_slot!(LatestCookiesSlot(Mutex<LatestCookies>));

impl LatestCookies {
    /// Read the responses recorded since the last call. The history is
    /// locked only to copy their handles.
    fn follow(&mut self, history: &webprobe_session::history::ProxyHistory) {
        // Proxied rows only: a cookie a Scanner request was answered with is
        // not the browser's session (#1666).
        let response = |e: &webprobe_session::history::Row| {
            e.source.is_proxy().then(|| e.response()).flatten()
        };
        let rev = history.responses_rev();
        let mut new = None;
        if rev == self.rev {
            new = history.read_new(&mut self.at, response);
        }
        let new = new.unwrap_or_else(|| {
            *self = LatestCookies {
                rev,
                ..Default::default()
            };
            history.read_new(&mut self.at, response).unwrap_or_default()
        });
        for resp in &new {
            // Backwards, so that of a response setting one name twice the
            // first header stays.
            for (key, set_cookie) in util::parse_http(resp).headers.iter().rev() {
                if !key.eq_ignore_ascii_case("Set-Cookie") {
                    continue;
                }
                let first = set_cookie.split(';').next().unwrap_or("");
                let (name, value) = first.split_once('=').unwrap_or(("", ""));
                self.values
                    .insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
    }
}

/// The value the newest proxied response setting the cookie `name` gave it.
pub fn latest_cookie(shared: &Shared, name: &str) -> Option<String> {
    let slot = shared.tool_state.get_or_insert::<LatestCookiesSlot>();
    let mut cookies = slot.lock();
    cookies.follow(&shared.history);
    cookies.values.get(&name.to_ascii_lowercase()).cloned()
}

#[cfg(test)]
mod mr_scope_tests {
    use super::*;

    /// #939: off by default the rules apply everywhere; with "Only apply to
    /// in-scope items" they apply to in-scope requests only.
    #[test]
    fn http_rules_follow_the_in_scope_toggle() {
        let shared = Shared::new();
        shared
            .scope
            .lock()
            .push(super::super::scope_rules::ScopeRule {
                enabled: true,
                include: true,
                pattern: "http://app.test".into(),
                is_regex: false,
            });
        let inside = b"GET /a HTTP/1.1\r\nHost: app.test\r\n\r\n";
        let outside = b"GET /a HTTP/1.1\r\nHost: other.test\r\n\r\n";
        assert!(!mr_in_scope_only(&shared), "off by default, as in Burp");
        assert!(mr_applies(&shared, "other.test", 80, false, outside));
        set_mr_in_scope_only(&shared, true);
        assert!(mr_applies(&shared, "app.test", 80, false, inside));
        assert!(!mr_applies(&shared, "other.test", 80, false, outside));
    }
}

/// Proxy > "Response modification rules" (Burp's
/// `proxy.response_modification`), kept in the tool state.
#[derive(Clone, Default)]
pub struct ResponseModSlot(
    pub std::sync::Arc<Mutex<webprobe_analysis::response_mod::ResponseModification>>,
);

pub fn response_modification(
    shared: &Shared,
) -> webprobe_analysis::response_mod::ResponseModification {
    *shared
        .tool_state
        .get_or_insert::<ResponseModSlot>()
        .0
        .lock()
}

pub fn set_response_modification(
    shared: &Shared,
    value: webprobe_analysis::response_mod::ResponseModification,
) {
    *shared
        .tool_state
        .get_or_insert::<ResponseModSlot>()
        .0
        .lock() = value;
}

/// Burp's `proxy.miscellaneous` switches WebProbe acts on, with the
/// defaults of Burp 2026.11.3's `ProjectDefaults.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct IncomingRequestEdits {
    /// `strip_proxy_headers_in_incoming_requests`: drop `Proxy-*` headers
    /// (meant for the proxy, not the server).
    pub strip_proxy_headers: bool,
    /// `remove_unsupported_encodings_from_accept_encoding_headers_in_incoming_requests`:
    /// keep only the encodings WebProbe can decode.
    pub remove_unsupported_encodings: bool,
    /// `suppress_burp_error_messages_in_browser` (off): when the server
    /// cannot be reached the client's connection is closed with no error
    /// response from the proxy.
    pub suppress_error_messages: bool,
    /// `use_http1_keep_alive` (on): the proxy keeps the browser's
    /// connection and its connections to servers open between requests.
    /// This is the Proxy's own switch; the other tools follow the
    /// project's `http.http1.enable_keep_alive`, which is off by default.
    pub use_http1_keep_alive: bool,
    /// `set_connection_close_header_on_responses` (off): responses go to
    /// the client with `Connection: close`, and its connection is closed.
    pub connection_close_on_responses: bool,
    /// `disable_logging_to_history_and_site_map` (off): proxied exchanges
    /// are not recorded.
    pub disable_logging: bool,
    /// `disable_out_of_scope_logging_to_history_and_site_map` (off):
    /// exchanges outside the target scope are not recorded.
    pub disable_out_of_scope_logging: bool,
    /// `use_http_10_in_requests_to_server` (off): requests go to the
    /// server as HTTP/1.0, over HTTP/1 connections only.
    pub http10_to_server: bool,
    /// `use_http_10_in_responses_to_client` (off): responses go to the
    /// client as HTTP/1.0, a chunked body sent whole with its length, and
    /// the client's connection is closed.
    pub http10_to_client: bool,
    /// `unpack_gzip_deflate_in_responses` (on): a compressed response
    /// goes to the client unpacked, without its `Content-Encoding`, so
    /// rules, hooks and interception work on the readable body.
    pub unpack_responses: bool,
    /// `unpack_gzip_deflate_in_requests` (off): a compressed request
    /// body is unpacked before interception, rules and the server see it.
    pub unpack_requests: bool,
    /// `proxy.intercept_client_requests.do_intercept` (on): requests are
    /// held by the interception rules. Off, no request is held while
    /// interception is on; responses follow their own rules.
    pub intercept_requests: bool,
    /// `automatically_fix_missing_or_superfluous_new_lines_at_end_of_request`
    /// (off): an edited request leaves interception with its head ended
    /// by one blank line, and without stray line ends after a head that
    /// declares no body.
    pub fix_request_newlines: bool,
    /// `automatically_update_content_length_header_when_the_request_is_edited`
    /// (on): an edited request leaves interception with `Content-Length`
    /// set to its body's length.
    pub update_request_length: bool,
    /// `automatically_update_content_length_header_when_the_response_is_edited`
    /// (on): the same for an edited response.
    pub update_response_length: bool,
    /// `proxy.miscellaneous.disable_web_interface` (off): the proxy does
    /// not answer `http://webprobe` (the setup page, the CA download and
    /// the "show in browser" links) itself; such a request goes on like
    /// any other.
    pub disable_web_interface: bool,
    /// WebProbe's own switch (#1666, on): requests the Scanner and its
    /// crawl send are also listed in HTTP history, each with its source.
    /// Absent from a project saved before it existed, which loads as on.
    pub tool_requests_in_history: bool,
    /// `set_connection_header_on_requests` (on): an HTTP/1 request the
    /// proxy forwards gets `Connection: keep-alive` or `close` as the
    /// proxy's keep-alive switch says. Off, the client's own header goes to
    /// the server as sent.
    pub set_connection_header_on_requests: bool,
    /// TLS pass through's `automatically_add_entries_on_client_ssl_negotiation_failure`
    /// (off): a host whose certificate the client refuses is passed through
    /// from its next connection.
    pub tls_pass_through_auto_add: bool,
    /// TLS pass through's `apply_to_out_of_scope_items`: while out-of-scope
    /// items are not logged, a host that can hold nothing in scope is
    /// tunnelled, not decrypted.
    pub tls_pass_through_out_of_scope: bool,
}

/// Where the head of an edited message ends: the offset of its blank
/// line and that separator's length. The editor's Enter types a bare line
/// feed, so `\n\n` ends a head as `\r\n\r\n` does; the earlier one wins.
fn edited_head_end(raw: &[u8]) -> Option<(usize, usize)> {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = raw.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if l < c => Some((l, 2)),
        (Some(c), _) => Some((c, 4)),
        (None, Some(l)) => Some((l, 2)),
        (None, None) => None,
    }
}

/// An edited message with `Content-Length` set to its body's length,
/// changing nothing else: the header's value is replaced in its own line
/// (the first, when it is repeated), or a header is added when the
/// message has a body and names no length. A head ended by a bare blank
/// line gets a proper one. A chunked message, one with no blank line and
/// one whose length is already right are returned as they are.
pub fn restamp_content_length(raw: Vec<u8>) -> Vec<u8> {
    let Some((sep, sep_len)) = edited_head_end(&raw) else {
        return raw;
    };
    let body = &raw[sep + sep_len..];
    // Header lines, as (start, end) without the line end; the first line
    // is the request or status line.
    let mut lines = Vec::new();
    let mut at = 0;
    for line in raw[..sep].split(|&b| b == b'\n') {
        let end = at + line.len();
        let trimmed = if line.last() == Some(&b'\r') {
            end - 1
        } else {
            end
        };
        lines.push((at, trimmed));
        at = end + 1;
    }
    let name_is = |(a, b): (usize, usize), name: &str| {
        raw[a..b]
            .iter()
            .position(|&c| c == b':')
            .is_some_and(|colon| {
                String::from_utf8_lossy(&raw[a..a + colon])
                    .trim()
                    .eq_ignore_ascii_case(name)
            })
    };
    let headers = lines.get(1..).unwrap_or_default();
    let chunked = headers.iter().any(|&l| {
        name_is(l, "Transfer-Encoding")
            && String::from_utf8_lossy(&raw[l.0..l.1])
                .to_ascii_lowercase()
                .contains("chunked")
    });
    if chunked {
        return raw;
    }
    let length = body.len().to_string();
    let mut out = Vec::with_capacity(raw.len() + 24);
    match headers.iter().find(|&&l| name_is(l, "Content-Length")) {
        Some(&(a, b)) => {
            let colon = a + raw[a..b].iter().position(|&c| c == b':').unwrap_or(0);
            if String::from_utf8_lossy(&raw[colon + 1..b]).trim() == length && sep_len == 4 {
                return raw;
            }
            out.extend_from_slice(&raw[..=colon]);
            out.push(b' ');
            out.extend_from_slice(length.as_bytes());
            out.extend_from_slice(&raw[b..sep]);
        }
        None if body.is_empty() => {
            if sep_len == 4 {
                return raw;
            }
            out.extend_from_slice(&raw[..sep]);
        }
        None => {
            out.extend_from_slice(&raw[..sep]);
            out.extend_from_slice(b"\r\nContent-Length: ");
            out.extend_from_slice(length.as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
}

/// A request edited in interception with the line ends after its head put
/// right: a head with no blank line gets one, and a body made only of
/// line ends is dropped. Anything else is returned unchanged.
pub fn fix_request_newlines(req: Vec<u8>) -> Vec<u8> {
    let Some((sep, sep_len)) = edited_head_end(&req) else {
        // No blank line: the text is a head only. End it properly.
        let mut out = req;
        while out.last().is_some_and(|b| matches!(b, b'\r' | b'\n')) {
            out.pop();
        }
        if out.is_empty() {
            return out;
        }
        out.extend_from_slice(b"\r\n\r\n");
        return out;
    };
    let body = &req[sep + sep_len..];
    if body.is_empty() || !body.iter().all(|b| matches!(b, b'\r' | b'\n')) {
        return req;
    }
    let mut out = req;
    out.truncate(sep);
    out.extend_from_slice(b"\r\n\r\n");
    out
}

/// Whether the proxy unpacks this `Content-Encoding`: each coding a browser
/// may be answered with, as it asks for them all (#2359).
pub(super) fn unpacks(coding: &str) -> bool {
    coding.split(',').all(|c| {
        matches!(
            c.trim().to_ascii_lowercase().as_str(),
            "gzip" | "x-gzip" | "deflate" | "br" | "zstd"
        )
    })
}

/// The request with a compressed body unpacked: `Content-Encoding`
/// dropped, a chunked body joined, `Content-Length` set; every other
/// header line is kept byte for byte. `None` when the request has no
/// such coding or the body does not decode.
pub fn unpacked_request(req: &[u8]) -> Option<Vec<u8>> {
    let parts = webprobe_support::util::parse_http(req);
    if parts.head_len == 0 || parts.head_len >= req.len() {
        return None;
    }
    let coding = webprobe_support::util::get_header(&parts.headers, "Content-Encoding")?;
    if !unpacks(&coding) {
        return None;
    }
    let chunked = webprobe_support::util::get_header(&parts.headers, "Transfer-Encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let wire = &req[parts.head_len..];
    let body = if chunked {
        webprobe_codec::codec::decode_chunked(wire)?.0
    } else {
        wire.to_vec()
    };
    let plain = webprobe_codec::codec::decode_whole_content(&body, &coding)?;
    if plain == body {
        return None;
    }
    let head = &req[..parts.head_len];
    let head = head.strip_suffix(b"\r\n\r\n")?;
    let mut out = Vec::with_capacity(head.len() + plain.len() + 32);
    for (i, line) in head.split(|&b| b == b'\n').enumerate() {
        let lower = line.to_ascii_lowercase();
        if i > 0
            && (lower.starts_with(b"content-encoding:")
                || lower.starts_with(b"transfer-encoding:")
                || lower.starts_with(b"content-length:"))
        {
            continue;
        }
        out.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", plain.len()).as_bytes());
    out.extend_from_slice(&plain);
    Some(out)
}

/// The response with a compressed body unpacked: `Content-Encoding`
/// dropped, a chunked body joined, `Content-Length` set. `None` when the
/// response has no such coding or the body does not decode to its end: the
/// client is not to take a part for the whole.
pub fn unpacked_response(resp: &[u8]) -> Option<Vec<u8>> {
    let parts = webprobe_support::util::parse_http(resp);
    let coding = webprobe_support::util::get_header(&parts.headers, "Content-Encoding")?;
    if !unpacks(&coding) {
        return None;
    }
    let (out, note) = webprobe_codec::codec::normalize_response_noting(resp);
    (note.is_none() && out != resp).then_some(out)
}

/// The response as a Repeater tab shows and keeps it. With "Unpack compressed
/// responses" on, a compressed body is unpacked as the proxy does it for a
/// client; one that does not unpack to its end stays as it came.
pub fn shown_response(response: Vec<u8>, unpack: bool) -> Vec<u8> {
    let unpacked = unpack.then(|| unpacked_response(&response)).flatten();
    unpacked.unwrap_or(response)
}

/// The request with an `HTTP/1.1` request line rewritten to `HTTP/1.0`;
/// every other byte is kept.
pub fn request_as_http10(req: &[u8]) -> Vec<u8> {
    version_as_http10(req, false)
}

/// The response as HTTP/1.0: the status line's version, a chunked body
/// put together with a `Content-Length` (HTTP/1.0 has no chunked coding)
/// and `Connection: close`. A chunked body that does not parse is left
/// as it is, with its coding.
pub fn response_as_http10(resp: &[u8]) -> Vec<u8> {
    let mut out = version_as_http10(resp, true);
    let Some(head_end) = util::find_head_end(&out) else {
        return out;
    };
    let chunked = util::get_header(
        &util::parse_http(&out[..head_end]).headers,
        "Transfer-Encoding",
    )
    .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked && let Some((body, _)) = webprobe_codec::codec::decode_chunked(&out[head_end..]) {
        let mut head = util::remove_header(&out[..head_end], "Transfer-Encoding");
        head = util::replace_or_add_header(&head, "Content-Length", &body.len().to_string());
        head.extend_from_slice(&body);
        out = head;
    }
    super::conn_reuse::set_connection(&out, "close")
}

fn version_as_http10(message: &[u8], response: bool) -> Vec<u8> {
    // A response recorded as HTTP/2 (#2077) reaches an HTTP/1.0 client as
    // HTTP/1.0 too.
    let message = if response {
        super::tool_log::response_as_http1(message)
    } else {
        message.into()
    };
    let line_end = message
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(message.len());
    let line = &message[..line_end];
    let at = if response {
        line.starts_with(b"HTTP/1.1").then_some(0)
    } else {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        trimmed
            .ends_with(b" HTTP/1.1")
            .then(|| trimmed.len() - "HTTP/1.1".len())
    };
    let mut out = message.into_owned();
    if let Some(at) = at {
        out[at + 7] = b'0';
    }
    out
}

impl Default for IncomingRequestEdits {
    fn default() -> Self {
        Self {
            strip_proxy_headers: true,
            remove_unsupported_encodings: true,
            suppress_error_messages: false,
            use_http1_keep_alive: true,
            connection_close_on_responses: false,
            disable_logging: false,
            disable_out_of_scope_logging: false,
            http10_to_server: false,
            http10_to_client: false,
            unpack_responses: true,
            unpack_requests: false,
            intercept_requests: true,
            fix_request_newlines: false,
            update_request_length: true,
            update_response_length: true,
            disable_web_interface: false,
            tool_requests_in_history: true,
            set_connection_header_on_requests: true,
            tls_pass_through_auto_add: false,
            tls_pass_through_out_of_scope: true,
        }
    }
}

impl IncomingRequestEdits {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// A request the user edited in interception, as it is forwarded.
    pub fn edited_request(&self, req: Vec<u8>) -> Vec<u8> {
        let req = if self.fix_request_newlines {
            fix_request_newlines(req)
        } else {
            req
        };
        if self.update_request_length {
            restamp_content_length(req)
        } else {
            req
        }
    }

    /// A response the user edited in interception, as it is forwarded.
    pub fn edited_response(&self, resp: Vec<u8>) -> Vec<u8> {
        if self.update_response_length {
            restamp_content_length(resp)
        } else {
            resp
        }
    }

    /// The request with the enabled edits made to its head; the body and
    /// every other header line are kept byte for byte.
    pub fn apply(&self, req: Vec<u8>) -> Vec<u8> {
        if !self.strip_proxy_headers && !self.remove_unsupported_encodings {
            return req;
        }
        let Some(head_end) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
            return req;
        };
        let mut out = Vec::with_capacity(req.len());
        let mut changed = false;
        for (i, line) in req[..head_end].split(|&b| b == b'\n').enumerate() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let lower = line.to_ascii_lowercase();
            if i > 0 && self.strip_proxy_headers && lower.starts_with(b"proxy-") {
                changed = true;
                continue;
            }
            if i > 0 && self.remove_unsupported_encodings && lower.starts_with(b"accept-encoding:")
            {
                let value = String::from_utf8_lossy(&line[16..]);
                let kept: Vec<&str> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|t| {
                        let name = t
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase();
                        matches!(
                            name.as_str(),
                            "gzip" | "x-gzip" | "deflate" | "br" | "zstd" | "identity" | "*"
                        )
                    })
                    .collect();
                if kept.len() != value.split(',').count() {
                    changed = true;
                    if !kept.is_empty() {
                        out.extend_from_slice(&line[..16]);
                        out.push(b' ');
                        out.extend_from_slice(kept.join(", ").as_bytes());
                        out.extend_from_slice(b"\r\n");
                    }
                    continue;
                }
            }
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        if !changed {
            return req;
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&req[head_end + 4..]);
        out
    }
}

#[derive(Clone, Default)]
pub struct IncomingRequestEditsSlot(pub std::sync::Arc<Mutex<IncomingRequestEdits>>);

pub fn incoming_request_edits(shared: &Shared) -> IncomingRequestEdits {
    *shared
        .tool_state
        .get_or_insert::<IncomingRequestEditsSlot>()
        .0
        .lock()
}

pub fn set_incoming_request_edits(shared: &Shared, value: IncomingRequestEdits) {
    *shared
        .tool_state
        .get_or_insert::<IncomingRequestEditsSlot>()
        .0
        .lock() = value;
}

#[cfg(test)]
mod http10_tests {
    use super::{request_as_http10, response_as_http10};

    #[test]
    fn a_request_line_becomes_http_1_0_and_nothing_else_changes() {
        assert_eq!(
            request_as_http10(b"GET /a HTTP/1.1\r\nHost: h\r\nX: HTTP/1.1\r\n\r\nHTTP/1.1"),
            b"GET /a HTTP/1.0\r\nHost: h\r\nX: HTTP/1.1\r\n\r\nHTTP/1.1"
        );
        let h2 = b"GET /a HTTP/2\r\nHost: h\r\n\r\n";
        assert_eq!(request_as_http10(h2), h2);
    }

    #[test]
    fn a_response_becomes_http_1_0_with_a_whole_body_and_close() {
        let out = String::from_utf8(response_as_http10(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX: y\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        ))
        .unwrap();
        assert!(out.starts_with("HTTP/1.0 200 OK\r\n"), "{out}");
        assert!(out.ends_with("\r\n\r\nabcde"), "{out}");
        let low = out.to_ascii_lowercase();
        assert!(low.contains("content-length: 5"), "{out}");
        assert!(low.contains("connection: close"), "{out}");
        assert!(!low.contains("transfer-encoding"), "{out}");
        let plain = String::from_utf8(response_as_http10(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        ))
        .unwrap();
        assert!(plain.starts_with("HTTP/1.0 204"), "{plain}");
    }
}

#[cfg(test)]
mod incoming_request_edit_tests {
    use super::{IncomingRequestEdits, unpacked_request, unpacked_response};

    #[test]
    fn a_gzip_request_body_is_unpacked_and_its_other_headers_are_kept() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"a=1&b=2").unwrap();
        let body = gz.finish().unwrap();
        let mut req = format!(
            "POST /p HTTP/1.1\r\nHost: a.example\r\nContent-Encoding: gzip\r\nX-Odd:  kept \r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(&body);
        assert_eq!(
            unpacked_request(&req).expect("unpacked"),
            b"POST /p HTTP/1.1\r\nHost: a.example\r\nX-Odd:  kept \r\nContent-Length: 7\r\n\r\na=1&b=2"
        );
        assert!(unpacked_request(b"POST /p HTTP/1.1\r\nContent-Length: 2\r\n\r\nok").is_none());
        assert!(
            unpacked_request(
                b"POST /p HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nok"
            )
            .is_none()
        );
        assert!(!IncomingRequestEdits::default().unpack_requests);
    }

    const REQ: &[u8] = b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nProxy-Connection: keep-alive\r\nproxy-authorization: Basic eA==\r\nAccept-Encoding: gzip, deflate, br, zstd, sdch, compress;q=0.5\r\nX-Proxy-Like: kept\r\n\r\nProxy-Body: kept";

    /// #2359: the browser's Accept-Encoding goes to the server with these two
    /// in it, so the rules must be able to read what comes back.
    #[test]
    fn brotli_and_zstd_are_unpacked_both_ways_and_a_cut_body_is_left_alone() {
        let plain = b"<p>hello hello hello hello hello</p>";
        let br: &[u8] = b"\x1b\x23\x00\xf8\x1d\xa9\x51\x9f\x3b\xa6\x92\x07\x0d\x2e\xd9\x40\xde\xca\xa7\xac\x04\xe1\xa7\x0e\x68\xe6\x58\x39\x12";
        let zstd: &[u8] = b"\x28\xb5\x2f\xfd\x24\x24\x9d\x00\x00\x68\x3c\x70\x3e\x68\x65\x6c\x6c\x6f\x20\x3c\x2f\x70\x3e\x01\x00\xa9\xcb\x11\x0b\xe1\x4f\xbd";
        for (coding, packed) in [("br", br), ("zstd", zstd)] {
            let message = |first: &str, body: &[u8]| {
                let head = format!(
                    "{first}\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                [head.as_bytes(), body].concat()
            };
            let whole = message("HTTP/1.1 200 OK", packed);
            let out = unpacked_response(&whole).expect(coding);
            assert!(out.ends_with(plain), "{coding}");
            assert!(!String::from_utf8_lossy(&out).contains("Content-Encoding"));
            let sent = unpacked_request(&message("POST / HTTP/1.1", packed)).expect(coding);
            assert!(sent.ends_with(plain), "{coding}");
            let cut = message("HTTP/1.1 200 OK", &packed[..packed.len() / 2]);
            assert!(unpacked_response(&cut).is_none(), "{coding}");
        }
    }

    #[test]
    fn a_gzip_response_is_unpacked_and_others_are_left_alone() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"<p>hello</p>").unwrap();
        let body = gz.finish().unwrap();
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&body);
        let out = unpacked_response(&resp).expect("unpacked");
        assert_eq!(
            out,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\n\r\n<p>hello</p>"
        );
        // No coding, another coding, or a body that does not decode.
        assert!(unpacked_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_none());
        assert!(
            unpacked_response(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: 2\r\n\r\nok"
            )
            .is_none()
        );
        assert!(
            unpacked_response(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nok"
            )
            .is_none()
        );
        assert!(IncomingRequestEdits::default().unpack_responses);
    }

    #[test]
    fn the_defaults_strip_proxy_headers_and_unsupported_encodings() {
        let out = String::from_utf8(IncomingRequestEdits::default().apply(REQ.to_vec())).unwrap();
        assert_eq!(
            out,
            "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nX-Proxy-Like: kept\r\n\r\nProxy-Body: kept"
        );
    }

    #[test]
    fn each_switch_is_independent_and_untouched_requests_keep_their_bytes() {
        let off = IncomingRequestEdits {
            strip_proxy_headers: false,
            remove_unsupported_encodings: false,
            ..Default::default()
        };
        assert_eq!(off.apply(REQ.to_vec()), REQ);
        let only_strip = IncomingRequestEdits {
            remove_unsupported_encodings: false,
            ..Default::default()
        };
        let out = String::from_utf8(only_strip.apply(REQ.to_vec())).unwrap();
        assert!(
            !out.contains("Proxy-Connection") && out.contains("sdch"),
            "{out}"
        );
        // Odd spacing survives when nothing needs removing.
        let plain = b"GET / HTTP/1.1\r\nAccept-Encoding:gzip,br\r\n\r\n".to_vec();
        assert_eq!(IncomingRequestEdits::default().apply(plain.clone()), plain);
        // A header left with no supported encoding is dropped.
        let none = b"GET / HTTP/1.1\r\nAccept-Encoding: sdch\r\n\r\n".to_vec();
        assert_eq!(
            IncomingRequestEdits::default().apply(none),
            b"GET / HTTP/1.1\r\n\r\n"
        );
    }
}

/// Which redirections the tools understand when they follow one (Burp's
/// `project_options.http.redirections`, Settings > Network > HTTP), with
/// the defaults of Burp 2026.11.3's `ProjectDefaults.json`: 3xx with a
/// Location header, the Refresh header and the meta refresh tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Redirections {
    pub understand_3xx_status_code: bool,
    pub understand_any_status_code_with_location_header: bool,
    pub understand_javascript_driven: bool,
    pub understand_meta_refresh_tag: bool,
    pub understand_refresh_header: bool,
}

impl Default for Redirections {
    fn default() -> Self {
        Self {
            understand_3xx_status_code: true,
            understand_any_status_code_with_location_header: false,
            understand_javascript_driven: false,
            understand_meta_refresh_tag: true,
            understand_refresh_header: true,
        }
    }
}

/// The URL of a refresh value: `5; url=/next` (the `url=` is optional in
/// browsers when a separator follows the delay; a bare delay is a reload,
/// not a redirection).
fn refresh_url(value: &str) -> Option<String> {
    let (_, rest) = value.split_once([';', ','])?;
    let rest = rest.trim();
    let url = match rest.get(..4) {
        Some(p) if p.eq_ignore_ascii_case("url=") => rest[4..].trim(),
        _ => rest,
    };
    let url = url.trim_matches(['"', '\'']).trim();
    (!url.is_empty()).then(|| url.to_string())
}

impl Redirections {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// A response's redirection: (status, target). The status tells the
    /// caller whether the method is kept (307 and 308); a redirection that
    /// is not a 3xx is followed as a GET, so it reports 302.
    pub fn target(&self, resp: &[u8]) -> Option<(u16, String)> {
        let parts = webprobe_support::util::parse_http(resp);
        let status: u16 = parts.first.split_whitespace().nth(1)?.parse().ok()?;
        let is_3xx = (300..400).contains(&status);
        let location = webprobe_support::util::get_header(&parts.headers, "Location")
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty());
        if let Some(loc) = location {
            if is_3xx && self.understand_3xx_status_code {
                return Some((status, loc));
            }
            if self.understand_any_status_code_with_location_header {
                return Some((if is_3xx { status } else { 302 }, loc));
            }
        }
        if self.understand_refresh_header
            && let Some(url) = webprobe_support::util::get_header(&parts.headers, "Refresh")
                .and_then(|v| refresh_url(&v))
        {
            return Some((302, url));
        }
        if !self.understand_meta_refresh_tag && !self.understand_javascript_driven {
            return None;
        }
        let html = webprobe_support::util::get_header(&parts.headers, "Content-Type")
            .is_some_and(|c| c.to_ascii_lowercase().contains("html"));
        if !html {
            return None;
        }
        let body = String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]);
        if self.understand_meta_refresh_tag {
            static META: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                regex::Regex::new(r#"(?is)<meta\b(?:"[^"]*"|'[^']*'|[^>"'])*>"#).expect("static")
            });
            static ATTR: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                regex::Regex::new(
                    r#"(?is)\b(http-equiv|content)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
                )
                .expect("static")
            });
            for tag in META.find_iter(&body) {
                let (mut equiv, mut content) = (None, None);
                for c in ATTR.captures_iter(tag.as_str()) {
                    let value = c
                        .get(2)
                        .or(c.get(3))
                        .or(c.get(4))
                        .map_or("", |m| m.as_str());
                    if c[1].eq_ignore_ascii_case("http-equiv") {
                        equiv = Some(value.to_string());
                    } else {
                        content = Some(value.to_string());
                    }
                }
                if equiv.is_some_and(|e| e.trim().eq_ignore_ascii_case("refresh"))
                    && let Some(url) = content.as_deref().and_then(refresh_url)
                {
                    return Some((302, url));
                }
            }
        }
        if self.understand_javascript_driven {
            static JS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                regex::Regex::new(
                    r#"(?:window\.|document\.|self\.|top\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.(?:replace|assign)\(\s*["']([^"']+)["']\s*\)"#,
                )
                .expect("static")
            });
            if let Some(c) = JS.captures(&body) {
                let url = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
                if !url.is_empty() {
                    return Some((302, url.to_string()));
                }
            }
        }
        None
    }
}

#[derive(Clone, Default)]
pub struct RedirectionsSlot(pub std::sync::Arc<Mutex<Redirections>>);

pub fn redirections(shared: &Shared) -> Redirections {
    *shared
        .tool_state
        .get_or_insert::<RedirectionsSlot>()
        .0
        .lock()
}

pub fn set_redirections(shared: &Shared, value: Redirections) {
    *shared
        .tool_state
        .get_or_insert::<RedirectionsSlot>()
        .0
        .lock() = value;
}

#[cfg(test)]
mod redirection_tests {
    use super::Redirections;

    fn html(head: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{head}\r\n{body}").into_bytes()
    }

    #[test]
    fn the_defaults_understand_3xx_refresh_header_and_meta_refresh() {
        let d = Redirections::default();
        assert_eq!(
            d.target(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /a\r\n\r\n"),
            Some((307, "/a".into()))
        );
        assert_eq!(d.target(b"HTTP/1.1 200 OK\r\nLocation: /a\r\n\r\n"), None);
        assert_eq!(d.target(b"HTTP/1.1 304 Not Modified\r\n\r\n"), None);
        assert_eq!(
            d.target(&html("Refresh: 0; url=/next\r\n", "")),
            Some((302, "/next".into()))
        );
        assert_eq!(
            d.target(&html("Refresh: 5\r\n", "")),
            None,
            "a bare delay reloads"
        );
        assert_eq!(
            d.target(&html(
                "",
                r#"<head><META content="0;URL='https://b.example/x?a=1'" HTTP-EQUIV=Refresh></head>"#
            )),
            Some((302, "https://b.example/x?a=1".into()))
        );
        assert_eq!(
            d.target(&html(
                "",
                r#"<meta http-equiv="content-type" content="1; url=/no">"#
            )),
            None
        );
        // Not HTML: the body is not read.
        assert_eq!(
            d.target(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n<meta http-equiv=refresh content='0;url=/x'>"),
            None
        );
        assert_eq!(
            d.target(&html("", "<script>location.href='/js'</script>")),
            None,
            "JavaScript redirections are off by default"
        );
    }

    #[test]
    fn each_switch_turns_its_own_kind_on_or_off() {
        let none = Redirections {
            understand_3xx_status_code: false,
            understand_meta_refresh_tag: false,
            understand_refresh_header: false,
            ..Default::default()
        };
        assert_eq!(
            none.target(b"HTTP/1.1 302 Found\r\nLocation: /a\r\n\r\n"),
            None
        );
        assert_eq!(none.target(&html("Refresh: 0; url=/n\r\n", "")), None);
        let any = Redirections {
            understand_any_status_code_with_location_header: true,
            ..none
        };
        assert_eq!(
            any.target(b"HTTP/1.1 201 Created\r\nLocation: /made\r\n\r\n"),
            Some((302, "/made".into()))
        );
        assert_eq!(
            any.target(b"HTTP/1.1 308 Permanent Redirect\r\nLocation: /p\r\n\r\n"),
            Some((308, "/p".into()))
        );
        let js = Redirections {
            understand_javascript_driven: true,
            ..none
        };
        assert_eq!(
            js.target(&html("", "<script>window.location = \"/a\";</script>")),
            Some((302, "/a".into()))
        );
        assert_eq!(
            js.target(&html("", "<script>location.replace('/b')</script>")),
            Some((302, "/b".into()))
        );
    }
}
