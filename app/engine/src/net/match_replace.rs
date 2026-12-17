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

pub fn append_cookie(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let p = util::parse_http(raw);
    if let Some(existing) = util::get_header(&p.headers, "Cookie") {
        let merged = format!("{existing}; {name}={value}");
        webprobe_support::util::replace_or_add_header(raw, "Cookie", &merged)
    } else {
        webprobe_support::util::replace_or_add_header(raw, "Cookie", &format!("{name}={value}"))
    }
}

pub fn latest_cookie(shared: &Shared, name: &str) -> Option<String> {
    let history = shared.history.snapshot();
    for entry in history.iter().rev() {
        let Some(resp) = &entry.resp_raw else {
            continue;
        };
        let p = util::parse_http(resp);
        for (key, set_cookie) in &p.headers {
            if !key.eq_ignore_ascii_case("Set-Cookie") {
                continue;
            }
            let first = set_cookie.split(';').next().unwrap_or("");
            let (cookie_name, cookie_value) = first.split_once('=').unwrap_or(("", ""));
            if cookie_name.trim().eq_ignore_ascii_case(name) {
                return Some(cookie_value.trim().to_string());
            }
        }
    }
    None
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

/// Two of Burp's `proxy.miscellaneous` switches for incoming requests,
/// both on by default as in Burp 2026.11.3's `ProjectDefaults.json`.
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
}

impl Default for IncomingRequestEdits {
    fn default() -> Self {
        Self {
            strip_proxy_headers: true,
            remove_unsupported_encodings: true,
            suppress_error_messages: false,
        }
    }
}

impl IncomingRequestEdits {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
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
mod incoming_request_edit_tests {
    use super::IncomingRequestEdits;

    const REQ: &[u8] = b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nProxy-Connection: keep-alive\r\nproxy-authorization: Basic eA==\r\nAccept-Encoding: gzip, deflate, br, zstd, sdch, compress;q=0.5\r\nX-Proxy-Like: kept\r\n\r\nProxy-Body: kept";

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
