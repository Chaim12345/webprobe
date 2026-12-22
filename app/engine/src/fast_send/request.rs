//! One request, checked before it goes: that it is one message, and that it is
//! in scope.
//!
//! Both checks look at the finished bytes, because a payload or a script can
//! change any part of them.

use webprobe_support::util;

use crate::net::{ScopeRules, Shared};

/// Why a request was not sent.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("not sent: {0} is out of scope")]
    OutOfScope(String),
    /// It is not exactly one request, so the ceilings could not count it.
    #[error("not sent: {0}")]
    Shape(&'static str),
    /// "Drop all out-of-scope requests" said no.
    #[error("not sent: {0}")]
    Dropped(String),
}

/// A request ready to send.
#[derive(Debug)]
pub(super) struct Checked {
    pub(super) raw: Vec<u8>,
    pub(super) method: String,
    /// The request target, always a path or `*`.
    path: String,
    /// The Host headers' values.
    hosts: Vec<String>,
}

/// Editor text with its head in CRLF lines, ended by an empty one. The body is
/// left alone.
pub(super) fn with_crlf_head(text: &str) -> String {
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or((text.trim_end(), ""));
    let head = head.replace("\r\n", "\n").replace('\n', "\r\n");
    format!("{head}\r\n\r\n{body}")
}

/// `raw` as one request with its length restamped, or why it is not one.
///
/// A payload with an empty line in it, a second Content-Length or a chunked
/// body would let one counted request carry another past the ceilings.
pub(super) fn checked(raw: &[u8]) -> Result<Checked, Refused> {
    let raw = util::origin_form(raw);
    let end = util::find_sub(&raw, b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or(Refused::Shape("the headers do not end"))?;
    let head = &raw[..end];
    let bare = head.iter().enumerate().any(|(i, b)| match b {
        b'\n' => i == 0 || head[i - 1] != b'\r',
        b'\r' => head.get(i + 1) != Some(&b'\n'),
        0 => true,
        _ => false,
    });
    if bare {
        return Err(Refused::Shape(
            "a payload put a line break or a zero byte into the headers",
        ));
    }
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let mut words = lines.next().unwrap_or_default().split_whitespace();
    let method = words.next().unwrap_or_default().to_string();
    let path = words.next().unwrap_or_default().to_string();
    if method.is_empty() || !(path.starts_with('/') || path == "*") {
        return Err(Refused::Shape("the request line names no path"));
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        return Err(Refused::Shape("a tunnel cannot be opened from here"));
    }
    let (mut lengths, mut hosts) = (0, Vec::new());
    for line in lines.filter(|l| !l.is_empty()) {
        if line.starts_with([' ', '\t']) {
            return Err(Refused::Shape("a header line starts with a space"));
        }
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        match name.trim().to_ascii_lowercase().as_str() {
            "transfer-encoding" => {
                return Err(Refused::Shape(
                    "Transfer-Encoding is not supported at a high rate",
                ));
            }
            "upgrade" => {
                return Err(Refused::Shape(
                    "a protocol upgrade is not supported at a high rate",
                ));
            }
            "content-length" => lengths += 1,
            "host" => hosts.push(value.trim().to_string()),
            _ => {}
        }
    }
    if lengths > 1 {
        return Err(Refused::Shape("there are two Content-Length headers"));
    }
    if hosts.is_empty() {
        return Err(Refused::Shape("there is no Host header"));
    }
    Ok(Checked {
        raw: util::update_content_length(&raw),
        method,
        path,
        hosts,
    })
}

/// `path` as a server resolves it: `..` applied, encoded or not. The query is
/// left alone. A payload of dot segments must not leave a scope that is
/// limited to a path.
fn resolved(path: &str) -> String {
    let (path, query) = match path.find('?') {
        Some(i) => path.split_at(i),
        None => (path, ""),
    };
    let plain = path
        .replace("%2e", ".")
        .replace("%2E", ".")
        .replace("%2f", "/")
        .replace("%2F", "/")
        .replace("%5c", "/")
        .replace("%5C", "/")
        .replace('\\', "/");
    let mut kept: Vec<&str> = Vec::new();
    for segment in plain.split('/').skip(1) {
        match segment.split(';').next().unwrap_or_default() {
            "." => {}
            ".." => {
                kept.pop();
            }
            _ => kept.push(segment),
        }
    }
    format!("/{}{query}", kept.join("/"))
}

/// `scheme://host[:port]`, the port left out when it is the scheme's own.
pub(super) fn origin(target: &(String, u16, bool)) -> String {
    let (host, port, https) = target;
    let (scheme, default) = if *https {
        ("https", 443)
    } else {
        ("http", 80)
    };
    if *port == default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// Whether `header` names the same host as the target, whatever its port.
fn same_host(header: &str, host: &str) -> bool {
    let (named, _) = crate::net::split_h_p(header, 0);
    named
        .trim_matches(['[', ']'])
        .eq_ignore_ascii_case(host.trim_matches(['[', ']']))
}

/// Refuse a request outside the Target scope, or outside `allowed` when the
/// caller narrowed it. A Host header that names another site is held to the
/// scope too: on a shared server it decides whose application answers.
pub(super) fn in_scope(
    shared: &Shared,
    allowed: Option<&ScopeRules>,
    target: &(String, u16, bool),
    request: &Checked,
) -> Result<(), Refused> {
    let scheme = if target.2 { "https" } else { "http" };
    let mut origins = vec![origin(target)];
    origins.extend(
        request
            .hosts
            .iter()
            .filter(|h| !same_host(h, &target.0))
            .map(|h| format!("{scheme}://{h}")),
    );
    let path = if request.path == "*" {
        "/"
    } else {
        request.path.as_str()
    };
    let scope = shared.scope.lock();
    for origin in origins {
        for path in [path, resolved(path).as_str()] {
            let url = format!("{origin}{path}");
            if !scope.in_scope(&url) || !allowed.is_none_or(|a| a.in_scope_or_unscoped(&url)) {
                return Err(Refused::OutOfScope(url));
            }
        }
    }
    drop(scope);
    let (host, port, https) = target;
    match crate::net::out_of_scope_drop(shared, *https, host, *port, &request.raw) {
        Some(why) => Err(Refused::Dropped(why)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(raw: &str) -> Option<&'static str> {
        match checked(raw.as_bytes()) {
            Err(Refused::Shape(why)) => Some(why),
            _ => None,
        }
    }

    #[test]
    fn a_payload_cannot_turn_one_request_into_two() {
        let two = "GET /a HTTP/1.1\r\nHost: h.test\r\n\r\nGET /b HTTP/1.1\r\nHost: h.test\r\n\r\n";
        // The second one is this request's body, and its length says so.
        let one = checked(two.as_bytes()).unwrap();
        let text = String::from_utf8(one.raw).unwrap();
        assert!(text.contains("Content-Length: 33\r\n"), "{text}");
        for refused in [
            "GET /a\n\nGET /b HTTP/1.1\r\nHost: h.test\r\n\r\n",
            "GET /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /b",
            "GET /a HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
            "POST /a HTTP/1.1\r\nHost: h.test\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\nabcde",
            "CONNECT h.test:443 HTTP/1.1\r\nHost: h.test\r\n\r\n",
            "GET /a HTTP/1.1\r\n\r\n",
            "GET /a HTTP/1.1\r\nHost: h.test\r\n",
        ] {
            assert!(shape(refused).is_some(), "{refused:?}");
        }
    }

    #[test]
    fn dot_segments_and_another_host_header_do_not_leave_the_scope() {
        let shared = Shared::in_memory();
        shared.scope.lock().add_url("https://api.test/v1/", true);
        let target = ("api.test".to_string(), 443, true);
        let verdict = |path: &str, host: &str| {
            let raw = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            in_scope(&shared, None, &target, &checked(raw.as_bytes()).unwrap()).is_ok()
        };
        assert!(verdict("/v1/users?file=../../etc", "api.test"));
        assert!(verdict("/v1/a/../users", "API.test:443"));
        assert!(!verdict("/v2/", "api.test"));
        assert!(!verdict("/v1/../admin", "api.test"));
        assert!(!verdict("/v1/%2e%2e/admin", "api.test"));
        assert!(!verdict("/v1/..;/admin", "api.test"));
        assert!(!verdict("/v1/users", "other.test"));
    }

    #[test]
    fn a_narrower_scope_is_held_to_as_well() {
        let shared = Shared::in_memory();
        shared.scope.lock().add_url("http://h.test/", true);
        let mut allowed = ScopeRules::default();
        allowed.add_url("http://h.test/a/", true);
        let target = ("h.test".to_string(), 80, false);
        let verdict = |path: &str| {
            let raw = format!("GET {path} HTTP/1.1\r\nHost: h.test\r\n\r\n");
            let request = checked(raw.as_bytes()).unwrap();
            in_scope(&shared, Some(&allowed), &target, &request).is_ok()
        };
        assert!(verdict("/a/1"));
        assert!(!verdict("/b/1"));
    }
}
