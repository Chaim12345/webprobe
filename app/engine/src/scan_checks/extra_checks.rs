//! WebProbe extra request checks: issue types Burp does not have, which run
//! and report only with "WebProbe extra checks" on.

use super::*;

pub const HOST_HEADER_ISSUE: &str = "Host header injection";

/// `raw` with header `name` set to `value`: an existing header of that
/// name (any case) is replaced, otherwise the header is added after the
/// request line.
pub fn with_request_header(raw: &str, name: &str, value: &str) -> String {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let mut lines: Vec<String> = head.split("\r\n").map(str::to_string).collect();
    let line = format!("{name}: {value}");
    let found = lines.iter_mut().skip(1).find(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
    });
    match found {
        Some(l) => *l = line,
        None => lines.insert(1, line),
    }
    format!("{}\r\n\r\n{body}", lines.join("\r\n"))
}

/// Where a response uses `host` as the authority of a URL it hands the
/// browser: the Location header, or the start of a `src`, `href` or
/// `action` attribute (absolute or scheme-relative). A host that only
/// appears in text, or inside another URL's query, is not used.
pub fn host_used_in_urls(resp: &[u8], host: &str) -> Option<String> {
    let parts = util::parse_http(resp);
    let host = host.to_ascii_lowercase();
    let authority_is = |url: &str| {
        let u = url.trim().to_ascii_lowercase();
        let rest = u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://"))
            .or_else(|| u.strip_prefix("//"));
        rest.is_some_and(|r| {
            let auth = r.split(['/', '?', '#']).next().unwrap_or("");
            let auth = auth.rsplit('@').next().unwrap_or(auth);
            auth == host || auth.split(':').next() == Some(host.as_str())
        })
    };
    if let Some(loc) = util::get_header(&parts.headers, "Location")
        && authority_is(&loc)
    {
        return Some(format!("Location: {loc}"));
    }
    let body =
        String::from_utf8_lossy(&resp[parts.head_len.min(resp.len())..]).to_ascii_lowercase();
    for attr in ["src", "href", "action"] {
        let mut rest = body.as_str();
        while let Some(i) = rest.find(&format!("{attr}=")) {
            let after = &rest[i + attr.len() + 1..];
            let (q, v) = match after.chars().next() {
                Some(c @ ('"' | '\'')) => (Some(c), &after[1..]),
                _ => (None, after),
            };
            let end = match q {
                Some(c) => v.find(c),
                None => v.find(|c: char| c.is_whitespace() || c == '>'),
            }
            .unwrap_or(v.len());
            if authority_is(&v[..end]) {
                return Some(format!("{attr}=\"{}\"", &v[..end]));
            }
            rest = &after[end.min(after.len())..];
        }
    }
    None
}

/// Host header injection (WebProbe extra): a made-up host is sent in the
/// Host header, then in X-Forwarded-Host; the application building its
/// own links or redirects from it lets an attacker who controls that
/// header (a poisoned cache, a password-reset email) point users at their
/// site. Only the first finding per request is reported.
pub struct HostHeaderInjection;

impl RequestCheck for HostHeaderInjection {
    fn id(&self) -> &'static str {
        "active.host-header-injection"
    }
    fn issue(&self) -> &'static str {
        HOST_HEADER_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let evil = format!("wp{}.example", util::rnd_id(8));
        for header in ["Host", "X-Forwarded-Host"] {
            if cx.stopped() {
                return;
            }
            let req = with_request_header(&cx.req, header, &evil);
            let Some(resp) = cx.send(req.as_bytes()) else {
                continue;
            };
            if let Some(used) = host_used_in_urls(&resp, &evil) {
                let mut i = mk(
                    "medium",
                    self.issue(),
                    &cx.entry,
                    format!(
                        "The {header} header was set to the made-up host <b>{evil}</b>, and the application used it as the host of a URL it returned: <b>{}</b>. An attacker who can set this header (through a shared cache, or a password-reset request) can make the application send users to a site they control.",
                        util::html_encode(&used)
                    ),
                );
                i.confidence = "Firm".into();
                cx.report(vec![i.with_evidence(vec![ScanEvidence::new(
                    req.as_bytes(),
                    Some(&resp),
                )])]);
                return;
            }
        }
    }
}

pub const IP_ACL_BYPASS_ISSUE: &str = "Access control bypass via spoofed client IP header";

/// The client-IP headers proxies set, tried in turn.
const CLIENT_IP_HEADERS: [&str; 8] = [
    "X-Forwarded-For",
    "X-Real-IP",
    "True-Client-IP",
    "X-Client-IP",
    "X-Originating-IP",
    "CF-Connecting-IP",
    "X-Cluster-Client-IP",
    "Forwarded",
];

/// The status code of a response, 0 when it has none.
fn status_code(resp: &[u8]) -> u16 {
    util::parse_http(resp)
        .status
        .split_whitespace()
        .next()
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// Access control bypass via spoofed client IP header (WebProbe extra):
/// a request refused with 401 or 403 is let through when a client-IP
/// header claims a loopback address, and still refused when the same
/// header claims an outside address (a page served to any request through
/// a proxy is not a bypass).
pub struct SpoofedIpAccessBypass;

impl RequestCheck for SpoofedIpAccessBypass {
    fn id(&self) -> &'static str {
        "active.spoofed-ip-access-bypass"
    }
    fn issue(&self) -> &'static str {
        IP_ACL_BYPASS_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        let refused = |r: &[u8]| matches!(status_code(r), 401 | 403);
        let Some(base) = cx.baseline.resp.as_deref() else {
            return;
        };
        if cx.stopped() || !cx.runs(self.issue()) || !refused(base) {
            return;
        }
        let value = |h: &str, ip: &str| {
            if h == "Forwarded" {
                format!("for={ip}")
            } else {
                ip.to_string()
            }
        };
        for h in CLIENT_IP_HEADERS {
            if cx.stopped() {
                return;
            }
            let local = with_request_header(&cx.req, h, &value(h, "127.0.0.1"));
            let Some(r1) = cx.send(local.as_bytes()) else {
                continue;
            };
            if !(200..300).contains(&status_code(&r1)) {
                continue;
            }
            let outside = with_request_header(&cx.req, h, &value(h, "203.0.113.7"));
            let Some(r2) = cx.send(outside.as_bytes()) else {
                continue;
            };
            if !refused(&r2) {
                continue;
            }
            let mut i = mk(
                "high",
                self.issue(),
                &cx.entry,
                format!(
                    "The request is refused ({}) as sent, but answered ({}) when the <b>{h}</b> header claims the loopback address 127.0.0.1, and refused again when it claims 203.0.113.7: the access check trusts a client-supplied header.",
                    status_code(base),
                    status_code(&r1)
                ),
            );
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![
                ScanEvidence::new(local.as_bytes(), Some(&r1)),
                ScanEvidence::new(outside.as_bytes(), Some(&r2)),
            ])]);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(head: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\n{head}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn a_host_used_as_a_url_authority_is_found_but_not_one_in_text() {
        let e = "evil.example";
        // BurpSy /hh/home, /hh/redirect and /hh/fwd.
        assert!(
            host_used_in_urls(
                &page(
                    "",
                    r#"<script src="//evil.example/static/app.js"></script>"#
                ),
                e
            )
            .is_some()
        );
        assert!(
            host_used_in_urls(&page("Location: http://evil.example/hh/home\r\n", ""), e).is_some()
        );
        assert!(
            host_used_in_urls(
                &page("", r#"<a href="http://evil.example/hh/account">x</a>"#),
                e
            )
            .is_some()
        );
        // The safe twins: in text, or inside another URL's query.
        assert!(host_used_in_urls(
            &page("", r#"<p>Served for host evil.example. <a href="https://app.example.test/login?next=//evil.example/hh/home">Sign in</a></p>"#),
            e
        )
        .is_none());
        assert!(
            host_used_in_urls(
                &page("Location: /hh/home\r\n", "(requested host evil.example)"),
                e
            )
            .is_none()
        );
    }

    #[test]
    fn a_header_is_replaced_or_added() {
        let r = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert_eq!(
            with_request_header(r, "host", "b.test"),
            "GET / HTTP/1.1\r\nhost: b.test\r\n\r\n"
        );
        assert_eq!(
            with_request_header(r, "X-Forwarded-Host", "b.test"),
            "GET / HTTP/1.1\r\nX-Forwarded-Host: b.test\r\nHost: a.test\r\n\r\n"
        );
    }
}
