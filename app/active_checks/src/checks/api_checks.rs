//! API checks in the manner of Akto's OWASP API Top 10 tests (WebProbe
//! extras; Burp has no issue types for them, so they run only with extra
//! checks on).
//!
//! - **Authentication not enforced** (API2, broken authentication): a
//!   request that carries credentials in a header (`Authorization`, or an
//!   API-key header such as `X-Api-Key`) and no cookie is sent again
//!   without them. The same successful answer means the operation does not
//!   need them. A made-up credential is also tried. When it gets another
//!   answer while no credential at all is accepted, the server checks
//!   credentials only when they are given (Medium, Firm). When any value
//!   and none get the same data, nothing looks at the credentials: the
//!   check is missing, or the operation is public (Low, Tentative). A page
//!   or a file is then not named: a client, or a session rule, adds its
//!   credentials to every request, so they say nothing about it. When the
//!   made-up one gets no answer, or one that says nothing about it (429,
//!   502 to 504), that is not known (Medium, Tentative).
//! - **Older API version still served** (API9, improper inventory): for a
//!   path with a version segment (`/v3/`), the lower versions are tried.
//!   One that answers with a success, while a made-up version (`/v987/`)
//!   does not, is still deployed beside the current one, often without the
//!   current version's fixes.

use super::*;

pub const AUTH_NOT_ENFORCED_ISSUE: &str = "API authentication not enforced";
pub const OLD_API_VERSION_ISSUE: &str = "Older API version still served";

/// Headers that carry API credentials, besides `Authorization`.
const KEY_HEADERS: &[&str] = &[
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "x-access-token",
    "x-token",
    "x-session-token",
    "x-csrf-token",
];

fn body(resp: &[u8]) -> Vec<u8> {
    crate::subdomains::body_of(resp)
}

fn status(resp: &[u8]) -> u16 {
    status_of(resp).parse().unwrap_or(0)
}

/// The top-level keys of a JSON object body.
fn json_keys(b: &[u8]) -> Option<Vec<String>> {
    match serde_json::from_slice::<serde_json::Value>(b).ok()? {
        serde_json::Value::Object(m) => Some(m.keys().cloned().collect()),
        _ => None,
    }
}

/// Whether an answer is what an API gives, and not a page or a file.
fn is_api_data(resp: &[u8]) -> bool {
    let ct = util::get_header(&util::parse_http(resp).headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    json_keys(&body(resp)).is_some()
        || ct.contains("json")
        || (ct.contains("xml") && !ct.contains("html") && !ct.contains("svg"))
}

/// Whether two successful answers are the same page: the same status, and
/// the same JSON keys or a length within a tenth.
pub fn same_answer(a: &[u8], b: &[u8]) -> bool {
    let (sa, sb) = (status(a), status(b));
    if sa != sb || !(200..300).contains(&sa) {
        return false;
    }
    let (ba, bb) = (body(a), body(b));
    if ba == bb {
        return true;
    }
    if let (Some(ka), Some(kb)) = (json_keys(&ba), json_keys(&bb)) {
        return !ka.is_empty() && ka == kb;
    }
    let (la, lb) = (ba.len().max(1), bb.len().max(1));
    la.min(lb) * 10 >= la.max(lb) * 9
}

/// What the server did with a made-up credential.
#[derive(Clone, Copy, PartialEq)]
enum MadeUp {
    /// It got another answer than the right one.
    Refused(u16),
    /// It got the same answer as the right one.
    Accepted,
    /// No answer, or one about the server's load and not the credential.
    Unknown,
}

impl MadeUp {
    fn of(base: &[u8], answer: Option<&[u8]>) -> Self {
        match answer.map(|a| (a, status(a))) {
            None | Some((_, 0 | 429 | 502..=504)) => Self::Unknown,
            Some((a, _)) if same_answer(base, a) => Self::Accepted,
            Some((_, code)) => Self::Refused(code),
        }
    }
}

/// The names of the credential headers a request carries.
pub fn credential_headers(req: &str) -> Vec<String> {
    util::parse_http(req.as_bytes())
        .headers
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| {
            let l = k.to_ascii_lowercase();
            l == "authorization" || KEY_HEADERS.contains(&l.as_str())
        })
        .collect()
}

fn has_cookie(req: &str) -> bool {
    util::parse_http(req.as_bytes())
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
}

pub struct ApiAuthNotEnforced;

impl RequestCheck for ApiAuthNotEnforced {
    fn id(&self) -> &'static str {
        "active.api-auth-not-enforced"
    }
    fn issue(&self) -> &'static str {
        AUTH_NOT_ENFORCED_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !crate::scan_config::run_extra_checks(&cx.shared) {
            return;
        }
        let creds = credential_headers(&cx.req);
        if creds.is_empty() || has_cookie(&cx.req) {
            return;
        }
        let Some(base) = cx.baseline.resp.as_deref() else {
            return;
        };
        if !(200..300).contains(&status(base)) || body(base).len() < 2 {
            return;
        }
        let rec = Recorder::default();
        let mut bare = cx.req.as_bytes().to_vec();
        for h in &creds {
            bare = util::remove_header(&bare, h);
        }
        let Some(none) = rec.send(cx, "none", &bare) else {
            return;
        };
        if !same_answer(base, &none) {
            return;
        }
        let mut forged = cx.req.as_bytes().to_vec();
        for h in &creds {
            let value = if h.eq_ignore_ascii_case("authorization") {
                format!("Bearer wp{}", util::rnd_id(24))
            } else {
                format!("wp{}", util::rnd_id(24))
            };
            forged = util::replace_or_add_header(&forged, h, &value);
        }
        let answer = rec.send(cx, "forged", &forged);
        let made_up = MadeUp::of(base, answer.as_deref());
        if made_up == MadeUp::Accepted && !is_api_data(base) {
            return;
        }
        let names = creds.join(", ");
        let (severity, confidence, why) = match made_up {
            MadeUp::Refused(code) => (
                "medium",
                "Firm",
                format!(
                    " A made-up value of the same header{} was not accepted (status {code}), so the server checks credentials only when they are given.",
                    if creds.len() > 1 { "s" } else { "" },
                ),
            ),
            MadeUp::Accepted => (
                "low",
                "Tentative",
                " A made-up value was accepted too, so nothing looks at the credentials. The operation may be meant to be public; check whether it returns data that should need a login.".to_string(),
            ),
            MadeUp::Unknown => (
                "medium",
                "Tentative",
                " A made-up value got no answer that shows whether it is checked.".to_string(),
            ),
        };
        let desc = format!(
            "The request was sent again without its <b>{}</b> header{} and got the same successful answer (status {}) as with {}.{why} An attacker can call this operation without credentials.",
            util::html_encode(&names),
            if creds.len() > 1 { "s" } else { "" },
            status(&none),
            if creds.len() > 1 { "them" } else { "it" },
        );
        let mut i = mk(severity, self.issue(), &cx.entry, desc)
            .with_evidence(evidence([rec.last("none"), rec.last("forged")]));
        i.confidence = confidence.into();
        cx.report(vec![i]);
    }
}

/// The version segment of a request target (`/api/v3/users` gives the
/// segment's index among the path's segments and 3).
pub fn version_segment(target: &str) -> Option<(usize, u32)> {
    let path = target.split(['?', '#']).next()?;
    path.split('/').enumerate().find_map(|(i, seg)| {
        let n = seg.strip_prefix(['v', 'V'])?;
        (!n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()))
            .then(|| n.parse().ok())
            .flatten()
            .map(|n| (i, n))
    })
}

/// The request with its version segment (at `index`) set to `v{n}`.
pub fn with_version(req: &str, index: usize, n: u32) -> String {
    let (first, rest) = req.split_once("\r\n").unwrap_or((req, ""));
    let mut parts = first.splitn(3, ' ');
    let (method, target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    let (path, query) = match target.find(['?', '#']) {
        Some(i) => target.split_at(i),
        None => (target, ""),
    };
    let segs: Vec<String> = path
        .split('/')
        .enumerate()
        .map(|(i, s)| {
            if i == index {
                let v = if s.starts_with('V') { 'V' } else { 'v' };
                format!("{v}{n}")
            } else {
                s.to_string()
            }
        })
        .collect();
    format!("{method} {}{query} {version}\r\n{rest}", segs.join("/"))
}

pub struct OldApiVersion;

impl RequestCheck for OldApiVersion {
    fn id(&self) -> &'static str {
        "active.api-old-version"
    }
    fn issue(&self) -> &'static str {
        OLD_API_VERSION_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !crate::scan_config::run_extra_checks(&cx.shared) {
            return;
        }
        let target = cx.req.split_whitespace().nth(1).unwrap_or("").to_string();
        let Some((index, current)) = version_segment(&target) else {
            return;
        };
        if current < 2 {
            return;
        }
        // Once per host and path prefix up to the version.
        let prefix: String = target
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .split('/')
            .take(index)
            .collect::<Vec<_>>()
            .join("/");
        let key = format!("{}:{}{prefix}|api-old-version", cx.host, cx.port);
        if !cx.state().openapi_hosts.lock().insert(key) {
            return;
        }
        let rec = Recorder::default();
        let made_up = rec.send(cx, "control", with_version(&cx.req, index, 987).as_bytes());
        if made_up
            .as_deref()
            .is_some_and(|r| (200..300).contains(&status(r)))
        {
            // Any version answers: nothing to tell apart.
            return;
        }
        let mut served = Vec::new();
        let mut keys = Vec::new();
        for n in (1..current).rev().take(3) {
            if cx.stopped() {
                return;
            }
            let key = format!("v{n}");
            let Some(resp) = rec.send(cx, &key, with_version(&cx.req, index, n).as_bytes()) else {
                continue;
            };
            if (200..300).contains(&status(&resp)) && !body(&resp).is_empty() {
                served.push(format!("v{n}"));
                keys.push(key);
            }
        }
        if served.is_empty() {
            return;
        }
        let desc = format!(
            "The request is made to version <b>v{current}</b> of the API. The same request to {} also succeeded, while a made-up version (v987) did not, so the older version{} still deployed. Old versions often lack the current version's fixes and access checks (OWASP API9: improper inventory management). Retire them, or give them the same controls.",
            served
                .iter()
                .map(|v| format!("<b>{v}</b>"))
                .collect::<Vec<_>>()
                .join(", "),
            if served.len() > 1 { "s are" } else { " is" },
        );
        let mut i = mk("low", self.issue(), &cx.entry, desc).with_evidence(evidence(
            keys.iter()
                .map(|k| rec.last(k))
                .chain(std::iter::once(rec.last("control"))),
        ));
        i.confidence = "Firm".into();
        cx.report(vec![i]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_headers_are_found() {
        let req = "GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer x\r\nX-Api-Key: k\r\nAccept: */*\r\n\r\n";
        assert_eq!(credential_headers(req), ["Authorization", "X-Api-Key"]);
        assert!(credential_headers("GET / HTTP/1.1\r\nHost: h\r\n\r\n").is_empty());
    }

    #[test]
    fn answers_compare_by_status_keys_and_length() {
        let a = b"HTTP/1.1 200 OK\r\n\r\n{\"id\":1,\"name\":\"a\"}";
        let b = b"HTTP/1.1 200 OK\r\n\r\n{\"id\":2,\"name\":\"bob\"}";
        let c = b"HTTP/1.1 200 OK\r\n\r\n{\"error\":\"no token\"}";
        let d = b"HTTP/1.1 401 No\r\n\r\n{\"id\":1,\"name\":\"a\"}";
        assert!(same_answer(a, b));
        assert!(!same_answer(a, c));
        assert!(!same_answer(a, d));
        assert!(same_answer(
            b"HTTP/1.1 200 OK\r\n\r\n0123456789",
            b"HTTP/1.1 200 OK\r\n\r\n012345678x"
        ));
        assert!(!same_answer(
            b"HTTP/1.1 200 OK\r\n\r\n0123456789",
            b"HTTP/1.1 200 OK\r\n\r\n0123"
        ));
    }

    #[test]
    fn version_segments_are_found_and_replaced() {
        assert_eq!(version_segment("/api/v3/users?x=1"), Some((2, 3)));
        assert_eq!(version_segment("/V2/a"), Some((1, 2)));
        assert_eq!(version_segment("/video/1"), None);
        assert_eq!(version_segment("/v/1"), None);
        let req = "GET /api/v3/users?x=v3 HTTP/1.1\r\nHost: h\r\n\r\n";
        assert_eq!(
            with_version(req, 2, 1),
            "GET /api/v1/users?x=v3 HTTP/1.1\r\nHost: h\r\n\r\n"
        );
    }
}
