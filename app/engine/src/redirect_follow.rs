//! Following a redirection: the request a response asks for, and whether a
//! tool goes there. Repeater and Intruder share it.
//!
//! What Burp does (2026.7): GET unless the status is 307 or 308 (the content
//! headers and the body go), another site gets only a short list of headers,
//! the Host is rewritten, a Referer is set (not from https to http), and the
//! response's cookies are sent on the same site when they are processed.

use crate::net;
use crate::net::Shared;
use webprobe_session::cookie_jar::parse_http_date;
use webprobe_support::ext::HttpService;
use webprobe_support::util;

/// A tool's "Follow redirections" setting, "Never" by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FollowMode {
    #[default]
    Never,
    OnSite,
    InScope,
    Always,
}

impl FollowMode {
    pub const ALL: [FollowMode; 4] = [
        FollowMode::Never,
        FollowMode::OnSite,
        FollowMode::InScope,
        FollowMode::Always,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FollowMode::Never => "Never",
            FollowMode::OnSite => "On-site only",
            FollowMode::InScope => "In-scope only",
            FollowMode::Always => "Always",
        }
    }
}

/// Burp stops following after this many redirections (Zph9/Zgm0/Zg3b: `< 10`).
pub const MAX_REDIRECTS: usize = 10;

/// 307 and 308 keep the method and body; every other 3xx becomes a GET
/// without a body (Zpj9: preserve = status == 307 || status == 308).
pub fn preserves_method(status: u16) -> bool {
    status == 307 || status == 308
}

/// Headers a cross-site redirection keeps (Zs15's set, plus Referer when the
/// protocol is unchanged and the content headers when the body is kept).
const CROSS_SITE_HEADERS: [&str; 9] = [
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "connection",
    "dnt",
    "host",
    "upgrade-insecure-requests",
    "user-agent",
];

/// What a Set-Cookie header does to the next request's cookies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieChange {
    /// `name=value`.
    pub pair: String,
    /// The header deletes the cookie: its age or date is over.
    pub gone: bool,
}

impl From<&str> for CookieChange {
    fn from(pair: &str) -> Self {
        CookieChange {
            pair: pair.to_string(),
            gone: false,
        }
    }
}

/// Every Set-Cookie header in a response.
pub fn set_cookies(resp: &[u8]) -> Vec<CookieChange> {
    let now = util::now_secs();
    util::parse_http(resp)
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
        .map(|(_, v)| {
            let mut parts = v.split(';').map(str::trim);
            let pair = parts.next().unwrap_or("").to_string();
            let (mut age, mut date) = (None, None);
            for (name, value) in parts.filter_map(|p| p.split_once('=')) {
                if name.trim().eq_ignore_ascii_case("max-age") {
                    age = value.trim().parse::<i64>().ok().or(age);
                } else if name.trim().eq_ignore_ascii_case("expires") {
                    date = parse_http_date(value).or(date);
                }
            }
            // Max-Age goes before Expires (RFC 6265, 5.3).
            let gone = match age {
                Some(age) => age <= 0,
                None => date.is_some_and(|date| date <= now),
            };
            CookieChange { pair, gone }
        })
        .filter(|c| !c.pair.is_empty())
        .collect()
}

/// Zs15.ZC: the request's cookies, then the response's, by name; a later
/// value replaces an earlier one in place, and a deleted cookie goes.
pub fn merge_cookies(existing: Option<&str>, set: &[CookieChange]) -> String {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let put = |out: &mut Vec<(String, Option<String>)>, pair: &str| {
        let pair = pair.trim();
        if pair.is_empty() {
            return;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k.trim().to_string(), Some(v.trim().to_string())),
            None => (pair.to_string(), None),
        };
        match out.iter_mut().find(|(n, _)| *n == k) {
            Some(slot) => slot.1 = v,
            None => out.push((k, v)),
        }
    };
    for p in existing.unwrap_or("").split(';') {
        put(&mut out, p);
    }
    for c in set {
        if c.gone {
            let name = c.pair.split('=').next().unwrap_or("").trim();
            out.retain(|(n, _)| n != name);
        } else {
            put(&mut out, &c.pair);
        }
    }
    out.into_iter()
        .map(|(k, v)| match v {
            Some(v) => format!("{k}={v}"),
            None => k,
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Split a message into head lines (no line endings) and body.
pub fn head_lines_and_body(msg: &str) -> (Vec<String>, String) {
    let (head, body) = match msg.find("\r\n\r\n") {
        Some(i) => (&msg[..i], &msg[i + 4..]),
        None => match msg.find("\n\n") {
            Some(i) => (&msg[..i], &msg[i + 2..]),
            None => (msg.trim_end_matches(['\r', '\n']), ""),
        },
    };
    (
        head.split('\n')
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect(),
        body.to_string(),
    )
}

pub fn header_name(line: &str) -> String {
    line.split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Replace the first `name:` header line, or append one (Zs65.Zr).
pub fn set_header(lines: &mut Vec<String>, name: &str, value: &str) {
    let lower = name.to_ascii_lowercase();
    match lines.iter().skip(1).position(|l| header_name(l) == lower) {
        Some(i) => lines[i + 1] = format!("{name}: {value}"),
        None => lines.push(format!("{name}: {value}")),
    }
}

pub fn remove_header(lines: &mut Vec<String>, name: &str) {
    let lower = name.to_ascii_lowercase();
    let first = lines.first().cloned();
    lines.retain(|l| Some(l) == first.as_ref() || header_name(l) != lower);
}

pub fn join_message(lines: &[String], body: &str) -> String {
    format!("{}\r\n\r\n{body}", lines.join("\r\n"))
}

/// Build the follow-up request for a redirection (Zbsd for HTTP/1).
/// `origin` sent `req`; `target`/`path` come from `resolve_location`.
pub fn redirect_request(
    req: &str,
    origin: &HttpService,
    target: &HttpService,
    path: &str,
    status: u16,
    process_cookies: bool,
    cookies_from_response: &[CookieChange],
) -> String {
    let (mut lines, body) = head_lines_and_body(req);
    if lines.is_empty() {
        return String::new();
    }
    let preserve = preserves_method(status);
    let cross_site = !is_same(origin, target);
    let same_protocol = origin.secure == target.secure;
    let first = lines[0].clone();
    let mut words = first.split_whitespace();
    let method = words.next().unwrap_or("GET").to_string();
    let original_target = words.next().unwrap_or("/").to_string();
    let mut version = words.next().unwrap_or("HTTP/1.1").to_string();
    // HTTP/2 to a plain-HTTP target is sent as HTTP/1.1. HTTP/3 is not
    // rewritten (#1473): the tab's HTTP/3 choice carries over to every
    // hop, the sender refuses a plain-HTTP target for it, and the request
    // shown with that refusal is the HTTP/3 one that was refused.
    if version.eq_ignore_ascii_case("HTTP/2") && !target.secure {
        version = "HTTP/1.1".into();
    }
    let original_url =
        if original_target.starts_with("http://") || original_target.starts_with("https://") {
            original_target.clone()
        } else {
            format!("{}{}", origin.origin(), original_target)
        };
    if cross_site {
        lines = std::iter::once(first)
            .chain(lines.into_iter().skip(1).filter(|l| {
                if !l.contains(':') {
                    return true;
                }
                let n = header_name(l);
                CROSS_SITE_HEADERS.contains(&n.as_str())
                    || (n == "referer" && same_protocol)
                    || (preserve
                        && matches!(
                            n.as_str(),
                            "content-length" | "content-type" | "transfer-encoding"
                        ))
            }))
            .collect();
        set_header(&mut lines, "Host", &target.authority());
    } else if process_cookies && !cookies_from_response.is_empty() {
        let existing = lines
            .iter()
            .skip(1)
            .find(|l| header_name(l) == "cookie")
            .map(|l| {
                l.split_once(':')
                    .map(|x| x.1)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            });
        let cookies = merge_cookies(existing.as_deref(), cookies_from_response);
        if cookies.is_empty() {
            remove_header(&mut lines, "Cookie");
        } else {
            set_header(&mut lines, "Cookie", &cookies);
        }
    }
    // No Referer when an HTTPS page redirects to plain HTTP.
    if !origin.secure || target.secure {
        let referer = if cross_site {
            format!("{}/", origin.origin())
        } else {
            original_url
        };
        set_header(&mut lines, "Referer", &referer);
    }
    lines[0] = format!(
        "{} {path} {version}",
        if preserve { method.as_str() } else { "GET" }
    );
    if preserve {
        join_message(&lines, &body)
    } else {
        for h in ["Content-Length", "Content-Type", "Transfer-Encoding"] {
            remove_header(&mut lines, h);
        }
        join_message(&lines, "")
    }
}

/// Whether a redirection is followed under `mode` (Zx37 policies), given
/// how many were followed already, the service the user sent to, the next
/// service and whether its URL is in scope.
pub fn should_follow(
    mode: FollowMode,
    followed: usize,
    first: &HttpService,
    next: &HttpService,
    next_in_scope: bool,
) -> bool {
    if followed >= MAX_REDIRECTS {
        return false;
    }
    match mode {
        FollowMode::Never => false,
        FollowMode::OnSite => is_same(first, next),
        FollowMode::InScope => next_in_scope,
        FollowMode::Always => true,
    }
}

/// The same host, port and protocol; host names have no case.
fn is_same(a: &HttpService, b: &HttpService) -> bool {
    (a.port, a.secure) == (b.port, b.secure) && a.same_host(b)
}

/// The request `resp` redirects `request` to, and where it goes, under the
/// project's redirection rules (Settings > Network > HTTP > Redirections). A
/// body that is repeated keeps its bytes.
pub fn next_request(
    rules: &net::Redirections,
    request: &[u8],
    service: &HttpService,
    resp: &[u8],
    process_cookies: bool,
) -> Option<(HttpService, Vec<u8>)> {
    let (status, location) = rules.target(resp)?;
    let split = (util::find_sub(request, b"\r\n\r\n").map(|at| at + 4))
        .or_else(|| util::find_sub(request, b"\n\n").map(|at| at + 2))
        .unwrap_or(request.len());
    let head = String::from_utf8_lossy(&request[..split]);
    let target = head.split_whitespace().nth(1).unwrap_or("/");
    let (next, path) = webprobe_support::redirect::resolve(service, target, &location)?;
    let cookies = set_cookies(resp);
    let mut out = redirect_request(
        &head,
        service,
        &next,
        &path,
        status,
        process_cookies,
        &cookies,
    )
    .into_bytes();
    if preserves_method(status) {
        out.extend_from_slice(&request[split..]);
    }
    Some((next, out))
}

/// Whether a tool that started at `first` with `mode` follows a redirection
/// to `next`, for `request`, after `followed` others.
pub fn follows(
    shared: &Shared,
    mode: FollowMode,
    followed: usize,
    first: &HttpService,
    next: &HttpService,
    request: &[u8],
) -> bool {
    let in_scope = mode == FollowMode::InScope && {
        let line = request.split(|b| *b == b'\n').next().unwrap_or_default();
        let line = String::from_utf8_lossy(line);
        let path = line.split_whitespace().nth(1).unwrap_or("/");
        let url = format!("{}{path}", next.origin());
        shared.scope.lock().burp_in_scope(&url)
    };
    should_follow(mode, followed, first, next, in_scope)
}
