// Repeater and message-editor operations (E-02, E-03, E-04, E-06, P-06,
use crate::dialog::WindowExt as _;
pub(crate) use crate::repeater_groups::{CloseWhich, ClosedTab, close_tabs, new_tab};
pub(crate) use crate::reqfmt::is_http2;
use crate::reqfmt::paste_line_breaks;
#[cfg(test)]
use crate::reqfmt::{encode_typed, live_url_encode};
// B-09 history view). Pure functions live here with their tests; ui.rs only
// wires them to widgets.
//
// Behavioural sources (Burp 2026.7, decompiled, obfuscated names):
//   Zhe0  Repeater settings menu: "Follow redirections" Never / On-site only /
//         In-scope only / Always, "Process cookies in redirections".
//   Zuht  mode -> policy: Zph9 on-site (same service, < 10 hops),
//         Zgm0 in-scope (< 10 hops), Zg3b always (< 10 hops).
//   Zpj9  redirect detection: Location header on a 3xx; 307/308 keep the
//         method and body. Location resolution (scheme-relative, absolute,
//         root-relative, relative to the request directory, "" -> "/",
//         "?q" -> "/?q", spaces -> %20).
//   Zbsd/Zs15  the follow-up request: GET unless 307/308 (content headers
//         and body dropped), cross-site keeps only a short header list,
//         Host rewritten, Referer set (not on https -> http), cookies from
//         Set-Cookie merged on same-site hops when "Process cookies" is on.
//   Zrxx  "Follow redirection" button ("Follow the redirection in the
//         current response").
//   Zr83  "Paste URL as request": http(s) URL or bare host (https, 443).
//   Zb13  "Change request method": GET <-> POST with parameters relocated.
//   Zc2z  "Copy as curl command": curl --path-as-is -i -s -k -X $'M' ...
//   Zio9  Repeater tab menu: Rename / Close / Duplicate / Close other tabs /
//         Close tabs to the left / to the right; Zfw_ "Reopen closed tab".

use eframe::egui::{self, RichText, Ui};

use crate::msgpane::Transform;
use crate::net;
use crate::theme;
use crate::util;
use webprobe_core::body_convert::BodyFormat;

// ====================== E-02 Follow redirections ======================

/// Repeater's "Follow redirections" setting (ProjectDefaults.json
/// repeater.follow_redirections, default "never").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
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

/// A target service: host, port and protocol (Burp's Zp42).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub host: String,
    pub port: u16,
    pub https: bool,
}

impl Service {
    pub fn new(host: &str, port: u16, https: bool) -> Self {
        Self {
            host: host.to_string(),
            port,
            https,
        }
    }

    fn default_port(&self) -> bool {
        self.port == if self.https { 443 } else { 80 }
    }

    /// The same host, port and protocol; host names have no case.
    pub fn is_same(&self, other: &Service) -> bool {
        (self.port, self.https) == (other.port, other.https)
            && self.host.eq_ignore_ascii_case(&other.host)
    }

    /// The Host header value: the port only when it is not the default.
    pub fn authority(&self) -> String {
        // net::split_h_p and absolute-URL parsing may store IPv6 literals
        // without brackets; authority syntax requires them on the wire.
        let host = self.host.trim_start_matches('[').trim_end_matches(']');
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        if self.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// `scheme://authority`
    pub fn origin(&self) -> String {
        format!(
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.authority()
        )
    }

    /// The service a Repeater tab sends to: its target, and only that (the
    /// Host header is request text, #972). None for a tab with no target.
    pub fn of_tab(host: &str, port: u16, https: bool) -> Option<Self> {
        (!host.trim().is_empty()).then(|| Self::new(host, port, https))
    }
}

/// A response's redirect under Burp's default redirection rules:
/// (status, target). See [`net::Redirections::target`].
#[cfg(test)]
pub fn redirect_of(resp: &[u8]) -> Option<(u16, String)> {
    net::Redirections::default().target(resp)
}

/// 307 and 308 keep the method and body; every other 3xx becomes a GET
/// without a body (Zpj9: preserve = status == 307 || status == 308).
pub fn preserves_method(status: u16) -> bool {
    status == 307 || status == 308
}

/// Strip an absolute-form request target to its path.
pub(crate) fn request_path(target: &str) -> &str {
    let lower = target
        .get(..8.min(target.len()))
        .unwrap_or("")
        .to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let from = if lower.starts_with("https://") { 8 } else { 7 };
        return target[from..]
            .find('/')
            .map(|i| &target[from + i..])
            .unwrap_or("/");
    }
    target
}

/// Resolve a Location value against the service and request path that
/// produced it (Zpj9.Zf). Returns the next service and origin-form path.
pub fn resolve_location(
    origin: &Service,
    req_target: &str,
    location: &str,
) -> Option<(Service, String)> {
    let mut loc = location.trim().to_string();
    let (service, path) = if loc.is_empty() || loc.starts_with('?') || loc.starts_with('#') {
        // Query-only references replace the query on the current path;
        // fragment-only/empty references keep the current path and query.
        let current = request_path(req_target).split('#').next().unwrap_or("/");
        let resolved = if loc.starts_with('?') {
            format!("{}{}", current.split('?').next().unwrap_or("/"), loc)
        } else {
            current.to_string()
        };
        (origin.clone(), resolved)
    } else {
        if loc.starts_with("//") {
            loc = format!("{}:{loc}", if origin.https { "https" } else { "http" });
        }
        let lower = loc
            .get(..8.min(loc.len()))
            .unwrap_or("")
            .to_ascii_lowercase();
        let absolute = lower.starts_with("http://") || lower.starts_with("https://");
        if absolute {
            let https = lower.starts_with("https://");
            let rest = &loc[if https { 8 } else { 7 }..];
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let authority = &rest[..end];
            let authority = authority.rsplit_once('@').map(|x| x.1).unwrap_or(authority);
            if authority.is_empty() {
                return None;
            }
            let (host, port) = net::split_h_p(authority, if https { 443 } else { 80 });
            let host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            (Service::new(&host, port, https), rest[end..].to_string())
        } else if loc.starts_with('/') {
            (origin.clone(), loc)
        } else {
            // Relative to the directory of the request path (query dropped).
            let base = request_path(req_target);
            let base = base.split(['?', '#']).next().unwrap_or("/");
            let dir = match base.rfind('/') {
                Some(i) => &base[..=i],
                None => "/",
            };
            (origin.clone(), format!("{dir}{loc}"))
        }
    };
    let mut path = without_dot_segments(&path);
    // URL.getFile(): the fragment never reaches the wire.
    if let Some(i) = path.find('#') {
        path.truncate(i);
    }
    if path.is_empty() {
        path = "/".into();
    }
    if path.starts_with('?') {
        path = format!("/{path}");
    }
    Some((service, path.replace(' ', "%20")))
}

/// A path with its `.` and `..` segments worked out, as a browser does
/// before it sends the request; the query stays as it is.
fn without_dot_segments(target: &str) -> String {
    let end = target.find(['?', '#']).unwrap_or(target.len());
    let (path, rest) = target.split_at(end);
    if !path.split('/').any(|s| matches!(s, "." | "..")) {
        return target.to_string();
    }
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = path.split('/').skip(1).peekable();
    while let Some(segment) = segments.next() {
        let dots = matches!(segment, "." | "..");
        if segment == ".." {
            kept.pop();
        } else if !dots {
            kept.push(segment);
        }
        // "/a/.." is the directory "/", with its slash.
        if dots && segments.peek().is_none() {
            kept.push("");
        }
    }
    format!("/{}{rest}", kept.join("/"))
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
                    date = crate::cookie_jar::parse_http_date(value).or(date);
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
fn head_lines_and_body(msg: &str) -> (Vec<String>, String) {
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

fn header_name(line: &str) -> String {
    line.split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Replace the first `name:` header line, or append one (Zs65.Zr).
fn set_header(lines: &mut Vec<String>, name: &str, value: &str) {
    let lower = name.to_ascii_lowercase();
    match lines.iter().skip(1).position(|l| header_name(l) == lower) {
        Some(i) => lines[i + 1] = format!("{name}: {value}"),
        None => lines.push(format!("{name}: {value}")),
    }
}

fn remove_header(lines: &mut Vec<String>, name: &str) {
    let lower = name.to_ascii_lowercase();
    let first = lines.first().cloned();
    lines.retain(|l| Some(l) == first.as_ref() || header_name(l) != lower);
}

fn join_message(lines: &[String], body: &str) -> String {
    format!("{}\r\n\r\n{body}", lines.join("\r\n"))
}

/// Build the follow-up request for a redirection (Zbsd for HTTP/1).
/// `origin` sent `req`; `target`/`path` come from `resolve_location`.
pub fn redirect_request(
    req: &str,
    origin: &Service,
    target: &Service,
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
    let cross_site = !origin.is_same(target);
    let same_protocol = origin.https == target.https;
    let first = lines[0].clone();
    let mut words = first.split_whitespace();
    let method = words.next().unwrap_or("GET").to_string();
    let original_target = words.next().unwrap_or("/").to_string();
    let mut version = words.next().unwrap_or("HTTP/1.1").to_string();
    // HTTP/2 to a plain-HTTP target is sent as HTTP/1.1. HTTP/3 is not
    // rewritten (#1473): the tab's HTTP/3 choice carries over to every
    // hop, the sender refuses a plain-HTTP target for it, and the request
    // shown with that refusal is the HTTP/3 one that was refused.
    if version.eq_ignore_ascii_case("HTTP/2") && !target.https {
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
    if !origin.https || target.https {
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

/// Burp's scope test (Zex.ZU): an include rule must match and no exclude
/// rule may. An empty scope holds nothing (as `net::in_scope` since #909).
pub fn burp_in_scope(shared: &net::Shared, url: &str) -> bool {
    shared.scope.lock().burp_in_scope(url)
}

/// Whether a redirection is followed under `mode` (Zx37 policies), given
/// how many were followed already, the service the user sent to, the next
/// service and whether its URL is in scope.
pub fn should_follow(
    mode: FollowMode,
    followed: usize,
    first: &Service,
    next: &Service,
    next_in_scope: bool,
) -> bool {
    if followed >= MAX_REDIRECTS {
        return false;
    }
    match mode {
        FollowMode::Never => false,
        FollowMode::OnSite => first.is_same(next),
        FollowMode::InScope => next_in_scope,
        FollowMode::Always => true,
    }
}

/// The follow-up request for a response, if it is a redirection:
/// (next service, request). Used by auto-follow and the "Follow
/// redirection" button.
#[cfg(test)]
pub fn next_redirect(
    req: &str,
    service: &Service,
    resp: &[u8],
    process_cookies: bool,
) -> Option<(Service, String)> {
    next_redirect_with(
        &net::Redirections::default(),
        req,
        service,
        resp,
        process_cookies,
    )
}

/// [`next_redirect`] under the project's redirection rules (Settings >
/// Network > HTTP > Redirections).
pub fn next_redirect_with(
    rules: &net::Redirections,
    req: &str,
    service: &Service,
    resp: &[u8],
    process_cookies: bool,
) -> Option<(Service, String)> {
    let (status, loc) = rules.target(resp)?;
    let first = req.split('\n').next().unwrap_or("");
    let target = first.split_whitespace().nth(1).unwrap_or("/");
    let (next, path) = resolve_location(service, target, &loc)?;
    let cookies = set_cookies(resp);
    Some((
        next.clone(),
        redirect_request(
            req,
            service,
            &next,
            &path,
            status,
            process_cookies,
            &cookies,
        ),
    ))
}

/// Outcome of a send with redirections.
pub struct FollowResult {
    /// Terminal wire request and target for response-bound redirect context.
    /// The editor stays unchanged even when redirects are followed.
    pub request: String,
    pub service: Service,
    pub response: Option<Vec<u8>>,
    pub error: Option<String>,
    /// The protocol the terminal exchange used.
    pub protocol: &'static str,
    /// Redirections followed.
    pub followed: usize,
    /// The first request as sent, when its conversion tags were expanded.
    pub expanded: Option<Vec<u8>>,
    /// The interim heads that came before the last response.
    pub interim: Vec<u8>,
}

/// One send. A streaming response (Settings > Network > HTTP > Streaming
/// responses) is shown as it arrives through `progress` and comes back
/// whole when it ends, is cancelled or goes idle for 10 minutes.
fn send_once(
    shared: &net::Shared,
    service: &Service,
    ctx: net::SendContext,
    bytes: &mut Vec<u8>,
    cancelled: &dyn Fn() -> bool,
    progress: &dyn Fn(&[u8], bool),
) -> net::Upstream {
    use webprobe_core::ext_host::{self, Annotations, HttpService};
    // Snapshot without holding the registry while the extension runs.
    let exts = ext_host::active_hooks(shared);
    let svc = HttpService::new(&service.host, service.port, service.https);
    let mut ann = Annotations::default();
    // The exact bytes, also of what an extension made of them, go out and to
    // the response handlers; only the editor is text.
    if !ext_host::run_http_request_hooks(&exts, "Repeater", &svc, bytes, &mut ann) {
        // A handler's spoof answers the send: nothing goes out and no
        // response handler runs (Burp 2026.7).
        if let Some(resp) = ann.spoofed_response.take() {
            return net::Upstream {
                resp: Some(resp),
                error: None,
                ..net::Upstream::default()
            };
        }
        return net::Upstream {
            resp: None,
            error: Some("request dropped by extension".into()),
            ..net::Upstream::default()
        };
    }
    let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let target = line.split_whitespace().nth(1).unwrap_or("/");
    let url = format!("{}{target}", service.origin());
    let settings = shared.streaming().lock().clone();
    let mut sink = webprobe_core::streaming::LiveSink::new(&url, settings, cancelled, progress);
    let mut up = if service.https {
        net::send_tls_raw_with(
            shared,
            &ctx,
            &service.host,
            service.port,
            bytes,
            Some(&mut sink),
        )
    } else {
        net::send_raw_with(
            shared,
            &ctx,
            &service.host,
            service.port,
            bytes,
            Some(&mut sink),
        )
    };
    if sink.cut() {
        shared.log(&format!(
            "Repeater: the streamed response of {url} is longer than {} MB; the rest is not shown",
            webprobe_core::streaming::LIVE_MAX >> 20
        ));
    }
    if let Some(whole) = sink.into_response() {
        up.resp = Some(whole);
        up.error = None;
    }
    if let Some(resp) = up.resp.as_mut()
        && !ext_host::run_http_response_hooks(&exts, "Repeater", &svc, bytes, resp, &mut ann)
    {
        up.resp = None;
        up.error = Some("response dropped by extension".into());
    }
    up
}

/// The protocol choice of one hop (Burp's behaviour, per the R-12 research notes): the tab's own choice,
/// except on a redirection to another service with "Enforce protocol
/// choice on cross-domain redirections" off, where the protocol is
/// negotiated with the new server.
pub fn hop_choice(
    tab: Option<net::Http2Choice>,
    cross_domain: bool,
    enforce: bool,
) -> Option<net::Http2Choice> {
    match tab {
        // An HTTP/3 request keeps HTTP/3: QUIC has nothing to negotiate
        // down to on the new server (#1318), so `force_h3` carries over.
        Some(choice) if cross_domain && !enforce => Some(net::Http2Choice {
            want_h2: None,
            force_h2: false,
            ..choice
        }),
        other => other,
    }
}

/// Send a Repeater request and follow redirections as `mode` allows, every
/// hop with the tab's protocol choice.
/// `cancelled` is polled between hops (Repeater's Cancel).
#[cfg(test)]
pub fn send_following(
    shared: &net::Shared,
    req: &str,
    service: &Service,
    mode: FollowMode,
    process_cookies: bool,
    cancelled: &dyn Fn() -> bool,
    progress: &dyn Fn(&[u8], bool),
) -> FollowResult {
    send_following_with(
        shared,
        &webprobe_core::util::restore_binary_body(req.as_bytes()),
        service,
        None,
        None,
        mode,
        process_cookies,
        true,
        true,
        cancelled,
        progress,
    )
}

/// [`send_following`] with the tab's protocol choice and Repeater's
/// "Enforce protocol choice on cross-domain redirections" setting (see
/// [`hop_choice`]). Conversion tags in `req` are expanded here, before the
/// first hop, when Repeater's switch is on; `update_content_length` is
/// Repeater's "Update Content-Length" for that expanded request.
#[expect(
    clippy::too_many_arguments,
    reason = "the send's settings, as send_following takes them, plus four"
)]
pub fn send_following_with(
    shared: &net::Shared,
    req: &[u8],
    service: &Service,
    tab_choice: Option<net::Http2Choice>,
    sni: Option<String>,
    mode: FollowMode,
    process_cookies: bool,
    enforce_protocol: bool,
    update_content_length: bool,
    cancelled: &dyn Fn() -> bool,
    progress: &dyn Fn(&[u8], bool),
) -> FollowResult {
    // The bytes of this hop. They are not looked up by their text: another
    // tab may send the same text with other bytes at this moment (#1871).
    let mut wire = req.to_vec();
    let mut current = service.clone();
    let mut followed = 0;
    // Whether this hop is a redirection to another service than the one
    // that answered with it.
    let mut cross_domain = false;
    // Only what the user wrote is read for tags: a redirection's request is
    // made from the expanded one and is not read again.
    let expanded = match webprobe_core::conversion_tags::prepare(
        shared,
        webprobe_core::conversion_tags::TagTool::Repeater,
        req,
        update_content_length,
    )
    .map(webprobe_core::conversion_tags::changed)
    {
        Ok(expanded) => expanded,
        Err(e) => {
            return FollowResult {
                request: String::from_utf8_lossy(&wire).into_owned(),
                service: current,
                response: None,
                error: Some(e.to_string()),
                protocol: "",
                followed,
                expanded: None,
                interim: Vec::new(),
            };
        }
    };
    if let Some(out) = &expanded {
        wire = out.clone();
    }
    loop {
        let choice = hop_choice(tab_choice, cross_domain, enforce_protocol);
        // The hop's protocol choice travels in the send context (chunk 0).
        let ctx = net::SendContext::capture()
            .with_http2(choice)
            .with_sni(sni.clone())
            .with_expanded_tags(followed == 0 && expanded.is_some());
        let up = send_once(shared, &current, ctx, &mut wire, cancelled, progress);
        let request = String::from_utf8_lossy(&wire).into_owned();
        // For the copy in the history, and for a redirection that repeats
        // the body (AR-09).
        webprobe_core::util::remember_binary_body(&wire);
        let Some(resp) = up.resp else {
            return FollowResult {
                request,
                service: current,
                response: None,
                error: up.error,
                protocol: up.protocol,
                followed,
                expanded,
                interim: up.interim,
            };
        };
        if mode != FollowMode::Never
            && !cancelled()
            && let Some((next, next_req)) = next_redirect_with(
                &net::redirections(shared),
                &request,
                &current,
                &resp,
                process_cookies,
            )
        {
            let path = next_req
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let in_scope = burp_in_scope(shared, &format!("{}{}", next.origin(), path));
            if should_follow(mode, followed, service, &next, in_scope) {
                followed += 1;
                cross_domain = next != current;
                wire = webprobe_core::util::restore_binary_body(next_req.as_bytes());
                current = next;
                continue;
            }
        }
        return FollowResult {
            request,
            service: current,
            response: Some(resp),
            error: None,
            protocol: up.protocol,
            followed,
            expanded,
            interim: up.interim,
        };
    }
}

// ====================== E-06 Editing helpers ======================

/// A hostname as Burp's Ze89 accepts it: dot-separated labels of letters,
/// digits and hyphens, no leading/trailing hyphen.
fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Burp's "Paste URL as request" (Zr83): an http(s) URL, or a bare host
/// taken as https://host/. Returns the target and a GET request. The
/// Connection value follows "Enable HTTP/1 connection reuse".
pub fn paste_url_as_request(text: &str, keep_alive: bool) -> Result<(Service, String), String> {
    let t = text.trim();
    let lower = t.to_ascii_lowercase();
    let (service, path) = if lower.starts_with("http://") || lower.starts_with("https://") {
        let base = Service::new("x", 0, lower.starts_with("https://"));
        resolve_location(&base, "/", t).ok_or_else(|| format!("Not a valid URL: {t}"))?
    } else if is_hostname(t) {
        (Service::new(t, 443, true), "/".to_string())
    } else {
        return Err(format!(
            "The clipboard does not hold a URL or host name: {}",
            t.chars().take(80).collect::<String>()
        ));
    };
    if service.host.is_empty() || service.host.contains(char::is_whitespace) {
        return Err(format!("Not a valid URL: {t}"));
    }
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: gzip, deflate, br\r\nAccept: */*\r\nAccept-Language: en-US;q=0.9,en;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36\r\nConnection: {}\r\nCache-Control: max-age=0\r\n\r\n",
        service.authority(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    Ok((service, req))
}

/// URL-encode every byte except unreserved characters (lowercase hex, as
/// Burp's encoders write it).
fn url_encode_all_special(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

/// Parameters of a urlencoded string, raw (still encoded): (name, value,
/// had '=').
fn split_params(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (p.to_string(), String::new()),
        })
        .collect()
}

/// Parts of a multipart/form-data body: (name, value).
fn multipart_params(body: &str, content_type: &str) -> Vec<(String, String)> {
    let Some(boundary) = content_type.split(';').map(str::trim).find_map(|p| {
        p.strip_prefix("boundary=")
            .or_else(|| p.strip_prefix("BOUNDARY="))
    }) else {
        return Vec::new();
    };
    let boundary = boundary.trim_matches('"');
    let delim = format!("--{boundary}");
    let mut out = Vec::new();
    for part in body.split(delim.as_str()).skip(1) {
        if part.starts_with("--") {
            break;
        }
        let part = part
            .strip_prefix("\r\n")
            .or_else(|| part.strip_prefix('\n'))
            .unwrap_or(part);
        let (head, value) = match part.find("\r\n\r\n") {
            Some(i) => (&part[..i], &part[i + 4..]),
            None => match part.find("\n\n") {
                Some(i) => (&part[..i], &part[i + 2..]),
                None => continue,
            },
        };
        let value = value
            .strip_suffix("\r\n")
            .or_else(|| value.strip_suffix('\n'))
            .unwrap_or(value);
        let name = head
            .split(['\n', ';'])
            .map(str::trim)
            .find_map(|p| p.strip_prefix("name="))
            .map(|n| n.trim_matches('"').to_string());
        if let Some(name) = name {
            out.push((name, value.to_string()));
        }
    }
    out
}

/// Burp's "Change request method" (Zb13): GET becomes POST with the query
/// parameters moved into a urlencoded body; anything else becomes GET with
/// urlencoded or multipart body parameters moved into the query, and the
/// body and its Content-Type/Content-Length removed.
pub fn toggle_request_method(req: &str) -> String {
    let (mut lines, mut body) = head_lines_and_body(req);
    if lines.is_empty() || lines[0].split_whitespace().count() < 2 {
        return req.to_string();
    }
    // The new request has a length of its own, so its body is not in chunks.
    let chunked = |l: &String| {
        header_name(l) == "transfer-encoding" && l.to_ascii_lowercase().contains("chunked")
    };
    if lines.iter().skip(1).any(chunked)
        && let Some((plain, _)) = webprobe_core::codec::decode_chunked(body.as_bytes())
    {
        body = String::from_utf8_lossy(&plain).into_owned();
    }
    remove_header(&mut lines, "Transfer-Encoding");
    let mut words = lines[0].split_whitespace();
    let method = words.next().unwrap_or("").to_string();
    let target = words.next().unwrap_or("/").to_string();
    let version = words.next().unwrap_or("HTTP/1.1").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.clone(), None),
    };
    if method.eq_ignore_ascii_case("GET") {
        let params = query.as_deref().map(split_params).unwrap_or_default();
        let body = params
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        lines[0] = format!("POST {path} {version}");
        set_header(
            &mut lines,
            "Content-Type",
            "application/x-www-form-urlencoded",
        );
        set_header(&mut lines, "Content-Length", &body.len().to_string());
        join_message(&lines, &body)
    } else {
        let ct = lines
            .iter()
            .skip(1)
            .find(|l| header_name(l) == "content-type")
            .map(|l| {
                l.split_once(':')
                    .map(|x| x.1)
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
            .unwrap_or_default();
        let lct = ct.to_ascii_lowercase();
        let moved: Vec<(String, String)> = if lct.starts_with("multipart/") {
            multipart_params(&body, &ct)
                .into_iter()
                .map(|(k, v)| (url_encode_all_special(&k), url_encode_all_special(&v)))
                .collect()
        } else if lct.contains("application/x-www-form-urlencoded") {
            split_params(&body)
                .into_iter()
                .map(|(k, v)| (k.replace(' ', "+"), v.replace(' ', "+")))
                .collect()
        } else {
            Vec::new()
        };
        let mut q: Vec<String> = query.into_iter().filter(|q| !q.is_empty()).collect();
        q.extend(moved.iter().map(|(k, v)| format!("{k}={v}")));
        let target = if q.is_empty() {
            path
        } else {
            format!("{path}?{}", q.join("&"))
        };
        lines[0] = format!("GET {target} {version}");
        remove_header(&mut lines, "Content-Type");
        remove_header(&mut lines, "Content-Length");
        join_message(&lines, "")
    }
}

/// The targets of Burp's "Change body encoding".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyEncoding {
    Form,
    Multipart,
    Json,
}

/// A JSON object's members in the order written (`serde_json::Map` sorts
/// them).
struct OrderedObject(Vec<(String, serde_json::Value)>);

impl<'de> serde::Deserialize<'de> for OrderedObject {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Members;
        impl<'de> serde::de::Visitor<'de> for Members {
            type Value = OrderedObject;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(member) = map.next_entry()? {
                    out.push(member);
                }
                Ok(OrderedObject(out))
            }
        }
        d.deserialize_map(Members)
    }
}

/// A flat JSON object of strings; a repeated name becomes an array.
fn json_body(params: &[(String, String)]) -> String {
    let quoted = |s: &str| serde_json::Value::from(s).to_string();
    let mut members: Vec<(&str, Vec<String>)> = Vec::new();
    for (name, value) in params {
        match members.iter_mut().find(|(n, _)| n == name) {
            Some((_, values)) => values.push(quoted(value)),
            None => members.push((name, vec![quoted(value)])),
        }
    }
    let members: Vec<String> = members
        .into_iter()
        .map(|(name, values)| match values.as_slice() {
            [one] => format!("{}:{one}", quoted(name)),
            _ => format!("{}:[{}]", quoted(name), values.join(",")),
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

/// Burp's "Change body encoding": the parameters of a urlencoded, multipart
/// or JSON-object body written in the encoding `to`, with Content-Type and
/// Content-Length to match. A JSON value that is not a string keeps its JSON
/// text. `None` when the request has no such body.
pub fn convert_body_encoding(req: &str, to: BodyEncoding, boundary: &str) -> Option<String> {
    let (mut lines, body) = head_lines_and_body(req);
    let ct = lines
        .iter()
        .skip(1)
        .find(|l| header_name(l) == "content-type")
        .map(|l| {
            l.split_once(':')
                .map(|x| x.1)
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .unwrap_or_default();
    let lct = ct.to_ascii_lowercase();
    let decode = |t: &str| crate::util::url_decode(&t.replace('+', " "));
    let (from, params): (BodyEncoding, Vec<(String, String)>) =
        if lct.contains("application/x-www-form-urlencoded") {
            let params = split_params(&body)
                .into_iter()
                .map(|(k, v)| (decode(&k), decode(&v)))
                .collect();
            (BodyEncoding::Form, params)
        } else if lct.starts_with("multipart/") {
            (BodyEncoding::Multipart, multipart_params(&body, &ct))
        } else if lct.contains("json") {
            let object: OrderedObject = serde_json::from_str(&body).ok()?;
            let params = object
                .0
                .into_iter()
                .map(|(k, v)| match v {
                    serde_json::Value::String(s) => (k, s),
                    other => (k, other.to_string()),
                })
                .collect();
            (BodyEncoding::Json, params)
        } else {
            return None;
        };
    if from == to {
        return Some(req.to_string());
    }
    let (content_type, new_body) = match to {
        BodyEncoding::Form => (
            "application/x-www-form-urlencoded".to_string(),
            params
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        url_encode_all_special(k),
                        url_encode_all_special(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&"),
        ),
        BodyEncoding::Multipart => {
            let mut out = String::new();
            for (k, v) in &params {
                out.push_str(&format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
                ));
            }
            out.push_str(&format!("--{boundary}--\r\n"));
            (format!("multipart/form-data; boundary={boundary}"), out)
        }
        BodyEncoding::Json => ("application/json".to_string(), json_body(&params)),
    };
    set_header(&mut lines, "Content-Type", &content_type);
    set_header(&mut lines, "Content-Length", &new_body.len().to_string());
    Some(join_message(&lines, &new_body))
}

/// `text` with the characters `sel` replaced by `insert` (appended without
/// a selection), and the empty selection just after what went in. Offsets
/// count characters, as the editor does.
pub fn insert_at(
    text: &str,
    sel: Option<(usize, usize)>,
    insert: &str,
) -> (String, (usize, usize)) {
    let len = text.chars().count();
    let (a, b) = sel.unwrap_or((len, len));
    let (a, b) = (a.min(b).min(len), a.max(b).min(len));
    let byte = |n: usize| text.char_indices().nth(n).map_or(text.len(), |(i, _)| i);
    let mut out = text.to_string();
    out.replace_range(byte(a)..byte(b), insert);
    let end = a + insert.chars().count();
    (out, (end, end))
}

/// The characters `sel` of `text`; None for no selection.
pub fn selected_text(text: &str, sel: Option<(usize, usize)>) -> Option<String> {
    let (a, b) = sel.filter(|(a, b)| a < b)?;
    Some(text.chars().skip(a).take(b - a).collect())
}

/// The request of a history entry as it was sent.
fn sent_bytes(e: &net::RepHistoryEntry) -> Vec<u8> {
    match (&e.request_body, e.request.find("\r\n\r\n")) {
        (Some(body), Some(head)) => [&e.request.as_bytes()[..head + 4], body].concat(),
        _ => e.request.as_bytes().to_vec(),
    }
}

/// "Save entire history": every exchange of a tab, oldest first, each under
/// a numbered line. A binary request body is written as it was captured.
pub fn history_dump<E: std::borrow::Borrow<net::RepHistoryEntry>>(history: &[E]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, e) in history.iter().enumerate() {
        let e = e.borrow();
        out.extend_from_slice(format!("===== {} of {} =====\r\n", i + 1, history.len()).as_bytes());
        out.extend_from_slice(&sent_bytes(e));
        out.extend_from_slice(b"\r\n\r\n");
        if let Some(response) = &e.response {
            out.extend_from_slice(response);
        }
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Where "Paste text from file" keeps the tab it was asked for.
pub(crate) const PASTE_CHOOSER: &str = "repeater_paste_file";

/// The largest file "Paste text from file" puts into an editor.
pub(crate) const PASTE_LIMIT: u64 = 2 * 1024 * 1024;

fn paste_tab_id() -> egui::Id {
    egui::Id::unique("repeater_paste_file_tab")
}

/// The text of `path`, refused when it is too long or not text.
fn read_paste_file(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(PASTE_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    // The length first: the cut can fall inside a character.
    if bytes.len() as u64 > PASTE_LIMIT {
        return Err(std::io::Error::other("the file is larger than 2 MB"));
    }
    String::from_utf8(bytes).map_err(|_| std::io::Error::other("the file is not UTF-8 text"))
}

/// Paste the text of `path` into the request of tab `tab`, over the selection
/// or at the cursor. Returns the message to show when the file is refused.
pub(crate) fn paste_file(app: &mut crate::App, tab: u64, path: &std::path::Path) -> Option<String> {
    match read_paste_file(path) {
        Ok(text) => {
            // The selection belongs to the tab on show.
            let shown = selected_tab_id(app) == Some(tab);
            let sel = app.repeater.req_pane.sel.filter(|_| shown);
            replace_in_request(app, tab, sel, &text);
            None
        }
        Err(e) => Some(format!("Could not paste {}: {e}", path.display())),
    }
}

/// Draw "Paste text from file"'s chooser and paste the picked file into the
/// tab it was asked for. Called every frame.
pub fn paste_file_window(app: &mut crate::App, ctx: &egui::Context) {
    let crate::file_chooser::SaveChoice::Picked(path) =
        crate::file_chooser::show_open(ctx, PASTE_CHOOSER)
    else {
        return;
    };
    let Some(tab) = ctx.data(|d| d.get_temp::<u64>(paste_tab_id())) else {
        return;
    };
    if let Some(refused) = paste_file(app, tab, &path) {
        crate::feedback::toast(crate::feedback::Level::Error, refused);
    }
}

/// Put `insert` into the request of tab `tab`, over the selection.
fn replace_in_request(app: &mut crate::App, tab: u64, sel: Option<(usize, usize)>, insert: &str) {
    let changed = {
        let mut reps = app.shared.repeaters.lock();
        let Some(t) = reps.iter_mut().find(|t| t.id == tab) else {
            return;
        };
        let insert = paste_line_breaks(&t.request, insert);
        let (text, sel) = insert_at(&t.request, sel, &insert);
        t.request = text.clone();
        app.repeater.req_pane.sel = Some(sel);
        text
    };
    app.repeater.capture_body(tab, &changed);
}

// ====================== E-03 Copy as curl ======================

/// `bytes` as the format of bash's printf, in single quotes.
fn bash_printf(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 8);
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'%' => out.push_str("%%"),
            b'\'' => out.push_str("\\x27"),
            32..=126 => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

/// Bash $'...' quoting as Burp's Zc2z.ZX writes it.
fn bash_ansi_c(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 8);
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\'' => out.push_str("\\'"),
            b'\\' => out.push_str("\\\\"),
            32..=126 => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

/// Burp's "Copy as curl command": every header except Cookie as -H, the
/// cookies as -b, the body as --data-binary (--data-raw when it starts
/// with '@', which curl would read as a file name), then the URL.
pub fn curl_command(req: &[u8], url: &str) -> String {
    let parts = util::parse_http(req);
    let mut out = String::from("curl --path-as-is -i -s -k ");
    out.push_str(&format!(
        "-X $'{}' \\\n    ",
        bash_ansi_c(parts.method.as_bytes())
    ));
    let mut headers = String::new();
    let mut cookies: Vec<String> = Vec::new();
    for (k, v) in &parts.headers {
        if k.eq_ignore_ascii_case("Cookie") {
            cookies.extend(
                v.split(';')
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty()),
            );
        } else {
            headers.push_str(&format!(
                "-H $'{}' ",
                bash_ansi_c(format!("{k}: {v}").as_bytes())
            ));
        }
    }
    if !headers.is_empty() {
        out.push_str(&headers);
        out.push_str("\\\n    ");
    }
    if !cookies.is_empty() {
        out.push_str(&format!(
            "-b $'{}' \\\n    ",
            bash_ansi_c(cookies.join("; ").as_bytes())
        ));
    }
    let body = &req[parts.head_len.min(req.len())..];
    if body.contains(&0) {
        // An argument ends at a NUL byte, so curl reads this body from printf.
        out.push_str(&format!(
            "--data-binary @<(printf -- '{}') \\\n    ",
            bash_printf(body)
        ));
    } else if !body.is_empty() {
        let flag = if body[0] == b'@' {
            "--data-raw"
        } else {
            "--data-binary"
        };
        out.push_str(&format!("{flag} $'{}' \\\n    ", bash_ansi_c(body)));
    }
    out.push_str(&format!("$'{}'", bash_ansi_c(url.as_bytes())));
    out
}

/// "Copy as curl command" for a tab's request text. The editor holds text, so
/// a binary body is put back from the bytes it was captured as (the same
/// restore Send uses); otherwise the command would carry U+FFFD for it.
pub(crate) fn curl_for_tab(req: &str, svc: &Service) -> String {
    let wire = webprobe_core::util::restore_binary_body(req.as_bytes());
    curl_command(&wire, &request_url(req, svc))
}

/// "Copy as Python requests" for a tab's request text, with the same
/// restore as [`curl_for_tab`].
pub(crate) fn python_for_tab(req: &str, svc: &Service) -> String {
    let wire = webprobe_core::util::restore_binary_body(req.as_bytes());
    python_requests(&wire, &request_url(req, svc))
}

/// The request sent before the latest one in a tab's send history.
pub fn previous_request<E: std::borrow::Borrow<net::RepHistoryEntry>>(
    history: &[E],
) -> Option<Vec<u8>> {
    (history.iter().rev().nth(1)).map(|e| sent_bytes(e.borrow()))
}

/// The response before the latest one in a tab's send history.
pub fn previous_response<E: std::borrow::Borrow<net::RepHistoryEntry>>(
    history: &[E],
) -> Option<Vec<u8>> {
    history
        .iter()
        .rev()
        .skip(1)
        .find_map(|e| e.borrow().response.as_ref().map(|b| b.to_vec()))
}

pub use webprobe_core::api_client::python_requests;

/// The absolute URL of a Repeater request.
pub fn request_url(req: &str, service: &Service) -> String {
    let target = req.split_whitespace().nth(1).unwrap_or("/");
    if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else {
        format!("{}{}", service.origin(), target)
    }
}

// ====================== E-04 Tab management ======================

/// "Duplicate tab": a copy of the request and target, inserted after the
/// original; returns its index.
pub fn duplicate_tab(reps: &mut Vec<net::RepTab>, idx: usize, id: u64) -> Option<usize> {
    let t = reps.get(idx)?;
    let copy = new_tab(id, &t.host.clone(), t.port, t.https, t.request.clone());
    reps.insert(idx + 1, copy);
    Some(idx + 1)
}

/// Reopen the most recently closed tab at the end of the strip.
pub fn reopen_tab(
    reps: &mut Vec<net::RepTab>,
    closed: &mut Vec<ClosedTab>,
    id: u64,
) -> Option<usize> {
    let t = closed.pop()?;
    reps.push(t.reopen(id));
    Some(reps.len() - 1)
}

/// Drag-and-drop reorder: move the tab at `from` to `to`; returns the
/// moved tab's new index.
pub fn move_tab(reps: &mut Vec<net::RepTab>, from: usize, to: usize) -> usize {
    if from >= reps.len() {
        return from;
    }
    let to = to.min(reps.len() - 1);
    let t = reps.remove(from);
    reps.insert(to, t);
    to
}

/// A rename keeps the old name when the new one is blank (Burp refuses
/// empty tab titles).
pub fn rename_tab(reps: &mut [net::RepTab], id: u64, name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    match reps.iter_mut().find(|t| t.id == id) {
        Some(t) => {
            t.name = name.to_string();
            true
        }
        None => false,
    }
}

// ====================== UI state ======================

/// Columns of Burp's intercepted-messages table, in Burp's order, with
/// whether each shows by default: all twenty of burp.Zxwp (2026.7.1; the
/// static column fields and the constructor's order, read from the
/// bytecode). Host, IP, TLS and the columns after Listener port start hidden.
pub const INTERCEPT_COLUMNS: [(&str, bool); 20] = [
    ("Time", true),
    ("Type", true),
    ("Direction", true),
    ("Host", false),
    ("Method", true),
    ("URL", true),
    ("Status code", true),
    ("Length", true),
    ("IP", false),
    ("TLS", false),
    ("Listener port", false),
    ("Params", false),
    ("MIME type", false),
    ("Extension", false),
    ("Title", false),
    ("Cookies", false),
    ("Start response timer", false),
    ("End response timer", false),
    ("WebSocket ID", false),
    ("Notes", false),
];

/// WebSockets history display filter (ProjectDefaults.json
/// web_sockets_history_display_filter).
#[derive(Clone, Debug, Default, Hash, PartialEq)]
pub struct WsFilter {
    pub hide_incoming: bool,
    pub hide_outgoing: bool,
    pub in_scope_only: bool,
    pub term: String,
    pub case_sensitive: bool,
    pub negative: bool,
    pub regex: bool,
    pub hide_control: bool,
}

/// Burp's `proxy.web_sockets_history_display_filter` in project options
/// (shape and defaults from a Burp 2026.7 export,
/// `qa/burp-comparison-2026-12-07/mcp/project-options.json`). WebProbe's
/// own "hide control frames" switch has no Burp key and is not written.
impl WsFilter {
    pub fn to_burp_options(&self) -> serde_json::Value {
        serde_json::json!({
            "by_annotation": {
                "show_only_commented_items": false,
                "show_only_highlighted_items": false
            },
            "by_listener": { "listener_port": "" },
            "by_request_type": {
                "hide_incoming_messages": self.hide_incoming,
                "hide_outgoing_messages": self.hide_outgoing,
                "show_only_in_scope_items": self.in_scope_only
            },
            "by_search": {
                "case_sensitive": self.case_sensitive,
                "negative_search": self.negative,
                "regex": self.regex,
                "term": self.term
            },
            "filter_disabled": false,
            "filter_mode": "SETTINGS"
        })
    }

    /// Absent keys keep their value; settings WebProbe does not offer,
    /// when switched on, are reported in `notes`.
    pub fn apply_burp_options(&mut self, v: &serde_json::Value, notes: &mut Vec<String>) {
        let flag = |path: &str| v.pointer(path).and_then(serde_json::Value::as_bool);
        for (slot, path) in [
            (
                &mut self.hide_incoming,
                "/by_request_type/hide_incoming_messages",
            ),
            (
                &mut self.hide_outgoing,
                "/by_request_type/hide_outgoing_messages",
            ),
            (
                &mut self.in_scope_only,
                "/by_request_type/show_only_in_scope_items",
            ),
            (&mut self.case_sensitive, "/by_search/case_sensitive"),
            (&mut self.negative, "/by_search/negative_search"),
            (&mut self.regex, "/by_search/regex"),
        ] {
            if let Some(b) = flag(path) {
                *slot = b;
            }
        }
        if let Some(t) = v
            .pointer("/by_search/term")
            .and_then(serde_json::Value::as_str)
        {
            self.term = t.to_string();
        }
        for path in [
            "/by_annotation/show_only_commented_items",
            "/by_annotation/show_only_highlighted_items",
            "/filter_disabled",
        ] {
            if flag(path) == Some(true) {
                notes.push(format!(
                    "proxy.web_sockets_history_display_filter{} is not supported; ignored",
                    path.replace('/', ".")
                ));
            }
        }
        if v.pointer("/by_listener/listener_port")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|p| !p.is_empty())
        {
            notes.push(
                "proxy.web_sockets_history_display_filter.by_listener.listener_port is not supported; ignored"
                    .to_string(),
            );
        }
    }
}

/// Burp's direction wording in WebSockets history and the intercept table.
pub fn ws_direction_label(direction: &str) -> &'static str {
    match direction {
        "client -> server" => "\u{2192} To server",
        "server -> client" => "\u{2190} To client",
        _ => "Handshake",
    }
}

/// Whether one WebSockets history row passes the filter.
pub fn ws_row_visible(f: &WsFilter, e: &net::WsEntry, in_scope: impl Fn(&str) -> bool) -> bool {
    if f.hide_outgoing && e.direction == "client -> server" {
        return false;
    }
    if f.hide_incoming && e.direction == "server -> client" {
        return false;
    }
    if f.hide_control && matches!(e.opcode.as_str(), "ping" | "pong" | "close") {
        return false;
    }
    if f.in_scope_only && !in_scope(&e.host) {
        return false;
    }
    if f.term.is_empty() {
        return true;
    }
    let hay = format!("{}\n{}", e.host, e.text());
    let hit = if f.regex {
        regex::RegexBuilder::new(&f.term)
            .case_insensitive(!f.case_sensitive)
            .build()
            .map(|re| re.is_match(&hay))
            .unwrap_or(false)
    } else if f.case_sensitive {
        hay.contains(&f.term)
    } else {
        hay.to_lowercase().contains(&f.term.to_lowercase())
    };
    hit != f.negative
}

/// Burp's "Normalize HTTP/1 line endings": every line of the request head
/// that ends in a bare LF gets CRLF, the blank line that ends the head
/// included. The body is left as it is, and so is an HTTP/2 request, whose
/// head is not sent as lines.
pub fn normalize_http1_line_endings(req: &str) -> String {
    if is_http2(req) {
        return req.to_string();
    }
    let mut out = String::with_capacity(req.len() + 16);
    let mut rest = req;
    while let Some(lf) = rest.find('\n') {
        let line = rest[..lf].strip_suffix('\r').unwrap_or(&rest[..lf]);
        out.push_str(line);
        out.push_str("\r\n");
        rest = &rest[lf + 1..];
        if line.is_empty() {
            // The head has ended: what follows is the body.
            out.push_str(rest);
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// What the WebSockets history rows were built from.
#[derive(Clone, PartialEq)]
pub struct WsKey {
    pub stamp: u64,
    pub filter: WsFilter,
    pub bambda: u64,
    /// The sorted column and whether ascending; `None` is arrival order.
    pub sort: Option<(usize, bool)>,
}

/// Repeater / intercept / WebSockets UI state owned by this module.
pub struct State {
    /// #1334: the request editor's selection when "Record an issue" was
    /// picked from its menu; the action handler turns it into the
    /// evidence's highlight.
    pub issue_sel: Option<String>,
    pub follow: FollowMode,
    pub process_cookies: bool,
    /// Repeater "Allow HTTP/2 ALPN override" (ProjectDefaults.json
    /// repeater.allow_http2_alpn_override, default off): an HTTP/1 request
    /// may still go over HTTP/2 when the server offers it.
    pub h2_alpn_override: bool,
    /// Repeater "Strip Connection header over HTTP/2" (default on).
    pub h2_strip_connection: bool,
    /// Repeater "Normalize HTTP/1 line endings" (ProjectDefaults.json
    /// repeater.normalize_line_endings, default on in build 52685).
    pub normalize_line_endings: bool,
    /// Repeater "Enable HTTP/1 connection reuse"
    /// (repeater.enable_http1_keep_alive, default off).
    pub reuse_h1: bool,
    /// Repeater "Enable HTTP/2 connection reuse"
    /// (repeater.enable_http2_connection_reuse, default on).
    pub reuse_h2: bool,
    /// Repeater "Enforce protocol choice on cross-domain redirections"
    /// (repeater.enforce_protocol_in_redirections, default off): a followed
    /// redirection to another service keeps the tab's HTTP/1 or HTTP/2
    /// choice instead of negotiating with the new server.
    pub enforce_protocol_in_redirections: bool,
    /// "URL-encode as you type" in the Repeater request editor.
    pub url_encode_live: bool,
    /// Tab being renamed: (tab id, edit buffer).
    /// "Tab view settings" (#974): wrap the tab strip or scroll it.
    pub tab_view: TabView,
    pub renaming: Option<(u64, String)>,
    /// Focus the rename field on its first frame.
    pub rename_focus: bool,
    pub closed: Vec<ClosedTab>,
    /// Tab being dragged (index at drag start).
    pub drag_from: Option<usize>,
    /// "Paste URL as request" waits for the clipboard text (since when).
    pub paste_url_pending: Option<std::time::Instant>,
    /// Selected row of the intercepted-messages table.
    pub intercept_sel: Option<u64>,
    /// The intercept table: which columns show, their widths.
    pub intercept_cols: crate::table::TableState,
    pub ws_filter: WsFilter,
    pub ws_filter_open: bool,
    pub ws_sel: Option<u64>,
    pub ws_hex: bool,
    /// WebSockets history rows passing the filter, as (row number, message
    /// id). Redone only when the history or the filter changes.
    pub ws_rows: crate::row_cache::RowCache<WsKey, Vec<(usize, u64)>>,
    /// The pane under that table, by (history stamp, message id, hex,
    /// handshake).
    ws_detail: crate::row_cache::RowCache<(u64, u64, bool, bool), String>,
    /// The URL of each connection in the history, from its upgrade request
    /// (rebuilt with `ws_rows`).
    pub ws_urls: std::collections::HashMap<u64, String>,
    /// Show the selected message's upgrade request and response (#269).
    pub ws_handshake: bool,
    /// The WebSockets history table (#269): which columns show, their
    /// widths, and the sort; no sorted column is arrival order.
    pub ws_cols: crate::table::TableState,
    /// "New WebSocket tab" (#973): the URL being typed, while its dialog is open.
    pub new_ws_url: Option<String>,
    /// The Send button's mode from its caret menu (#971).
    pub send_mode: SendMode,
    /// #1205: the Custom actions panel's run state and last output.
    pub actions: crate::custom_actions::Panel,
    /// The API tab (`crate::api_client`): the other place requests are
    /// written and sent by hand.
    pub api: crate::api_client::ApiView,
}

/// What the Repeater Send button sends (#971, Burp's caret menu).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SendMode {
    #[default]
    Tab,
    Group(webprobe_core::send_group::GroupMode),
}

impl SendMode {
    /// The caret menu's entries, in Burp's order.
    pub const ALL: [SendMode; 4] = [
        SendMode::Tab,
        SendMode::Group(webprobe_core::send_group::GroupMode::SingleConnection),
        SendMode::Group(webprobe_core::send_group::GroupMode::Separate),
        SendMode::Group(webprobe_core::send_group::GroupMode::Parallel),
    ];

    pub fn menu_label(self) -> &'static str {
        use webprobe_core::send_group::GroupMode as G;
        match self {
            SendMode::Tab => "Send (current tab)",
            SendMode::Group(G::SingleConnection) => "Send group in sequence (single connection)",
            SendMode::Group(G::Separate) => "Send group in sequence (separate connections)",
            SendMode::Group(G::Parallel) => "Send group in parallel (last-byte sync)",
        }
    }

    /// The mode that applies to a tab: a group mode only while the tab is
    /// in a group.
    pub fn effective(self, grouped: bool) -> SendMode {
        if grouped { self } else { SendMode::Tab }
    }

    /// The Send button's label for the mode in force.
    pub fn button_label(self, grouped: bool) -> &'static str {
        use webprobe_core::send_group::GroupMode as G;
        match self.effective(grouped) {
            SendMode::Tab => "Send",
            SendMode::Group(G::SingleConnection) => "Send group (single connection)",
            SendMode::Group(G::Separate) => "Send group (separate connections)",
            SendMode::Group(G::Parallel) => "Send group (parallel)",
        }
    }
}

/// A `ws://` or `wss://` URL as a WebSocket Repeater target: (host, port,
/// TLS, path with query). None for any other scheme or no host.
pub fn ws_target(url: &str) -> Option<(String, u16, bool, String)> {
    let url = url.trim();
    // The scheme is case-insensitive (#973 review).
    let lower = url.get(..6).unwrap_or(url).to_ascii_lowercase();
    let (tls, rest) = if lower.starts_with("wss://") {
        (true, &url[6..])
    } else if lower.starts_with("ws://") {
        (false, &url[5..])
    } else {
        return None;
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    let default = if tls { 443 } else { 80 };
    // A bracketed IPv6 host keeps its colons; only a port after the
    // closing bracket counts, and the brackets are not part of the host.
    let (host, port_text) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        match after {
            "" => (h.to_string(), None),
            p => (h.to_string(), Some(p.strip_prefix(':')?)),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let port = match port_text {
        Some(p) => p.parse::<u16>().ok()?,
        None => default,
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, tls, path))
}

/// "New WebSocket tab" (#973): a WebSocket Repeater tab for `url`, not yet
/// connected, with an upgrade request the user can edit before Connect.
/// Returns the new tab's index.
pub fn open_ws_tab(shared: &net::Shared, url: &str) -> Result<usize, String> {
    let (host, port, tls, path) =
        ws_target(url).ok_or_else(|| "Enter a ws:// or wss:// URL with a host".to_string())?;
    let default = if tls { 443 } else { 80 };
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    };
    // A fresh 16-byte nonce per handshake (RFC 6455 4.1), not a fixed key.
    let key = {
        use rand::RngCore;
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        crate::util::b64_encode(&nonce)
    };
    let handshake = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n"
    );
    let session =
        webprobe_core::ws_repeater::new_session(shared, &host, port, tls, &handshake, None);
    let id = shared.rep.new_tab_id();
    let mut reps = shared.repeaters.lock();
    reps.push(net::RepTab {
        id,
        name: format!("WS {id}"),
        host,
        port,
        https: tls,
        request: String::new(),
        response: None,
        result_line: String::new(),
        history: Vec::new(),
        response_sources: Vec::new(),
        hist_pos: 0,
        ws: Some(session.id),
    });
    Ok(reps.len() - 1)
}

impl Default for State {
    fn default() -> Self {
        Self {
            issue_sel: None,
            new_ws_url: None,
            send_mode: SendMode::Tab,
            follow: FollowMode::Never,
            process_cookies: false,
            h2_alpn_override: false,
            h2_strip_connection: true,
            normalize_line_endings: true,
            reuse_h1: false,
            reuse_h2: true,
            enforce_protocol_in_redirections: false,
            url_encode_live: false,
            renaming: None,
            rename_focus: false,
            tab_view: TabView::default(),
            closed: Vec::new(),
            drag_from: None,
            paste_url_pending: None,
            intercept_sel: None,
            intercept_cols: intercept_layout(),
            ws_filter: WsFilter::default(),
            ws_filter_open: false,
            ws_sel: None,
            ws_hex: false,
            ws_rows: Default::default(),
            ws_detail: Default::default(),
            ws_urls: std::collections::HashMap::new(),
            ws_handshake: false,
            ws_cols: crate::table::TableState::sorted(),
            actions: Default::default(),
            api: Default::default(),
        }
    }
}

impl State {
    /// Snapshot of the send options for the project-options `repeater`
    /// section (#805). The engine models the section; this state stays
    /// the owner, the snapshot is only the wire shape.
    pub fn options_snapshot(&self) -> webprobe_core::burp_config::RepeaterOptions {
        use webprobe_core::burp_config::{RepeaterFollow, RepeaterOptions};
        RepeaterOptions {
            allow_http2_alpn_override: self.h2_alpn_override,
            enable_http1_keep_alive: self.reuse_h1,
            enable_http2_connection_reuse: self.reuse_h2,
            enforce_protocol_in_redirections: self.enforce_protocol_in_redirections,
            follow_redirections: match self.follow {
                FollowMode::Never => RepeaterFollow::Never,
                FollowMode::OnSite => RepeaterFollow::OnSite,
                FollowMode::InScope => RepeaterFollow::InScope,
                FollowMode::Always => RepeaterFollow::Always,
            },
            normalize_line_endings: self.normalize_line_endings,
            process_cookies_in_redirections: self.process_cookies,
            strip_connection_header_over_http2: self.h2_strip_connection,
        }
    }

    /// Apply a project-options `repeater` snapshot (#805).
    pub fn apply_options(&mut self, options: &webprobe_core::burp_config::RepeaterOptions) {
        use webprobe_core::burp_config::RepeaterFollow;
        self.h2_alpn_override = options.allow_http2_alpn_override;
        self.enforce_protocol_in_redirections = options.enforce_protocol_in_redirections;
        self.follow = match options.follow_redirections {
            RepeaterFollow::Never => FollowMode::Never,
            RepeaterFollow::OnSite => FollowMode::OnSite,
            RepeaterFollow::InScope => FollowMode::InScope,
            RepeaterFollow::Always => FollowMode::Always,
        };
        self.normalize_line_endings = options.normalize_line_endings;
        self.process_cookies = options.process_cookies_in_redirections;
        self.h2_strip_connection = options.strip_connection_header_over_http2;
        self.reuse_h1 = options.enable_http1_keep_alive;
        self.reuse_h2 = options.enable_http2_connection_reuse;
    }
}

// ====================== E-03 Repeater request menu ======================

/// Actions of the Repeater request editor's context menu that need the App.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepAction {
    ActiveScan,
    PassiveScan,
    ToIntruder,
    ToRepeater,
    ToSequencer,
    ToComparerRequest,
    ToComparerResponse,
    ToDecoder,
    ToOrganizer,
    ChangeMethod,
    BodyEncoding(BodyEncoding),
    /// "Convert body": form, JSON and XML into one another.
    ConvertBody(BodyFormat),
    /// Engagement tools > GraphQL operations, for the tab's request.
    GraphqlOperations,
    /// Engagement tools > Guess parameters, on this request.
    GuessParameters,
    /// Engagement tools > Smuggling probe, on this request.
    SmugglingProbe,
    ConvertSelection(Transform),
    /// "Conversion tags": the selection inside the operation's tag.
    WrapTag(webprobe_core::decoder_ops::Op),
    /// "Conversion tags > Show expanded".
    ShowExpanded,
    InsertCollaboratorPayload,
    RequestInBrowser,
    FindReferences,
    DiscoverContent,
    ScheduleTask,
    CsrfPoc,
    PasteUrl,
    CopySelection,
    CopyPrettified,
    SaveSelection,
    PasteFromFile,
    SaveHistory,
    AddToSiteMap,
    CopyUrl,
    CopyCurl,
    CopyPython,
    CopyRaw,
    BothToComparer,
    CompareWithPrevious,
    CompareRequestWithPrevious,
    SaveItem,
    /// "Record an issue" > "Create an issue" / "Add to manually created
    /// issue" (burp.Zgmp, 133392 / 133397).
    CreateIssue,
    AddToIssue,
}

/// When a menu entry can be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needs {
    Nothing,
    /// Greyed out until text is selected.
    Selection,
    /// Left out until the tab has a response.
    Response,
    /// Greyed out while Burp Collaborator is switched off.
    Collaborator,
}

/// Why "Insert Collaborator payload" cannot be used.
pub(crate) const COLLABORATOR_OFF: &str =
    "Burp Collaborator is switched off in the Collaborator settings";

/// One row of the Repeater request menu.
#[derive(Clone, Copy, Debug)]
pub enum MenuEntry {
    Item(&'static str, RepAction, Needs),
    Sub(&'static str, &'static [MenuEntry]),
    Separator,
    /// "Record an issue" (drawn by the manual-issue module).
    RecordIssue,
    /// The "URL-encode as you type" switch.
    UrlEncodeSwitch,
}

use MenuEntry::{Item, RecordIssue, Separator, Sub, UrlEncodeSwitch};

/// The request editor's context menu, which Repeater > Action shows too:
/// Burp's entries in Burp's order, with WebProbe's own beside their kin.
pub const REQUEST_MENU: &[MenuEntry] = &[
    Item(
        "Passive scan selected message",
        RepAction::PassiveScan,
        Needs::Nothing,
    ),
    Item(
        "Active scan selected message",
        RepAction::ActiveScan,
        Needs::Nothing,
    ),
    Separator,
    Item(
        "Send to Intruder\tCtrl+I",
        RepAction::ToIntruder,
        Needs::Nothing,
    ),
    Item(
        "Send to Repeater\tCtrl+R",
        RepAction::ToRepeater,
        Needs::Nothing,
    ),
    Item("Send to Sequencer", RepAction::ToSequencer, Needs::Nothing),
    Item(
        "Send to Comparer",
        RepAction::ToComparerRequest,
        Needs::Nothing,
    ),
    Item("Send to Decoder", RepAction::ToDecoder, Needs::Nothing),
    Item(
        "Send to Organizer\tCtrl+O",
        RepAction::ToOrganizer,
        Needs::Nothing,
    ),
    Item(
        "Insert Collaborator payload",
        RepAction::InsertCollaboratorPayload,
        Needs::Collaborator,
    ),
    Sub("More comparisons", COMPARE_MENU),
    RecordIssue,
    Separator,
    Sub("Request in browser", BROWSER_MENU),
    Separator,
    Sub("Engagement tools", ENGAGEMENT_MENU),
    Separator,
    Item(
        "Change request method",
        RepAction::ChangeMethod,
        Needs::Nothing,
    ),
    Item(
        "Paste host / URL as request",
        RepAction::PasteUrl,
        Needs::Nothing,
    ),
    Item("Copy\tCtrl+C", RepAction::CopySelection, Needs::Selection),
    Item(
        "Copy prettified\tCtrl+Alt+C",
        RepAction::CopyPrettified,
        Needs::Nothing,
    ),
    Item(
        "Save selected text to file",
        RepAction::SaveSelection,
        Needs::Selection,
    ),
    Item(
        "Paste text from file",
        RepAction::PasteFromFile,
        Needs::Nothing,
    ),
    Sub("Change body encoding", ENCODING_MENU),
    Sub("Convert body", CONVERT_BODY_MENU),
    Separator,
    Item(
        "Save entire history",
        RepAction::SaveHistory,
        Needs::Nothing,
    ),
    Item("Copy URL", RepAction::CopyUrl, Needs::Nothing),
    Item(
        "Copy as curl command (bash)",
        RepAction::CopyCurl,
        Needs::Nothing,
    ),
    Item(
        "Copy as Python requests",
        RepAction::CopyPython,
        Needs::Nothing,
    ),
    Item("Copy raw request", RepAction::CopyRaw, Needs::Nothing),
    Item("Save item", RepAction::SaveItem, Needs::Nothing),
    Separator,
    Item("Add to site map", RepAction::AddToSiteMap, Needs::Nothing),
    Separator,
    UrlEncodeSwitch,
    Sub("Convert selection", CONVERT_MENU),
];

const COMPARE_MENU: &[MenuEntry] = &[
    Item(
        "Send response to Comparer",
        RepAction::ToComparerResponse,
        Needs::Response,
    ),
    Item(
        "Send request and response to Comparer",
        RepAction::BothToComparer,
        Needs::Response,
    ),
    Item(
        "Compare response with previous response",
        RepAction::CompareWithPrevious,
        Needs::Response,
    ),
    Item(
        "Compare request with previous request",
        RepAction::CompareRequestWithPrevious,
        Needs::Response,
    ),
];

const BROWSER_MENU: &[MenuEntry] = &[Item(
    "In current session",
    RepAction::RequestInBrowser,
    Needs::Nothing,
)];

const ENGAGEMENT_MENU: &[MenuEntry] = &[
    Item("Find references", RepAction::FindReferences, Needs::Nothing),
    Item(
        "Discover content",
        RepAction::DiscoverContent,
        Needs::Nothing,
    ),
    Item("Schedule task", RepAction::ScheduleTask, Needs::Nothing),
    Item("Generate CSRF PoC", RepAction::CsrfPoc, Needs::Nothing),
    Item(
        "Guess parameters",
        RepAction::GuessParameters,
        Needs::Nothing,
    ),
    Item(
        crate::smuggling_probe_ui::LABEL,
        RepAction::SmugglingProbe,
        Needs::Nothing,
    ),
    Item(
        "GraphQL operations",
        RepAction::GraphqlOperations,
        Needs::Nothing,
    ),
];

const ENCODING_MENU: &[MenuEntry] = &[
    Item(
        "Form URL-encoded",
        RepAction::BodyEncoding(BodyEncoding::Form),
        Needs::Nothing,
    ),
    Item(
        "Multipart",
        RepAction::BodyEncoding(BodyEncoding::Multipart),
        Needs::Nothing,
    ),
    Item(
        "JSON",
        RepAction::BodyEncoding(BodyEncoding::Json),
        Needs::Nothing,
    ),
];

const CONVERT_BODY_MENU: &[MenuEntry] = &[
    Item(
        "URL-encoded form",
        RepAction::ConvertBody(BodyFormat::Form),
        Needs::Nothing,
    ),
    Item(
        "JSON",
        RepAction::ConvertBody(BodyFormat::Json),
        Needs::Nothing,
    ),
    Item(
        "XML",
        RepAction::ConvertBody(BodyFormat::Xml),
        Needs::Nothing,
    ),
];

const CONVERT_MENU: &[MenuEntry] = &[
    Sub(
        "URL",
        &[
            Item(
                "URL-decode\tCtrl+Shift+U",
                RepAction::ConvertSelection(Transform::UrlDecode),
                Needs::Selection,
            ),
            Item(
                "URL-encode key characters\tCtrl+U",
                RepAction::ConvertSelection(Transform::UrlEncodeKey),
                Needs::Selection,
            ),
        ],
    ),
    Sub(
        "HTML",
        &[
            Item(
                "HTML-decode\tCtrl+Shift+H",
                RepAction::ConvertSelection(Transform::HtmlDecode),
                Needs::Selection,
            ),
            Item(
                "HTML-encode key characters\tCtrl+H",
                RepAction::ConvertSelection(Transform::HtmlEncodeKey),
                Needs::Selection,
            ),
        ],
    ),
    Sub(
        "Base64",
        &[
            Item(
                "Base64-decode\tCtrl+Shift+B",
                RepAction::ConvertSelection(Transform::Base64Decode),
                Needs::Selection,
            ),
            Item(
                "Base64-encode\tCtrl+B",
                RepAction::ConvertSelection(Transform::Base64Encode),
                Needs::Selection,
            ),
        ],
    ),
];

/// Draw the Repeater request menu. Returns the chosen action.
pub fn request_menu(
    ui: &mut Ui,
    st: &mut State,
    has_selection: bool,
    sel_text: Option<&str>,
    has_response: bool,
    collaborator: bool,
) -> Option<RepAction> {
    ui.set_min_width(260.0);
    ui.spacing_mut().item_spacing.y = 0.0;
    ui.spacing_mut().button_padding.y = 4.0;
    let out = menu_rows(
        ui,
        st,
        REQUEST_MENU,
        has_selection,
        has_response,
        collaborator,
    )
    .or(
        match crate::conversion_tags_ui::submenu(ui, has_selection) {
            Some(crate::conversion_tags_ui::Choice::Wrap(op)) => Some(RepAction::WrapTag(op)),
            Some(crate::conversion_tags_ui::Choice::ShowExpanded) => Some(RepAction::ShowExpanded),
            None => None,
        },
    );
    if matches!(out, Some(RepAction::CreateIssue | RepAction::AddToIssue)) {
        st.issue_sel = sel_text.filter(|s| !s.is_empty()).map(str::to_owned);
    }
    out
}

fn menu_rows(
    ui: &mut Ui,
    st: &mut State,
    entries: &[MenuEntry],
    has_selection: bool,
    has_response: bool,
    collaborator: bool,
) -> Option<RepAction> {
    let text = |label: &str| RichText::new(label).size(13.0);
    let mut out = None;
    for entry in entries {
        match *entry {
            Item(_, _, Needs::Response) if !has_response => {}
            Item(label, action, needs) => {
                let enabled = match needs {
                    Needs::Selection => has_selection,
                    Needs::Collaborator => collaborator,
                    Needs::Nothing | Needs::Response => true,
                };
                let button = egui::Button::new(text(label)).wrap_mode(egui::TextWrapMode::Extend);
                let mut response = ui.add_enabled(enabled, button);
                if needs == Needs::Collaborator {
                    response = response.on_disabled_hover_text(COLLABORATOR_OFF);
                }
                if response.clicked() {
                    ui.close();
                    out = Some(action);
                }
            }
            Sub(label, rows) => {
                let empty = !has_response
                    && rows
                        .iter()
                        .all(|r| matches!(r, Item(_, _, Needs::Response)));
                if !empty {
                    ui.menu_button(text(label), |ui| {
                        if let Some(a) =
                            menu_rows(ui, st, rows, has_selection, has_response, collaborator)
                        {
                            out = Some(a);
                        }
                    });
                }
            }
            Separator => {
                ui.separator();
            }
            // Burp offers it once the tab has a response.
            RecordIssue => match crate::manual_issue_ui::record_menu(ui, true, has_response) {
                Some(crate::manual_issue_ui::Pick::Create) => out = Some(RepAction::CreateIssue),
                Some(crate::manual_issue_ui::Pick::AddTo) => out = Some(RepAction::AddToIssue),
                None => {}
            },
            UrlEncodeSwitch => {
                if ui
                    .checkbox(&mut st.url_encode_live, text("URL-encode as you type"))
                    .clicked()
                {
                    ui.close();
                }
            }
        }
    }
    out
}

/// The tab strip's context menu (Zio9). Returns the command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabCommand {
    Rename,
    Close(CloseWhich),
    Duplicate,
    Reopen,
    View(TabView),
}

/// Burp's "Tab view settings" (#974): what the tab strip does when the tabs
/// do not fit on one row. Wrapped (more rows) is Burp's default; Scrolling
/// keeps one row that scrolls sideways.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TabView {
    #[default]
    Wrapped,
    Scrolling,
}

pub fn tab_menu(
    ui: &mut Ui,
    idx: usize,
    count: usize,
    can_reopen: bool,
    view: TabView,
) -> Option<TabCommand> {
    let mut out = None;
    let mut item = |ui: &mut Ui, label: &str, enabled: bool, cmd: TabCommand| {
        if ui
            .add_enabled(
                enabled,
                egui::Button::new(RichText::new(label).size(13.0))
                    .wrap_mode(egui::TextWrapMode::Extend),
            )
            .clicked()
        {
            ui.close();
            out = Some(cmd);
        }
    };
    ui.set_min_width(200.0);
    ui.spacing_mut().item_spacing.y = 0.0;
    ui.spacing_mut().button_padding.y = 4.0;
    item(ui, "Rename tab", true, TabCommand::Rename);
    item(ui, "Close tab", true, TabCommand::Close(CloseWhich::This));
    item(ui, "Duplicate tab", true, TabCommand::Duplicate);
    item(
        ui,
        "Close other tabs",
        count > 1,
        TabCommand::Close(CloseWhich::Others),
    );
    item(
        ui,
        "Close tabs to the left",
        idx > 0,
        TabCommand::Close(CloseWhich::Left),
    );
    item(
        ui,
        "Close tabs to the right",
        idx + 1 < count,
        TabCommand::Close(CloseWhich::Right),
    );
    ui.separator();
    item(ui, "Reopen closed tab", can_reopen, TabCommand::Reopen);
    ui.separator();
    // Burp's order and wording (captured from 2026.7.3, #974).
    ui.menu_button(RichText::new("Tab view settings").size(13.0), |ui| {
        for (v, label) in [
            (TabView::Scrolling, "Scrolling view"),
            (TabView::Wrapped, "Wrapped view"),
        ] {
            if ui.radio(view == v, label).clicked() {
                ui.close();
                out = Some(TabCommand::View(v));
            }
        }
    });
    out
}

/// Apply a tab command (from the menu of tab `idx`) to the shared tab list;
/// returns the new selection given the current one.
pub fn apply_tab_command(
    shared: &net::Shared,
    st: &mut State,
    sni: &mut std::collections::HashMap<u64, String>,
    idx: usize,
    selected: usize,
    cmd: TabCommand,
) -> usize {
    let mut reps = shared.repeaters.lock();
    let sel_id = reps.get(selected).map(|t| t.id);
    match cmd {
        TabCommand::View(v) => {
            st.tab_view = v;
            selected
        }
        TabCommand::Rename => {
            if let Some(t) = reps.get(idx) {
                st.renaming = Some((t.id, t.name.clone()));
            }
            selected
        }
        TabCommand::Close(which) => {
            let before: Vec<u64> = reps.iter().map(|t| t.id).collect();
            // #1131: each WebSocket tab's session, by tab id.
            let ws_of: std::collections::HashMap<u64, u64> = reps
                .iter()
                .filter_map(|t| t.ws.map(|s| (t.id, s)))
                .collect();
            let fallback = close_tabs(&mut reps, idx, which, &mut st.closed, || {
                shared.rep.new_tab_id()
            });
            // #972 review: a closed tab's "Override SNI" goes with it onto
            // the reopen stack (the newest entries, in closing order).
            let gone: Vec<u64> = before
                .into_iter()
                .filter(|id| !reps.iter().any(|t| t.id == *id))
                .collect();
            let n = gone.len().min(st.closed.len());
            let start = st.closed.len() - n;
            for (c, id) in st.closed[start..].iter_mut().zip(&gone[gone.len() - n..]) {
                c.sni = sni.get(id).cloned();
                c.ws_handshake = ws_of
                    .get(id)
                    .and_then(|s| webprobe_core::ws_repeater::session_by_id(shared, *s))
                    .map(|s| s.handshake.lock().clone());
            }
            // #1131: a closed WebSocket tab's session goes with it.
            for id in &gone {
                if let Some(s) = ws_of.get(id) {
                    webprobe_core::ws_repeater::forget(shared, *s);
                }
            }
            for id in &gone {
                sni.remove(id);
            }
            let at = sel_id
                .and_then(|id| reps.iter().position(|t| t.id == id))
                .unwrap_or(fallback);
            // A request still waiting for its answer has no tab to show it.
            // Its worker takes this lock second, so it is free by now.
            drop(reps);
            for id in &gone {
                shared.rep.cancel(*id);
            }
            at
        }
        TabCommand::Duplicate => {
            let id = shared.rep.new_tab_id();
            if let Some(name) = reps.get(idx).and_then(|t| sni.get(&t.id)).cloned() {
                sni.insert(id, name);
            }
            let src_ws = reps.get(idx).and_then(|t| t.ws);
            let at = duplicate_tab(&mut reps, idx, id);
            // #1131: a duplicated WebSocket tab gets a session of its own
            // (Burp's Clone), not the original's or none.
            if let Some(at) = at
                && let Some(src) =
                    src_ws.and_then(|s| webprobe_core::ws_repeater::session_by_id(shared, s))
            {
                reps[at].ws = Some(webprobe_core::ws_repeater::clone_session(shared, &src).id);
            }
            at.unwrap_or(selected)
        }
        TabCommand::Reopen => {
            let id = shared.rep.new_tab_id();
            if let Some(name) = st.closed.last().and_then(|c| c.sni.clone()) {
                sni.insert(id, name);
            }
            let ws = st.closed.last().and_then(|c| {
                c.ws_handshake
                    .clone()
                    .map(|h| (c.host.clone(), c.port, c.https, h))
            });
            let at = reopen_tab(&mut reps, &mut st.closed, id);
            // #1131: a reopened WebSocket tab is a WebSocket tab again.
            if let (Some(at), Some((host, port, tls, handshake))) = (at, ws) {
                reps[at].ws = Some(
                    webprobe_core::ws_repeater::new_session(
                        shared, &host, port, tls, &handshake, None,
                    )
                    .id,
                );
            }
            at.unwrap_or(selected)
        }
    }
}

// ====================== Repeater UI pieces ======================

/// The Repeater tab strip: click selects, double-click renames in place,
/// drag reorders, the cross closes, right-click opens Burp's tab menu, "+"
/// adds a tab.
/// The Repeater "+" menu (#973): New HTTP tab, New WebSocket tab, New tab
/// group, Reopen closed tab, Close all tabs.
fn plus_menu(app: &mut crate::App, ui: &mut Ui) {
    let item = |ui: &mut Ui, label: &str, enabled: bool| -> bool {
        ui.add_enabled(
            enabled,
            egui::Button::new(RichText::new(label).size(13.0))
                .wrap_mode(egui::TextWrapMode::Extend),
        )
        .clicked()
    };
    ui.set_min_width(180.0);
    if item(ui, "New HTTP tab", true) {
        ui.close();
        let id = app.shared.rep.new_tab_id();
        let mut reps = app.shared.repeaters.lock();
        reps.push(new_tab(id, "", 80, false, String::new()));
        app.repeater.sel = reps.len() - 1;
    }
    if item(ui, "New WebSocket tab...", true) {
        ui.close();
        app.rops.new_ws_url = Some("wss://".into());
    }
    let current = {
        let reps = app.shared.repeaters.lock();
        selected(app.repeater.sel, reps.len()).map(|i| reps[i].id)
    };
    let grouped = current.is_some_and(|t| {
        webprobe_core::send_group::group_of(&app.repeater.groups.groups, t).is_some()
    });
    if item(ui, "New tab group...", current.is_some() && !grouped) {
        ui.close();
        if let Some(tab) = current {
            let colour = webprobe_core::send_group::next_colour(&app.repeater.groups.groups);
            app.repeater.groups.dialog = Some(crate::repeater_groups::GroupDialog {
                group: None,
                tab,
                name: String::new(),
                colour,
            });
        }
    }
    ui.separator();
    let can_reopen = !app.rops.closed.is_empty();
    if item(ui, "Reopen closed tab", can_reopen) {
        ui.close();
        let sel = app.repeater.sel;
        app.repeater.sel = apply_tab_command(
            &app.shared,
            &mut app.rops,
            &mut app.repeater.sni,
            sel,
            sel,
            TabCommand::Reopen,
        );
    }
    let any = !app.shared.repeaters.lock().is_empty();
    if item(ui, "Close all tabs", any) {
        ui.close();
        app.repeater.sel = apply_tab_command(
            &app.shared,
            &mut app.rops,
            &mut app.repeater.sni,
            0,
            0,
            TabCommand::Close(CloseWhich::All),
        );
        // The closed tabs leave their groups, as on the tab strip.
        crate::repeater_groups::prune(app);
    }
}

/// The "New WebSocket tab" dialog: a ws:// or wss:// URL, then OK opens
/// the tab (not connected yet).
fn new_ws_dialog(app: &mut crate::App, ctx: &egui::Context) {
    let Some(mut url) = app.rops.new_ws_url.take() else {
        return;
    };
    let mut keep = true;
    let mut ok = false;
    let mut open = true;
    let (_, enter) = crate::dialog::window("New WebSocket tab")
        .resizable(false)
        .show_dialog_enter(ctx, &mut open, |ui| {
            ui.label("WebSocket URL (ws:// or wss://)");
            let r = ui.add(egui::TextEdit::singleline(&mut url).desired_width(320.0));
            let valid = ws_target(&url).is_some();
            ui.horizontal(|ui| {
                if ui.add_enabled(valid, egui::Button::new("OK")).clicked()
                    || (valid && r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    ok = true;
                }
                if ui.button("Cancel").clicked() {
                    keep = false;
                }
            });
        });
    // Enter with the keyboard outside the field: OK, the default button.
    if enter && open && keep && ws_target(&url).is_some() {
        ok = true;
    }
    if ok {
        match open_ws_tab(&app.shared, &url) {
            Ok(i) => app.repeater.sel = i,
            Err(e) => crate::feedback::toast(crate::feedback::Level::Error, e),
        }
        app.shared.wake();
    } else if keep && open {
        app.rops.new_ws_url = Some(url);
    }
}

/// The index of the selected Repeater tab among `len` tabs: the selection
/// clamped into the list, `None` when there are no tabs.
pub(crate) fn selected(sel: usize, len: usize) -> Option<usize> {
    len.checked_sub(1).map(|last| sel.min(last))
}

/// The glyph and size of a Repeater tab's close cross.
pub(crate) const CLOSE_CROSS: &str = "\u{00d7}";
pub(crate) const CLOSE_CROSS_SIZE: f32 = 16.0;

pub fn tab_strip(app: &mut crate::App, ui: &mut Ui) {
    let tabs: Vec<(u64, String)> = app
        .shared
        .repeaters
        .lock()
        .iter()
        .map(|r| (r.id, r.name.clone()))
        .collect();
    let n = tabs.len();
    let can_reopen = !app.rops.closed.is_empty();
    let view = app.rops.tab_view;
    let mut cmd: Option<(usize, TabCommand)> = None;
    let mut rects: Vec<egui::Rect> = Vec::with_capacity(n);
    let mut commit: Option<(u64, String)> = None;
    let mut cancel_rename = false;
    let strip = |ui: &mut Ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        for (i, (id, name)) in tabs.iter().enumerate() {
            let sel = app.repeater.sel == i;
            let dragging_this = app.rops.drag_from == Some(i);
            let frame = egui::Frame::NONE
                .fill(if sel {
                    theme::surface()
                } else {
                    theme::chrome()
                })
                .stroke(egui::Stroke::new(
                    1.0_f32,
                    if dragging_this {
                        theme::accent_strong()
                    } else {
                        theme::line()
                    },
                ))
                .inner_margin(egui::Margin::symmetric(8, 3));
            let inner = frame.show(ui, |ui| {
                ui.horizontal(|ui| {
                    let renaming = matches!(&app.rops.renaming, Some((rid, _)) if rid == id);
                    if renaming {
                        let focus_now = std::mem::take(&mut app.rops.rename_focus);
                        if let Some((_, buf)) = app.rops.renaming.as_mut() {
                            let r = ui.add(
                                egui::TextEdit::singleline(buf)
                                    .desired_width(110.0)
                                    .font(egui::FontId::proportional(12.5)),
                            );
                            if focus_now {
                                r.request_focus();
                            }
                            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                cancel_rename = true;
                            } else if r.lost_focus() {
                                commit = Some((*id, buf.clone()));
                            }
                        }
                    } else {
                        crate::repeater_groups::chip(ui, &app.repeater.groups.groups, *id);
                        let label = name.strip_prefix("Rep ").unwrap_or(name).to_string();
                        let l = ui.add(
                            egui::Label::new(
                                RichText::new(label.clone()).size(12.5).color(theme::ink()),
                            )
                            .sense(egui::Sense::click_and_drag()),
                        );
                        // A tab to accessibility / UI automation, not a plain label.
                        let selected = app.repeater.sel == i;
                        l.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::accesskit::Role::Tab,
                                true,
                                selected,
                                &label,
                            )
                        });
                        if l.clicked() {
                            app.repeater.sel = i;
                        }
                        if l.double_clicked() {
                            app.rops.renaming = Some((*id, name.clone()));
                            app.rops.rename_focus = true;
                        }
                        if l.drag_started() {
                            app.rops.drag_from = Some(i);
                        }
                        l.on_hover_text("Double-click to rename, drag to reorder")
                            .context_menu(|ui| {
                                if let Some(c) = tab_menu(ui, i, n, can_reopen, view) {
                                    cmd = Some((i, c));
                                }
                                // R-12: group items (add/remove/edit/send group).
                                crate::repeater_groups::menu_section(ui, app, i);
                            });
                    }
                    // Large enough to find at 100% zoom, in the ink colour on the
                    // selected tab and the dim ink on the others (#382).
                    let cross = if app.repeater.sel == i {
                        theme::ink()
                    } else {
                        theme::ink_dim()
                    };
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(CLOSE_CROSS)
                                    .size(CLOSE_CROSS_SIZE)
                                    .color(cross),
                            )
                            .frame(false)
                            .min_size(egui::vec2(18.0, 18.0)),
                        )
                        .on_hover_text("Close tab")
                        .clicked()
                    {
                        cmd = Some((i, TabCommand::Close(CloseWhich::This)));
                    }
                });
            });
            rects.push(inner.response.rect);
        }
        // Burp's "+" opens a menu of tab actions (#973).
        ui.menu_button(RichText::new("+").size(14.0), |ui| {
            plus_menu(app, ui);
        })
        .response
        .on_hover_text("New tab and tab actions");
    };
    match view {
        TabView::Wrapped => {
            ui.horizontal_wrapped(strip);
        }
        TabView::Scrolling => {
            egui::ScrollArea::horizontal()
                .id_salt("repeater_tab_strip")
                .show(ui, |ui| ui.horizontal(strip));
        }
    }
    new_ws_dialog(app, ui.ctx());
    if cancel_rename {
        app.rops.renaming = None;
    } else if let Some((id, name)) = commit {
        rename_tab(&mut app.shared.repeaters.lock(), id, &name);
        app.rops.renaming = None;
    }
    // Drag-and-drop reorder: drop on another tab (its own rect, not the
    // editor under it), as the top tool tabs do.
    if let Some(from) = app.rops.drag_from {
        let target = crate::widgets::tab_drag::strip_target(ui, &rects, from);
        if let Some((from, t)) =
            crate::widgets::tab_drag::release(ui, &mut app.rops.drag_from, target)
        {
            {
                let mut reps = app.shared.repeaters.lock();
                let sel_id = reps.get(app.repeater.sel).map(|r| r.id);
                move_tab(&mut reps, from, t);
                app.repeater.sel = sel_id
                    .and_then(|id| reps.iter().position(|r| r.id == id))
                    .unwrap_or(t);
            }
        }
    }
    if let Some((i, c)) = cmd {
        let closed_any = matches!(c, TabCommand::Close(_));
        if c == TabCommand::Rename {
            app.rops.rename_focus = true;
        }
        app.repeater.sel = apply_tab_command(
            &app.shared,
            &mut app.rops,
            &mut app.repeater.sni,
            i,
            app.repeater.sel,
            c,
        );
        if closed_any {
            crate::repeater_groups::prune(app);
        }
    }
}

/// Burp's Repeater settings menu (Zhe0), the items WebProbe implements.
pub fn settings_menu(ui: &mut Ui, app: &mut crate::App) {
    ui.set_min_width(300.0);
    ui.label(RichText::new("Repeater settings").strong().size(13.0));
    ui.separator();
    ui.checkbox(&mut app.repeater.update_cl, "Update Content-Length");
    crate::conversion_tags_ui::switch(app, ui, webprobe_core::conversion_tags::TagTool::Repeater);
    ui.menu_button("Follow redirections", |ui| {
        for m in FollowMode::ALL {
            if ui.radio(app.rops.follow == m, m.label()).clicked() {
                app.rops.follow = m;
                ui.close();
            }
        }
    });
    ui.checkbox(
        &mut app.rops.process_cookies,
        "Process cookies in redirections",
    );
}

/// The selected tab's request, target service and response.
pub fn current_tab(app: &crate::App) -> Option<(String, Service, Option<Vec<u8>>)> {
    let reps = app.shared.repeaters.lock();
    let r = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1)))?;
    let service = Service::of_tab(&r.host, r.port, r.https)?;
    Some((r.request.clone(), service, r.response.clone()))
}

fn selected_tab_id(app: &crate::App) -> Option<u64> {
    let reps = app.shared.repeaters.lock();
    selected(app.repeater.sel, reps.len()).map(|i| reps[i].id)
}

/// The response belongs to the terminal wire hop, not necessarily the
/// request still shown in the editor. History navigation uses the same index.
fn redirect_source(app: &crate::App) -> Option<(String, Service, Option<Vec<u8>>)> {
    let reps = app.shared.repeaters.lock();
    let r = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1)))?;
    let (req, service) = if let Some(Some(source)) = r.response_sources.get(r.hist_pos) {
        (
            source.request.clone(),
            Service::new(
                &source.service.host,
                source.service.port,
                source.service.secure,
            ),
        )
    } else {
        (
            r.request.clone(),
            Service::of_tab(&r.host, r.port, r.https)?,
        )
    };
    Some((req, service, r.response.clone()))
}

/// Whether the shown response can be followed (Burp shows the "Follow
/// redirection" button only then).
pub fn can_follow(app: &crate::App) -> bool {
    redirect_source(app).is_some_and(|(req, svc, resp)| {
        resp.is_some_and(|r| {
            next_redirect_with(&net::redirections(&app.shared), &req, &svc, &r, false).is_some()
        })
    })
}

/// "Follow redirection": load the follow-up request into the tab and point
/// the target at it. The caller sends it.
pub fn load_redirect(app: &mut crate::App) -> bool {
    let Some((req, svc, Some(resp))) = redirect_source(app) else {
        return false;
    };
    let Some((next, next_req)) = next_redirect_with(
        &net::redirections(&app.shared),
        &req,
        &svc,
        &resp,
        app.rops.process_cookies,
    ) else {
        return false;
    };
    // The server chose the Location: with the switch on, nothing in this
    // request may be read as a tag when it is sent.
    let next_req = if webprobe_core::conversion_tags::switched_on(
        &app.shared,
        webprobe_core::conversion_tags::TagTool::Repeater,
    ) {
        String::from_utf8_lossy(&webprobe_core::conversion_tags::escape(next_req.as_bytes()))
            .into_owned()
    } else {
        next_req
    };
    let mut reps = app.shared.repeaters.lock();
    let Some(i) = selected(app.repeater.sel, reps.len()) else {
        return false;
    };
    let t = &mut reps[i];
    t.request = next_req;
    t.host = next.host;
    t.port = next.port;
    t.https = next.https;
    true
}

/// The selected tab as a history-shaped entry (scanner, sequencer).
pub fn tab_entry(app: &crate::App) -> Option<net::HistEntry> {
    let (req, svc, resp) = current_tab(app)?;
    let req = wire_of(app, &req);
    let parts = util::parse_http(&req);
    let status = resp
        .as_deref()
        .map(|r| {
            util::parse_http(r)
                .first
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string()
        })
        .unwrap_or_default();
    Some(net::HistEntry {
        method: parts.method.clone(),
        host: svc.host.clone(),
        port: svc.port,
        https: svc.https,
        path: request_path(&parts.path).to_string(),
        status,
        resp_len: resp.as_ref().map(|r| r.len()).unwrap_or(0),
        req_raw: req.into(),
        resp_raw: resp.map(Into::into),
        ts: util::now_secs(),
        ..Default::default()
    })
}

/// The bytes behind the selected tab's request text `req`: its own binary
/// body, whatever another tab with the same text holds.
fn wire_of(app: &crate::App, req: &str) -> Vec<u8> {
    match selected_tab_id(app) {
        Some(tab) => app.repeater.wire(tab, req),
        None => util::restore_binary_body(req.as_bytes()),
    }
}

/// Store the selected tab's exchange in the Organizer; false with no tab.
pub(crate) fn tab_to_organizer(app: &crate::App) -> bool {
    let (name, request, response, host, port, https) = {
        let reps = app.shared.repeaters.lock();
        let Some(tab) = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1))) else {
            return false;
        };
        // A tab with no usable target keeps its Host header as the only hint.
        let (host, port, https) = Service::of_tab(&tab.host, tab.port, tab.https)
            .map_or((String::new(), 80, false), |s| (s.host, s.port, s.https));
        (
            tab.request.lines().next().unwrap_or_default().to_string(),
            app.repeater.wire(tab.id, &tab.request),
            tab.response.clone().unwrap_or_default(),
            host,
            port,
            https,
        )
    };
    let organizer_slot = app.shared.organizer();
    let mut org = organizer_slot.lock();
    let service = (host.as_str(), port, https);
    let id = org.add_exchange(&name, "", &request, &response, util::now_secs(), service);
    org.set_tool(id, "Repeater");
    true
}

/// #1334: where an editor selection sits in the request bytes, as one byte
/// range. The editor hands over the selected text, not its offsets, so the
/// range is its first occurrence (the same rule the extension menu context
/// uses), with the editor's line breaks matched as the request's CRLF.
/// Empty when the text is not found.
pub(crate) fn selection_marks(request: &[u8], sel: &str) -> Vec<(usize, usize)> {
    let crlf = sel.replace("\r\n", "\n").replace('\n', "\r\n");
    for want in [crlf.as_str(), sel] {
        if !want.is_empty()
            && let Some(at) = util::find_sub(request, want.as_bytes())
        {
            return vec![(at, at + want.len())];
        }
    }
    Vec::new()
}

/// Run a request-menu action that needs no ui.rs helper. Returns false for
/// the ones ui.rs handles itself (active scan, Intruder, Repeater, follow).
pub fn apply_action(app: &mut crate::App, ctx: &egui::Context, action: RepAction) -> bool {
    use crate::feedback::{Level, toast};
    use crate::nav::Tab;
    let Some((req, svc, resp)) = current_tab(app).or_else(|| {
        // Editing needs no target: a new, empty tab takes these too.
        matches!(
            action,
            RepAction::PasteUrl
                | RepAction::PasteFromFile
                | RepAction::InsertCollaboratorPayload
                | RepAction::SaveSelection
                | RepAction::CopySelection
                | RepAction::ConvertSelection(_)
                | RepAction::WrapTag(_)
                | RepAction::ShowExpanded
        )
        .then(|| {
            let reps = app.shared.repeaters.lock();
            let tab = reps.get(app.repeater.sel.min(reps.len().saturating_sub(1)));
            let request = tab.map(|t| t.request.clone()).unwrap_or_default();
            (request, Service::new("", 80, false), None)
        })
    }) else {
        toast(Level::Warn, "The Repeater tab has no request with a target");
        return true;
    };
    match action {
        RepAction::CreateIssue | RepAction::AddToIssue => {
            if let Some(e) = tab_entry(app) {
                let pick = if action == RepAction::CreateIssue {
                    crate::manual_issue_ui::Pick::Create
                } else {
                    crate::manual_issue_ui::Pick::AddTo
                };
                let req = e.req_raw.to_vec();
                // #1334: the editor's selection is the evidence's highlight.
                let marks = app
                    .rops
                    .issue_sel
                    .take()
                    .map(|s| selection_marks(&req, &s))
                    .unwrap_or_default();
                crate::manual_issue_ui::open_for_entry_marked(
                    app,
                    pick,
                    &e,
                    &req,
                    e.resp_raw.as_deref(),
                    &marks,
                );
            }
        }
        RepAction::PassiveScan => {
            if let Some(e) = tab_entry(app) {
                let issues = crate::scan::passive_check_for(&app.shared, &e);
                let n = issues.len();
                crate::scan::add_passive_issues(&app.shared, issues);
                toast(
                    Level::Info,
                    webprobe_core::util::plurals(format!("Passive scan done: {n} issue(s)")),
                );
            }
        }
        RepAction::ToSequencer => {
            if let Some(e) = tab_entry(app) {
                app.sequencer.requests.push(e);
                app.sequencer.req_sel = Some(app.sequencer.requests.len() - 1);
                app.tab = Tab::Sequencer;
            }
        }
        RepAction::ToComparerRequest => {
            app.comparer.push_bytes(&wire_of(app, &req));
            toast(Level::Success, "Sent to Comparer");
        }
        RepAction::ToComparerResponse => {
            app.comparer.push_bytes(resp.as_deref().unwrap_or_default());
            toast(Level::Success, "Sent to Comparer");
        }
        RepAction::ToDecoder => {
            app.decoder.input = wire_of(app, &req);
            app.tab = Tab::Decoder;
        }
        RepAction::ToOrganizer => {
            tab_to_organizer(app);
            toast(Level::Success, "Sent to Organizer");
        }
        RepAction::ChangeMethod => {
            let mut reps = app.shared.repeaters.lock();
            if let Some(i) = selected(app.repeater.sel, reps.len()) {
                let changed = toggle_request_method(&reps[i].request);
                reps[i].request = changed;
            }
        }
        RepAction::BodyEncoding(to) => {
            // Burp-style boundary: WebKit prefix and 16 random characters.
            let boundary = {
                use rand::{Rng, distributions::Alphanumeric};
                let tail: String = rand::thread_rng()
                    .sample_iter(&Alphanumeric)
                    .take(16)
                    .map(char::from)
                    .collect();
                format!("----WebKitFormBoundary{tail}")
            };
            let mut reps = app.shared.repeaters.lock();
            let Some(i) = selected(app.repeater.sel, reps.len()) else {
                return true;
            };
            let binary = util::binary_body_of(reps[i].request.as_bytes()).is_some();
            match convert_body_encoding(&reps[i].request, to, &boundary).filter(|_| !binary) {
                Some(changed) => reps[i].request = changed,
                None => toast(
                    Level::Info,
                    "The request has no text body of parameters to convert",
                ),
            }
        }
        RepAction::ConvertBody(to) => {
            let mut reps = app.shared.repeaters.lock();
            if let Some(i) = selected(app.repeater.sel, reps.len()) {
                crate::convert_body_ui::apply(&mut reps[i].request, to);
            }
        }
        RepAction::GuessParameters => {
            if let Some(e) = tab_entry(app) {
                let raw = util::restore_binary_body(&e.req_raw);
                app.eng.guess.open_for(e.https, &e.host, e.port, &raw);
            }
        }
        RepAction::SmugglingProbe => {
            if let Some(e) = tab_entry(app) {
                let raw = util::restore_binary_body(&e.req_raw);
                app.eng.smuggling.open_for(e.https, &e.host, e.port, &raw);
            }
        }
        RepAction::ConvertSelection(transform) => {
            let sel = app.repeater.req_pane.sel;
            let mut text = req;
            let converted =
                sel.and_then(|s| crate::msgpane::transform_selection(&mut text, s, transform));
            match (converted, selected_tab_id(app)) {
                (Some(new_sel), Some(tab)) => {
                    if let Some(t) = app.shared.repeaters.lock().iter_mut().find(|t| t.id == tab) {
                        t.request = text.clone();
                    }
                    app.repeater.capture_body(tab, &text);
                    app.repeater.req_pane.sel = Some(new_sel);
                }
                _ => toast(Level::Warn, "Select text that can be converted first"),
            }
        }
        RepAction::WrapTag(op) => {
            let sel = app.repeater.req_pane.sel;
            match (selected_text(&req, sel), selected_tab_id(app)) {
                (Some(chosen), Some(tab)) => {
                    let tagged = webprobe_core::conversion_tags::wrap(op, &chosen);
                    let (text, new_sel) = insert_at(&req, sel, &tagged);
                    if let Some(t) = app.shared.repeaters.lock().iter_mut().find(|t| t.id == tab) {
                        t.request = text.clone();
                    }
                    app.repeater.capture_body(tab, &text);
                    app.repeater.req_pane.sel = Some(new_sel);
                }
                _ => toast(Level::Warn, "Select the text to put in a tag first"),
            }
        }
        RepAction::ShowExpanded => {
            crate::conversion_tags_ui::show_expanded(ctx, &req, app.repeater.update_cl);
        }
        RepAction::InsertCollaboratorPayload => {
            if webprobe_core::tool_settings::get(&app.shared).collaborator_off {
                toast(Level::Warn, COLLABORATOR_OFF);
            } else if let Some(tab) = selected_tab_id(app) {
                let payload = app.collab_state.lock().generate_payload();
                let sel = app.repeater.req_pane.sel;
                replace_in_request(app, tab, sel, &payload.dns_name);
            }
        }
        RepAction::RequestInBrowser => {
            if let Some(mut e) = tab_entry(app) {
                e.req_raw = util::restore_binary_body(&e.req_raw).into();
                let id = net::offer_browser_request(&app.shared, e);
                app.hist.browser_url = Some((
                    "Request in browser".into(),
                    net::browser_link(&app.shared, &format!("/repeat/tool/{id}")),
                ));
            }
        }
        RepAction::AddToSiteMap => {
            if let Some(mut e) = tab_entry(app) {
                e.req_raw = util::restore_binary_body(&e.req_raw).into();
                webprobe_core::ext_calls::site_map_add(&app.shared, e);
                app.target.map_cache_len = usize::MAX;
                toast(Level::Success, "Added to the site map");
            }
        }
        RepAction::CopySelection => {
            if let Some(s) = selected_text(&req, app.repeater.req_pane.sel) {
                ctx.copy_text(s);
            }
        }
        RepAction::CopyPrettified => {
            ctx.copy_text(crate::msgpane::prettified(&req, app.repeater.req_pane.sel));
        }
        RepAction::SaveSelection => match selected_text(&req, app.repeater.req_pane.sel) {
            Some(s) => crate::save_as::ask(vec![("selection.txt".into(), s.into_bytes())]),
            None => toast(Level::Warn, "Select the text to save first"),
        },
        RepAction::PasteFromFile => {
            if let Some(tab) = selected_tab_id(app) {
                ctx.data_mut(|d| d.insert_temp(paste_tab_id(), tab));
                crate::file_chooser::open_save(
                    ctx,
                    PASTE_CHOOSER,
                    crate::save_dir::default_dir(),
                    "",
                );
            }
        }
        RepAction::SaveHistory => {
            let history = app
                .shared
                .repeaters
                .lock()
                .get(app.repeater.sel)
                .map(|t| (t.id, t.history.clone()));
            match history {
                Some((id, history)) if !history.is_empty() => {
                    let name = format!("repeater-{id}-history-{}.txt", util::now_secs());
                    crate::save_as::ask(vec![(name, history_dump(&history))]);
                }
                _ => toast(Level::Info, "This tab has sent nothing yet"),
            }
        }
        RepAction::PasteUrl => {
            app.rops.paste_url_pending = Some(std::time::Instant::now());
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
        RepAction::CopyUrl => ctx.copy_text(request_url(&req, &svc)),
        RepAction::CopyCurl => ctx.copy_text(curl_for_tab(&req, &svc)),
        RepAction::CopyPython => ctx.copy_text(python_for_tab(&req, &svc)),
        RepAction::CopyRaw => ctx.copy_text(req.clone()),
        RepAction::BothToComparer => {
            app.comparer.push_pair(
                &crate::util::restore_binary_body(req.as_bytes()),
                resp.as_deref().unwrap_or_default(),
            );
            toast(Level::Success, "Request and response sent to Comparer");
        }
        RepAction::CompareWithPrevious => {
            // The tab's send history ends with the current exchange; the one
            // before it is the previous response.
            let previous = app
                .shared
                .repeaters
                .lock()
                .get(app.repeater.sel)
                .and_then(|t| previous_response(&t.history));
            match previous {
                Some(prev) => {
                    app.comparer
                        .push_pair(&prev, resp.as_deref().unwrap_or_default());
                    app.tab = Tab::Comparer;
                    toast(
                        Level::Success,
                        "Previous and current response sent to Comparer",
                    );
                }
                None => toast(
                    Level::Info,
                    "This tab has no earlier response to compare with",
                ),
            }
        }
        RepAction::CompareRequestWithPrevious => {
            let previous = app
                .shared
                .repeaters
                .lock()
                .get(app.repeater.sel)
                .and_then(|t| previous_request(&t.history));
            match previous {
                Some(prev) => {
                    app.comparer.push_pair(&prev, &wire_of(app, &req));
                    app.tab = Tab::Comparer;
                    toast(
                        Level::Success,
                        "Previous and current request sent to Comparer",
                    );
                }
                None => toast(
                    Level::Info,
                    "This tab has no earlier request to compare with",
                ),
            }
        }
        RepAction::SaveItem => {
            let id = app
                .shared
                .repeaters
                .lock()
                .get(app.repeater.sel)
                .map(|t| t.id)
                .unwrap_or(0);
            let name = format!("repeater-{id}-{}.http", util::now_secs());
            let mut bytes = wire_of(app, &req);
            bytes.extend_from_slice(b"\r\n\r\n");
            bytes.extend_from_slice(resp.as_deref().unwrap_or_default());
            // #1702: ask where; nothing is written until a path is chosen.
            crate::save_as::ask(vec![(name, bytes)]);
        }
        RepAction::ActiveScan
        | RepAction::ToIntruder
        | RepAction::ToRepeater
        | RepAction::FindReferences
        | RepAction::DiscoverContent
        | RepAction::ScheduleTask
        | RepAction::CsrfPoc
        | RepAction::GraphqlOperations => return false,
    }
    true
}

/// "Paste URL as request" second half: the clipboard text arrives as a
/// paste event the frame after RequestPaste. Consumed here, before the
/// editor could insert it.
pub fn poll_paste_url(app: &mut crate::App, ui: &mut Ui) {
    let Some(since) = app.rops.paste_url_pending else {
        return;
    };
    let pasted: Option<String> = ui.input_mut(|i| {
        let pos = i
            .events
            .iter()
            .position(|e| matches!(e, egui::Event::Paste(_)))?;
        match i.events.remove(pos) {
            egui::Event::Paste(t) => Some(t),
            _ => None,
        }
    });
    let Some(text) = pasted else {
        // An empty clipboard sends no paste event at all: give up after a
        // second so a later Ctrl+V is not taken for a URL.
        if since.elapsed() > std::time::Duration::from_secs(1) {
            app.rops.paste_url_pending = None;
            crate::feedback::toast(crate::feedback::Level::Warn, "The clipboard holds no text");
        } else {
            ui.ctx().request_repaint();
        }
        return;
    };
    app.rops.paste_url_pending = None;
    let keep_alive = webprobe_core::scan_config::keep_alive(&app.shared);
    match paste_url_as_request(&text, keep_alive) {
        Ok((svc, req)) => {
            let mut reps = app.shared.repeaters.lock();
            // No tab to paste into: the request opens as a new one.
            let i = match selected(app.repeater.sel, reps.len()) {
                Some(i) => i,
                None => {
                    drop(reps);
                    let id = app.shared.rep.new_tab_id();
                    let tab = new_tab(id, &svc.host, svc.port, svc.https, req);
                    app.shared.repeaters.lock().push(tab);
                    app.repeater.sel = 0;
                    return;
                }
            };
            let t = &mut reps[i];
            t.request = req;
            t.host = svc.host;
            t.port = svc.port;
            t.https = svc.https;
            t.response = None;
            t.result_line.clear();
        }
        Err(e) => crate::feedback::toast(crate::feedback::Level::Warn, e),
    }
}

// ====================== P-06 Intercept table and overflow menu ======================

/// A held message as the intercept table shows it, one cell per
/// INTERCEPT_COLUMNS entry. Parses the message, so only the rows in view
/// ask for it.
fn held_cells(i: &net::InterceptItem, listener: u16) -> Vec<String> {
    // The message as a history row, for the columns history derives
    // the same way (Params, MIME type, Extension, Title, Cookies).
    let mut row = net::HistEntry {
        host: i.host.clone(),
        port: i.port,
        ..Default::default()
    };
    let (kind, dir, method, url, status, tls) = match i.kind {
        net::InterceptKind::Request { https } => {
            let parts = util::parse_http(i.edited.as_bytes());
            let svc = Service::new(&i.host, i.port, https);
            row.req_raw = i.edited.as_bytes().to_vec().into();
            row.path = request_path(&parts.path).to_string();
            (
                "HTTP",
                "\u{2192} Request",
                parts.method.clone(),
                format!("{}{}", svc.origin(), request_path(&parts.path)),
                String::new(),
                https,
            )
        }
        net::InterceptKind::Response { https } => {
            let parts = util::parse_http(i.edited.as_bytes());
            let svc = Service::new(&i.host, i.port, https);
            row.resp_raw = Some(i.edited.as_bytes().to_vec().into());
            row.req_raw = format!("{} {} HTTP/1.1\r\n\r\n", i.method, i.url)
                .into_bytes()
                .into();
            (
                "HTTP",
                "\u{2190} Response",
                i.method.clone(),
                if i.url.is_empty() {
                    svc.origin()
                } else {
                    i.url.clone()
                },
                parts
                    .status
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string(),
                https,
            )
        }
        net::InterceptKind::WebSocket { to_server } => (
            "WS",
            if to_server {
                "\u{2192} To server"
            } else {
                "\u{2190} To client"
            },
            String::new(),
            i.host.clone(),
            String::new(),
            false,
        ),
    };
    let http = !matches!(i.kind, net::InterceptKind::WebSocket { .. });
    let (params, extension, title, cookies) = if http {
        net::derive_history_fields(&row)
    } else {
        (false, String::new(), String::new(), String::new())
    };
    let mime = if row.resp_raw.is_some() {
        crate::history_filter::HistoryFilter::burp_mime_of(&row).to_string()
    } else {
        String::new()
    };
    let tick = |on: bool| {
        if on {
            "\u{2713}".to_string()
        } else {
            String::new()
        }
    };
    vec![
        crate::timefmt::time_of_day(i.ts),
        kind.to_string(),
        dir.to_string(),
        i.host.clone(),
        method,
        url,
        status,
        i.edited.len().to_string(),
        // IP, the response timers, WebSocket ID and Notes: not known
        // for a held message yet.
        String::new(),
        tick(tls),
        listener.to_string(),
        tick(http && params),
        mime,
        extension,
        title,
        cookies,
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    ]
}

/// The layout Burp's intercept table starts with.
fn intercept_layout() -> crate::table::TableState {
    crate::table::TableState {
        hidden: INTERCEPT_COLUMNS.iter().map(|(_, on)| *on).collect(),
        ..Default::default()
    }
}

/// The intercept bar's overflow (Burp's "Options" button, Zube): the
/// intercept table's columns as checkboxes and "Restore default layout".
pub fn intercept_options_menu(ui: &mut Ui, st: &mut State) {
    ui.set_min_width(200.0);
    for (k, (name, _)) in INTERCEPT_COLUMNS.iter().enumerate() {
        let mut on = st.intercept_cols.is_visible(k);
        if ui.checkbox(&mut on, *name).changed() {
            // Keep at least one column.
            let shown = &mut st.intercept_cols.hidden;
            if on || shown.iter().filter(|c| **c).count() > 1 {
                shown[k] = on;
            }
        }
    }
    ui.separator();
    if ui.button("Restore default layout").clicked() {
        st.intercept_cols = intercept_layout();
        ui.close();
    }
}

const ROW_H: f32 = 20.0;

/// The selected row's fill, or the zebra stripe of row `n`.
fn row_fill(ui: &Ui, n: usize, selected: bool) {
    let rect = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), ROW_H));
    if selected {
        ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
    } else if n % 2 == 1 {
        ui.painter().rect_filled(rect, 0.0, theme::zebra());
    }
}

/// The intercepted-messages table over `ids`, the held messages in queue
/// order; clicking a row selects it.
pub fn intercept_table(
    ui: &mut Ui,
    shared: &net::Shared,
    st: &mut State,
    ids: &[u64],
    height: f32,
) {
    use crate::table;
    let cols: Vec<table::Column> = INTERCEPT_COLUMNS
        .iter()
        .map(|(name, _)| {
            let width = match *name {
                "URL" => 360.0,
                "Time" => 80.0,
                "Direction" => 100.0,
                "Host" => 160.0,
                "Listener port" => 90.0,
                "Status code" => 80.0,
                "Title" | "Cookies" => 140.0,
                "MIME type" | "Extension" => 74.0,
                "Start response timer" | "End response timer" => 130.0,
                "WebSocket ID" => 96.0,
                _ => 64.0,
            };
            table::Column::new(*name, width)
        })
        .collect();
    let listener = shared
        .listen
        .proxy_port
        .load(std::sync::atomic::Ordering::SeqCst);
    let rows: Vec<(usize, u64)> = ids.iter().copied().enumerate().collect();
    let State {
        intercept_cols: state,
        intercept_sel: selected,
        ..
    } = st;
    table::keyboard_select(ui.ctx(), &rows, selected, state, 10, |r| r.1);
    let view = state.view();
    let left = egui::Margin {
        left: 14,
        ..Default::default()
    };
    egui::Frame::NONE.inner_margin(left).show(ui, |ui| {
        table::table_body(
            ui,
            "intercept_rows",
            &cols,
            &rows,
            state,
            ROW_H,
            height,
            &mut |&(n, id), ui| {
                // Forwarded since the frame began: an empty row for a frame.
                let texts = {
                    let queue = shared.intercept.queue.lock();
                    queue
                        .get(n)
                        .filter(|i| i.id == id)
                        .or_else(|| queue.iter().find(|i| i.id == id))
                        .map(|i| held_cells(i, listener))
                        .unwrap_or_default()
                };
                let sel = *selected == Some(id);
                row_fill(ui, n, sel);
                let cells: Vec<_> = texts
                    .into_iter()
                    .enumerate()
                    .map(|(k, t)| (k, t, Some(theme::ink())))
                    .collect();
                let resp = ui
                    .horizontal(|ui| table::cells(ui, &cols, &view, ROW_H, &cells))
                    .response
                    .interact(egui::Sense::click());
                row_a11y(&resp, sel, &view, &cells);
                resp.context_menu(table::copy_menu);
                if resp.clicked() {
                    *selected = Some(id);
                }
            },
        );
    });
}

/// One accessibility node for the whole row, labelled with its visible
/// cells, so a screen reader or an AT-SPI client (egui-mcp) can name and
/// target a row and not only its cells (#626).
fn row_a11y(
    resp: &egui::Response,
    selected: bool,
    view: &crate::table::TableState,
    cells: &[Cell],
) {
    resp.widget_info(|| {
        let label = cells
            .iter()
            .filter(|(k, t, _)| view.is_visible(*k) && !t.is_empty())
            .map(|(_, t, _)| t.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        egui::WidgetInfo::selected(egui::accesskit::Role::Row, true, selected, &label)
    });
}

// ====================== B-09 WebSockets history ======================

/// The URL a WebSocket connection was opened on, from its upgrade request:
/// Burp's URL column shows the whole URL, not only the host. `tls` is known
/// only while the connection is live; without it an origin-form request
/// gives `host/path` with no scheme. `None` when the request has no target.
fn ws_url(host: &str, upgrade_request: &str, tls: Option<bool>) -> Option<String> {
    let target = upgrade_request.lines().next()?.split_whitespace().nth(1)?;
    if crate::util::is_absolute_url(target) {
        return Some(target.to_string());
    }
    let authority = upgrade_request
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("host")
                .then(|| value.trim().to_string())
        })
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| host.to_string());
    let scheme = match tls {
        Some(true) => "https://",
        Some(false) => "http://",
        None => "",
    };
    Some(format!("{scheme}{authority}{target}"))
}

/// The upgrade exchange of one connection as text: the request head, then
/// the response head. `parts` are (kind, text) with kind "request" or
/// "response", as the proxy records them.
fn ws_handshake_text(parts: &[(String, String)]) -> String {
    let part = |kind: &str| {
        parts
            .iter()
            .find(|(k, _)| k == kind)
            .map(|(_, text)| text.trim_end().to_string())
    };
    match (part("request"), part("response")) {
        (None, None) => "The handshake of this connection is no longer in the history.".into(),
        (request, response) => format!(
            "{}\n\n{}",
            request.unwrap_or_else(|| "(no upgrade request recorded)".into()),
            response.unwrap_or_else(|| "(no upgrade response recorded)".into())
        ),
    }
}

/// One WebSockets history cell as a sort key: numbers sort as numbers.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum WsSortKey {
    Number(u64),
    Text(String),
}

/// The sort key of `e` for table column `col` (#, URL, Direction, Edited,
/// Length, Opcode, Time).
fn ws_sort_key(e: &net::WsEntry, col: usize, edited: bool) -> WsSortKey {
    match col {
        0 => WsSortKey::Number(e.id),
        1 => WsSortKey::Text(e.host.to_ascii_lowercase()),
        2 => WsSortKey::Text(ws_direction_label(&e.direction).to_string()),
        3 => WsSortKey::Number(u64::from(edited)),
        4 => WsSortKey::Number(e.payload.len() as u64),
        5 => WsSortKey::Text(e.opcode.clone()),
        _ => WsSortKey::Number(e.ts),
    }
}

/// The built-in WebSockets history columns, with their first widths.
const WS_COLUMNS: [(&str, f32); 7] = [
    ("#", 56.0),
    ("URL", 260.0),
    ("Direction", 110.0),
    ("Edited", 60.0),
    ("Length", 70.0),
    ("Opcode", 70.0),
    ("Time", 80.0),
];

/// A cell of `table::cells`: column, text, colour.
type Cell = (usize, String, Option<egui::Color32>);

/// The table of `st.ws_rows`. `extra` is the Bambda column's cell for a
/// message, when there is one.
fn ws_table(
    ui: &mut Ui,
    shared: &std::sync::Arc<net::Shared>,
    st: &mut State,
    cols: &[crate::table::Column],
    height: f32,
    extra: &dyn Fn(u64) -> Option<Cell>,
) {
    use crate::table;
    let history = &shared.ws.history;
    let State {
        ws_cols: state,
        ws_sel: selected,
        ws_rows,
        ws_urls: urls,
        ..
    } = st;
    let rows: &[(usize, u64)] = ws_rows;
    table::keyboard_select(ui.ctx(), rows, selected, state, 10, |r| r.1);
    state.empty_message = Some(
        if history.is_empty() {
            "No WebSocket messages yet."
        } else {
            "No messages match the filter."
        }
        .into(),
    );
    let view = state.view();
    let sorted = (state.sort_col, state.sort_asc);
    table::table_body(
        ui,
        "ws_hist_rows",
        cols,
        rows,
        state,
        ROW_H,
        height,
        &mut |&(n, id), ui| {
            // Only the rows in view are fetched.
            let Some(e) = history.row(id) else {
                return;
            };
            let sel = *selected == Some(e.id);
            row_fill(ui, n, sel);
            let ink = Some(theme::ink());
            let direction = if e.direction == "client -> server" {
                Some(theme::accent())
            } else {
                ink
            };
            let edited = if shared.ws.edited.lock().contains(&e.id) {
                "\u{2713}"
            } else {
                ""
            };
            let mut cells: Vec<Cell> = vec![
                (0, e.id.to_string(), ink),
                (1, urls.get(&e.socket).unwrap_or(&e.host).clone(), ink),
                (2, ws_direction_label(&e.direction).to_string(), direction),
                (3, edited.to_string(), ink),
                (4, e.payload.len().to_string(), ink),
                (5, e.opcode.clone(), ink),
                (6, crate::timefmt::time_of_day(e.ts), ink),
            ];
            cells.extend(extra(e.id));
            let resp = ui
                .horizontal(|ui| table::cells(ui, cols, &view, ROW_H, &cells))
                .response
                .interact(egui::Sense::click());
            row_a11y(&resp, sel, &view, &cells);
            if resp.clicked() {
                *selected = Some(e.id);
            }
            // Right-click: Send to Repeater, and the items Montoya
            // extensions add for a WebSocket message.
            resp.context_menu(|ui| {
                if ui.button("Send to Repeater").clicked() {
                    send_ws_to_repeater(shared, &e);
                    ui.close();
                }
                let ctx = crate::ext_menu::ws_menu_context(shared, &e);
                crate::ext_menu::ws_editor_item(ui, shared, &ctx);
                crate::ext_menu::submenu(ui, shared, &ctx, None);
                ui.separator();
                table::copy_menu(ui);
            });
        },
    );
    let now = (state.sort_col, state.sort_asc);
    if now != sorted {
        if now.0 >= WS_COLUMNS.len() {
            // A Bambda column does not sort.
            (state.sort_col, state.sort_asc) = sorted;
        } else if now == (sorted.0, true) {
            // Ascending, then descending, then back to arrival order.
            state.sort_col = usize::MAX;
        }
        ui.ctx().request_repaint();
    }
}

/// Proxy > WebSockets history: filter bar, table (#, URL, Direction,
/// Edited, Length, Opcode, Time) and the selected message below.
pub fn ws_history_view(app: &mut crate::App, ui: &mut Ui) {
    let shared = app.shared.clone();
    let history = &shared.ws.history;
    app.bambdas.ensure_loaded();
    let scope = |host: &str| {
        burp_in_scope(&shared, &format!("http://{host}/"))
            || burp_in_scope(&shared, &format!("https://{host}/"))
    };
    let st = &mut app.rops;
    // Filter bar, as Burp's "Filter settings: ..." strip.
    let f = st.ws_filter.clone();
    let mut summary = Vec::new();
    if f.hide_incoming {
        summary.push("hiding incoming");
    }
    if f.hide_outgoing {
        summary.push("hiding outgoing");
    }
    if f.in_scope_only {
        summary.push("in-scope only");
    }
    if f.hide_control {
        summary.push("hiding control frames");
    }
    ui.horizontal(|ui| {
        ui.add_space(6.0);
        let text = if summary.is_empty() && f.term.is_empty() {
            "Filter settings: Showing all items".to_string()
        } else {
            format!("Filter settings: {}", summary.join("; "))
        };
        if ui
            .add(
                egui::Button::new(RichText::new(text).size(12.5).color(theme::ink_dim()))
                    .frame(false),
            )
            .clicked()
        {
            st.ws_filter_open = !st.ws_filter_open;
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(6.0);
            ui.checkbox(&mut st.ws_filter.negative, "Negative");
            ui.checkbox(&mut st.ws_filter.regex, "Regex");
            ui.checkbox(&mut st.ws_filter.case_sensitive, "Aa");
            ui.add(
                egui::TextEdit::singleline(&mut st.ws_filter.term)
                    .hint_text("Search")
                    .desired_width(220.0),
            );
        });
    });
    if st.ws_filter_open {
        egui::Frame::NONE
            .fill(theme::chrome())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Filter by request type").strong().size(12.5));
                    ui.checkbox(&mut st.ws_filter.in_scope_only, "Show only in-scope items");
                    ui.checkbox(&mut st.ws_filter.hide_incoming, "Hide incoming messages");
                    ui.checkbox(&mut st.ws_filter.hide_outgoing, "Hide outgoing messages");
                    ui.checkbox(&mut st.ws_filter.hide_control, "Hide ping/pong/close");
                });
            });
    }
    // R-16: a Bambda filter or custom column for this table. Drawn before the
    // row cache below, so a run that finishes now is reflected in this frame.
    {
        let bambda_stamp = webprobe_core::bambda_rows::Stamp {
            rows: history.len(),
            last_id: history.stamp(),
        };
        let crate::bambda_ui::State {
            scripts, tables, ..
        } = &mut app.bambdas;
        crate::bambda_tables::bar(
            ui,
            crate::bambda_tables::Table::Websocket,
            &mut tables.websocket,
            scripts,
            bambda_stamp,
            || {
                webprobe_core::bambda_rows::websocket_snapshot(
                    history,
                    webprobe_core::bambda::MAX_TABLE_ROWS,
                )
            },
        );
    }
    ui.add_space(2.0);
    // The rows passing the filter, redone only when history or filter changed.
    // A new Bambda verdict is a filter change (R-16).
    let sort = (st.ws_cols.sort_col < WS_COLUMNS.len())
        .then_some((st.ws_cols.sort_col, st.ws_cols.sort_asc));
    let key = WsKey {
        stamp: history.stamp(),
        filter: st.ws_filter.clone(),
        bambda: app.bambdas.tables.websocket.filter_version(),
        sort,
    };
    if !st.ws_rows.is_current(&key) {
        let f = st.ws_filter.clone();
        // The sort key of each kept row, taken in the same pass that
        // filters, so sorting never copies a payload.
        let mut keys: Vec<WsSortKey> = Vec::new();
        // Copied first: the history lock is never held with this one.
        let edited_ids = shared.ws.edited.lock().clone();
        // Live and closed connections alike: a closed socket's row still
        // names its real scheme (#998).
        let tls_of: std::collections::HashMap<u64, bool> = shared
            .ws
            .known_services()
            .into_iter()
            .map(|(socket, (tls, _))| (socket, tls))
            .collect();
        let mut urls = std::collections::HashMap::new();
        let mut ids = Vec::new();
        history.walk(|e| {
            if e.direction == "handshake" && e.opcode == "request" && e.socket != 0 {
                let tls = tls_of.get(&e.socket).copied();
                if let Some(url) = ws_url(&e.host, &e.text(), tls) {
                    urls.insert(e.socket, url);
                }
            }
            let keep = e.direction != "handshake"
                && ws_row_visible(&f, e, scope)
                && app.bambdas.tables.websocket.keeps(e.id);
            if keep {
                ids.push(e.id);
                if let Some((col, _)) = sort {
                    keys.push(ws_sort_key(e, col, edited_ids.contains(&e.id)));
                }
            }
            std::ops::ControlFlow::Continue(())
        });
        if let Some((_, ascending)) = sort {
            let mut order: Vec<usize> = (0..ids.len()).collect();
            order.sort_by(|a, b| keys[*a].cmp(&keys[*b]));
            if !ascending {
                order.reverse();
            }
            ids = order.into_iter().map(|i| ids[i]).collect();
        }
        st.ws_rows.put(&key, ids.into_iter().enumerate().collect());
        st.ws_urls = urls;
    }
    let table_h = (ui.available_height() * 0.5).max(120.0);
    let mut cols: Vec<crate::table::Column> = WS_COLUMNS
        .iter()
        .map(|(name, width)| crate::table::Column::new(*name, *width))
        .collect();
    // #269: the shared column chooser over the built-in columns. A Bambda
    // custom column is switched off in its own bar, not here.
    crate::table::column_chooser(ui, &cols, &mut st.ws_cols);
    let bambda_cells = &app.bambdas.tables.websocket;
    let bambda_column = bambda_cells.column_label().map(|label| {
        cols.push(crate::table::Column::new(label, 160.0));
        cols.len() - 1
    });
    ws_table(ui, &shared, st, &cols, table_h, &|id| {
        bambda_column.map(|k| {
            (
                k,
                crate::bambda_tables::cell_text(bambda_cells.cell(id)),
                None,
            )
        })
    });
    ui.add_space(4.0);
    if let Some(e) = st.ws_sel.and_then(|id| history.row(id)) {
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "Message #{} \u{2014} {} \u{2014} {} ({} bytes, {})",
                    e.id,
                    ws_direction_label(&e.direction),
                    e.host,
                    e.payload.len(),
                    e.opcode
                ))
                .strong()
                .size(13.0),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(6.0);
                ui.toggle_value(&mut st.ws_hex, "Hex");
                ui.toggle_value(&mut st.ws_handshake, "Handshake")
                    .on_hover_text(
                        "Show the upgrade request and response of this message's connection",
                    );
                if ui.button("Send to Repeater").clicked() {
                    send_ws_to_repeater(&shared, &e);
                }
            });
        });
        // Made again only when the history, the message or a toggle changes:
        // the handshake and the subscription's other messages are looked for
        // in the whole history.
        let key = (history.stamp(), e.id, st.ws_hex, st.ws_handshake);
        let text = st.ws_detail.rows_for(key, || {
            ws_detail_text(history, &e, st.ws_hex, st.ws_handshake)
        });
        egui::ScrollArea::both()
            .id_salt("ws_hist_payload")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(text.as_str())
                            .monospace()
                            .size(theme::mono_size())
                            .color(theme::editor_colours().text),
                    )
                    .selectable(true),
                );
            });
    }
}

/// What the pane under the WebSockets history shows for message `e`.
fn ws_detail_text(
    history: &webprobe_core::ws_history::WsHistory,
    e: &net::WsEntry,
    hex: bool,
    handshake: bool,
) -> String {
    // Binary messages show as hex unless asked otherwise; never lossy-edited.
    if handshake {
        let rows = history.select(|r| r.socket == e.socket && r.direction == "handshake");
        ws_handshake_text(
            &rows
                .iter()
                .map(|r| (r.opcode.clone(), r.text().into_owned()))
                .collect::<Vec<_>>(),
        )
    } else if hex || (e.is_binary() && std::str::from_utf8(&e.payload).is_err()) {
        util::hex_view(&e.payload, 65536)
    } else {
        let text = e.text();
        let mut shown = ws_payload_text(&text);
        // F-27 slice 2b: the other messages of this subscription, on the
        // same connection and with the same operation id.
        if let Some(op) = webprobe_core::graphql_ws::decode(&text).and_then(|m| m.id) {
            let rows = history.select(|r| {
                r.socket == e.socket
                    && r.direction != "handshake"
                    && !r.is_binary()
                    && r.payload.len() <= WS_STREAM_SCAN_LEN
            });
            let stream: Vec<_> = rows
                .iter()
                .map(|r| (r.id, r.direction.clone(), r.text().into_owned()))
                .collect();
            if let Some(s) = ws_stream_text(&stream, &op, e.id) {
                shown.push_str(&s);
            }
        }
        shown
    }
}

/// A text message as the WebSocket history pane shows it: a GraphQL
/// subscription envelope (F-27 slice 2) reads as its operation or result,
/// with the raw frame below; any other message as it is.
pub fn ws_payload_text(text: &str) -> String {
    match webprobe_core::graphql_ws::decode(text) {
        Some(message) => format!(
            "{}\n# Raw message\n{text}",
            webprobe_core::graphql_ws::render(&message)
        ),
        None => text.to_string(),
    }
}

/// One WebSocket Repeater history line's preview: hex for a binary message,
/// else the first 200 bytes on one line. A GraphQL subscription message
/// (F-27 slice 2c) leads with its summary, as "[GraphQL operation: ...]".
pub fn ws_repeater_preview(opcode: &str, payload: &[u8]) -> String {
    if opcode == "binary" {
        return util::hex_encode(&payload[..payload.len().min(48)]);
    }
    let raw = String::from_utf8_lossy(&payload[..payload.len().min(200)]).replace('\n', " ");
    let decoded = std::str::from_utf8(payload)
        .ok()
        .and_then(webprobe_core::graphql_ws::decode);
    match decoded {
        Some(m) => format!("[{}] {raw}", m.summary()),
        None => raw,
    }
}

/// The largest message the stream listing decodes; larger ones are skipped.
const WS_STREAM_SCAN_LEN: usize = 64 * 1024;
/// The most messages the stream listing names.
const WS_STREAM_MAX: usize = 200;

/// The messages of one GraphQL subscription stream (F-27 slice 2b): those
/// of the connection whose envelope carries operation id `op`, in history
/// order, as "# Stream" lines. `None` when the selected message is alone.
pub fn ws_stream_text(rows: &[(u64, String, String)], op: &str, selected: u64) -> Option<String> {
    let members: Vec<String> = rows
        .iter()
        .filter_map(|(id, direction, text)| {
            let m = webprobe_core::graphql_ws::decode(text)?;
            (m.id.as_deref() == Some(op)).then(|| {
                let mark = if *id == selected { " (selected)" } else { "" };
                format!("#{id} {direction} {}{mark}", m.kind)
            })
        })
        .collect();
    if members.len() < 2 {
        return None;
    }
    let mut out = format!("\n# Stream (id {op}): {} messages\n", members.len());
    for line in members.iter().take(WS_STREAM_MAX) {
        out.push_str(line);
        out.push('\n');
    }
    if members.len() > WS_STREAM_MAX {
        out.push_str(&format!("... {} more\n", members.len() - WS_STREAM_MAX));
    }
    Some(out)
}

/// Proxy > WebSockets history > "Send to Repeater": a WebSocket Repeater
/// tab for the message's connection, with the message in its editor.
pub fn send_ws_to_repeater(shared: &std::sync::Arc<net::Shared>, e: &net::WsEntry) {
    // A closed connection still names its real scheme and port (#998); only a
    // row of an unknown connection falls back to what the host says.
    let service = shared.ws.service_of(e.socket);
    let tls = service.is_some_and(|(tls, _)| tls);
    let host = match service {
        Some((_, port)) => {
            let (h, _) = net::split_h_p(&e.host, port);
            format!("{h}:{port}")
        }
        None => e.host.clone(),
    };
    let session = webprobe_core::ws_repeater::from_history(shared, e.socket, &host, tls);
    let id = shared.rep.new_tab_id();
    shared.repeaters.lock().push(net::RepTab {
        id,
        name: format!("WS {id}"),
        host: session.host.clone(),
        port: session.port,
        https: session.tls,
        request: if std::str::from_utf8(&e.payload).is_ok() {
            e.text().into_owned()
        } else {
            util::hex_encode(&e.payload)
        },
        response: None,
        result_line: String::new(),
        history: Vec::new(),
        response_sources: Vec::new(),
        hist_pos: 0,
        ws: Some(session.id),
    });
    shared.wake();
    crate::feedback::toast(
        crate::feedback::Level::Success,
        "Sent to Repeater (WebSocket)",
    );
}

/// A WebSocket Repeater tab (Burp's Repeater for WebSocket messages):
/// connection bar (state, Connect / Reconnect, Clone, Close), the upgrade
/// request for a connection of its own, the message editor with direction
/// (to server / to client on a proxied connection) and text / binary (hex),
/// and the session's message history.
pub fn ws_repeater_view(app: &mut crate::App, ui: &mut Ui, session_id: u64) {
    use webprobe_core::ws_repeater::{self as wsr, WsRepState};
    let shared = app.shared.clone();
    let Some(session) = wsr::session_by_id(&shared, session_id) else {
        ui.label("This WebSocket session is gone.");
        return;
    };
    let i = app
        .repeater
        .sel
        .min(shared.repeaters.lock().len().saturating_sub(1));
    let ui_state_id = ui.scope_id().with(("ws_rep_ui", session_id));
    // (to_server, binary)
    let (mut to_server, mut binary): (bool, bool) = ui
        .data_mut(|d| d.get_temp(ui_state_id))
        .unwrap_or((true, false));
    let state = session.state();
    ui.horizontal(|ui| {
        ui.add_space(6.0);
        let (label, colour) = match &state {
            WsRepState::Connected => ("Connected".to_string(), crate::theme::good()),
            WsRepState::Connecting => ("Connecting...".to_string(), theme::ink_dim()),
            WsRepState::Disconnected => ("Not connected".to_string(), theme::ink_dim()),
            WsRepState::Closed(why) => (format!("Closed: {why}"), crate::theme::bad()),
        };
        let scheme = if session.tls { "wss" } else { "ws" };
        ui.label(
            RichText::new(format!("{scheme}://{}:{}", session.host, session.port))
                .strong()
                .size(13.0),
        );
        ui.label(RichText::new(label).size(12.5).color(colour));
        if session.attached.is_some() {
            ui.label(
                RichText::new("(proxied connection)")
                    .size(12.0)
                    .color(theme::ink_dim()),
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(6.0);
            if ui
                .add_enabled(
                    session.attached.is_none() && state == WsRepState::Connected,
                    egui::Button::new("Close"),
                )
                .clicked()
            {
                wsr::close(&session);
            }
            if ui
                .button("Clone")
                .on_hover_text("A new tab with this upgrade request, on a connection of its own")
                .clicked()
            {
                let copy = wsr::clone_session(&shared, &session);
                let id = shared.rep.new_tab_id();
                let request = shared.repeaters.lock()[i].request.clone();
                shared.repeaters.lock().push(net::RepTab {
                    id,
                    name: format!("WS {id}"),
                    host: copy.host.clone(),
                    port: copy.port,
                    https: copy.tls,
                    request,
                    response: None,
                    result_line: String::new(),
                    history: Vec::new(),
                    response_sources: Vec::new(),
                    hist_pos: 0,
                    ws: Some(copy.id),
                });
            }
            let connect_label = if matches!(state, WsRepState::Disconnected) {
                "Connect"
            } else {
                "Reconnect"
            };
            if ui
                .add_enabled(
                    session.attached.is_none() && state != WsRepState::Connecting,
                    egui::Button::new(connect_label),
                )
                .clicked()
            {
                let (sh, s) = (shared.clone(), session.clone());
                webprobe_core::util::spawn_contained("repeater_ops", move || {
                    if let Err(e) = wsr::connect(&sh, &s) {
                        crate::feedback::toast(
                            crate::feedback::Level::Error,
                            format!("WebSocket connect failed: {e}"),
                        );
                    }
                    sh.wake();
                });
            }
        });
    });
    if session.attached.is_none() {
        egui::CollapsingHeader::new(RichText::new("Upgrade request").size(12.5))
            .id_salt(("ws_hs", session_id))
            .show(ui, |ui| {
                let mut hs = session.handshake.lock().clone();
                if ui
                    .add(
                        egui::TextEdit::multiline(&mut hs)
                            .code_editor()
                            .desired_rows(6)
                            .desired_width(f32::INFINITY),
                    )
                    .changed()
                {
                    *session.handshake.lock() = hs;
                }
            });
    }
    ui.add_space(4.0);
    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        ui.horizontal(|ui| {
            ui.label(RichText::new("Message").strong().size(13.0));
            ui.add_space(12.0);
            ui.selectable_value(&mut to_server, true, "To server");
            ui.add_enabled_ui(session.can_send_to_client(), |ui| {
                ui.selectable_value(&mut to_server, false, "To client");
            });
            ui.add_space(12.0);
            ui.selectable_value(&mut binary, false, "Text");
            ui.selectable_value(&mut binary, true, "Binary (hex)");
        });
        let mut text = shared.repeaters.lock()[i].request.clone();
        if ui
            .add(
                egui::TextEdit::multiline(&mut text)
                    .code_editor()
                    .desired_rows(12)
                    .desired_width(f32::INFINITY),
            )
            .changed()
        {
            shared.repeaters.lock()[i].request = text.clone();
        }
        if ui
            .add(
                egui::Button::new(RichText::new("Send").color(egui::Color32::WHITE))
                    .fill(theme::accent()),
            )
            .clicked()
        {
            let payload = if binary {
                wsr::parse_hex(&text)
            } else {
                Ok(text.into_bytes())
            };
            let sent = payload.and_then(|p| {
                wsr::send(
                    &shared,
                    &session,
                    to_server || !session.can_send_to_client(),
                    binary,
                    &p,
                )
            });
            if let Err(e) = sent {
                crate::feedback::toast(crate::feedback::Level::Error, e.to_string());
            }
        }
        let ui = &mut cols[1];
        ui.label(RichText::new("History").strong().size(13.0));
        let msgs = session.messages();
        egui::ScrollArea::vertical()
            .id_salt(("ws_rep_hist", session_id))
            .auto_shrink([false, false])
            .show_rows(ui, 18.0, msgs.len(), |ui, range| {
                for m in &msgs[range] {
                    let arrow = if m.to_server {
                        "\u{2192} server"
                    } else if m.sent {
                        "\u{2192} client"
                    } else {
                        "\u{2190} server"
                    };
                    let preview = ws_repeater_preview(&m.opcode, &m.payload);
                    ui.label(
                        RichText::new(format!(
                            "{arrow}  {}  {} B  {preview}",
                            m.opcode,
                            m.payload.len()
                        ))
                        .monospace()
                        .size(12.0)
                        .color(if m.sent {
                            theme::accent()
                        } else {
                            theme::ink()
                        }),
                    );
                }
            });
    });
    ui.data_mut(|d| d.insert_temp(ui_state_id, (to_server, binary)));
    // A live connection may change state or receive messages any moment.
    if state == WsRepState::Connected || state == WsRepState::Connecting {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    /// The intercept table has Burp's twenty columns in Burp's order, and a
    /// held response shows its request's method and URL, its status code
    /// and the columns history derives (burp.Zxwp, 2026.7.1).
    #[test]
    fn intercept_table_has_burps_columns_and_a_response_row_fills_them() {
        let names: Vec<&str> = super::INTERCEPT_COLUMNS.iter().map(|c| c.0).collect();
        assert_eq!(
            names,
            [
                "Time",
                "Type",
                "Direction",
                "Host",
                "Method",
                "URL",
                "Status code",
                "Length",
                "IP",
                "TLS",
                "Listener port",
                "Params",
                "MIME type",
                "Extension",
                "Title",
                "Cookies",
                "Start response timer",
                "End response timer",
                "WebSocket ID",
                "Notes",
            ]
        );
        let shown: Vec<&str> = super::INTERCEPT_COLUMNS
            .iter()
            .filter(|c| c.1)
            .map(|c| c.0)
            .collect();
        assert_eq!(
            shown,
            [
                "Time",
                "Type",
                "Direction",
                "Method",
                "URL",
                "Status code",
                "Length"
            ]
        );
        let shared = webprobe_core::net::Shared::in_memory();
        let (tx, _rx) = std::sync::mpsc::channel();
        let body = "<html><head><title>Hi</title></head></html>";
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nSet-Cookie: s=1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        shared.intercept.queue.lock().push(
            webprobe_core::net::InterceptItem::new(
                1,
                "a.test",
                443,
                resp.clone(),
                tx,
                webprobe_core::net::InterceptKind::Response { https: true },
            )
            .for_request("POST", "https://a.test/page.php?x=1"),
        );
        let cells = super::held_cells(&shared.intercept.queue.lock()[0], 8080);
        let cell = |name: &str| {
            let k = super::INTERCEPT_COLUMNS
                .iter()
                .position(|c| c.0 == name)
                .unwrap();
            cells[k].clone()
        };
        assert_eq!(cell("Method"), "POST");
        assert_eq!(cell("URL"), "https://a.test/page.php?x=1");
        assert_eq!(cell("Status code"), "404");
        assert_eq!(cell("Length"), resp.len().to_string());
        assert_eq!(cell("TLS"), "\u{2713}");
        assert_eq!(cell("Params"), "\u{2713}");
        assert_eq!(cell("MIME type"), "HTML");
        assert_eq!(cell("Extension"), "php");
        assert_eq!(cell("Title"), "Hi");
        assert_eq!(cell("Cookies"), "s=1");
        assert_eq!(cells.len(), super::INTERCEPT_COLUMNS.len());
    }

    use super::*;

    fn svc(h: &str, p: u16, s: bool) -> Service {
        Service::new(h, p, s)
    }

    /// #974: Burp's default is the wrapped tab strip; the tab menu's view
    /// command switches it and leaves the tabs and the selection alone.
    #[test]
    fn tab_view_defaults_to_wrapped_and_the_menu_switches_it() {
        let shared = net::Shared::in_memory();
        let mut st = State::default();
        assert_eq!(st.tab_view, TabView::Wrapped);
        let mut sni = std::collections::HashMap::new();
        let before = shared.repeaters.lock().len();
        let sel = apply_tab_command(
            &shared,
            &mut st,
            &mut sni,
            0,
            0,
            TabCommand::View(TabView::Scrolling),
        );
        assert_eq!((st.tab_view, sel), (TabView::Scrolling, 0));
        assert_eq!(shared.repeaters.lock().len(), before);
        apply_tab_command(
            &shared,
            &mut st,
            &mut sni,
            0,
            0,
            TabCommand::View(TabView::Wrapped),
        );
        assert_eq!(st.tab_view, TabView::Wrapped);
    }

    #[test]
    fn redirect_detection_needs_3xx_and_location() {
        assert_eq!(
            redirect_of(b"HTTP/1.1 302 Found\r\nLocation: /b\r\n\r\n"),
            Some((302, "/b".into()))
        );
        assert_eq!(
            redirect_of(b"HTTP/1.1 200 OK\r\nLocation: /b\r\n\r\n"),
            None
        );
        assert_eq!(redirect_of(b"HTTP/1.1 304 Not Modified\r\n\r\n"), None);
        assert!(preserves_method(307) && preserves_method(308));
        assert!(!preserves_method(301) && !preserves_method(302) && !preserves_method(303));
    }

    #[test]
    fn location_resolution_matches_burp() {
        let o = svc("a.test", 80, false);
        // Absolute, with and without port; default port from the scheme.
        assert_eq!(
            resolve_location(&o, "/x/y", "https://b.test/p?q=1"),
            Some((svc("b.test", 443, true), "/p?q=1".into()))
        );
        assert_eq!(
            resolve_location(&o, "/x/y", "http://b.test:8080"),
            Some((svc("b.test", 8080, false), "/".into()))
        );
        // Scheme-relative takes the request's protocol.
        assert_eq!(
            resolve_location(&svc("a.test", 443, true), "/", "//c.test/z"),
            Some((svc("c.test", 443, true), "/z".into()))
        );
        // Root-relative stays on the service.
        assert_eq!(
            resolve_location(&o, "/x/y", "/login"),
            Some((o.clone(), "/login".into()))
        );
        // Relative: the request directory, its query dropped.
        assert_eq!(
            resolve_location(&o, "/x/y?z=1", "next?a=b"),
            Some((o.clone(), "/x/next?a=b".into()))
        );
        assert_eq!(
            resolve_location(&o, "http://a.test/dir/page", "other"),
            Some((o.clone(), "/dir/other".into()))
        );
        // "?q" and spaces; fragments never reach the wire.
        assert_eq!(
            resolve_location(&o, "/x/y/z?q=../k", "../w/./v?u=../t"),
            Some((o.clone(), "/x/w/v?u=../t".into()))
        );
        assert_eq!(
            resolve_location(&o, "/x/y", "/a/b/../../.."),
            Some((o.clone(), "/".into()))
        );
        assert_eq!(
            resolve_location(&o, "/", "/a b#frag"),
            Some((o.clone(), "/a%20b".into()))
        );
        assert_eq!(
            resolve_location(&o, "/", "https://b.test?x=1"),
            Some((svc("b.test", 443, true), "/?x=1".into()))
        );
        assert_eq!(resolve_location(&o, "/", "http:///nohost"), None);
        // Query-only and fragment-only references retain the current path.
        assert_eq!(
            resolve_location(&o, "/x/y?old=1", "?next=2"),
            Some((o.clone(), "/x/y?next=2".into()))
        );
        assert_eq!(
            resolve_location(&o, "/x/y?old=1", "#section"),
            Some((o.clone(), "/x/y?old=1".into()))
        );
        // IPv6 literals are unbracketed internally but bracketed in authority syntax.
        let v6 = svc("2001:db8::2", 8443, true);
        assert_eq!(v6.authority(), "[2001:db8::2]:8443");
        assert_eq!(v6.origin(), "https://[2001:db8::2]:8443");
        assert_eq!(
            resolve_location(&o, "/", "https://[2001:db8::2]:8443/p"),
            Some((v6, "/p".into()))
        );
    }

    #[test]
    fn redirects_change_method_except_307_and_308() {
        let o = svc("a.test", 80, false);
        let req = "POST /form HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\nCookie: s=1\r\n\r\na=b";
        for status in [301u16, 302, 303] {
            let r = redirect_request(req, &o, &o, "/done", status, false, &[]);
            assert!(r.starts_with("GET /done HTTP/1.1\r\n"), "{status}: {r}");
            assert!(
                !r.to_ascii_lowercase().contains("content-type")
                    && !r.to_ascii_lowercase().contains("content-length"),
                "{r}"
            );
            assert!(r.ends_with("\r\n\r\n"), "body dropped: {r:?}");
            assert!(r.contains("Cookie: s=1\r\n"), "same-site keeps headers");
            assert!(r.contains("Referer: http://a.test/form\r\n"), "{r}");
        }
        for status in [307u16, 308] {
            let r = redirect_request(req, &o, &o, "/again", status, false, &[]);
            assert!(r.starts_with("POST /again HTTP/1.1\r\n"), "{r}");
            assert!(
                r.contains("Content-Length: 3\r\n") && r.ends_with("\r\n\r\na=b"),
                "{r}"
            );
        }
    }

    /// #1473: a redirection to plain HTTP sends an HTTP/2 request on as
    /// HTTP/1.1, and leaves an HTTP/3 one as HTTP/3: the sender refuses
    /// it, and the request shown with the refusal is the one refused.
    #[test]
    fn a_plaintext_redirect_does_not_rewrite_an_http3_request() {
        let o = svc("a.test", 443, true);
        let t = svc("a.test", 80, false);
        let h2 = redirect_request(
            "GET / HTTP/2\r\nHost: a.test\r\n\r\n",
            &o,
            &t,
            "/x",
            302,
            false,
            &[],
        );
        assert!(h2.starts_with("GET /x HTTP/1.1\r\n"), "{h2}");
        let h3 = redirect_request(
            "GET / HTTP/3\r\nHost: a.test\r\n\r\n",
            &o,
            &t,
            "/x",
            302,
            false,
            &[],
        );
        assert!(h3.starts_with("GET /x HTTP/3\r\n"), "{h3}");
    }

    #[test]
    fn cross_site_redirects_strip_headers_and_rewrite_host() {
        let o = svc("a.test", 80, false);
        let t = svc("b.test", 8443, true);
        let req = "POST /p HTTP/1.1\r\nHost: a.test\r\nUser-Agent: UA\r\nCookie: s=1\r\nAuthorization: Bearer x\r\nContent-Type: text/plain\r\nContent-Length: 1\r\n\r\nz";
        let r = redirect_request(req, &o, &t, "/q", 302, true, &["n=v".into()]);
        assert!(
            r.starts_with("GET /q HTTP/1.1\r\nHost: b.test:8443\r\nUser-Agent: UA\r\n"),
            "{r}"
        );
        assert!(!r.contains("Cookie") && !r.contains("Authorization"), "{r}");
        assert!(
            r.contains("Referer: http://a.test/\r\n"),
            "cross-site referer is the origin: {r}"
        );
        let kept = redirect_request(req, &o, &t, "/q", 307, false, &[]);
        assert!(
            kept.contains("Content-Type: text/plain") && kept.ends_with("z"),
            "{kept}"
        );
        // https -> http: no Referer at all.
        let down = redirect_request(
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            &svc("a", 443, true),
            &svc("a", 80, false),
            "/",
            302,
            false,
            &[],
        );
        assert!(!down.contains("Referer"), "{down}");
    }

    #[test]
    fn process_cookies_merges_set_cookie_on_same_site_hops() {
        let o = svc("a.test", 80, false);
        let req = "GET /login HTTP/1.1\r\nHost: a.test\r\nCookie: a=1; b=2\r\n\r\n";
        let resp = b"HTTP/1.1 302 Found\r\nLocation: /home\r\nSet-Cookie: b=3; Path=/\r\nSet-Cookie: c=4; HttpOnly\r\n\r\n";
        let (next, r) = next_redirect(req, &o, resp, true).unwrap();
        assert_eq!(next, o);
        assert!(r.contains("Cookie: a=1; b=3; c=4\r\n"), "{r}");
        let (_, off) = next_redirect(req, &o, resp, false).unwrap();
        assert!(off.contains("Cookie: a=1; b=2\r\n"), "{off}");
        // #1883: a deleted cookie is not sent again; host names have no case.
        let resp = b"HTTP/1.1 302 Found\r\nLocation: http://A.test/home\r\nSet-Cookie: a=; Max-Age=0\r\nSet-Cookie: b=; Expires=Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n";
        let (next, none) = next_redirect(req, &o, resp, true).unwrap();
        assert!(!none.contains("Cookie:"), "{none}");
        assert!(should_follow(FollowMode::OnSite, 0, &o, &next, false));
        assert_eq!(merge_cookies(None, &["x=1".into()]), "x=1");
    }

    #[test]
    fn follow_policy_and_hop_cap() {
        let a = svc("a", 80, false);
        let b = svc("b", 80, false);
        assert!(!should_follow(FollowMode::Never, 0, &a, &a, true));
        assert!(should_follow(FollowMode::OnSite, 0, &a, &a, false));
        assert!(!should_follow(FollowMode::OnSite, 0, &a, &b, true));
        assert!(should_follow(FollowMode::InScope, 0, &a, &b, true));
        assert!(!should_follow(FollowMode::InScope, 0, &a, &a, false));
        assert!(should_follow(FollowMode::Always, 9, &a, &b, false));
        assert!(
            !should_follow(FollowMode::Always, MAX_REDIRECTS, &a, &b, true),
            "Burp stops at 10"
        );
    }

    /// Real Montoya extension, actual Repeater send path and TCP origin.
    /// Also checks redirect hops and that proxy-only handlers stay excluded.
    #[test]
    fn repeater_montoya_http_handlers_reach_origin_and_response() {
        use std::io::{Read, Write};
        use std::sync::Arc;
        use webprobe_core::ext_host::{self, JavaSidecar, LoadedExtension, ProxyHooks};
        let api = webprobe_core::paths::montoya_jar();
        let java = webprobe_core::paths::java();
        let (Ok(api), Ok(java)) = (api, java) else {
            assert!(
                std::env::var_os("WEBPROBE_REQUIRE_JAVA").is_none(),
                "required Repeater regression needs a JDK and Montoya API jar"
            );
            eprintln!(
                "skipping: no JDK or Montoya API jar (WEBPROBE_REQUIRE_JAVA=1 makes this fatal)"
            );
            return;
        };
        let javac = std::fs::canonicalize(java).unwrap().with_file_name("javac");
        let dir = std::env::temp_dir().join(format!("wp-repeater-http-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("META-INF/services")).unwrap();
        std::fs::write(
            dir.join("META-INF/services/burp.api.montoya.BurpExtension"),
            "RepeaterHttpExtension\n",
        )
        .unwrap();
        let out = std::process::Command::new(javac)
            .args(["-nowarn", "-cp"])
            .arg(api)
            .arg("-d")
            .arg(&dir)
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/sidecar/stage-tests/RepeaterHttpExtension.java"
            ))
            .output()
            .expect("javac launches");
        assert!(
            out.status.success(),
            "javac: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let shared = net::Shared::in_memory();
        let sc = Arc::new(
            JavaSidecar::spawn_with(
                dir.to_str().unwrap(),
                Some(webprobe_core::ext_calls::host_link(&shared)),
            )
            .unwrap(),
        );
        ext_host::with_host(&shared, |h| {
            h.extensions.push(LoadedExtension {
                enabled: true,
                hooks: sc.clone(),
                source: None,
                launch: Default::default(),
            })
        });
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let origin = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for hop in 0..2 {
                let (mut stream, _) = l.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut raw = Vec::new();
                let mut buf = [0; 4096];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    raw.extend_from_slice(&buf[..n]);
                }
                let req = String::from_utf8(raw).unwrap();
                eprintln!(
                    "origin hop {hop}: {} probe headers, proxy-only={}",
                    req.matches("X-Parity-Probe: 1").count(),
                    req.contains("X-Proxy-Only")
                );
                let resp = if hop == 0 {
                    "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        req.len(),
                        req
                    )
                };
                stream.write_all(resp.as_bytes()).unwrap();
                seen.push(req);
            }
            seen
        });
        let req =
            format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        let result = send_following(
            &shared,
            &req,
            &svc("127.0.0.1", port, false),
            FollowMode::Always,
            false,
            &|| false,
            &|_, _| {},
        );
        assert_eq!(result.error, None);
        assert_eq!(result.followed, 1);
        let seen = origin.join().unwrap();
        // Same-site redirects retain custom headers, so the second hop
        // should have one inherited and one newly added probe header.
        // Independently measured in Burp Community 2026.11.2 on 2026-11-22:
        // one callback per hop, with probe counts 1 then 2.
        assert_eq!(seen[0].matches("X-Parity-Probe: 1").count(), 1);
        assert_eq!(seen[1].matches("X-Parity-Probe: 1").count(), 2);
        assert!(seen.iter().all(|q| !q.contains("X-Proxy-Only")));
        assert_eq!(result.request, seen[1]);
        let response = String::from_utf8(result.response.unwrap()).unwrap();
        assert!(
            response.contains("X-Handler-Tool: Repeater\r\n"),
            "{response}"
        );
        assert!(response.contains("X-Initiating-Probe: 1\r\n"), "{response}");
        sc.unload();
        let log = sc.errors();
        eprintln!("real JVM logs: {log:#?}");
        for expected in [
            "request Repeater /start",
            "response Repeater /start",
            "request Repeater /final",
            "response Repeater /final",
        ] {
            assert_eq!(
                log.iter().filter(|line| line.ends_with(expected)).count(),
                1,
                "{log:#?}"
            );
        }
        assert!(
            !log.iter()
                .any(|line| line.contains("HANDLER RAN") || line.starts_with("[error]")),
            "{log:#?}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn repeater_http_drop_stops_before_origin() {
        use webprobe_core::ext_host::{
            self, Annotations, HttpService, LoadedExtension, ProxyAction, ProxyHooks,
        };
        struct Dropper;
        impl ProxyHooks for Dropper {
            fn extension_name(&self) -> &str {
                "drop tool send"
            }
            fn handle_http_request(
                &self,
                tool: &str,
                _: &HttpService,
                _: &mut Vec<u8>,
                _: &mut Annotations,
            ) -> ProxyAction {
                assert_eq!(tool, "Repeater");
                ProxyAction::Drop
            }
            fn handle_request_received(
                &self,
                _: &HttpService,
                _: &str,
                _: &str,
                _: &mut Vec<u8>,
            ) -> ProxyAction {
                panic!("Repeater must not call proxy-only hooks")
            }
        }
        let shared = net::Shared::in_memory();
        ext_host::with_host(&shared, |h| {
            h.extensions.push(LoadedExtension::new(Dropper))
        });
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let r = send_following(
            &shared,
            "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            &svc("127.0.0.1", l.local_addr().unwrap().port(), false),
            FollowMode::Never,
            false,
            &|| false,
            &|_, _| {},
        );
        assert!(r.response.is_none());
        assert_eq!(r.error.as_deref(), Some("request dropped by extension"));
        assert_eq!(
            l.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    /// Loopback: tags go out expanded, with the length restamped, only
    /// with Repeater's switch on; a bad tag sends nothing.
    #[test]
    fn a_repeater_send_expands_conversion_tags_when_switched_on() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        webprobe_core::util::spawn_contained("tags-send-test", move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                s.set_read_timeout(Some(std::time::Duration::from_millis(500)))
                    .ok();
                let mut got = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n @ 1..) = s.read(&mut chunk) {
                    got.extend_from_slice(&chunk[..n]);
                    if got.ends_with(b"eHk=") || got.ends_with(b"</@base64-encode>") {
                        break;
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&got).into_owned());
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let shared = net::Shared::in_memory();
        let service = Service::new("127.0.0.1", port, false);
        let request = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 34\r\nConnection: close\r\n\r\n<@base64-encode>xy</@base64-encode>"
        );
        let send = |req: &str| {
            send_following(
                &shared,
                req,
                &service,
                FollowMode::Never,
                false,
                &|| false,
                &|_, _| {},
            )
        };
        let wait = std::time::Duration::from_secs(10);
        let off = send(&request);
        assert!(off.expanded.is_none());
        assert!(
            rx.recv_timeout(wait)
                .unwrap()
                .ends_with("</@base64-encode>")
        );

        let mut settings = webprobe_core::tool_settings::get(&shared);
        settings.repeater_expand_tags = true;
        webprobe_core::tool_settings::set(&shared, settings);
        let on = send(&request);
        assert!(on.expanded.is_some() && on.response.is_some());
        let seen = rx.recv_timeout(wait).unwrap();
        assert!(seen.contains("Content-Length: 4\r\n"), "{seen}");
        assert!(seen.ends_with("\r\n\r\neHk="), "{seen}");

        let bad = send("GET /<@nope> HTTP/1.1\r\nHost: h.test\r\n\r\n");
        assert!(bad.response.is_none());
        assert!(bad.error.unwrap().contains("unknown conversion tag"));
        assert!(rx.try_recv().is_err(), "nothing was sent");
    }

    /// Loopback: a 302 chain on 127.0.0.1 is followed under "Always" (and
    /// not under "Never"); a 307 keeps the POST body.
    #[test]
    fn send_following_walks_a_local_redirect_chain() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(crate::sync::Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let head_end = text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(text.len());
                let cl: usize = text
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + cl {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                seen2.lock().push(text.clone());
                let first = text.lines().next().unwrap_or("").to_string();
                let resp = if first.contains(" /start ") {
                    "HTTP/1.1 302 Found\r\nLocation: step2\r\nSet-Cookie: sid=abc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if first.contains(" /step2 ") {
                    format!(
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
                        .to_string()
                };
                let _ = s.write_all(resp.as_bytes());
            }
        });
        let shared = net::Shared::in_memory();
        let service = svc("127.0.0.1", port, false);
        let req = format!(
            "POST /start HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nbody"
        );
        let never = send_following(
            &shared,
            &req,
            &service,
            FollowMode::Never,
            true,
            &|| false,
            &|_, _| {},
        );
        assert_eq!(never.followed, 0);
        assert!(
            String::from_utf8_lossy(never.response.as_deref().unwrap()).starts_with("HTTP/1.1 302")
        );
        seen.lock().clear();
        let r = send_following(
            &shared,
            &req,
            &service,
            FollowMode::Always,
            true,
            &|| false,
            &|_, _| {},
        );
        assert_eq!(r.followed, 2, "302 then 307");
        assert!(String::from_utf8_lossy(r.response.as_deref().unwrap()).ends_with("done"));
        let log = seen.lock().clone();
        assert!(log[0].starts_with("POST /start "));
        assert!(
            log[1].starts_with("GET /step2 ") && log[1].contains("Cookie: sid=abc"),
            "302 -> GET with the new cookie: {}",
            log[1]
        );
        assert!(
            log[2].starts_with("GET /final "),
            "307 keeps the method of the request it redirects (the GET): {}",
            log[2]
        );
        assert_eq!(r.service, service);
        assert!(r.request.starts_with("GET /final "));
    }

    /// After a chain stops (here: "In-scope only" with the next hop out of
    /// scope), the result is the last hop, so "Follow redirection" resolves
    /// the relative Location against /b/, not the first request's /a/.
    /// An empty scope holds nothing, as in Burp.
    #[test]
    fn follow_stops_and_the_button_continues_from_the_last_hop() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let first = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let loc = if first.contains(" /a/start ") {
                    "/b/step"
                } else {
                    "next"
                };
                let _ = s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
            }
        });
        let shared = net::Shared::in_memory();
        let service = svc("127.0.0.1", port, false);
        let req = format!(
            "POST /a/start HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 1\r\n\r\nx"
        );
        let none = send_following(
            &shared,
            &req,
            &service,
            FollowMode::InScope,
            false,
            &|| false,
            &|_, _| {},
        );
        assert_eq!(none.followed, 0, "an empty scope holds nothing");
        shared
            .scope
            .lock()
            .push(net::ScopeRule::include("/b/step", false));
        let r = send_following(
            &shared,
            &req,
            &service,
            FollowMode::InScope,
            false,
            &|| false,
            &|_, _| {},
        );
        assert_eq!(r.followed, 1);
        assert!(
            r.request.starts_with("GET /b/step HTTP/1.1\r\n"),
            "{}",
            r.request
        );
        let (next, next_req) = next_redirect(
            &r.request,
            &r.service,
            r.response.as_deref().unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(next, service);
        assert!(
            next_req.starts_with("GET /b/next HTTP/1.1\r\n"),
            "{next_req}"
        );
    }

    #[test]
    fn paste_url_builds_a_get_request() {
        let (s, r) =
            paste_url_as_request("https://ginandjuice.shop/catalog?x=1#top", false).unwrap();
        assert_eq!(s, svc("ginandjuice.shop", 443, true));
        assert!(
            r.starts_with("GET /catalog?x=1 HTTP/1.1\r\nHost: ginandjuice.shop\r\n"),
            "{r}"
        );
        assert!(r.contains("Connection: close\r\n") && r.ends_with("\r\n\r\n"));
        let (s, r) = paste_url_as_request("  ginandjuice.shop \n", true).unwrap();
        assert_eq!(s, svc("ginandjuice.shop", 443, true));
        assert!(r.starts_with("GET / HTTP/1.1\r\n") && r.contains("Connection: keep-alive"));
        let (s, r) = paste_url_as_request("http://127.0.0.1:3000", false).unwrap();
        assert_eq!(s, svc("127.0.0.1", 3000, false));
        assert!(r.contains("Host: 127.0.0.1:3000\r\n"));
        assert!(paste_url_as_request("not a url at all", false).is_err());
        assert!(paste_url_as_request("GET / HTTP/1.1", false).is_err());
    }

    #[test]
    fn change_method_get_to_post_moves_query_to_body() {
        let r = toggle_request_method("GET /s?q=a%20b&n=1 HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(
            r,
            "POST /s HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nq=a%20b&n=1"
        );
        let empty = toggle_request_method("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
        assert!(
            empty.starts_with("POST / HTTP/1.1")
                && empty.contains("Content-Length: 0\r\n")
                && empty.ends_with("\r\n\r\n")
        );
    }

    #[test]
    fn change_method_post_to_get_moves_body_to_query() {
        let r = toggle_request_method(
            "POST /s?keep=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\na=1&b=x y",
        );
        assert_eq!(r, "GET /s?keep=1&a=1&b=x+y HTTP/1.1\r\nHost: h\r\n\r\n");
        // Round trip is stable.
        let back = toggle_request_method(&toggle_request_method(
            "GET /p?x=1 HTTP/1.1\r\nHost: h\r\n\r\n",
        ));
        assert_eq!(back, "GET /p?x=1 HTTP/1.1\r\nHost: h\r\n\r\n");
        // Multipart values are URL-encoded on the way into the query.
        let mp = "POST /u HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=XX\r\nContent-Length: 1\r\n\r\n--XX\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\na&b\r\n--XX--\r\n";
        assert_eq!(
            toggle_request_method(mp),
            "GET /u?f=a%26b HTTP/1.1\r\nHost: h\r\n\r\n"
        );
        // #1883: a body in chunks is put together, and its header goes.
        let chunked = "POST /c HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n4\r\n&b=2\r\n0\r\n\r\n";
        assert_eq!(
            toggle_request_method(chunked),
            "GET /c?a=1&b=2 HTTP/1.1\r\nHost: h\r\n\r\n"
        );
        // A JSON body has no parameters: it is dropped with its headers.
        let j = toggle_request_method(
            "PUT /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert_eq!(j, "GET /j HTTP/1.1\r\nHost: h\r\n\r\n");
    }

    const FORM: &str = "POST /f HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\na=1&b=x+y%26z";

    fn body(message: &str) -> &str {
        message.split_once("\r\n\r\n").map_or("", |x| x.1)
    }

    fn assert_length_matches(message: &str) {
        let expected = format!("Content-Length: {}\r\n", body(message).len());
        assert!(message.contains(&expected), "{message}");
    }

    #[test]
    fn body_encoding_toggles_between_urlencoded_and_multipart() {
        let mp = convert_body_encoding(FORM, BodyEncoding::Multipart, "B0").unwrap();
        assert!(
            mp.contains("Content-Type: multipart/form-data; boundary=B0\r\n"),
            "{mp}"
        );
        assert!(
            mp.contains(
                "--B0\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx y&z\r\n--B0--\r\n"
            ),
            "{mp}"
        );
        assert_length_matches(&mp);
        let back = convert_body_encoding(&mp, BodyEncoding::Form, "unused").unwrap();
        assert!(back.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
        assert_eq!(body(&back), "a=1&b=x%20y%26z");
        assert_length_matches(&back);
    }

    #[test]
    fn a_body_becomes_json_in_the_order_written() {
        let req = FORM.replace("a=1&b=x+y%26z", "z=%22q%22&a=1&a=2");
        let json = convert_body_encoding(&req, BodyEncoding::Json, "B").unwrap();
        assert!(
            json.contains("Content-Type: application/json\r\n"),
            "{json}"
        );
        assert_eq!(body(&json), r#"{"z":"\"q\"","a":["1","2"]}"#);
        assert_length_matches(&json);
    }

    #[test]
    fn a_json_object_becomes_form_parameters() {
        let req = "POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n{\"b\":\"x y\",\"a\":{\"n\":1}}";
        let form = convert_body_encoding(req, BodyEncoding::Form, "B").unwrap();
        assert_eq!(body(&form), "b=x%20y&a=%7b%22n%22%3a1%7d");
        assert_length_matches(&form);
    }

    #[test]
    fn a_request_without_body_parameters_is_not_converted() {
        for req in [
            "GET /?a=1 HTTP/1.1\r\nHost: h\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\n\r\na=1",
            "POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n[1]",
        ] {
            assert_eq!(convert_body_encoding(req, BodyEncoding::Form, "B"), None);
        }
        assert_eq!(
            convert_body_encoding(FORM, BodyEncoding::Form, "B").as_deref(),
            Some(FORM)
        );
    }

    #[test]
    fn inserted_text_replaces_the_selection_counted_in_characters() {
        assert_eq!(
            insert_at("\u{e9}=old&b", Some((2, 5)), "new"),
            ("\u{e9}=new&b".to_string(), (5, 5))
        );
        assert_eq!(insert_at("ab", None, "c"), ("abc".to_string(), (3, 3)));
        assert_eq!(
            insert_at("ab", Some((9, 9)), "c"),
            ("abc".to_string(), (3, 3))
        );
        assert_eq!(
            selected_text("\u{e9}=old", Some((2, 5))).as_deref(),
            Some("old")
        );
        assert_eq!(selected_text("abc", Some((1, 1))), None);
    }

    #[test]
    fn the_saved_history_numbers_each_exchange_and_keeps_binary_bodies() {
        let entry = |request: &str, request_body: Option<Vec<u8>>| net::RepHistoryEntry {
            request: request.to_string(),
            response: net::RepHistoryEntry::kept(Some(b"HTTP/1.1 200 OK\r\n\r\nok")),
            status: "200".into(),
            request_body,
        };
        let dump = history_dump(&[
            entry("GET /1 HTTP/1.1\r\n\r\n", None),
            entry("POST /2 HTTP/1.1\r\n\r\n\u{fffd}", Some(vec![0xff])),
        ]);
        assert!(dump.starts_with(b"===== 1 of 2 =====\r\nGET /1 "));
        assert!(dump.windows(10).any(|w| w == b"\r\n\r\n\xff\r\n\r\nH"));
    }

    fn labels(entries: &[MenuEntry], prefix: &str, out: &mut Vec<String>) {
        for entry in entries {
            match entry {
                Item(label, ..) => {
                    let name = label.split('\t').next().unwrap_or(label);
                    out.push(format!("{prefix}{name}"));
                }
                Sub(label, rows) => {
                    out.push(format!("{prefix}{label}"));
                    labels(rows, &format!("{prefix}{label} > "), out);
                }
                _ => {}
            }
        }
    }

    #[test]
    fn the_request_menu_holds_burps_entries_in_burps_order() {
        // Burp 2026.11.3, Repeater > Action, less "Scan", "Send to Burp AT"
        // and "Request in browser > In original session".
        let burp = [
            "Passive scan selected message",
            "Active scan selected message",
            "Send to Intruder",
            "Send to Repeater",
            "Send to Sequencer",
            "Send to Comparer",
            "Send to Decoder",
            "Send to Organizer",
            "Insert Collaborator payload",
            "Request in browser",
            "Request in browser > In current session",
            "Engagement tools",
            "Engagement tools > Find references",
            "Engagement tools > Discover content",
            "Engagement tools > Schedule task",
            "Engagement tools > Generate CSRF PoC",
            "Change request method",
            "Paste host / URL as request",
            "Copy",
            "Copy prettified",
            "Save selected text to file",
            "Paste text from file",
            "Change body encoding",
            "Change body encoding > Form URL-encoded",
            "Change body encoding > Multipart",
            "Change body encoding > JSON",
            "Save entire history",
            "Copy URL",
            "Copy as curl command (bash)",
            "Save item",
            "Add to site map",
        ];
        let mut ours = Vec::new();
        labels(REQUEST_MENU, "", &mut ours);
        for convert in [
            "Convert selection > URL > URL-decode",
            "Convert selection > HTML > HTML-encode key characters",
            "Convert selection > Base64 > Base64-encode",
        ] {
            assert!(ours.iter().any(|l| l == convert), "{convert}");
        }
        ours.retain(|l| burp.contains(&l.as_str()));
        assert_eq!(ours, burp);
    }

    #[test]
    fn url_encode_as_you_type_encodes_typed_key_characters() {
        assert_eq!(live_url_encode("a=1", "a=1&"), Some(("a=1%26".into(), 6)));
        assert_eq!(
            live_url_encode("q=ab", "q=a b"),
            Some(("q=a%20b".into(), 6))
        );
        assert_eq!(live_url_encode("q=a", "q=ax"), None, "letters stay");
        assert_eq!(live_url_encode("x", "x\r\n"), None, "Enter is not encoded");
        assert_eq!(
            live_url_encode("", "a=b&c=d&e=f"),
            None,
            "a paste is not typing"
        );
        assert_eq!(live_url_encode("q=é", "q=é="), Some(("q=é%3d".into(), 6)));
        assert_eq!(encode_typed("abc"), None);
    }

    /// "Normalize HTTP/1 line endings": bare LF in the head becomes CRLF,
    /// the body and an HTTP/2 request are left alone.
    #[test]
    fn normalize_gives_the_head_crlf_and_leaves_the_body() {
        let n = normalize_http1_line_endings;
        assert_eq!(
            n("POST /x HTTP/1.1\nHost: a\r\nX: 1\n\nline1\nline2"),
            "POST /x HTTP/1.1\r\nHost: a\r\nX: 1\r\n\r\nline1\nline2"
        );
        let crlf = "GET / HTTP/1.1\r\nHost: a\r\n\r\nbody\nstays";
        assert_eq!(n(crlf), crlf);
        // No blank line yet: every line is a head line.
        assert_eq!(
            n("GET / HTTP/1.1\nHost: a\n"),
            "GET / HTTP/1.1\r\nHost: a\r\n"
        );
        assert_eq!(n("GET / HTTP/1.1"), "GET / HTTP/1.1");
        let h2 = "GET / HTTP/2\nhost: a\n\n";
        assert_eq!(n(h2), h2);
        // The same test the send path uses: the version in any case.
        let h2_lower = "GET / http/2\nhost: a\n\n";
        assert_eq!(n(h2_lower), h2_lower);
    }

    #[test]
    fn paste_keeps_crlf_messages_crlf() {
        // egui-winit hands the widget LF; an HTTP editor gets CRLF back.
        assert_eq!(
            paste_line_breaks("", "GET / HTTP/1.1\nHost: a\n\n"),
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        assert_eq!(
            paste_line_breaks("GET / HTTP/1.1\r\n", "a\r\nb\nc"),
            "a\r\nb\r\nc"
        );
        // An LF-only buffer keeps LF.
        assert_eq!(paste_line_breaks("line one\nline two", "x\r\ny"), "x\ny");
        assert_eq!(paste_line_breaks("", "single"), "single");
    }

    #[test]
    fn python_script_repeats_the_request() {
        let req = b"POST /api/login?x=1 HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/json\r\nCookie: sid=abc; lang=\"en\"\r\nContent-Length: 20\r\n\r\n{\"u\":\"a\\\\b\",\"n\":1}\n\xff";
        let py = python_requests(req, "https://app.test/api/login?x=1");
        assert!(
            py.starts_with("import requests\n\nurl = \"https://app.test/api/login?x=1\"\n"),
            "{py}"
        );
        assert!(
            py.contains("headers = {\"Content-Type\": \"application/json\"}\n"),
            "{py}"
        );
        assert!(
            py.contains("cookies = {\"sid\": \"abc\", \"lang\": \"\\\"en\\\"\"}\n"),
            "{py}"
        );
        assert!(
            py.contains("data = b\"{\\\"u\\\":\\\"a\\\\\\\\b\\\",\\\"n\\\":1}\\n\\xff\"\n"),
            "{py}"
        );
        assert!(py.contains("requests.request(\"POST\", url, headers=headers, cookies=cookies, data=data, verify=False, allow_redirects=False)"), "{py}");
        // A GET has no data argument.
        let get = python_requests(
            b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n",
            "http://app.test/",
        );
        assert!(
            get.contains(
                "requests.request(\"GET\", url, headers=headers, cookies=cookies, verify=False"
            ) && !get.contains("data ="),
            "{get}"
        );
    }

    #[test]
    fn previous_response_is_the_one_before_the_latest() {
        let h = |r: Option<&str>| net::RepHistoryEntry {
            request: "req".to_string(),
            response: net::RepHistoryEntry::kept(r.map(str::as_bytes)),
            status: String::new(),
            request_body: None,
        };
        assert_eq!(previous_response::<net::RepHistoryEntry>(&[]), None);
        assert_eq!(previous_response(&[h(Some("one"))]), None);
        assert_eq!(
            previous_response(&[h(Some("one")), h(Some("two"))]),
            Some(b"one".to_vec())
        );
        // A failed send in between is skipped.
        assert_eq!(
            previous_response(&[h(Some("one")), h(None), h(Some("three"))]),
            Some(b"one".to_vec())
        );
        let r = |q: &str| net::RepHistoryEntry {
            request: q.to_string(),
            response: None,
            status: String::new(),
            request_body: None,
        };
        assert_eq!(previous_request(&[r("a")]), None);
        assert_eq!(
            previous_request(&[r("a"), r("b"), r("c")]),
            Some(b"b".to_vec())
        );
    }

    #[test]
    fn curl_command_matches_burp_shape() {
        let req = b"POST /a?b=1 HTTP/1.1\r\nHost: h.test\r\nCookie: s=1; t=2\r\nX-Q: it's\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        let c = curl_command(req, "https://h.test/a?b=1");
        assert_eq!(
            c,
            "curl --path-as-is -i -s -k -X $'POST' \\\n    -H $'Host: h.test' -H $'X-Q: it\\'s' -H $'Content-Length: 7' \\\n    -b $'s=1; t=2' \\\n    --data-binary $'{\\\"a\\\":1}' \\\n    $'https://h.test/a?b=1'"
        );
        let raw = curl_command(b"POST / HTTP/1.1\r\nHost: h\r\n\r\n@file\x01", "http://h/");
        assert!(raw.contains("--data-raw $'@file\\x01'"), "{raw}");
        // #1883: a NUL byte cannot be in an argument.
        let nul = curl_command(
            b"POST / HTTP/1.1\r\nHost: h\r\n\r\n5%\x00'\\\xff",
            "http://h/",
        );
        assert!(
            nul.contains(r"--data-binary @<(printf -- '5%%\x00\x27\\\xff') "),
            "{nul}"
        );
    }

    /// AR-09: "Copy as curl" and "Copy as Python" of a tab holding a binary
    /// body carry its bytes, not the replacement characters of the editor's
    /// text.
    #[test]
    fn copy_as_curl_and_python_use_the_captured_bytes_of_a_binary_body() {
        let raw = b"POST /up HTTP/1.1\r\nHost: h.test\r\nContent-Length: 6\r\n\r\n\x01\xff\xfe\x02\xc3\x28";
        crate::util::remember_binary_body(raw);
        let text = String::from_utf8_lossy(raw).into_owned();
        assert!(text.contains('\u{fffd}'), "the editor text is lossy");
        let service = Service {
            host: "h.test".into(),
            port: 80,
            https: false,
        };
        let curl = curl_for_tab(&text, &service);
        assert!(
            curl.contains("--data-binary $'\\x01\\xff\\xfe\\x02\\xc3('"),
            "{curl}"
        );
        assert!(
            !curl.contains("\\xef\\xbf\\xbd"),
            "no replacement characters: {curl}"
        );
        let python = python_for_tab(&text, &service);
        assert!(python.contains("\\xff\\xfe"), "{python}");
        assert!(!python.contains("\\xef\\xbf\\xbd"), "{python}");
        // Editing the head keeps the body's bytes; editing the body text
        // makes it the text.
        let head_edit = curl_for_tab(&text.replace("/up", "/other"), &service);
        assert!(
            head_edit.contains("\\xff\\xfe") && head_edit.contains("/other"),
            "{head_edit}"
        );
        let edited = format!("{text}x");
        let curl = curl_for_tab(&edited, &service);
        assert!(
            curl.contains("\\xef\\xbf\\xbd"),
            "an edited body is the text: {curl}"
        );
    }

    fn tabs(n: u64) -> Vec<net::RepTab> {
        (1..=n)
            .map(|i| new_tab(i, "h", 80, false, format!("GET /{i} HTTP/1.1\r\n\r\n")))
            .collect()
    }

    fn ids(v: &[net::RepTab]) -> Vec<u64> {
        v.iter().map(|t| t.id).collect()
    }

    #[test]
    fn send_mode_labels_and_fallback() {
        use webprobe_core::send_group::GroupMode as G;
        let par = SendMode::Group(G::Parallel);
        assert_eq!(par.menu_label(), "Send group in parallel (last-byte sync)");
        assert_eq!(par.button_label(true), "Send group (parallel)");
        // A tab outside any group sends itself whatever the menu says.
        assert_eq!(par.effective(false), SendMode::Tab);
        assert_eq!(par.button_label(false), "Send");
        assert_eq!(
            SendMode::ALL,
            [
                SendMode::Tab,
                SendMode::Group(G::SingleConnection),
                SendMode::Group(G::Separate),
                SendMode::Group(G::Parallel),
            ]
        );
    }

    #[test]
    fn plus_menu_close_all_and_ws_target() {
        // #1883: also when there are more than the reopen list usually keeps.
        let (mut many, mut closed) = (tabs(30), Vec::new());
        close_tabs(&mut many, 0, CloseWhich::All, &mut closed, || 99);
        assert_eq!(closed.len(), 30);
        close_tabs(&mut many, 0, CloseWhich::This, &mut closed, || 100);
        assert_eq!(closed.len(), 20);
        // #973: Close all tabs leaves one fresh tab and every tab reopens.
        let mut v = tabs(3);
        let mut closed = Vec::new();
        assert_eq!(
            close_tabs(&mut v, 0, CloseWhich::All, &mut closed, || 99),
            0
        );
        assert_eq!(ids(&v), [99]);
        assert_eq!(closed.len(), 3);
        // New WebSocket tab: the URL gives host, port, TLS and path.
        assert_eq!(
            ws_target("wss://h.test/chat?x=1"),
            Some(("h.test".into(), 443, true, "/chat?x=1".into()))
        );
        assert_eq!(
            ws_target("ws://127.0.0.1:8080"),
            Some(("127.0.0.1".into(), 8080, false, "/".into()))
        );
        assert_eq!(ws_target("https://h.test/"), None);
        assert_eq!(ws_target("wss://"), None);
        assert_eq!(ws_target("ws://h:notaport/"), None);
        assert_eq!(
            ws_target("WSS://H.test"),
            Some(("H.test".into(), 443, true, "/".into()))
        );
        assert_eq!(
            ws_target("wss://[::1]/s"),
            Some(("::1".into(), 443, true, "/s".into()))
        );
        assert_eq!(
            ws_target("ws://[::1]:9000"),
            Some(("::1".into(), 9000, false, "/".into()))
        );
        assert_eq!(ws_target("ws://[::1"), None);
    }

    #[test]
    fn tab_close_variants_and_reopen() {
        let mut closed = Vec::new();
        let mut v = tabs(5);
        assert_eq!(
            close_tabs(&mut v, 2, CloseWhich::Right, &mut closed, || 99),
            2
        );
        assert_eq!(ids(&v), vec![1, 2, 3]);
        assert_eq!(
            close_tabs(&mut v, 1, CloseWhich::Left, &mut closed, || 99),
            0
        );
        assert_eq!(ids(&v), vec![2, 3]);
        assert_eq!(
            close_tabs(&mut v, 1, CloseWhich::Others, &mut closed, || 99),
            0
        );
        assert_eq!(ids(&v), vec![3]);
        // Closing the last tab leaves a fresh one.
        assert_eq!(
            close_tabs(&mut v, 0, CloseWhich::This, &mut closed, || 99),
            0
        );
        assert_eq!(ids(&v), vec![99]);
        assert_eq!(closed.len(), 5);
        let i = reopen_tab(&mut v, &mut closed, 100).unwrap();
        assert_eq!(
            (i, v[i].request.as_str()),
            (1, "GET /3 HTTP/1.1\r\n\r\n"),
            "the last closed tab comes back"
        );
        let mut w = tabs(3);
        assert_eq!(
            close_tabs(&mut w, 2, CloseWhich::This, &mut closed, || 0),
            1,
            "selection moves left"
        );
    }

    #[test]
    fn tab_duplicate_move_rename() {
        let mut v = tabs(3);
        v[0].response = Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
        assert_eq!(duplicate_tab(&mut v, 0, 7), Some(1));
        assert_eq!(ids(&v), vec![1, 7, 2, 3]);
        assert_eq!(v[1].request, v[0].request);
        assert!(v[1].response.is_none(), "a duplicate starts unsent");
        assert_eq!(move_tab(&mut v, 0, 3), 3);
        assert_eq!(ids(&v), vec![7, 2, 3, 1]);
        assert!(rename_tab(&mut v, 2, "  login  "));
        assert_eq!(v[1].name, "login");
        assert!(!rename_tab(&mut v, 2, "   "), "blank names are refused");
        assert_eq!(v[1].name, "login");
    }

    /// E-04: the project file keeps Repeater tabs in strip order with their
    /// names (renames) and contents (project.rs ProjectRepeater, written in
    /// tab order by tools::save_project).
    #[test]
    fn project_file_keeps_tab_order_names_and_contents() {
        let tab = |name: &str, req: &str| crate::project::ProjectRepeater {
            name: name.into(),
            host: "h".into(),
            port: 8443,
            https: true,
            request: req.into(),
            response: Some("HTTP/1.1 200 OK\r\n\r\n".into()),
            result_line: "Done".into(),
            response_b64: None,
            request_body_b64: None,
            history: Vec::new(),
            sni: None,
            ws: None,
        };
        let d = crate::project::ProjectData {
            repeaters: vec![
                tab("login", "GET /a HTTP/1.1\r\n\r\n"),
                tab("3", "POST /b HTTP/1.1\r\n\r\nx"),
            ],
            ..Default::default()
        };
        let back = crate::project::import_json(&crate::project::export_json(&d).unwrap()).unwrap();
        let got: Vec<(&str, &str, u16, bool)> = back
            .repeaters
            .iter()
            .map(|r| (r.name.as_str(), r.request.as_str(), r.port, r.https))
            .collect();
        assert_eq!(
            got,
            vec![
                ("login", "GET /a HTTP/1.1\r\n\r\n", 8443, true),
                ("3", "POST /b HTTP/1.1\r\n\r\nx", 8443, true)
            ]
        );
        assert_eq!(
            back.repeaters[0].response.as_deref(),
            Some("HTTP/1.1 200 OK\r\n\r\n")
        );
    }

    #[test]
    fn a_graphql_subscription_message_reads_as_its_operation_with_the_raw_frame() {
        let raw = r#"{"id":"1","type":"subscribe","payload":{"query":"subscription { tick }"}}"#;
        let text = ws_payload_text(raw);
        assert!(
            text.starts_with("GraphQL operation: subscribe (id 1)\n"),
            "{text}"
        );
        assert!(
            text.contains("# Operation\nsubscription { tick }\n"),
            "{text}"
        );
        assert!(text.ends_with(&format!("# Raw message\n{raw}")), "{text}");
        assert_eq!(ws_payload_text("plain chat"), "plain chat");
    }

    #[test]
    fn a_subscription_message_lists_its_stream_by_operation_id() {
        let row = |id: u64, dir: &str, text: &str| (id, dir.to_string(), text.to_string());
        let rows = vec![
            row(1, "outgoing", r#"{"type":"connection_init"}"#),
            row(
                2,
                "outgoing",
                r#"{"id":"1","type":"subscribe","payload":{"query":"subscription { m }"}}"#,
            ),
            row(
                3,
                "outgoing",
                r#"{"id":"2","type":"subscribe","payload":{"query":"subscription { n }"}}"#,
            ),
            row(
                4,
                "incoming",
                r#"{"id":"1","type":"next","payload":{"data":{"m":1}}}"#,
            ),
            row(5, "incoming", "plain chat"),
            row(6, "incoming", r#"{"id":"1","type":"complete"}"#),
        ];
        let s = ws_stream_text(&rows, "1", 4).expect("stream of three");
        assert!(s.contains("# Stream (id 1): 3 messages"), "{s}");
        assert!(s.contains("#2 outgoing subscribe\n"), "{s}");
        assert!(s.contains("#4 incoming next (selected)\n"), "{s}");
        assert!(s.contains("#6 incoming complete\n"), "{s}");
        assert!(!s.contains("#3"), "another stream is not listed: {s}");
        // The Repeater history line leads with the summary; others are as before.
        let p = ws_repeater_preview("text", rows[1].2.as_bytes());
        assert!(p.starts_with("[GraphQL operation: subscribe"), "{p}");
        assert!(p.ends_with(r#""subscription { m }"}}"#), "{p}");
        assert_eq!(ws_repeater_preview("text", b"plain\nchat"), "plain chat");
        assert_eq!(ws_repeater_preview("binary", &[0xde, 0xad]), "dead");
        // A stream of one message gets no listing.
        assert_eq!(ws_stream_text(&rows, "2", 3), None);
    }

    #[test]
    fn ws_url_comes_from_the_upgrade_request() {
        let origin =
            "GET /chat?room=1 HTTP/1.1\r\nHost: shop.test:8443\r\nUpgrade: websocket\r\n\r\n";
        assert_eq!(
            ws_url("shop.test", origin, Some(true)).as_deref(),
            Some("https://shop.test:8443/chat?room=1")
        );
        assert_eq!(
            ws_url("shop.test", origin, None).as_deref(),
            Some("shop.test:8443/chat?room=1")
        );
        let absolute = "GET http://127.0.0.1:9/ws HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n";
        assert_eq!(
            ws_url("127.0.0.1", absolute, None).as_deref(),
            Some("http://127.0.0.1:9/ws")
        );
        assert_eq!(
            ws_url("h", "GET /x HTTP/1.1\r\n\r\n", Some(false)).as_deref(),
            Some("http://h/x")
        );
        assert_eq!(ws_url("h", "", None), None);
    }

    #[test]
    fn ws_handshake_text_shows_request_then_response_and_says_when_missing() {
        let both = vec![
            (
                "response".to_string(),
                "HTTP/1.1 101 Switching Protocols\r\n\r\n".to_string(),
            ),
            (
                "request".to_string(),
                "GET /chat HTTP/1.1\r\nHost: h\r\n\r\n".to_string(),
            ),
        ];
        assert_eq!(
            ws_handshake_text(&both),
            "GET /chat HTTP/1.1\r\nHost: h\n\nHTTP/1.1 101 Switching Protocols"
        );
        assert!(ws_handshake_text(&both[..1]).starts_with("(no upgrade request recorded)"));
        assert!(ws_handshake_text(&[]).contains("no longer in the history"));
    }

    /// One frame of `draw`: every text painted, with where it is.
    fn frame(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        mut draw: impl FnMut(&mut Ui),
    ) -> Vec<(String, egui::Pos2)> {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 800.0));
        let out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| draw(ui));
            },
        );
        let texts = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some((
                    t.galley.job.text.clone(),
                    t.pos + t.galley.rect.center().to_vec2(),
                )),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts
    }

    fn click(ctx: &egui::Context, at: egui::Pos2, mut draw: impl FnMut(&mut Ui)) {
        frame(ctx, vec![egui::Event::PointerMoved(at)], &mut draw);
        for pressed in [true, false] {
            let event = egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            frame(ctx, vec![event], &mut draw);
        }
    }

    fn find(texts: &[(String, egui::Pos2)], text: &str) -> egui::Pos2 {
        let hit = texts.iter().find(|(t, _)| t == text);
        hit.unwrap_or_else(|| panic!("{text} is not drawn")).1
    }

    #[test]
    fn a_long_intercept_queue_draws_and_parses_only_the_rows_in_view() {
        let shared = net::Shared::in_memory();
        let (tx, _rx) = std::sync::mpsc::channel();
        for id in 1..=2000 {
            shared.intercept.queue.lock().push(net::InterceptItem::new(
                id,
                "a.test",
                80,
                format!("GET /p{id} HTTP/1.1\r\nHost: a.test\r\n\r\n"),
                tx.clone(),
                net::InterceptKind::Request { https: false },
            ));
        }
        let ids: Vec<u64> = (1..=2000).collect();
        let ctx = egui::Context::default();
        let mut st = State::default();
        let mut texts = Vec::new();
        for _ in 0..3 {
            texts = frame(&ctx, vec![], |ui| {
                intercept_table(ui, &shared, &mut st, &ids, 140.0)
            });
        }
        let urls = texts
            .iter()
            .filter(|(t, _)| t.starts_with("http://a.test/p"));
        assert!((7..=9).contains(&urls.count()), "{texts:?}");
        // Hidden columns stay hidden, in the header and in the rows.
        assert!(!texts.iter().any(|(t, _)| t == "Host" || t == "a.test"));
        // The cells sit under their header.
        let row = find(&texts, "http://a.test/p3");
        click(&ctx, row, |ui| {
            intercept_table(ui, &shared, &mut st, &ids, 140.0)
        });
        assert_eq!(st.intercept_sel, Some(3));
        // The options menu's columns are the table's.
        st.intercept_cols.hidden[3] = true;
        let texts = frame(&ctx, vec![], |ui| {
            intercept_table(ui, &shared, &mut st, &ids, 140.0)
        });
        find(&texts, "Host");
        find(&texts, "a.test");
    }

    #[test]
    fn the_websockets_table_draws_the_rows_in_view_with_the_bambda_cell_and_sorts() {
        let shared = net::Shared::in_memory();
        for id in 1..=2000u64 {
            shared.ws.history.push(net::WsEntry {
                id,
                ts: 0,
                host: format!("h{id}.test"),
                direction: "client -> server".into(),
                opcode: "text".into(),
                payload: b"hello".as_slice().into(),
                socket: 0,
            });
        }
        let mut cols: Vec<_> = WS_COLUMNS
            .iter()
            .map(|(n, w)| crate::table::Column::new(*n, *w))
            .collect();
        cols.push(crate::table::Column::new("Mine", 160.0));
        let mut st = State {
            ws_rows: crate::row_cache::RowCache::holding(
                (0..2000).map(|k| (k as usize, k + 1)).collect(),
            ),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let draw = |ui: &mut Ui, st: &mut State| {
            ws_table(ui, &shared, st, &cols, 200.0, &|id| {
                Some((7, format!("bambda {id}"), None))
            });
        };
        let mut texts = Vec::new();
        for _ in 0..3 {
            texts = frame(&ctx, vec![], |ui| draw(ui, &mut st));
        }
        let drawn = texts
            .iter()
            .filter(|(t, _)| t.starts_with("bambda "))
            .count();
        assert!((10..=12).contains(&drawn), "{drawn} rows drawn");
        click(&ctx, find(&texts, "h4.test"), |ui| draw(ui, &mut st));
        assert_eq!(st.ws_sel, Some(4));
        // Ascending, descending, arrival order; the Bambda column does not
        // sort.
        let head = find(&texts, "Length");
        for want in [(4, true), (4, false)] {
            click(&ctx, head, |ui| draw(ui, &mut st));
            assert_eq!((st.ws_cols.sort_col, st.ws_cols.sort_asc), want);
        }
        click(&ctx, find(&texts, "Mine"), |ui| draw(ui, &mut st));
        assert_eq!((st.ws_cols.sort_col, st.ws_cols.sort_asc), (4, false));
        click(&ctx, head, |ui| draw(ui, &mut st));
        assert_eq!(st.ws_cols.sort_col, usize::MAX);
    }

    /// #626: without a node for the row itself
    /// an AT-SPI client (egui-mcp, a screen reader) sees an empty table and
    /// cannot target a row for its context menu.
    #[test]
    fn ws_history_rows_carry_an_accessible_row_node() {
        let shared = net::Shared::in_memory();
        shared.ws.history.push(net::WsEntry {
            id: 1,
            ts: 0,
            host: "http://127.0.0.1:9/chat".into(),
            direction: "client -> server".into(),
            opcode: "text".into(),
            payload: b"hello".as_slice().into(),
            socket: 0,
        });
        let mut app = crate::App::new(shared);
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut rows = Vec::new();
        for _ in 0..3 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200.0, 800.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| ws_history_view(&mut app, ui));
                },
            );
            let update = out.platform_output.accesskit_update.take();
            out.drop_without_applying_deltas();
            rows = update
                .map(|u| {
                    u.nodes
                        .iter()
                        .filter(|(_, n)| n.role() == egui::accesskit::Role::Row)
                        .map(|(_, n)| n.label().unwrap_or_default().to_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
        }
        assert_eq!(rows.len(), 1, "one row node per message: {rows:?}");
        assert!(
            rows[0].contains("http://127.0.0.1:9/chat") && rows[0].contains("text"),
            "the row's label reads its visible cells: {rows:?}"
        );
    }

    #[test]
    fn ws_sort_keys_order_numbers_as_numbers_and_text_without_case() {
        let entry = |id: u64, host: &str, len: usize| net::WsEntry {
            id,
            host: host.into(),
            payload: vec![0; len].into(),
            ts: 0,
            direction: "client -> server".into(),
            opcode: "text".into(),
            socket: 0,
        };
        let (a, b) = (entry(9, "b.test", 100), entry(10, "A.test", 9));
        assert!(ws_sort_key(&a, 0, false) < ws_sort_key(&b, 0, false));
        assert!(ws_sort_key(&b, 1, false) < ws_sort_key(&a, 1, false));
        assert!(ws_sort_key(&b, 4, false) < ws_sort_key(&a, 4, false));
        assert!(ws_sort_key(&a, 3, false) < ws_sort_key(&a, 3, true));
    }

    #[test]
    fn ws_filter_by_direction_and_search() {
        let e = |dir: &str, op: &str, p: &str| net::WsEntry {
            id: 1,
            ts: 0,
            host: "h".into(),
            direction: dir.into(),
            opcode: op.into(),
            payload: p.as_bytes().into(),
            socket: 0,
        };
        // Burp's export round-trips, and a fresh filter writes its defaults.
        let text = include_str!("../../qa/burp-comparison-2026-12-07/mcp/project-options.json");
        let json: serde_json::Value = serde_json::from_str(text).unwrap();
        let burp = json
            .pointer("/proxy/web_sockets_history_display_filter")
            .unwrap();
        let mut g = WsFilter::default();
        let mut notes = Vec::new();
        g.apply_burp_options(burp, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(&g.to_burp_options(), burp);
        assert_eq!(&WsFilter::default().to_burp_options(), burp);
        g.apply_burp_options(
            &serde_json::json!({"by_request_type": {"hide_outgoing_messages": true}, "by_annotation": {"show_only_highlighted_items": true}}),
            &mut notes,
        );
        assert!(g.hide_outgoing && notes.len() == 1, "{notes:?}");
        let mut f = WsFilter::default();
        let out = e("client -> server", "text", "Hello");
        let inc = e("server -> client", "text", "world");
        assert!(ws_row_visible(&f, &out, |_| true));
        f.hide_outgoing = true;
        assert!(!ws_row_visible(&f, &out, |_| true) && ws_row_visible(&f, &inc, |_| true));
        f = WsFilter {
            term: "hello".into(),
            ..Default::default()
        };
        assert!(ws_row_visible(&f, &out, |_| true) && !ws_row_visible(&f, &inc, |_| true));
        f.case_sensitive = true;
        assert!(!ws_row_visible(&f, &out, |_| true));
        f = WsFilter {
            term: "w.rld".into(),
            regex: true,
            negative: true,
            ..Default::default()
        };
        assert!(ws_row_visible(&f, &out, |_| true) && !ws_row_visible(&f, &inc, |_| true));
        f = WsFilter {
            hide_control: true,
            ..Default::default()
        };
        assert!(!ws_row_visible(
            &f,
            &e("server -> client", "ping", ""),
            |_| true
        ));
        f = WsFilter {
            in_scope_only: true,
            ..Default::default()
        };
        assert!(!ws_row_visible(&f, &out, |_| false));
    }
}

/// How Repeater sends this request (Burp's rules): an HTTP/2 request only
/// over HTTP/2; an HTTP/1 request only over HTTP/1 unless "Allow HTTP/2
/// ALPN override" lets the server pick.
pub fn http2_choice(req: &str, alpn_override: bool, strip_connection: bool) -> net::Http2Choice {
    // #1318: WebProbe's HTTP/3 entry: over HTTP/3 only.
    if crate::reqfmt::is_http3(req) {
        return net::Http2Choice {
            want_h2: None,
            strip_connection,
            force_h2: false,
            force_h3: true,
            reuse: Default::default(),
        };
    }
    let want_h2 = if is_http2(req) {
        Some(true)
    } else if alpn_override {
        None
    } else {
        Some(false)
    };
    net::Http2Choice {
        want_h2,
        strip_connection,
        force_h2: false,
        force_h3: false,
        reuse: Default::default(),
    }
}

/// Validate and normalize a host for Intercept "Edit target". Strips one
/// outer `[` / `]` pair for IPv6 literals and rejects empty strings or hosts
/// containing whitespace, control characters, URI delimiters, or non-IPv6
/// colons.
pub fn normalize_target_host(host: &str) -> Option<String> {
    let trimmed = host.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if inner.is_empty()
        || inner.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '/' | '\\' | '@' | '?' | '#' | '[' | ']' | '"' | '\'')
        })
    {
        return None;
    }
    if inner.contains(':') && inner.parse::<std::net::Ipv6Addr>().is_err() {
        return None;
    }
    Some(inner.to_string())
}

/// Burp's Intercept "Edit target": point the held request at another host
/// and port. The proxy connects to the Host header after the edit, so the
/// port is always written (the listener port must not stand in for it).
/// An absolute-form request line keeps its scheme and path.
pub fn retarget_request(raw: &str, host: &str, port: u16) -> String {
    let Some(host) = normalize_target_host(host) else {
        return raw.to_string();
    };
    if port == 0 {
        return raw.to_string();
    }
    let shown = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let authority = format!("{shown}:{port}");
    let (head, sep, body) = match (raw.find("\r\n\r\n"), raw.find("\n\n")) {
        (Some(crlf), Some(lf)) if lf < crlf => (&raw[..lf], "\n", &raw[lf + 2..]),
        (Some(crlf), _) => (&raw[..crlf], "\r\n", &raw[crlf + 4..]),
        (None, Some(lf)) => (&raw[..lf], "\n", &raw[lf + 2..]),
        (None, None) => {
            let sep = if raw.contains("\r\n") { "\r\n" } else { "\n" };
            (raw, sep, "")
        }
    };
    let mut lines: Vec<String> = head.split(sep).map(str::to_string).collect();
    if lines.is_empty() {
        return raw.to_string();
    }
    let mut words = lines[0].split_whitespace();
    let method = words.next().unwrap_or("GET");
    let target = words.next().unwrap_or("/");
    let version = words.next().unwrap_or("HTTP/1.1");
    let target = retarget_line(target, &authority);
    lines[0] = format!("{method} {target} {version}");
    let host_line = format!("Host: {authority}");
    if let Some(line) = lines.iter_mut().skip(1).find(|line| {
        line.split(':')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("host"))
    }) {
        *line = host_line;
    } else {
        lines.insert(1, host_line);
    }
    let mut out = lines.join(sep);
    out.push_str(sep);
    out.push_str(sep);
    out.push_str(body);
    out
}

fn retarget_line(target: &str, authority: &str) -> String {
    let Some(scheme) = target
        .strip_prefix("https://")
        .map(|_| "https")
        .or_else(|| target.strip_prefix("http://").map(|_| "http"))
    else {
        return target.to_string();
    };
    let rest = &target[scheme.len() + 3..];
    let path_at = rest.find(['/', '?']).unwrap_or(rest.len());
    let path = &rest[path_at..];
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    format!("{scheme}://{authority}{path}")
}

#[cfg(test)]
mod protocol_tests {
    use super::*;

    /// #1334: an editor selection becomes one byte range into the request,
    /// with the editor's LF line breaks matched as the request's CRLF.
    #[test]
    fn an_editor_selection_becomes_a_byte_range_in_the_request() {
        let req = b"POST /login HTTP/1.1\r\nHost: a\r\n\r\nuser=bob&pass=x";
        assert_eq!(selection_marks(req, "user=bob"), [(33, 41)]);
        // A selection over a line break, as the editor shows it (LF).
        assert_eq!(selection_marks(req, "HTTP/1.1\nHost"), [(12, 26)]);
        assert!(selection_marks(req, "absent").is_empty());
        assert!(selection_marks(req, "").is_empty());
    }

    #[test]
    fn protocol_control_rewrites_the_version_and_picks_the_send_mode() {
        let r = "GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
        // As the Inspector's Protocol control does it.
        let with_version = |request: &str, version: &str| {
            let request = request.as_bytes();
            let bytes = webprobe_core::inspector::with_version(request, version);
            String::from_utf8(bytes).unwrap()
        };
        let h2 = with_version(r, "HTTP/2");
        assert_eq!(h2, "GET /a HTTP/2\r\nHost: h\r\n\r\n");
        assert!(is_http2(&h2) && !is_http2(r));
        assert_eq!(with_version(&h2, "HTTP/1.1"), r);
        assert_eq!(http2_choice(&h2, false, true).want_h2, Some(true));
        assert_eq!(http2_choice(r, false, true).want_h2, Some(false));
        assert_eq!(http2_choice(r, true, true).want_h2, None);
        // #1318: WebProbe's HTTP/3 entry rewrites the version to HTTP/3 and
        // sends over HTTP/3 only, whatever the ALPN override says.
        let h3 = with_version(r, "HTTP/3");
        assert!(crate::reqfmt::is_http3(&h3) && !is_http2(&h3));
        assert_eq!(with_version(&h3, "HTTP/1.1"), r);
        for alpn in [false, true] {
            let c = http2_choice(&h3, alpn, true);
            assert!(c.force_h3 && !c.force_h2 && c.want_h2.is_none());
        }
        assert!(!http2_choice(r, false, true).force_h3);
        let hop = hop_choice(Some(http2_choice(&h3, false, true)), true, false).unwrap();
        assert!(hop.force_h3, "a redirect keeps HTTP/3");
        // Burp's behaviour, per the R-12 research notes: a redirection to
        // another service negotiates its protocol unless the protocol choice
        // is enforced.
        let tab = Some(http2_choice(&h2, false, true));
        assert_eq!(hop_choice(tab, false, false), tab, "same service");
        assert_eq!(hop_choice(tab, true, true), tab, "enforced");
        let auto = hop_choice(tab, true, false).unwrap();
        assert_eq!((auto.want_h2, auto.strip_connection), (None, true));
        assert_eq!(hop_choice(None, true, false), None);
    }

    #[test]
    fn edit_target_rewrites_the_host_header_and_an_absolute_url() {
        let origin = retarget_request(
            "GET /a?q=1 HTTP/1.1\r\nHost: old.test\r\n\r\n",
            "new.test",
            8443,
        );
        assert!(origin.starts_with("GET /a?q=1 HTTP/1.1\r\nHost: new.test:8443\r\n\r\n"));
        let absolute = retarget_request(
            "GET http://old.test/a HTTP/1.1\nHost: old.test\n\n",
            "new.test",
            80,
        );
        assert_eq!(
            absolute,
            "GET http://new.test:80/a HTTP/1.1\nHost: new.test:80\n\n"
        );
        assert_eq!(
            retarget_request("GET / HTTP/1.1\r\n\r\n", "  ", 80),
            "GET / HTTP/1.1\r\n\r\n"
        );
        // LF headers stay LF even when the body contains CRLF.
        let mixed = retarget_request(
            "POST / HTTP/1.1\nHost: old.test\nContent-Length: 4\n\na\r\nb",
            "new.test",
            8080,
        );
        assert_eq!(
            mixed,
            "POST / HTTP/1.1\nHost: new.test:8080\nContent-Length: 4\n\na\r\nb"
        );
        // Invalid hosts leave the request unchanged; valid IPv6 gets bracketed.
        assert_eq!(
            retarget_request("GET / HTTP/1.1\r\nHost: old.test\r\n\r\n", "bad host", 80),
            "GET / HTTP/1.1\r\nHost: old.test\r\n\r\n"
        );
        assert_eq!(
            retarget_request("GET / HTTP/1.1\r\nHost: old.test\r\n\r\n", "[]", 80),
            "GET / HTTP/1.1\r\nHost: old.test\r\n\r\n"
        );
        assert_eq!(
            retarget_request("GET / HTTP/1.1\r\nHost: old.test\r\n\r\n", "[::1]", 8443),
            "GET / HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n"
        );
    }

    #[test]
    fn options_snapshot_round_trips_into_state() {
        // #805: the desktop state and the engine snapshot agree in both
        // directions, field for field.
        use webprobe_core::burp_config::{RepeaterFollow, RepeaterOptions};
        let state = State {
            follow: FollowMode::InScope,
            process_cookies: true,
            h2_alpn_override: true,
            h2_strip_connection: false,
            normalize_line_endings: false,
            enforce_protocol_in_redirections: true,
            reuse_h1: true,
            reuse_h2: false,
            ..Default::default()
        };
        let snapshot = state.options_snapshot();
        assert_eq!(
            snapshot,
            RepeaterOptions {
                allow_http2_alpn_override: true,
                enable_http1_keep_alive: true,
                enable_http2_connection_reuse: false,
                enforce_protocol_in_redirections: true,
                follow_redirections: RepeaterFollow::InScope,
                normalize_line_endings: false,
                process_cookies_in_redirections: true,
                strip_connection_header_over_http2: false,
            }
        );
        // Applying it to a fresh state restores every send option.
        let mut fresh = State::default();
        fresh.apply_options(&snapshot);
        assert_eq!(fresh.follow, FollowMode::InScope);
        assert!(fresh.process_cookies && fresh.h2_alpn_override);
        assert!(!fresh.h2_strip_connection && !fresh.normalize_line_endings);
        assert!(fresh.enforce_protocol_in_redirections);
        assert!(fresh.reuse_h1 && !fresh.reuse_h2);
        // And the snapshot of the restored state is the same snapshot.
        assert_eq!(fresh.options_snapshot(), snapshot);
    }
}
