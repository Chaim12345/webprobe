// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// "scheme://host[:port]" of a history entry, the port omitted when it is the
/// scheme's default (Burp's Host column).
pub fn history_host(e: &(impl Listed + ?Sized)) -> String {
    let scheme = if e.https() { "https" } else { "http" };
    let default = if e.https() { 443 } else { 80 };
    if e.port() == default || e.port() == 0 {
        format!("{scheme}://{}", e.host())
    } else {
        format!("{scheme}://{}:{}", e.host(), e.port())
    }
}

/// Whether [`history_host`] of `e` is `origin`, without making it: a table
/// of one host asks this of every row.
pub fn history_host_is(e: &(impl Listed + ?Sized), origin: &str) -> bool {
    let (scheme, default) = if e.https() {
        ("https://", 443)
    } else {
        ("http://", 80)
    };
    let rest = origin.strip_prefix(scheme);
    let Some(port) = rest.and_then(|r| r.strip_prefix(e.host())) else {
        return false;
    };
    if e.port() == default || e.port() == 0 {
        port.is_empty()
    } else {
        (port.strip_prefix(':')).is_some_and(|p| p == e.port().to_string())
    }
}

/// Text of the first HTML `<title>` element, or empty when there is none.
///
/// The tags match ASCII case-insensitively (`<TITLE>`, `<Title lang="en">`,
/// `</TITLE>`), and the title text keeps the case it had in `body`. The
/// search runs on bytes, so a multi-byte character before the tag cannot
/// move the slice. `<title` counts only when the next byte is `>` or ASCII
/// whitespace, so `<titlebar>` is not a title. The closing tag is searched
/// after the opening one, so `</title>x<title>` has no title.
pub fn extract_html_title(body: &str) -> String {
    let bytes = body.as_bytes();
    let Some(content_at) = find_title_content(bytes) else {
        return String::new();
    };
    let Some(end) = find_close_title(&bytes[content_at..]) else {
        return String::new();
    };
    body[content_at..content_at + end].trim().to_string()
}

/// Index where the title text starts, for the first real `<title` tag.
fn find_title_content(bytes: &[u8]) -> Option<usize> {
    let needle = b"<title";
    let mut i = 0;
    while let Some(window) = bytes.get(i..i + needle.len() + 1) {
        let next = window[needle.len()];
        if window[..needle.len()].eq_ignore_ascii_case(needle)
            && (next == b'>' || next.is_ascii_whitespace())
        {
            let after = i + needle.len();
            let gt = bytes[after..].iter().position(|&b| b == b'>')?;
            return Some(after + gt + 1);
        }
        i += 1;
    }
    None
}

fn find_close_title(bytes: &[u8]) -> Option<usize> {
    let needle = b"</title>";
    bytes
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

/// Derived history fields (P-05), computed once at insert: (params, extension, title, cookies).
pub fn derive_history_fields(e: &HistEntry) -> (bool, String, String, String) {
    let parts = util::parse_http(&e.req_raw);
    let query = parts.path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let body = e.req_raw.get(parts.head_len..).unwrap_or(&[]);
    let ct = util::get_header(&parts.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    // Burp flags every body it reads parameters from, not only a form.
    let body_params = !matches!(body.trim_ascii(), b"" | b"{}" | b"[]")
        && ["x-www-form-urlencoded", "multipart/", "json", "xml"]
            .iter()
            .any(|kind| ct.contains(kind));
    // A cookie does not count: with a session, every request has one.
    let params = !query.is_empty() || body_params;

    let path = parts.path.split('?').next().unwrap_or("");
    // Proxied requests arrive in absolute form (http://host:port/path): the
    // extension comes from the last segment of the path only.
    let path = match path.split_once("://") {
        Some((_, rest)) => rest.find('/').map(|i| &rest[i..]).unwrap_or("/"),
        None => path,
    };
    let last = path.rsplit('/').next().unwrap_or("");
    let extension = last
        .rsplit_once('.')
        .map(|(_, x)| x.to_ascii_lowercase())
        .unwrap_or_default();

    let mut title = String::new();
    let mut cookies = String::new();
    if let Some(resp) = &e.resp_raw {
        let rp = util::parse_http(resp);
        let ct = util::get_header(&rp.headers, "Content-Type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ct.contains("html") {
            let body = String::from_utf8_lossy(resp.get(rp.head_len..).unwrap_or(&[]));
            title = extract_html_title(&body);
        }
        let set = rp
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
            .map(|(_, v)| v.split(';').next().unwrap_or("").trim().to_string())
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>();
        cookies = set.join("; ");
    }
    (params, extension, title, cookies)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
pub fn record(
    shared: &Shared,
    req: &[u8],
    resp: Option<Vec<u8>>,
    note: Option<String>,
    default_port: u16,
    https: bool,
    listener_port: u16,
    edited: bool,
    ann: &webprobe_support::ext::Annotations,
    originals: Originals,
) -> u64 {
    // History shows the decoded message: chunked bodies reassembled and
    // content coding removed (MECHANICS.md A-01/A-02). The bytes forwarded to
    // the server or client are untouched.
    let mut note = note;
    let resp = resp.map(|r| {
        let (shown, part) = webprobe_codec::codec::normalize_response_noting(&r);
        // It can be large, and what follows makes the form for the store.
        drop(r);
        if let Some(part) = part {
            note = Some(match note.take() {
                Some(n) if !n.is_empty() => format!("{n}; {part}"),
                _ => part.to_string(),
            });
        }
        webprobe_support::body::Body::from(shown)
    });
    record_entry(
        shared,
        req,
        resp,
        note,
        default_port,
        https,
        listener_port,
        edited,
        ann,
        true,
        originals,
    )
}

/// Record one proxied exchange whose response is already in its history
/// form. `scan`: run the passive checks (not for a streaming response whose
/// body was not stored).
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
pub fn record_entry(
    shared: &Shared,
    req: &[u8],
    resp: Option<webprobe_support::body::Body>,
    note: Option<String>,
    default_port: u16,
    https: bool,
    listener_port: u16,
    edited: bool,
    ann: &webprobe_support::ext::Annotations,
    scan: bool,
    originals: Originals,
) -> u64 {
    let req = webprobe_codec::codec::normalize_request(req);
    record_entry_verbatim(
        shared,
        &req,
        resp,
        note,
        default_port,
        https,
        listener_port,
        edited,
        ann,
        scan,
        originals,
    )
}

/// Proxy > Miscellaneous: no logging at all, or none out of scope (Burp's
/// `disable_logging_to_history_and_site_map` and
/// `disable_out_of_scope_logging_to_history_and_site_map`).
pub(super) fn not_logged(shared: &Shared, to: (&str, u16, bool), path: &str) -> bool {
    let misc = super::incoming_request_edits(shared);
    misc.disable_logging
        || (misc.disable_out_of_scope_logging && {
            let origin = history_host(&HistEntry {
                host: to.0.to_string(),
                port: to.1,
                https: to.2,
                ..Default::default()
            });
            !shared.scope.lock().in_scope(&(origin + path))
        })
}

/// Like [`record_entry`] but stores the request bytes exactly as captured
/// (no chunked reassembly, no Content-Length rewrite). Used for requests
/// rejected as ambiguous, whose original framing is the evidence.
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
pub fn record_entry_verbatim(
    shared: &Shared,
    req: &[u8],
    resp: Option<webprobe_support::body::Body>,
    note: Option<String>,
    default_port: u16,
    https: bool,
    listener_port: u16,
    edited: bool,
    ann: &webprobe_support::ext::Annotations,
    scan: bool,
    originals: Originals,
) -> u64 {
    let parts = util::parse_http(req);
    let (host, port) = (ann.origin.clone()).unwrap_or_else(|| host_of(&parts, default_port));
    // Proxied responses feed the session-handling cookie jar (Burp's default).
    if let Some(r) = &resp {
        let mut jar = shared.session.cookie_jar.lock();
        if jar.updates_from("Proxy") {
            jar.update_from_response(&host, &path_of(&parts), r, util::now_secs());
        }
    }
    // Only proxied traffic comes through here with `scan` set; nothing is
    // stored, shown or audited for it, and there is no row id.
    if scan && not_logged(shared, (host.as_str(), port, https), &path_of(&parts)) {
        return 0;
    }
    let id = shared.ids.next_id.fetch_add(1, Ordering::SeqCst);
    let status = resp
        .as_ref()
        .map(|r| {
            util::parse_http(&r[..util::find_head_end(r).unwrap_or(r.len())])
                .status
                .clone()
        })
        .unwrap_or_default();
    // Burp's history "Length" is the whole response, headers included
    // (live 2026.7.3: example.com shows 917 for a 513-byte body).
    let resp_len = resp.as_ref().map(|r| r.len()).unwrap_or(0);
    let e = HistEntry {
        id,
        ts: util::now_secs(),
        method: if parts.method.is_empty() {
            "?".into()
        } else {
            parts.method.clone()
        },
        host,
        port,
        https,
        path: path_of(&parts),
        status,
        resp_len,
        req_raw: req.to_vec().into(),
        resp_raw: resp,
        note,
        highlight: None,
        // F-26 (#1317): stable item identity at capture when the
        // team-server feature is built in (design D1); `None` otherwise.
        #[cfg(feature = "f26")]
        item_uuid: Some(webprobe_support::ids::new_item_uuid()),
        #[cfg(not(feature = "f26"))]
        item_uuid: None,
        audited: false,
        params: false,
        edited,
        orig_req: None,
        orig_resp: None,
        timing: None,
        extension: String::new(),
        title: String::new(),
        cookies: String::new(),
        listener_port,
        ip: String::new(),
        diffs: None,
        source: Default::default(),
        mime_memo: Default::default(),
    };
    let mut e = e;
    annotate(&mut e, ann);
    // #942: the originals ride on the row from the start, so a snapshot,
    // an autosave or the history table never sees the row without them.
    e.timing = originals.timing;
    if originals.req.is_some() || originals.resp.is_some() {
        e.orig_req = originals.req.as_ref().map(webprobe_support::body::spill);
        e.orig_resp = originals.resp.as_ref().map(webprobe_support::body::spill);
        e.edited = true;
    }
    let derived = derive_history_fields(&e);
    e.params = derived.0;
    e.extension = derived.1;
    e.title = derived.2;
    e.cookies = derived.3;
    // DNS must not run on this thread: a slow resolver used to stall the
    // proxy connection until the OS gave up. The row is stored now; a miss
    // is filled in afterwards if the lookup finishes in time.
    let pending_dns = match host_ip(shared, &e.host) {
        HostIp::Known(ip) => {
            e.ip = ip;
            false
        }
        HostIp::Pending => true,
    };
    // Diff count vs the previous exchange of the same request location
    // ("Diff count" column, burp.Zxwu.java:56); the location drops the query,
    // the same way Logger groups repeated requests.
    let loc = format!(
        "{}|{}:{}{}",
        e.method,
        e.host,
        e.port,
        e.path.split('?').next().unwrap_or("")
    );
    let tracker: DiffTrackerSlot = shared.tool_state.get_or_insert();
    e.diffs = tracker.lock().diff(&loc, diff_attrs(&e));
    // Live passive audit (AuditDefaults.json: scan_type_passive enabled).
    // Scope rules match full URLs ("https://host/..."). This built-in live
    // audit covers all traffic until a scope is set (#909: said explicitly,
    // not through an empty scope).
    let audit = if scan
        && shared.scan_cfg.enabled.load(Ordering::SeqCst)
        && e.path != "/favicon.ico"
        && shared
            .scope
            .lock()
            .in_scope_or_unscoped(&(history_host(&e) + &e.path))
    {
        scan_hooks()
    } else {
        None
    };
    e.audited = audit.is_some();
    // Worked out here, once, so the history table's filter and MIME column
    // find it on the row instead of parsing the response on the UI thread.
    burp_mime_of(&e);
    let paused = shared.scan.engine_paused.load(Ordering::SeqCst);
    shared.push_history(e.clone());
    crate::traffic_log::record(
        shared,
        &crate::traffic_log::Exchange {
            tool: "Proxy",
            https: e.https,
            host: &e.host,
            port: e.port,
            ip: &e.ip,
            request: &e.req_raw,
            response: e.resp_raw.as_deref(),
        },
    );
    if pending_dns {
        schedule_host_dns(shared, &e.host);
    }
    // Live passive crawl (Dashboard task 1): "Add links. Add item itself, same
    // domain and URLs in suite scope." #1324 D: while task execution is
    // paused the response waits in the crawl's queue (Burp's "Responses
    // queued") and is processed on Resume.
    if shared.crawl.capture.load(Ordering::SeqCst) && e.resp_raw.is_some() {
        if !paused {
            crawl_drain_queue(shared);
            crawl_process(shared, &e);
        } else {
            shared.crawl.progress.lock().queue(e.id);
        }
    }
    // AR-05: with a worker running the audit is queued, so a slow passive
    // check does not hold this proxy connection. Without one (a direct
    // caller, a full queue) it runs here, as before.
    if audit.is_some() && paused {
        // It waits, as the crawl's responses do, and is audited on Resume.
        live_audit(shared).hold(live_audit::Held::Proxy(e.id, SendContext::capture()));
    } else if let Some(hooks) = audit
        && !live_audit(shared).enqueue(&e)
    {
        let issues = hooks.passive_check_live(shared, &e);
        hooks.add_passive_issues(shared, issues);
    }
    // #1028: live tasks the user added that take Proxy traffic.
    if scan {
        observe(shared, "Proxy", &e, &SendContext::capture());
    }
    e.id
}

/// An Organizer item in the form [`browser_item_response`] reads: its stored
/// service, method, request and response.
fn organizer_browser_entry(shared: &Shared, id: u64) -> Option<HistEntry> {
    let organizer_slot = shared.organizer();
    let organizer = organizer_slot.lock();
    let item = organizer.get(id)?;
    let (host, port, https) = item.http_service();
    Some(HistEntry {
        id,
        method: item
            .request
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string(),
        host,
        port,
        https,
        req_raw: item.request_bytes().to_vec().into(),
        resp_raw: (!item.response.is_empty()).then(|| item.response_bytes().to_vec().into()),
        ..Default::default()
    })
}

/// #942: what the client sent and what the server answered, when the
/// proxy's rules, hooks or interception changed either before it went on
/// (Burp's "Original request" / "Original response" beside
/// "Auto-modified"), in the form history shows. Empty when nothing changed.
#[derive(Clone, Debug, Default)]
pub struct Originals {
    pub req: Option<webprobe_support::body::Body>,
    pub resp: Option<webprobe_support::body::Body>,
    /// Not an original, but known at the same moment and kept on the row
    /// from the start for the same reason: when the request went out and
    /// how long the response took (Burp's `timingData()`).
    pub timing: Option<webprobe_support::hist::Timing>,
}

/// How many messages offered by "Request in browser" stay answerable.
const BROWSER_REQUESTS_KEPT: usize = 20;

/// Messages a tool offered to the browser that are in neither the history
/// nor the Organizer (a Repeater tab's request), oldest first.
#[derive(Default)]
pub struct BrowserRequests {
    last_id: u64,
    kept: Vec<(u64, HistEntry)>,
}

crate::net::tool_slot!(
    /// [`BrowserRequests`] as a tool-state slot of `Shared`.
    pub BrowserRequestsSlot(webprobe_support::sync::Mutex<BrowserRequests>)
);

/// How many links to stored messages stay answerable.
const BROWSER_LINKS_KEPT: usize = 200;

crate::net::tool_slot!(
    /// The links given out by [`browser_link`], oldest first: the random
    /// name and the path of the stored message.
    BrowserLinks(Mutex<std::collections::VecDeque<(String, String)>>)
);

/// A URL at which the proxy answers `path` (see [`browser_item_response`]).
/// Its name is random: every page the browser opens through the proxy can
/// ask for `http://webprobe`, so a history id must not be enough.
pub fn browser_link(shared: &Shared, path: &str) -> String {
    let name = format!("{:032x}", rand::random::<u128>());
    let kind = path.trim_start_matches('/').split('/').next();
    let url = format!("http://webprobe/{}/{name}", kind.unwrap_or("show"));
    let slot: BrowserLinks = shared.tool_state.get_or_insert();
    let mut links = slot.lock();
    if links.len() >= BROWSER_LINKS_KEPT {
        links.pop_front();
    }
    links.push_back((name, path.to_string()));
    url
}

/// The answer to a link made by [`browser_link`]; None for any other path.
pub fn browser_link_response(shared: &Shared, path: &str) -> Option<Vec<u8>> {
    let (kind, name) = path.trim_start_matches('/').split_once('/')?;
    let slot: BrowserLinks = shared.tool_state.get_or_insert();
    let stored = slot
        .lock()
        .iter()
        .find(|(n, p)| n == name && p.trim_start_matches('/').split('/').next() == Some(kind))
        .map(|(_, p)| p.clone())?;
    browser_item_response(shared, &stored)
}

/// `message` with `line` as its first header.
fn with_first_header(message: &[u8], line: &str) -> Vec<u8> {
    let at = util::find_sub(message, b"\r\n").map_or(message.len(), |i| i + 2);
    let mut out = Vec::with_capacity(message.len() + line.len() + 2);
    out.extend_from_slice(&message[..at]);
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&message[at..]);
    out
}

/// Keep `entry` for the browser; the returned id is the `<id>` of
/// `/repeat/tool/<id>`.
pub fn offer_browser_request(shared: &Shared, entry: HistEntry) -> u64 {
    let slot: BrowserRequestsSlot = shared.tool_state.get_or_insert();
    let mut requests = slot.lock();
    requests.last_id += 1;
    let id = requests.last_id;
    if requests.kept.len() >= BROWSER_REQUESTS_KEPT {
        requests.kept.remove(0);
    }
    requests.kept.push((id, entry));
    id
}

fn offered_browser_entry(shared: &Shared, id: u64) -> Option<HistEntry> {
    let slot: BrowserRequestsSlot = shared.tool_state.get_or_insert();
    let requests = slot.lock();
    requests
        .kept
        .iter()
        .find(|(i, _)| *i == id)
        .map(|(_, e)| e.clone())
}

crate::net::tool_slot!(
    /// Requests the browser is about to repeat: the next matching request
    /// through the proxy becomes the stored one, once.
    RepeatSessions(Mutex<Vec<RepeatSession>>)
);

/// One pending "Request in browser".
#[derive(Clone, Debug)]
pub struct RepeatSession {
    https: bool,
    host: String,
    port: u16,
    /// Origin-form target (path and query) of the stored request.
    target: String,
    /// The stored request, when a browser that is sent to its address would
    /// make another one: its method is not GET.
    request: Option<webprobe_support::body::Body>,
    /// "In original session": the stored request's cookies go, not the
    /// browser's.
    original: bool,
    cookie: Option<String>,
    until: std::time::Instant,
}

/// How long a browser has to make the request after it asked for
/// `/repeat/<id>`.
const REPEAT_SESSION_SECS: u64 = 60;

fn request_target(raw: &[u8]) -> String {
    String::from_utf8_lossy(&util::origin_form(raw))
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string()
}

/// `stored` in place of the browser's request for its address: with the
/// address as the browser wrote it and the protocol it speaks.
fn stored_for_browser(stored: &[u8], browser: &util::HttpParts, target: &str) -> Vec<u8> {
    let mut words = browser.first.split_whitespace().skip(1);
    let sent = words.next().unwrap_or_default();
    let version = words.next().unwrap_or("HTTP/1.1");
    let site = match sent.find("://") {
        Some(at) if !sent.starts_with('/') => {
            let end = sent[at + 3..].find(['/', '?']);
            end.map_or(sent, |end| &sent[..at + 3 + end])
        }
        _ => "",
    };
    let method = util::parse_http(stored).method;
    let mut out = format!("{method} {site}{target} {version}\r\n").into_bytes();
    let headers = stored.iter().position(|b| *b == b'\n').map_or(0, |i| i + 1);
    out.extend_from_slice(&stored[headers..]);
    out
}

/// The browser's request for the address of a stored item it was told to
/// repeat ([`browser_item_response`]), as it is to be sent: the stored
/// request, or the browser's own with the stored cookies. None for every
/// other request. The match is used up.
pub fn apply_repeat_session(
    shared: &Shared,
    req: &[u8],
    host: &str,
    port: u16,
    https: bool,
) -> Option<Vec<u8>> {
    let slot: RepeatSessions = shared.tool_state.get_or_insert();
    let mut pending = slot.lock();
    if pending.is_empty() {
        return None;
    }
    let now = std::time::Instant::now();
    pending.retain(|p| p.until > now);
    let browser = util::parse_http(req);
    // It was sent there by a redirect.
    if !browser.method.eq_ignore_ascii_case("GET") {
        return None;
    }
    // A browser escapes more of an address than the stored request may have.
    let target = util::url_decode(&request_target(req));
    let at = pending.iter().position(|p| {
        p.https == https
            && p.port == port
            && p.host.eq_ignore_ascii_case(host)
            && util::url_decode(&p.target) == target
    })?;
    let session = pending.remove(at);
    drop(pending);
    let cookie = if session.original {
        session.cookie
    } else {
        // HTTP/2 lets a browser send them in several headers.
        let sent = browser.headers.iter();
        let sent = sent.filter(|(name, _)| name.eq_ignore_ascii_case("Cookie"));
        let sent: Vec<&str> = sent.map(|(_, value)| value.as_str()).collect();
        (!sent.is_empty()).then(|| sent.join("; "))
    };
    let without = match &session.request {
        Some(stored) => util::remove_header(
            &stored_for_browser(stored, &browser, &session.target),
            "Cookie",
        ),
        None => util::remove_header(req, "Cookie"),
    };
    Some(match cookie {
        None => without,
        Some(cookie) => with_first_header(&without, &format!("Cookie: {cookie}")),
    })
}

/// `/show/<id>`: the stored response verbatim. `/repeat/<id>`: make the
/// browser issue the stored request: a redirect to its address, where the
/// proxy puts the stored request in place of the browser's when that is not
/// a GET ([`apply_repeat_session`]). `<id>` is a Proxy history id,
/// `organizer/<id>` for an Organizer item (#933), or `tool/<id>` for a
/// message given to [`offer_browser_request`]. `/repeat/<id>?session=original` is Burp's
/// "Request in browser > In original session": the request the browser
/// then makes is sent with the stored item's cookies, not the browser's;
/// without it the browser's own cookies go ("In current session").
///
/// The browser never asks by these ids: it gets a [`browser_link`].
pub fn browser_item_response(shared: &Shared, path: &str) -> Option<Vec<u8>> {
    let original_session = path
        .split_once('?')
        .is_some_and(|(_, q)| q.split('&').any(|kv| kv == "session=original"));
    let p = path.split('?').next().unwrap_or(path);
    let (kind, id) = if let Some(n) = p.strip_prefix("/show/") {
        ("show", n)
    } else {
        let n = p.strip_prefix("/repeat/")?;
        ("repeat", n)
    };
    let e = if let Some(id) = id.strip_prefix("organizer/") {
        organizer_browser_entry(shared, id.trim_end_matches('/').parse().ok()?)?
    } else if let Some(id) = id.strip_prefix("tool/") {
        offered_browser_entry(shared, id.trim_end_matches('/').parse().ok()?)?
    } else {
        shared.history.get(id.trim_end_matches('/').parse().ok()?)?
    };
    if kind == "show" {
        let resp = e.resp_raw.clone()?;
        // Its scripts run, but in an origin of their own: all stored
        // responses share this host.
        return Some(with_first_header(
            &set_connection(&resp, "close"),
            "Content-Security-Policy: sandbox allow-scripts allow-forms allow-modals allow-popups",
        ));
    }
    let scheme = if e.https { "https" } else { "http" };
    let default = if e.https { 443 } else { 80 };
    let origin = if e.port == default {
        format!("{scheme}://{}", e.host)
    } else {
        format!("{scheme}://{}:{}", e.host, e.port)
    };
    let req_path = String::from_utf8_lossy(&util::origin_form(&e.req_raw))
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let url = format!("{origin}{req_path}");
    // A browser cannot be told to send HEAD.
    let as_is = ["GET", "HEAD"]
        .iter()
        .any(|m| e.method.eq_ignore_ascii_case(m));
    if original_session || !as_is {
        let cookie = util::get_header(&util::parse_http(&e.req_raw).headers, "Cookie");
        let slot: RepeatSessions = shared.tool_state.get_or_insert();
        let mut pending = slot.lock();
        let now = std::time::Instant::now();
        pending.retain(|p| p.until > now);
        pending.push(RepeatSession {
            https: e.https,
            host: e.host.clone(),
            port: e.port,
            target: req_path.clone(),
            request: (!as_is).then(|| e.req_raw.clone()),
            original: original_session,
            cookie,
            until: now + std::time::Duration::from_secs(REPEAT_SESSION_SECS),
        });
    }
    Some(format!("HTTP/1.1 302 Found\r\nLocation: {url}\r\nReferrer-Policy: no-referrer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes())
}

/// Extension annotations on a history entry: the notes become (or join)
/// its comment, the highlight its row colour (Burp shows Montoya
/// annotations the same way).
pub fn annotate(e: &mut HistEntry, ann: &webprobe_support::ext::Annotations) {
    let late = ann
        .unanswered
        .iter()
        .map(|name| format!("Went on without the extension {name}, which did not answer in time"));
    let notes = std::iter::once(ann.notes.clone()).filter(|n| !n.is_empty());
    for note in notes.chain(late) {
        e.note = Some(match e.note.take() {
            Some(n) if !n.is_empty() => format!("{n}; {note}"),
            _ => note,
        });
    }
    if ann.highlight.is_some() {
        e.highlight = ann.highlight;
    }
}

/// Parse "host:port" or "host" into (host, fallback port).
pub fn split_h_p(authority: &str, fallback: u16) -> (String, u16) {
    split_host_port(authority.trim(), fallback)
}

/// Burp's MIME family of a history entry's response ("" without one).
/// (Moved from `mime` in the Stage A split: it is keyed on HistEntry.)
pub fn burp_mime_of(entry: &(impl Listed + ?Sized)) -> &'static str {
    if !entry.has_response() {
        return "";
    }
    webprobe_support::mime::label(entry.mime_code())
}

#[cfg(test)]
mod tests {
    use super::extract_html_title;

    #[test]
    fn title_matches_mixed_case_tags_and_keeps_the_text() {
        assert_eq!(extract_html_title("<TITLE>HeLLo</TITLE>"), "HeLLo");
        assert_eq!(
            extract_html_title("<Title class=\"x\">Hello World</Title>"),
            "Hello World"
        );
        assert_eq!(
            extract_html_title("<Title lang=\"en\">Plain</Title>"),
            "Plain"
        );
        assert_eq!(extract_html_title("<title> Hello </title>"), "Hello");
    }

    #[test]
    fn reversed_close_before_open_has_no_title() {
        assert_eq!(extract_html_title("</title>x<title>"), "");
        assert_eq!(extract_html_title("</TITLE>x<TITLE>"), "");
    }

    #[test]
    fn titlebar_is_not_a_title_element() {
        assert_eq!(extract_html_title("<titlebar>Nope</titlebar>"), "");
        assert_eq!(extract_html_title("<titlebar>Nope</title>"), "");
        assert_eq!(
            extract_html_title("<TITLEBAR>Nope</TITLEBAR><TITLE>Yes</TITLE>"),
            "Yes"
        );
    }

    #[test]
    fn utf8_before_an_uppercase_title_does_not_shift_the_slice() {
        assert_eq!(extract_html_title("café — <TITLE>Héllo</TITLE>"), "Héllo");
        assert_eq!(extract_html_title("日本語"), "");
    }
}

crate::net::tool_slot!(
    /// Diff-count state for the history table ("Diff count",
    /// burp.Zxwu.java:56; was `Shared::diff_tracker`, F-15 #1309).
    DiffTrackerSlot(webprobe_support::sync::Mutex<DiffTracker>)
);

/// The live passive crawl's work on one response: its links go into the
/// site map, and it counts in the crawl's panel, counters and log.
fn crawl_process(shared: &Shared, e: &HistEntry) {
    let origin = history_host(e);
    if let (Some(resp), Some(hooks)) = (&e.resp_raw, scan_hooks()) {
        // Parse first, lock after: every proxy thread records through this
        // lock, and parsing a large page under it made them queue.
        let found = hooks.crawl_links(&origin, &e.path, resp);
        if !found.is_empty() {
            let mut links = shared.crawl.links.lock();
            for path in found {
                links.insert((origin.clone(), path));
            }
        }
    }
    // #1329: the crawl's "Items added to site map" panel lists the
    // responses the crawl processed, so a response that arrived while
    // capturing was off never shows as a crawl item.
    shared.crawl.note_processed(e.id);
    // #1324 C/D: the crawl's Task progress counters and Task log.
    shared
        .crawl
        .progress
        .lock()
        .note_response(&format!("{origin}{}", e.path));
}

/// #1324 D: process the responses the live crawl queued while task
/// execution was paused, in arrival order. Does nothing while still paused.
pub fn crawl_drain_queue(shared: &Shared) {
    if shared.scan.engine_paused.load(Ordering::SeqCst) {
        return;
    }
    let queued: Vec<u64> = {
        let mut p = shared.crawl.progress.lock();
        if p.queued.is_empty() {
            return;
        }
        p.queued.drain(..).collect()
    };
    for id in queued {
        if let Some(e) = shared.history.get(id) {
            crawl_process(shared, &e);
        }
    }
}
