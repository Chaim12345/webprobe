//! New scan > Application login, with credentials (#1154): before the crawl
//! of an origin, find its login form, submit the username and password, and
//! keep the cookies the site sets. The crawl's requests carry them (and the
//! cookies later responses set), so the crawl reaches pages behind the
//! login, and the audit, which replays the crawled requests, runs in the
//! same session.

use std::sync::Arc;

use crate::net::{self, Shared};
use webprobe_support::util;

/// A username and password for a form login. The password is never shown
/// in Debug output.
#[derive(Clone, Default, PartialEq)]
pub struct LoginCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for LoginCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

crate::net::tool_slot!(
    /// The sessions the logins got, by the scan task they belong to (#1428:
    /// crawl tasks run side by side, each with its own session; 0 is a scan
    /// started outside the task queue).
    LoginJar(webprobe_support::sync::Mutex<Sessions>)
);

type Sessions = std::collections::HashMap<u64, webprobe_session::cookie_jar::CookieJar>;

fn jar(shared: &Shared) -> LoginJar {
    shared.tool_state.get_or_insert()
}

crate::net::tool_slot!(
    /// The account a scan signed up for, by task (#2219).
    Accounts(webprobe_support::sync::Mutex<std::collections::HashMap<u64, LoginCredentials>>)
);

crate::net::tool_slot!(
    /// One sign-in again at a time, with audits side by side.
    Relogin(webprobe_support::sync::Mutex<()>)
);

/// Sign in again after `e`'s audit lost the session. Audits side by side can
/// all see the same loss: one signs in, and the others find the session back.
pub(crate) fn sign_in_again(shared: &Arc<Shared>, e: &net::HistEntry, creds: &LoginCredentials) {
    let lock: Relogin = shared.tool_state.get_or_insert();
    let _one = lock.lock();
    if session_lost(shared, e, creds) {
        let _ = log_in(shared, &origin_url(e), creds);
    }
}

fn accounts(shared: &Shared) -> Accounts {
    shared.tool_state.get_or_insert()
}

/// What a page keeps of a session in the browser's storage: applications run by
/// scripts often hold their token there, not in a cookie.
#[derive(Clone)]
pub(crate) struct BrowserStore {
    pub origin: String,
    pub local: Vec<(String, String)>,
    pub session: Vec<(String, String)>,
}

crate::net::tool_slot!(
    /// The stored sessions of the logins made in a browser, by task.
    Stores(webprobe_support::sync::Mutex<std::collections::HashMap<u64, Vec<BrowserStore>>>)
);

fn stores(shared: &Shared) -> Stores {
    shared.tool_state.get_or_insert()
}

pub(crate) fn keep_store(shared: &Shared, store: BrowserStore) {
    let slot = stores(shared);
    let mut all = slot.lock();
    let kept = all.entry(shared.scan.current_task()).or_default();
    kept.retain(|s| s.origin != store.origin);
    kept.push(store);
}

/// The stored session of `origin`, for a browser crawl of it to begin with.
pub(crate) fn browser_store(shared: &Shared, origin: &str) -> Option<BrowserStore> {
    stores(shared)
        .lock()
        .get(&shared.scan.current_task())?
        .iter()
        .find(|s| s.origin == origin)
        .cloned()
}

/// The script that puts `store` back before a page of its origin runs. What
/// the page has set since stays.
pub(crate) fn restore_script(store: &BrowserStore) -> String {
    let data = serde_json::json!([store.origin, store.local, store.session]);
    format!(
        r#"(() => {{ const [origin, local, session] = {data};
  if (location.origin !== origin) return;
  for (const [s, items] of [[localStorage, local], [sessionStorage, session]])
    for (const [k, v] of items) if (s.getItem(k) === null) s.setItem(k, v); }})();"#
    )
}

/// The scan ended: forget its session.
pub fn clear(shared: &Shared) {
    stores(shared).lock().remove(&shared.scan.current_task());
    jar(shared).lock().remove(&shared.scan.current_task());
    accounts(shared).lock().remove(&shared.scan.current_task());
}

/// The account this scan signed up for, to sign in with again when the audit
/// loses the session.
pub(crate) fn registered(shared: &Shared) -> Option<LoginCredentials> {
    accounts(shared)
        .lock()
        .get(&shared.scan.current_task())
        .cloned()
}

pub(crate) fn keep_account(shared: &Shared, creds: LoginCredentials) {
    accounts(shared)
        .lock()
        .insert(shared.scan.current_task(), creds);
}

/// Start the scan's session, which keeps the cookies responses set.
pub(crate) fn open(shared: &Shared) {
    jar(shared)
        .lock()
        .entry(shared.scan.current_task())
        .or_default();
}

/// The scan's session as it is now, for [`restore`].
pub(crate) fn snapshot(shared: &Shared) -> Option<webprobe_session::cookie_jar::CookieJar> {
    jar(shared).lock().get(&shared.scan.current_task()).cloned()
}

pub(crate) fn restore(shared: &Shared, before: Option<webprobe_session::cookie_jar::CookieJar>) {
    let slot = jar(shared);
    let mut sessions = slot.lock();
    match before {
        Some(j) => sessions.insert(shared.scan.current_task(), j),
        None => sessions.remove(&shared.scan.current_task()),
    };
}

/// `raw` with the login session's cookies for its URL, when a login ran.
pub fn with_session(shared: &Shared, raw: Vec<u8>, host: &str, https: bool) -> Vec<u8> {
    match jar(shared).lock().get(&shared.scan.current_task()) {
        Some(j) => j.apply(&raw, host, https, util::now_secs()),
        None => raw,
    }
}

/// Whether the scan has a session of its own.
pub fn has_session(shared: &Shared) -> bool {
    jar(shared).lock().contains_key(&shared.scan.current_task())
}

/// The session a browser crawl of `host` starts with: the project's cookie
/// jar when the Scanner uses it, then the scan's own login session, whose
/// cookies win. Empty when the crawl is signed out.
pub fn browser_cookies(
    shared: &Shared,
    host: &str,
    https: bool,
) -> Vec<webprobe_session::cookie_jar::Cookie> {
    let now = util::now_secs();
    let mut out = {
        let project = shared.session.cookie_jar.lock();
        if project.applies_to("Scanner") {
            project.cookies_for_host(host, https, now)
        } else {
            Vec::new()
        }
    };
    if let Some(j) = jar(shared).lock().get(&shared.scan.current_task()) {
        for c in j.cookies_for_host(host, https, now) {
            out.retain(|o| !(o.name == c.name && o.domain == c.domain && o.path == c.path));
            out.push(c);
        }
    }
    out
}

/// Whether following `url` would end the session: its last path segment
/// says log out. A signed-in browser crawl does not load such a URL, as one
/// click on it would leave the rest of the crawl signed out.
pub fn ends_session(url: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or("");
    let path = path
        .split_once("://")
        .map_or(path, |(_, rest)| rest.find('/').map_or("", |i| &rest[i..]));
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let word: String = last
        .split('.')
        .next()
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        word.as_str(),
        "logout" | "signout" | "logoff" | "signoff" | "dologout" | "userlogout"
    )
}

/// Keep the cookies a response of the logged-in crawl sets.
pub fn remember(shared: &Shared, host: &str, path: &str, resp: &[u8]) {
    if let Some(j) = jar(shared).lock().get_mut(&shared.scan.current_task()) {
        j.update_from_response(host, path, resp, util::now_secs());
    }
}

/// `scan --session-cookie-env NAME`: start the scan in a session the tester
/// already has. `cookies` ("name=value; other=value") are kept for `host`
/// as if a login had set them, so the crawl's requests and the audit that
/// replays them carry the session. Returns how many cookies were kept.
pub fn seed(shared: &Shared, host: &str, cookies: &str) -> usize {
    let now = util::now_secs();
    let slot = jar(shared);
    let mut sessions = slot.lock();
    let j = sessions.entry(shared.scan.current_task()).or_default();
    cookies
        .split(';')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .filter(|c| j.set_cookie(host, "/", &format!("{c}; Path=/"), now))
        .count()
}

/// New scan > Session cookies: a session the tester already has, as
/// "name=value; other=value". A scan's own; never written to a project file
/// or a log.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionCookies(pub String);

impl std::fmt::Debug for SessionCookies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionCookies(<redacted>)")
    }
}

/// [`seed`] `cookies` for the host of each start URL, once per host.
pub fn seed_starts(shared: &Shared, starts: &[String], cookies: &SessionCookies) {
    let hosts: std::collections::BTreeSet<String> = starts
        .iter()
        .map(|url| {
            let rest = url.split_once("://").map_or(url.as_str(), |(_, r)| r);
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            net::split_h_p(authority, 80).0
        })
        .filter(|h| !h.is_empty())
        .collect();
    let kept: usize = hosts.iter().map(|h| seed(shared, h, &cookies.0)).sum();
    shared.event(
        webprobe_support::diagnostics::Level::Info,
        "crawl.session.cookies",
        "Scan started in the given session",
        &[webprobe_support::diagnostics::Field::Count(
            "cookies",
            kept as u64,
        )],
    );
}

/// One login form: where it goes and the fields it sends.
#[derive(Debug, PartialEq)]
pub struct LoginForm {
    pub post: bool,
    pub action: String,
    pub fields: Vec<(String, String)>,
}

/// The page's login form, filled in: of its forms with a password field the
/// one asking for the fewest passwords and then the fewest fields, so that a
/// sign-up or change-password form beside it is passed over. the password field gets
/// the password; the username goes to the field whose name says it holds
/// one (user, login, email, name, account), else to the last other field
/// before the password that has no value of its own. Every other field
/// keeps the value the page gave it (a hidden CSRF token, say).
pub fn login_form(page: &str, creds: &LoginCredentials) -> Option<LoginForm> {
    let low = page.to_ascii_lowercase();
    let form = webprobe_support::html_forms::forms(page, &low)
        .into_iter()
        .filter(|f| !f.passwords.is_empty())
        .min_by_key(|f| (f.passwords.len(), f.fields.len()))?;
    let first_password = form
        .fields
        .iter()
        .position(|n| form.passwords.contains(n))
        .unwrap_or(form.fields.len());
    let looks_like_user = |n: &str| {
        let n = n.to_ascii_lowercase();
        ["user", "login", "email", "mail", "name", "account", "uid"]
            .iter()
            .any(|k| n.contains(k))
    };
    let user_field = form.fields[..first_password]
        .iter()
        .find(|n| looks_like_user(n))
        .or_else(|| {
            form.fields[..first_password]
                .iter()
                .zip(&form.values[..first_password])
                .rev()
                .find(|(_, v)| v.as_deref().is_none_or(str::is_empty))
                .map(|(n, _)| n)
        })
        .cloned();
    let fields = form
        .fields
        .iter()
        .zip(&form.values)
        .map(|(name, value)| {
            let v = if form.passwords.contains(name) {
                creds.password.clone()
            } else if Some(name) == user_field.as_ref() {
                creds.username.clone()
            } else {
                value.clone().unwrap_or_default()
            };
            (name.clone(), v)
        })
        .collect();
    Some(LoginForm {
        post: !form.method_get || form.method_post,
        action: form.action,
        fields,
    })
}

/// application/x-www-form-urlencoded escaping of one name or value.
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn form_encode(fields: &[(String, String)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Resolve a form action or link against the page path.
pub(crate) fn resolve(page_path: &str, target: &str) -> String {
    let target = target.trim();
    if target.is_empty() {
        return page_path.to_string();
    }
    if let Some((_, rest)) = target.split_once("://") {
        return rest.find('/').map_or("/".into(), |i| rest[i..].to_string());
    }
    if target.starts_with('/') {
        return target.to_string();
    }
    let dir = page_path
        .split('?')
        .next()
        .unwrap_or("/")
        .rsplit_once('/')
        .map_or("", |(d, _)| d);
    format!("{dir}/{target}")
}

struct Origin {
    https: bool,
    host: String,
    port: u16,
    authority: String,
}

fn send(shared: &Shared, o: &Origin, raw: Vec<u8>) -> Option<Vec<u8>> {
    let raw = with_session(shared, raw, &o.host, o.https);
    // The crawl's login is part of the crawl in HTTP history.
    let ctx =
        crate::net::SendContext::capture().listed_as(webprobe_support::hist::HistSource::Crawler);
    let up = crate::resource_pool::pooled_with(shared, &ctx, o.https, &o.host, o.port, &raw);
    let path = util::parse_http(&raw).path;
    if let Some(r) = &up.resp {
        remember(shared, &o.host, &path, r);
    }
    up.resp.map(webprobe_codec::codec::readable_response)
}

fn get(shared: &Shared, o: &Origin, path: &str) -> Option<Vec<u8>> {
    send(
        shared,
        o,
        format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
            o.authority
        )
        .into_bytes(),
    )
}

pub(crate) fn body_of(resp: &[u8]) -> String {
    let p = util::parse_http(resp);
    String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned()
}

/// The URL of an item's origin ("https://host:port").
pub fn origin_url(e: &net::HistEntry) -> String {
    let scheme = if e.https { "https" } else { "http" };
    let default = if e.https { 443 } else { 80 };
    if e.port == default {
        format!("{scheme}://{}/", e.host)
    } else {
        format!("{scheme}://{}:{}/", e.host, e.port)
    }
}

/// Whether a response is a login page for these credentials: a form with
/// a password field, or a 401.
pub fn is_login_page(resp: &[u8], creds: &LoginCredentials) -> bool {
    let status = util::parse_http(resp).status;
    status == "401" || login_form(&body_of(resp), creds).is_some()
}

/// scanner.audit_optimization.maintain_session: `e`'s request with the
/// run's current session cookies.
pub fn refresh(shared: &Shared, e: &mut net::HistEntry) {
    let raw = with_session(shared, e.req_raw.to_vec(), &e.host, e.https);
    e.req_raw = raw.into();
}

/// Send `raw`, a variant of `e`'s request, to its server with the session.
pub fn fetch(shared: &Shared, e: &net::HistEntry, raw: Vec<u8>) -> Option<Vec<u8>> {
    let o = Origin {
        https: e.https,
        host: e.host.clone(),
        port: e.port,
        authority: String::new(),
    };
    send(shared, &o, raw)
}

/// How long the server takes to answer `e`'s request, or how long it was
/// waited for in vain. `None` when it refuses at once. The request is sent
/// past the resource pool, whose requests it is there to measure.
pub(crate) fn answer_time(shared: &Shared, e: &net::HistEntry) -> Option<std::time::Duration> {
    let raw = with_session(shared, e.req_raw.to_vec(), &e.host, e.https);
    let ctx =
        crate::net::SendContext::capture().listed_as(webprobe_support::hist::HistSource::Crawler);
    let asked = std::time::Instant::now();
    let up = if e.https {
        net::send_tls_raw_with(shared, &ctx, &e.host, e.port, &raw, None)
    } else {
        net::send_raw_with(shared, &ctx, &e.host, e.port, &raw, None)
    };
    let took = asked.elapsed();
    let answered = up.resp.is_some_and(|r| !r.is_empty());
    (answered || took > std::time::Duration::from_secs(1)).then_some(took)
}

/// scanner.audit_optimization.maintain_session: send `e`'s request with
/// the session once more; true when the answer is a login page, so the
/// session was lost during its audit.
pub fn session_lost(shared: &Shared, e: &net::HistEntry, creds: &LoginCredentials) -> bool {
    fetch(shared, e, e.req_raw.to_vec()).is_some_and(|r| is_login_page(&r, creds))
}

/// Whether the page has a form that asks for a password.
pub(crate) fn has_password_form(page: &str) -> bool {
    webprobe_support::html_forms::forms(page, &page.to_ascii_lowercase())
        .iter()
        .any(|f| !f.passwords.is_empty())
}

/// The answer to `raw`, a request to `e`'s server, with the scan's session or,
/// not `signed_in`, as written. Cookies the answer sets are not kept: it is
/// asked to learn whether the session still works.
pub(crate) fn ask(
    shared: &Shared,
    e: &net::HistEntry,
    raw: Vec<u8>,
    signed_in: bool,
) -> Option<Vec<u8>> {
    let ctx = net::SendContext::capture();
    // The page may hand out a form's token: it takes its turn like any load.
    let turns = crate::form_tokens::kept(shared, e.https, &e.host, e.port, &raw)
        .map(|form| form.turns.clone())
        .or_else(|| crate::form_tokens::turns_of_look(shared, e.https, &e.host, e.port, &raw));
    let _turn = turns.as_ref().map(|t| t.lock());
    let up = if signed_in {
        crate::resource_pool::pooled_with(shared, &ctx, e.https, &e.host, e.port, &raw)
    } else {
        let bare = ctx.clone().as_written();
        let up = crate::resource_pool::pooled_with(shared, &bare, e.https, &e.host, e.port, &raw);
        // Sent under no tool, and still the scan's traffic.
        net::log_tool_exchange(shared, &ctx, &e.host, e.port, e.https, &raw, &up);
        up
    };
    up.resp.map(webprobe_codec::codec::readable_response)
}

/// Whether the server of `e` answers a plain GET at all, whatever the
/// status. It asks for the start page, or for `e`'s own path without the
/// query when the scope leaves the start page out.
pub(crate) fn answers(shared: &Shared, e: &net::HistEntry) -> bool {
    let root = origin_url(e);
    let authority = root
        .split_once("://")
        .map_or("", |(_, a)| a.trim_end_matches('/'));
    let host = util::get_header(&util::parse_http(&e.req_raw).headers, "Host");
    let o = Origin {
        https: e.https,
        host: e.host.clone(),
        port: e.port,
        authority: host.unwrap_or_else(|| authority.to_string()),
    };
    let path = if shared.scope.lock().admits_found(&root) {
        "/"
    } else {
        e.path.split('?').next().unwrap_or("/")
    };
    get(shared, &o, path).is_some_and(|r| !r.is_empty())
}

/// Same-origin links on a page that look like they lead to a login.
pub(crate) fn login_links(page: &str) -> Vec<String> {
    links_with(
        page,
        &["login", "log-in", "signin", "sign-in", "logon", "auth"],
    )
}

/// Same-origin links on a page whose address holds one of `words`.
pub(crate) fn links_with(page: &str, words: &[&str]) -> Vec<String> {
    let low = page.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(o) = low[i..].find("href=") {
        let at = i + o + 5;
        let q = low[at..].chars().next().unwrap_or(' ');
        let (start, end) = if q == '"' || q == '\'' {
            (
                at + 1,
                low[at + 1..].find(q).map_or(low.len(), |e| at + 1 + e),
            )
        } else {
            (at, low[at..].find([' ', '>']).map_or(low.len(), |e| at + e))
        };
        let href = &low[start..end];
        if words.iter().any(|k| href.contains(k)) && !webprobe_support::util::is_absolute_url(href)
        {
            out.push(page[start..end].to_string());
        }
        i = end.max(at);
    }
    out.dedup();
    out.truncate(5);
    out
}

/// Log in to the origin of `start_url` with `creds`: the start page's
/// login form, or the first one on a login-looking link of that page. The
/// session is kept for this scan. Returns the page the login led to (its
/// redirect), which the crawl also starts from, as the pages behind a login
/// are often linked only from there; None when there was no login form or
/// no redirect.
pub fn log_in(shared: &Arc<Shared>, start_url: &str, creds: &LoginCredentials) -> Option<String> {
    let login = sign_in(shared, start_url, creds);
    if !login.found_form {
        shared.event(
            webprobe_support::diagnostics::Level::Warn,
            "crawl.login.no_form",
            "Application login: no login form found; crawling without a session",
            &[],
        );
    }
    login.landing
}

/// What [`sign_in`] did.
#[derive(Default)]
pub(crate) struct Login {
    found_form: bool,
    /// The answer to the form was not a page that asks for a password again.
    pub accepted: bool,
    /// Where the form's redirect led.
    pub landing: Option<String>,
}

/// [`log_in`] without a word when the site shows no login form.
pub(crate) fn sign_in(shared: &Arc<Shared>, start_url: &str, creds: &LoginCredentials) -> Login {
    let (https, rest) = match start_url.split_once("://") {
        Some((s, r)) => (s.eq_ignore_ascii_case("https"), r),
        None => (false, start_url),
    };
    let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest[..cut].to_string();
    let start_path = match &rest[cut..] {
        "" => "/".to_string(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.split('#').next().unwrap_or("/").to_string(),
    };
    let (host, port) = net::split_h_p(&authority, if https { 443 } else { 80 });
    let o = Origin {
        https,
        host,
        port,
        authority,
    };
    open(shared);
    let mut start_path = start_path;
    let Some(mut start) = get(shared, &o, &start_path) else {
        return Login::default();
    };
    // A site that sends a visitor on to its login page.
    for _ in 0..3 {
        let p = util::parse_http(&start);
        let Some(to) = util::get_header(&p.headers, "Location")
            .filter(|to| p.status.starts_with('3') && !util::is_absolute_url(to))
        else {
            break;
        };
        start_path = resolve(&start_path, &to);
        let Some(next) = get(shared, &o, &start_path) else {
            break;
        };
        start = next;
    }
    let start_body = body_of(&start);
    let mut found = login_form(&start_body, creds).map(|f| (start_path.clone(), f));
    if found.is_none() {
        for link in login_links(&start_body) {
            let path = resolve(&start_path, &link);
            if let Some(page) = get(shared, &o, &path)
                && let Some(f) = login_form(&body_of(&page), creds)
            {
                found = Some((path, f));
                break;
            }
        }
    }
    let Some((page_path, form)) = found else {
        return Login::default();
    };
    let action = resolve(&page_path, &form.action);
    let body = form_encode(&form.fields);
    let raw = if form.post {
        format!(
            "POST {action} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n{body}",
            o.authority,
            body.len()
        )
    } else {
        let sep = if action.contains('?') { '&' } else { '?' };
        format!(
            "GET {action}{sep}{body} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
            o.authority
        )
    };
    let resp = send(shared, &o, raw.into_bytes());
    // One redirect after the login, for the cookies its target sets.
    let mut landing = None;
    let mut answer = resp.clone();
    if let Some(r) = &resp {
        let p = util::parse_http(r);
        if p.status.starts_with('3')
            && let Some(loc) = util::get_header(&p.headers, "Location")
        {
            let path = resolve(&action, &loc);
            answer = get(shared, &o, &path);
            let scheme = if o.https { "https" } else { "http" };
            landing = Some(format!("{scheme}://{}{path}", o.authority));
        }
    }
    let cookies = jar(shared)
        .lock()
        .get(&shared.scan.current_task())
        .map_or(0, |j| j.cookies.len());
    shared.event(
        webprobe_support::diagnostics::Level::Info,
        "crawl.login.submitted",
        "Application login: submitted the login form",
        &[webprobe_support::diagnostics::Field::Count(
            "cookies",
            cookies as u64,
        )],
    );
    let accepted = answer.is_some_and(|r| {
        util::parse_http(&r).status.starts_with(['2', '3'])
            && login_form(&body_of(&r), creds).is_none()
    });
    Login {
        found_form: true,
        accepted,
        landing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixture password. A named constant, not a literal beside the
    /// username, so secret scanners do not read the fixture as a leaked pair.
    const PHRASE: &str = "opensesame&x";

    fn creds() -> LoginCredentials {
        LoginCredentials {
            username: "alice".into(),
            password: PHRASE.into(),
        }
    }

    #[test]
    fn a_url_that_logs_out_is_told_by_its_last_segment() {
        for url in [
            "http://a.test/logout",
            "https://a.test:8443/account/Sign-Out/",
            "http://a.test/app/log_off.php?token=1",
            "/user/doLogout",
        ] {
            assert!(ends_session(url), "{url}");
        }
        for url in [
            "http://logout.test/",
            "http://logout.test",
            "http://a.test/logout/help",
            "http://a.test/blog/how-to-logout-safely",
            "http://a.test/?next=/logout",
        ] {
            assert!(!ends_session(url), "{url}");
        }
    }

    /// #1665: a scan's session cookies are set once per start host, and are
    /// not printed.
    #[test]
    fn session_cookies_are_kept_for_each_start_host() {
        let shared = Shared::in_memory();
        let cookies = SessionCookies("sid=1; theme=dark".into());
        let starts: Vec<String> = ["http://a.test:81/x", "http://a.test:81/y", "https://b.test"]
            .map(String::from)
            .to_vec();
        seed_starts(&shared, &starts, &cookies);
        assert_eq!(browser_cookies(&shared, "a.test:81", false).len(), 2);
        assert_eq!(browser_cookies(&shared, "b.test", true).len(), 2);
        assert!(browser_cookies(&shared, "c.test", true).is_empty());
        assert_eq!(format!("{cookies:?}"), "SessionCookies(<redacted>)");
    }

    #[test]
    fn the_login_form_gets_the_credentials_and_keeps_hidden_fields() {
        let page = r#"<form action="/search"><input name="q"></form>
            <form method="post" action="session">
              <input type="hidden" name="csrf" value="tok1">
              <input type="text" name="email">
              <input type="password" name="pw">
              <button name="go" value="1">Sign in</button>
            </form>"#;
        let f = login_form(page, &creds()).unwrap();
        assert!(f.post);
        assert_eq!(f.action, "session");
        assert_eq!(
            f.fields,
            [
                ("csrf".to_string(), "tok1".to_string()),
                ("email".into(), "alice".into()),
                ("pw".into(), PHRASE.into()),
                ("go".into(), "1".into()),
            ]
        );
        assert_eq!(
            form_encode(&f.fields),
            "csrf=tok1&email=alice&pw=opensesame%26x&go=1"
        );
    }

    #[test]
    fn a_sign_up_form_beside_the_login_form_is_passed_over() {
        let page = r#"<form action="/register" method="post"><input name="user">
            <input type="password" name="new"><input type="password" name="again"></form>
            <form action="/login" method="post"><input name="user">
            <input type="password" name="pw"></form>"#;
        assert_eq!(login_form(page, &creds()).unwrap().action, "/login");
    }

    #[test]
    fn a_page_without_a_password_field_has_no_login_form() {
        assert!(login_form("<form><input name=q></form>", &creds()).is_none());
    }

    #[test]
    fn the_password_never_shows_in_debug_output() {
        assert!(!format!("{:?}", creds()).contains("opensesame"));
    }

    #[test]
    fn actions_resolve_against_the_page() {
        assert_eq!(resolve("/app/login", "session"), "/app/session");
        assert_eq!(resolve("/app/login", "/s"), "/s");
        assert_eq!(resolve("/app/login", ""), "/app/login");
        assert_eq!(resolve("/x", "https://h.test/y?z"), "/y?z");
    }
}
