// Crawler for "Crawl and audit" scans, configured from Burp's
// resources/Preferences/CrawlDefaults.json:
//   crawl_optimization.maximum_link_depth = 4
//   crawl_limits.maximum_unique_locations = 1500
//   customization.request_robots_txt = true, request_sitemap = true
// Burp's crawler drives a browser; this one follows the static link graph
// (href / src / action / redirects), robots.txt rules and sitemap <loc>s,
// staying on the start URL's origin.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use webprobe_scan_state::scan_run::Counting;

mod redirects;
pub(crate) mod sign_up;

pub use crate::cdp::CdpError;
use crate::crawl_browser::{Running, StartError};
use crate::crawled_pages::Way;
pub use crate::net::origin_key;
use crate::net::{self, HistEntry, Shared, split_scheme};
use webprobe_support::driven_browser::{self, DrivenBrowser};
use webprobe_support::util;

// Phase 1 crate split: link, URL and form helpers live in webprobe-crawl.
pub use webprobe_crawl::crawl::{
    FormField, FormSpec, SUBMITS_JS, crawl_links, destructive, fill_and_submit_js, form_plan,
    further_buttons, link_targets, location_key, normalise_request, origin_of, redirect_targets,
    robots_paths, same_origin, sitemap_locs,
};

/// Should an item be audited? Static images and fonts are crawled but not
/// audited (Burp's crawl of Juice Shop audited scripts, styles and documents
/// but not the favicon).
pub fn auditable(e: &HistEntry) -> bool {
    let mime = crate::net::burp_mime_of(e);
    !matches!(mime, "PNG" | "JPEG" | "GIF" | "ICO" | "image")
        && !matches!(
            e.extension.as_str(),
            "woff"
                | "woff2"
                | "ttf"
                | "eot"
                | "ico"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "svg"
                | "webp"
        )
}

/// The text of the site's own scripts and style sheets (and HTML) seen in the
/// crawl, used by `referenced_static`.
pub fn static_reference_corpus(items: &[HistEntry]) -> String {
    let mut out = String::new();
    for e in items {
        let ext = e.extension.as_str();
        let mime = crate::net::burp_mime_of(e);
        if (matches!(ext, "js" | "mjs" | "css") || matches!(mime, "script" | "CSS" | "HTML"))
            && let Some(r) = &e.resp_raw
        {
            let p = util::parse_http(r);
            out.push_str(&String::from_utf8_lossy(&r[p.head_len.min(r.len())..]));
            out.push('\n');
        }
    }
    out
}

/// An image or font the browser loaded is audited when the site's own JS,
/// CSS or HTML names it (live 52685 on Juice Shop: the logo named in main.js,
/// the flag and icon fonts named in styles.css are audit items; product and
/// carousel images, whose URLs only come from API data, are not, nor are the
/// hundreds of flags styles.css names but the page never loads).
pub fn referenced_static(e: &HistEntry, corpus: &str) -> bool {
    if auditable(e) || corpus.is_empty() {
        return false;
    }
    let path = e.path.split(['?', '#']).next().unwrap_or("");
    let rel = path.trim_start_matches('/');
    !rel.is_empty() && rel.contains('.') && corpus.contains(rel)
}

fn fetch(
    shared: &Arc<Shared>,
    https: bool,
    host: &str,
    port: u16,
    authority: &str,
    path: &str,
    id: u64,
) -> HistEntry {
    let raw = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    // #1154: the Application login's session, when the scan logged in.
    let raw = with_user_agent(shared, raw.into_bytes());
    let raw = crate::crawl_login::with_session(shared, raw, host, https);
    // The crawl's own requests are listed in HTTP history as the Crawler's.
    let ctx = net::SendContext::capture().listed_as(webprobe_support::hist::HistSource::Crawler);
    let e = fetch_raw(shared, &ctx, https, host, port, "GET", path, raw, id);
    keep_cookies(shared, &e);
    e
}

/// `raw` with the User-Agent the scan configuration sets, if it sets one.
pub(crate) fn with_user_agent(shared: &Shared, raw: Vec<u8>) -> Vec<u8> {
    let agent = crate::scan_config::crawl_agent(shared);
    if agent.is_empty() {
        return raw;
    }
    util::replace_or_add_header(&raw, "User-Agent", &agent)
}

/// What the scan configuration lets the pages of the crawl of `start_url` do.
pub(crate) fn page_rules(shared: &Arc<Shared>, start_url: &str) -> crate::crawl_confine::PageRules {
    let scope = CrawlScope::of(shared, start_url);
    let config = crate::scan_config::run_config(shared);
    let other_hosts = config.lock().crawl.other_hosts;
    crate::crawl_confine::PageRules {
        agent: crate::scan_config::crawl_agent(shared),
        other_hosts,
        refuses: Some(Box::new(move |url| scope.refuses(url))),
    }
}

/// #1154: a logged-in crawl keeps the cookies the site sets.
fn keep_cookies(shared: &Shared, e: &HistEntry) {
    if let Some(r) = &e.resp_raw {
        crate::crawl_login::remember(shared, &e.host, &e.path, r);
    }
}

/// What a request read from text does with the scan's session.
#[derive(Clone, Copy)]
enum SessionUse {
    /// Sent as written; cookies the answer sets are kept.
    AsWritten,
    /// Sent in the session, which keeps what the answer sets.
    Within,
    /// Neither: the session does not learn of this exchange.
    Apart,
}

/// Why a request file cannot be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadRequestFile {
    NoRequestLine,
    NoHost,
}

impl std::fmt::Display for BadRequestFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoRequestLine => "no request line",
            Self::NoHost => "no Host header",
        })
    }
}

/// A request read from a file ("scan --request"): sent once as written, so
/// a POST, a JSON body or a request carrying a session can be audited. Line
/// endings of the head are normalised and Content-Length follows the body.
pub fn fetch_request(
    shared: &Arc<Shared>,
    https: bool,
    raw: &[u8],
) -> Result<HistEntry, BadRequestFile> {
    let ctx = net::SendContext::capture();
    fetch_as(shared, &ctx, https, raw, SessionUse::AsWritten)
}

/// An operation of an API definition the crawl found, sent as the crawl's own
/// request and with its session.
pub fn fetch_operation(
    shared: &Arc<Shared>,
    https: bool,
    raw: &[u8],
) -> Result<HistEntry, BadRequestFile> {
    let ctx = net::SendContext::capture().listed_as(webprobe_support::hist::HistSource::Crawler);
    fetch_as(shared, &ctx, https, raw, SessionUse::Within)
}

/// [`fetch_operation`] without the session the scan has.
pub(crate) fn fetch_signed_out(
    shared: &Arc<Shared>,
    https: bool,
    raw: &[u8],
) -> Result<HistEntry, BadRequestFile> {
    let ctx = net::SendContext::capture().listed_as(webprobe_support::hist::HistSource::Crawler);
    fetch_as(shared, &ctx, https, raw, SessionUse::Apart)
}

fn fetch_as(
    shared: &Arc<Shared>,
    ctx: &net::SendContext,
    https: bool,
    raw: &[u8],
    session: SessionUse,
) -> Result<HistEntry, BadRequestFile> {
    let raw = normalise_request(raw);
    let p = util::parse_http(&raw);
    let mut first = p.first.split_whitespace();
    let (Some(method), Some(target)) = (first.next(), first.next()) else {
        return Err(BadRequestFile::NoRequestLine);
    };
    let authority = util::get_header(&p.headers, "host").ok_or(BadRequestFile::NoHost)?;
    let (host, port) = net::split_h_p(&authority, if https { 443 } else { 80 });
    // An absolute-form target ("GET http://host/path") keeps only its path.
    let (method, path) = (method.to_string(), util::target_path(target).into_owned());
    let raw = match session {
        SessionUse::Within => {
            let raw = with_user_agent(shared, raw);
            crate::crawl_login::with_session(shared, raw, &host, https)
        }
        SessionUse::Apart => with_user_agent(shared, raw),
        SessionUse::AsWritten => raw,
    };
    let id = shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst);
    let e = fetch_raw(shared, ctx, https, &host, port, &method, &path, raw, id);
    if !matches!(session, SessionUse::Apart) {
        keep_cookies(shared, &e);
    }
    Ok(e)
}

#[expect(
    clippy::too_many_arguments,
    reason = "one exchange: where, what and its id"
)]
fn fetch_raw(
    shared: &Arc<Shared>,
    ctx: &net::SendContext,
    https: bool,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    raw: Vec<u8>,
    id: u64,
) -> HistEntry {
    let mut up = crate::resource_pool::pooled_with(shared, ctx, https, host, port, &raw);
    up.resp = up.resp.map(webprobe_codec::codec::readable_response);
    let status = up
        .resp
        .as_ref()
        .map(|r| {
            util::parse_http(r)
                .first
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string()
        })
        .unwrap_or_default();
    let mut e = HistEntry {
        id,
        ts: util::now_secs(),
        method: method.into(),
        host: host.to_string(),
        port,
        https,
        path: path.to_string(),
        status,
        req_raw: raw.into(),
        resp_len: up.resp.as_ref().map(|r| r.len()).unwrap_or(0),
        resp_raw: up.resp.map(Into::into),
        note: up.error,
        ..Default::default()
    };
    let derived = net::derive_history_fields(&e);
    e.params = derived.0;
    e.extension = derived.1;
    e.title = derived.2;
    e.cookies = derived.3;
    e
}

/// Whether the scan's detailed scope (#1027) or the Target scope (#1794)
/// excludes `url`.
pub fn excluded(shared: &Shared, url: &str) -> bool {
    let config = crate::scan_config::run_config(shared);
    let prefixes = config.lock().crawl.exclude.clone();
    crate::exclusions::excludes(shared, &prefixes, url, None)
}

/// What one crawl may request. Every crawl engine asks it, and asks just
/// before the request, so a rule added meanwhile counts.
pub struct CrawlScope {
    shared: Arc<Shared>,
    /// The scan's own settings: a browser's requests are looked at on threads
    /// that belong to no scan.
    config: Arc<webprobe_support::sync::Mutex<crate::scan_config::ScanConfig>>,
    /// The crawl began inside the Target scope and stays there (#1885).
    inside: bool,
    /// The origins of the call that started it, which it keeps to (#1885).
    within: Option<net::ScopeRules>,
    /// The crawl has a session, which a log out link would end.
    signed_in: bool,
    left_out: webprobe_support::sync::Mutex<BTreeSet<String>>,
}

impl CrawlScope {
    pub fn of(shared: &Arc<Shared>, start_url: &str) -> Self {
        let inside = {
            let scope = shared.scope.lock();
            scope.narrows() && scope.in_scope(start_url)
        };
        let config = crate::scan_config::run_config(shared);
        let within = (config.lock().crawl.within.iter())
            .map(|origin| net::AdvancedScopeRule::from_url(origin, true))
            .collect::<Vec<_>>();
        Self {
            shared: shared.clone(),
            inside,
            config,
            // An origin that is no URL admits nothing.
            within: (!within.is_empty()).then(|| {
                let rules = within.into_iter().flatten().collect();
                net::ScopeRules::with_advanced(Vec::new(), rules, true)
            }),
            signed_in: !start_cookies(shared, start_url).is_empty()
                || origin_of(start_url)
                    .is_some_and(|o| crate::crawl_login::browser_store(shared, &o).is_some()),
            left_out: Default::default(),
        }
    }

    /// `url` must not be requested at all: a rule excludes it, or it would
    /// end the session.
    pub fn refuses(&self, url: &str) -> bool {
        let by_scan = self.config.lock().crawl.excluded(url);
        by_scan
            || self.shared.scope.lock().excludes(url)
            || self.signed_in && crate::crawl_login::ends_session(url)
    }

    /// `url` is a page for this crawl.
    pub fn follows(&self, url: &str) -> bool {
        let follows = !self.refuses(url)
            && (!self.inside || self.shared.scope.lock().in_scope(url))
            && self.within.as_ref().is_none_or(|own| own.in_scope(url));
        if !follows {
            self.left_out.lock().insert(url.to_string());
        }
        follows
    }

    /// Whether a browser's requests have to be held and looked at.
    fn holds(&self) -> bool {
        self.inside
            || self.signed_in
            || self.within.is_some()
            || self.shared.scope.lock().has_excludes()
    }

    /// Say in the task's log how many links were left out.
    pub fn report(&self) {
        let links = self.left_out.lock().len();
        if links > 0 {
            self.shared.event(
                webprobe_support::diagnostics::Level::Info,
                "crawl.scope.left_out",
                "The crawl left out links that the scope does not allow",
                &[webprobe_support::diagnostics::Field::Count(
                    "links",
                    links as u64,
                )],
            );
        }
    }
}

/// "Audit selected items": just the URL itself.
pub fn crawl_single(shared: &Arc<Shared>, url: &str) -> Vec<HistEntry> {
    // #1027: an excluded URL is not requested at all.
    if excluded(shared, url) {
        return Vec::new();
    }
    let (https, rest) = split_scheme(url);
    let rest = rest.split('#').next().unwrap_or_default();
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let path = &if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let (host, port) = net::split_h_p(authority, if https { 443 } else { 80 });
    vec![fetch(
        shared,
        https,
        &host,
        port,
        authority,
        path,
        shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst),
    )]
}

/// The text a run files a location under: the method, the origin (host in
/// lower case, as a host name is not case sensitive) and the crawl's
/// [`location_key`] of the path. One definition for the audit-once set, the
/// start URL check and the pages a crawl expanded (#763, #786).
pub fn location_id(method: &str, https: bool, host: &str, port: u16, path: &str) -> String {
    format!(
        "{method} {}://{}:{port}{}",
        if https { "https" } else { "http" },
        host.to_ascii_lowercase(),
        location_key(path)
    )
}

/// Crawl from `start_url`; every fetched item is returned in discovery order.
pub fn crawl(shared: &Arc<Shared>, start_url: &str) -> Vec<HistEntry> {
    crawl_expanding(shared, start_url).0
}

/// [`crawl`], and the [`location_id`] of each page it fetched and then took
/// the links of. A page fetched at the depth limit, or after a limit ended
/// the crawl, is an item but is not in that set: its links were never
/// followed (#786).
pub fn crawl_expanding(
    shared: &Arc<Shared>,
    start_url: &str,
) -> (Vec<HistEntry>, BTreeSet<String>) {
    crawl_expanding_with(shared, start_url, true)
}

/// A fetch that got nothing back: no response, or a connection dropped
/// before any byte of one (an empty response).
pub fn no_response(e: &HistEntry) -> bool {
    e.resp_raw.as_ref().is_none_or(|r| r.is_empty())
}

/// `crawler.error_handling` limits reached: pause the crawl's task (a crawl
/// with no task, from the API, headless or an extension, is not paused) and wait for it
/// to be resumed.
fn pause_for_timeouts(shared: &Arc<Shared>, timed_out: u64, sent: u64) {
    let id = shared.scan.current_task();
    // An extension's crawl has an id and no task in the list to resume.
    if !shared.tasks.lock().iter().any(|t| t.id == id) {
        return;
    }
    shared.log_for_task(
        id,
        &format!(
            "{} paused: {timed_out} of {sent} crawl request(s) timed out",
            crate::tasks::called(shared, id)
        ),
    );
    crate::tasks::pause(shared, id);
    crate::tasks::wait_while_paused(shared);
}

/// The start URLs whose site answered no request of this run, each with the
/// reason. The run's crawl items are those from number `first` on.
pub fn without_answer(shared: &Shared, start_urls: &[String], first: u64) -> Vec<String> {
    let items =
        (shared.crawl.items).select(webprobe_session::history::Which::All, |row| row.id >= first);
    let silent = |url: &String| {
        let (https, rest) = split_scheme(url);
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (host, port) = net::split_h_p(&rest[..end], if https { 443 } else { 80 });
        let mut why = None;
        for e in &items {
            if e.https == https && e.port == port && e.host.eq_ignore_ascii_case(&host) {
                if !no_response(e) {
                    return None;
                }
                why = why.or(Some(e.note.as_deref().unwrap_or("no response")));
            }
        }
        let why = why.unwrap_or("not requested, the settings of the scan leave it out");
        Some(format!("{url}: {why}"))
    };
    start_urls.iter().filter_map(silent).collect()
}

/// [`crawl_expanding`] with the robots.txt and sitemap.xml requests under the
/// caller's control. With `extras` false neither is fetched and their
/// locations are not queued: a run with several start URLs on one origin
/// fetches them with the first crawl only, and does not queue every sitemap
/// location again for each later start URL (#763). The locations the first
/// crawl queued are subject to that crawl's limits.
pub fn crawl_expanding_with(
    shared: &Arc<Shared>,
    start_url: &str,
    extras: bool,
) -> (Vec<HistEntry>, BTreeSet<String>) {
    crawl_expanding_in(shared, start_url, extras, &mut CrawlMemory::default())
}

/// What the crawls of one run have already done, so a later crawl does not
/// fetch a page again when an earlier crawl covered it (#828).
///
/// A page is covered when an earlier crawl fetched it and the later crawl
/// would not follow its links (it is at the depth limit), or when an earlier
/// crawl followed its links with at least as much depth left as the later
/// crawl has. The depth limit counts from each start URL, so a page met
/// nearer a later start is fetched again and taken further. Only a crawl
/// that ran to its end (no time, request or location limit, no stop) counts
/// for links followed: a crawl cut short did not reach everything its pages
/// lead to.
#[derive(Default, Debug)]
pub struct CrawlMemory {
    /// Every page a crawl of this run fetched, by [`location_id`].
    fetched: BTreeSet<String>,
    /// Pages whose links a complete crawl followed, with the depth left
    /// when it did.
    expanded: BTreeMap<String, usize>,
    /// Pages a crawl did not fetch because an earlier one covered them.
    pub skipped: usize,
    /// Hidden links the run asked for.
    pub(crate) hidden: usize,
    /// What the run's crawl settings leave for the crawls to come, when that
    /// is less than all.
    pub(crate) left: Option<crate::scan_config::CrawlLimits>,
}

impl CrawlMemory {
    /// The limits of the next crawl.
    pub(crate) fn limits(&self, shared: &Shared) -> crate::scan_config::CrawlLimits {
        let set = || crate::scan_config::run_config(shared).lock().crawl.clone();
        self.left.clone().unwrap_or_else(set)
    }

    fn covers(&self, id: &str, depth_left: usize) -> bool {
        if depth_left == 0 {
            return self.fetched.contains(id);
        }
        self.expanded
            .get(id)
            .is_some_and(|left| *left >= depth_left)
    }
}

/// Keep a page the crawl without a browser fetched (#2099): an HTML answer
/// that is no redirect.
fn keep_fetched(shared: &Shared, origin: &str, next: &Next, e: &HistEntry) {
    use crate::crawled_pages::{self, CrawledPage, PageRequest};
    // #2259: every answer has a place in the graph, not only a page.
    let asked = format!("{origin}{}", next.at);
    crate::site_graph::reached(shared, &next.from, &e.method, &asked, next.way);
    shared.scan.run().page_crawled(|| e.clone());
    let html = e.resp_raw.as_ref().is_some_and(|raw| {
        util::get_header(&util::parse_http(raw).headers, "Content-Type")
            .is_some_and(|kind| kind.to_ascii_lowercase().contains("html"))
    });
    if !html || e.status.starts_with('3') {
        return;
    }
    let mut page = CrawledPage::new(&format!("{origin}{}", next.at), &e.title);
    page.way = next.way;
    page.from = next.from.clone();
    page.set_requests([PageRequest {
        method: e.method.clone(),
        url: page.url.clone(),
        status: e.status.clone(),
    }]);
    crawled_pages::keep(shared, page);
}

/// [`crawl_expanding_with`], remembering what it did in `memory` and not
/// fetching what an earlier crawl of the same run covered (#828).
pub fn crawl_expanding_in(
    shared: &Arc<Shared>,
    start_url: &str,
    extras: bool,
    memory: &mut CrawlMemory,
) -> (Vec<HistEntry>, BTreeSet<String>) {
    crawl_from(shared, start_url, None, extras, memory)
}

/// The crawl of `start_url` going on from `links` (paths, each with the
/// address of the page it is on) that pages it did not fetch itself have.
pub(crate) fn crawl_linked(
    shared: &Arc<Shared>,
    start_url: &str,
    way: Way,
    links: &[(String, String)],
    memory: &mut CrawlMemory,
) -> (Vec<HistEntry>, BTreeSet<String>) {
    crawl_from(shared, start_url, Some((way, links)), false, memory)
}

fn crawl_from(
    shared: &Arc<Shared>,
    start_url: &str,
    links: Option<(Way, &[(String, String)])>,
    extras: bool,
    memory: &mut CrawlMemory,
) -> (Vec<HistEntry>, BTreeSet<String>) {
    let (https, rest) = split_scheme(start_url);
    // The authority ends at the first /, ? or #, the same split origin_key
    // uses: a start URL with a query but no path still requests the right
    // host, with the query kept on the start path (#827 review).
    let (authority, start_path) = match rest.find(['/', '?', '#']) {
        Some(i) => {
            let tail = rest[i..].split('#').next().unwrap_or_default();
            let path = if tail.starts_with('?') {
                format!("/{tail}")
            } else if tail.is_empty() {
                "/".to_string()
            } else {
                tail.to_string()
            };
            (&rest[..i], path)
        }
        None => (rest, "/".to_string()),
    };
    let (host, port) = net::split_h_p(authority, if https { 443 } else { 80 });
    let origin = origin_key(start_url);

    let limits = memory.limits(shared);
    // crawler.crawl_project_option_overrides: the crawl's own timeouts,
    // in place of an audit's while it runs.
    let _timeouts = limits.timeouts.enter();
    let started = std::time::Instant::now();
    let scope = CrawlScope::of(shared, start_url);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Next> = VecDeque::new();
    let push = |p: String,
                depth: usize,
                (way, from): (Way, &str),
                seen: &mut BTreeSet<String>,
                queue: &mut VecDeque<Next>| {
        // #1027: an excluded location is never queued, so never requested.
        let url = format!("{}://{authority}{p}", if https { "https" } else { "http" });
        if !scope.follows(&url) {
            return;
        }
        if seen.len() < limits.max_locations && seen.insert(limits.crawl_key(&p)) {
            queue.push_back(Next {
                shape: crate::site_graph::shape(&p),
                at: p,
                depth,
                way,
                from: from.to_string(),
            });
        }
    };
    match links {
        None => push(start_path, 0, (Way::Start, ""), &mut seen, &mut queue),
        Some((way, links)) => {
            for (link, from) in links {
                push(link.clone(), 1, (way, from), &mut seen, &mut queue);
            }
        }
    }
    let mut out = Vec::new();
    let mut expanded: BTreeSet<String> = BTreeSet::new();
    let first_of_origin = extras;
    // request_robots_txt / request_sitemap
    let extras: Vec<&str> = [
        ("/robots.txt", extras && limits.robots),
        ("/sitemap.xml", extras && limits.sitemap),
    ]
    .into_iter()
    .filter(|(_, on)| *on)
    .map(|(p, _)| p)
    .filter(|p| {
        scope.follows(&format!(
            "{}://{authority}{p}",
            if https { "https" } else { "http" }
        ))
    })
    .collect();
    for extra in extras {
        let e = fetch(
            shared,
            https,
            &host,
            port,
            authority,
            extra,
            shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst),
        );
        let ok = e.status.starts_with('2');
        let body = e
            .resp_raw
            .as_ref()
            .map(|r| {
                let p = util::parse_http(r);
                String::from_utf8_lossy(&r[p.head_len.min(r.len())..]).into_owned()
            })
            .unwrap_or_default();
        if extra == "/robots.txt" && ok {
            for p in robots_paths(&body) {
                push(p, 1, (Way::Robots, ""), &mut seen, &mut queue);
            }
            seen.insert(limits.crawl_key(extra));
            out.push(e);
        } else if extra == "/sitemap.xml" && ok && body.contains("<urlset") {
            for loc in sitemap_locs(&body) {
                // On the start origin by the same rule as links (any case,
                // and not a longer host that merely starts with it, #876).
                if same_origin(&loc, &origin) {
                    let rest = split_scheme(&loc).1;
                    let p = rest.find(['/', '?', '#']).map_or("", |i| &rest[i..]);
                    push(
                        if p.is_empty() {
                            "/".into()
                        } else {
                            p.to_string()
                        },
                        1,
                        (Way::Sitemap, ""),
                        &mut seen,
                        &mut queue,
                    );
                }
            }
            seen.insert(limits.crawl_key(extra));
            out.push(e);
        }
    }
    // The usual places of an API definition, once per origin; an answer that
    // is one is kept, and the run reads it (scan/api_definitions.rs).
    if first_of_origin && limits.api_definitions {
        for path in webprobe_analysis::burp_checks::openapi_paths(false) {
            let url = format!(
                "{}://{authority}{path}",
                if https { "https" } else { "http" }
            );
            let key = limits.crawl_key(path);
            if seen.contains(&key) || !scope.follows(&url) {
                continue;
            }
            let id = shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst);
            let e = fetch(shared, https, &host, port, authority, path, id);
            // A server that does not answer here is not asked in every place:
            // where each attempt has to time out, that is a long wait.
            let Some(resp) = e.resp_raw.as_ref() else {
                break;
            };
            if webprobe_analysis::burp_checks::openapi_definition(resp).is_some() {
                seen.insert(key);
                out.push(e);
            }
        }
    }
    // Extended link discovery: well-known files, once per origin, kept
    // when the answer is what the file should be.
    if first_of_origin && limits.extended_links {
        for (path, ct_word) in crate::crawl_extended::KNOWN_FILES {
            let url = format!(
                "{}://{authority}{path}",
                if https { "https" } else { "http" }
            );
            if !scope.follows(&url) || !seen.insert(limits.crawl_key(path)) {
                continue;
            }
            let e = fetch(
                shared,
                https,
                &host,
                port,
                authority,
                path,
                shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst),
            );
            if let Some(resp) = e
                .resp_raw
                .as_ref()
                .filter(|r| crate::crawl_extended::known_file_found(r, ct_word))
            {
                for link in webprobe_crawl::crawl::resolve_links(
                    &origin,
                    path,
                    crate::crawl_extended::extra_targets(resp),
                ) {
                    push(link, 1, (Way::Other, ""), &mut seen, &mut queue);
                }
                out.push(e);
            }
        }
    }
    // Whether this crawl reached everything it was going to (#828).
    let mut complete = true;
    let mut followed: Vec<(String, usize)> = Vec::new();
    let skipped_before = memory.skipped;
    // crawler.error_handling: requests that got no response, how many in a
    // row, and the pages to try again in the follow-up passes.
    let (mut sent, mut timed_out, mut in_a_row) = (0u64, 0u64, 0u64);
    let mut retry: Vec<(Next, HistEntry)> = Vec::new();
    let mut taken = BTreeMap::new();
    while let Some(next) = take_next(&mut queue, &mut taken) {
        let (path, depth) = (next.at.clone(), next.depth);
        // Maximum crawl time / request count (R-11).
        if shared.scan.run().stop.load(Ordering::SeqCst) || limits.exhausted(started, out.len()) {
            complete = false;
            break;
        }
        let id = location_id("GET", https, &host, port, &path);
        let depth_left = limits.max_depth.saturating_sub(depth);
        if memory.covers(&id, depth_left) {
            memory.skipped += 1;
            continue;
        }
        let e = fetch(
            shared,
            https,
            &host,
            port,
            authority,
            &path,
            shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst),
        );
        memory.fetched.insert(id.clone());
        sent += 1;
        // A dropped connection reads as an empty response on plain HTTP.
        if no_response(&e) {
            timed_out += 1;
            in_a_row += 1;
            if limits.errors.pauses(in_a_row, timed_out, sent) {
                pause_for_timeouts(shared, timed_out, sent);
                in_a_row = 0;
            }
            if limits.errors.follow_up_passes > 0 {
                retry.push((next, e));
                continue;
            }
        } else {
            in_a_row = 0;
        }
        if depth < limits.max_depth
            && let Some(resp) = &e.resp_raw
        {
            expanded.insert(id.clone());
            followed.push((id, depth_left));
            let here = format!("{origin}{path}");
            for link in crawl_links(&origin, &path, resp) {
                push(link, depth + 1, (Way::Link, &here), &mut seen, &mut queue);
            }
            if limits.extended_links {
                for link in webprobe_crawl::crawl::resolve_links(
                    &origin,
                    &path,
                    crate::crawl_extended::extra_targets(resp),
                ) {
                    push(link, depth + 1, (Way::Script, &here), &mut seen, &mut queue);
                }
            }
        }
        keep_fetched(shared, &origin, &next, &e);
        out.push(e);
        // The pause between pages ends at once on a stop (AR-06).
        shared
            .scan
            .run()
            .stop
            .sleep(std::time::Duration::from_millis(10));
    }
    // crawler.error_handling.number_of_follow_up_passes: the pages that got
    // no response, again. A page that answers now has its links followed
    // (not their own links: the pass does not grow the crawl).
    for _ in 0..limits.errors.follow_up_passes {
        if retry.is_empty() || shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        for (next, failed) in std::mem::take(&mut retry) {
            let (path, depth) = (next.at.clone(), next.depth);
            let e = fetch(
                shared,
                https,
                &host,
                port,
                authority,
                &path,
                shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst),
            );
            match &e.resp_raw {
                Some(resp) if !resp.is_empty() => {
                    if depth < limits.max_depth {
                        let id = location_id("GET", https, &host, port, &path);
                        expanded.insert(id);
                        let here = format!("{origin}{path}");
                        for link in crawl_links(&origin, &path, resp) {
                            push(link, depth + 1, (Way::Link, &here), &mut seen, &mut queue);
                        }
                    }
                    keep_fetched(shared, &origin, &next, &e);
                    out.push(e);
                }
                _ => retry.push((next, failed)),
            }
        }
    }
    // Links the passes found, fetched once each.
    while let Some(next) = queue.pop_front() {
        if shared.scan.run().stop.load(Ordering::SeqCst) || limits.exhausted(started, out.len()) {
            break;
        }
        let e = fetch(
            shared,
            https,
            &host,
            port,
            authority,
            &next.at,
            shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst),
        );
        keep_fetched(shared, &origin, &next, &e);
        out.push(e);
    }
    // What still failed is kept as it failed.
    out.extend(retry.into_iter().map(|(_, e)| e));
    // A crawl that filled its location limit may have dropped links.
    if complete && seen.len() < limits.max_locations {
        for (id, left) in followed {
            let slot = memory.expanded.entry(id).or_insert(0);
            *slot = (*slot).max(left);
        }
    }
    scope.report();
    let skipped = memory.skipped - skipped_before;
    if skipped > 0 {
        shared.event(
            webprobe_support::diagnostics::Level::Info,
            "crawl.pages.skipped",
            "Pages an earlier crawl of this run already covered were not fetched again",
            &[webprobe_support::diagnostics::Field::Count(
                "pages",
                skipped as u64,
            )],
        );
    }
    (out, expanded)
}

#[cfg(test)]
mod tests {
    /// #1885: a crawl that an agent's call started keeps to the call's
    /// origins, paths included, and not only its first URL does.
    #[test]
    fn a_crawl_keeps_to_the_origins_of_its_call() {
        let shared = crate::net::Shared::in_memory();
        let follows = |within: &[&str], url: &str| {
            crate::scan_config::shared_config(&shared)
                .lock()
                .crawl
                .within = within.iter().map(|o| o.to_string()).collect();
            super::CrawlScope::of(&shared, "http://h.test/app/").follows(url)
        };
        let app = ["http://h.test/app/"];
        assert!(follows(&app, "http://h.test/app/x"));
        assert!(!follows(&app, "http://h.test/other/"));
        assert!(!follows(&app, "https://h.test/app/x"));
        assert!(follows(&[], "http://h.test/other/"));
        assert!(!follows(&["nonsense"], "http://h.test/app/x"));
    }

    /// The navigated page may end at connection close when it says so
    /// (DVWA under PHP's built-in server); a stored submission may not.
    #[test]
    fn a_close_delimited_page_is_a_complete_navigation_response() {
        use super::{dom_complete_final_response, dom_complete_navigation_response};
        let php = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/html\r\n\r\n<html>x</html>";
        assert!(dom_complete_navigation_response(php));
        assert!(!dom_complete_final_response(php));
        let old = b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<p>x</p>";
        assert!(dom_complete_navigation_response(old));
        // No close announced on HTTP/1.1: unproven.
        let open = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>x</p>";
        assert!(!dom_complete_navigation_response(open));
        // Empty body: nothing to analyse.
        let empty = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
        assert!(!dom_complete_navigation_response(empty));
        // A short Content-Length body is still truncated.
        let short = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 50\r\n\r\n<p>x</p>";
        assert!(!dom_complete_navigation_response(short));
        let whole = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n<p>x</p>";
        assert!(dom_complete_navigation_response(whole));
    }

    /// A browser that answers the DevTools upgrade later than one 200 ms
    /// poll slice must still connect; afterwards reads return in poll
    /// slices rather than waiting out the handshake deadline.
    #[test]
    fn cdp_connect_survives_a_slow_websocket_upgrade() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = l.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(600));
            let ws = tungstenite::accept(stream).unwrap();
            // Keep the socket open and silent while the client polls.
            std::thread::sleep(std::time::Duration::from_millis(600));
            drop(ws);
        });
        let mut cdp = super::Cdp::connect(&format!("ws://127.0.0.1:{port}/devtools"))
            .expect("slow upgrade must not fail the handshake");
        let t0 = std::time::Instant::now();
        assert!(
            cdp.ws.read().is_err(),
            "a silent peer yields a poll timeout"
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "post-handshake reads use the short poll timeout, took {:?}",
            t0.elapsed()
        );
        server.join().unwrap();
    }

    /// #1988: a stop ends the wait for a page that does not answer (30 s), and
    /// nothing more is sent to it.
    #[test]
    fn a_stopped_scan_waits_for_no_browser_answer() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let browser = std::thread::spawn(move || {
            let mut ws = tungstenite::accept(l.accept().unwrap().0).unwrap();
            let mut got = Vec::new();
            while let Ok(message) = ws.read() {
                if let tungstenite::Message::Text(text) = message {
                    got.push(text.to_string());
                }
            }
            got
        });
        let shared = Shared::new();
        let mut cdp = super::Cdp::connect(&format!("ws://127.0.0.1:{port}/devtools")).unwrap();
        cdp.ends_with = Some(shared.clone());
        let run = shared.scan.run();
        let t0 = std::time::Instant::now();
        let answer = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(500));
                run.stop.store(true, Ordering::SeqCst);
            });
            cdp.call("Page.navigate", serde_json::json!({"url": "about:blank"}))
        });
        assert_eq!(answer, Err(super::CdpError::Stopped));
        cdp.settle(20_000, true);
        let next = cdp.call("Runtime.evaluate", serde_json::json!({"expression": "1"}));
        assert_eq!(next, Err(super::CdpError::Stopped));
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            t0.elapsed()
        );
        drop(cdp);
        let got = browser.join().unwrap();
        assert_eq!(got.len(), 1, "{got:?}");
    }

    /// How long a crawl waits for a page that asks for nothing after it has
    /// loaded, from a browser that answers at once.
    fn waited_for(headers: serde_json::Value, body: &'static str) -> std::time::Duration {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let browser = std::thread::spawn(move || {
            let mut ws = tungstenite::accept(l.accept().unwrap().0).unwrap();
            while let Ok(message) = ws.read() {
                let tungstenite::Message::Text(text) = message else {
                    continue;
                };
                let asked: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
                let id = &asked["id"];
                let of = |method: &str, more: serde_json::Value| {
                    let mut params = serde_json::json!({"requestId": "1"});
                    params
                        .as_object_mut()
                        .unwrap()
                        .extend(more.as_object().unwrap().clone());
                    serde_json::json!({"method": method, "params": params})
                };
                let told = match asked["method"].as_str().unwrap() {
                    "Page.navigate" => vec![
                        of(
                            "Network.requestWillBeSent",
                            serde_json::json!({"request": {"url": "http://h/", "method": "GET"}}),
                        ),
                        of(
                            "Network.responseReceived",
                            serde_json::json!({"response": {"headers": headers}}),
                        ),
                        serde_json::json!({"id": id, "result": {}}),
                        of("Network.loadingFinished", serde_json::json!({})),
                        serde_json::json!({"method": "Page.loadEventFired", "params": {}}),
                    ],
                    "Network.getResponseBody" => {
                        vec![serde_json::json!({"id": id, "result": {"body": body}})]
                    }
                    other => panic!("{other}"),
                };
                for one in told {
                    ws.send(tungstenite::Message::text(one.to_string()))
                        .unwrap();
                }
            }
        });
        let mut cdp = super::Cdp::connect(&format!("ws://127.0.0.1:{port}/devtools")).unwrap();
        cdp.looks_for_still_pages = true;
        cdp.call("Page.navigate", serde_json::json!({"url": "http://h/"}))
            .unwrap();
        let t0 = std::time::Instant::now();
        cdp.settle(20_000, true);
        let took = t0.elapsed();
        drop(cdp);
        browser.join().unwrap();
        took
    }

    #[test]
    fn only_a_page_that_runs_nothing_is_left_at_once() {
        use serde_json::json;
        let least = std::time::Duration::from_millis(super::SETTLE_MIN_MS);
        // The best of a few: another test can hold this one up.
        assert!((0..10).any(|_| waited_for(json!({"A": "b"}), "<p>Text</p>") < least));
        assert!(waited_for(json!({}), "<script src=/app.js></script>") >= least);
        assert!(waited_for(json!({"refresh": "1; url=/next"}), "<p>Text</p>") >= least);
    }

    #[test]
    fn what_a_document_can_run_is_read_from_its_text() {
        for still in [
            "",
            "<p>Turn it on, once or twice</p>",
            "<a href=/on?x=1>A</a><img src=a.png>",
            "{\"a\": 1}",
        ] {
            assert!(super::runs_nothing(still.as_bytes()), "{still}");
        }
        for runs in [
            "<SCRIPT>x()</SCRIPT>",
            "<body onload=x()>",
            "<svg/onload=x()>",
            "<img src=\"a\"onerror = x()>",
            "<iframe src=/a>",
            "<frameset><frame src=/a></frameset>",
            "<object data=/a>",
            "<meta http-equiv=refresh content=0>",
            "<template shadowrootmode=open><script>x()</script></template>",
            "<\0s\0c\0r\0i\0p\0t\0>",
        ] {
            assert!(!super::runs_nothing(runs.as_bytes()), "{runs}");
        }
        let stays = |response: serde_json::Value| super::stays_by_head(&response);
        assert!(stays(
            serde_json::json!({"headers": {}, "mimeType": "text/html"})
        ));
        assert!(!stays(serde_json::json!({"headers": {"Refresh": "0"}})));
        assert!(!stays(
            serde_json::json!({"headers": {}, "mimeType": "application/xhtml+xml"})
        ));
        assert!(!stays(serde_json::json!({})), "not known");
    }

    #[test]
    fn dom_request_size_limits_cover_path_and_headers() {
        assert!(super::dom_request_prefix_fits("GET", "/", "example.test"));
        assert!(!super::dom_request_prefix_fits(
            "GET",
            &"/".repeat(super::DOM_MAX_REQUEST_BYTES),
            "example.test"
        ));
        assert!(super::dom_request_header_fits(32, "X-Test", "ok"));
        assert!(!super::dom_request_header_fits(
            super::DOM_MAX_REQUEST_BYTES - 1,
            "X",
            "value"
        ));
    }
    use super::*;

    /// Second review, finding 1: the crawler stays on its start origin.
    #[test]
    fn same_origin_is_exact() {
        let o = "http://example.com";
        for ok in [
            "http://example.com",
            "http://example.com/",
            "http://example.com/a?b#c",
            "HTTP://EXAMPLE.COM/x",
            "http://example.com?x",
        ] {
            assert!(same_origin(ok, o), "{ok}");
        }
        for bad in [
            "http://example.com.evil.tld/x",
            "http://example.com:8080/",
            "https://example.com/",
            "http://example.community/",
            "//example.com/",
            "example.com/",
        ] {
            assert!(!same_origin(bad, o), "{bad}");
        }
        assert!(!same_origin("http://127.0.0.1:8080/", "http://127.0.0.1"));
        assert!(same_origin(
            "http://127.0.0.1:18782/a",
            "http://127.0.0.1:18782"
        ));
    }

    /// #828: a later crawl of the run does not fetch a page an earlier crawl
    /// covered, and fetches it again when it would take it further.
    #[test]
    fn later_crawls_skip_pages_an_earlier_crawl_covered() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(webprobe_support::sync::Mutex::new(
            std::collections::BTreeMap::<String, usize>::new(),
        ));
        let seen_hits = Arc::clone(&hits);
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                *seen_hits.lock().entry(path.clone()).or_insert(0) += 1;
                let body = match path.as_str() {
                    "/a" | "/b" => "<a href=\"/s\">s</a>",
                    "/s" | "/c" => "<a href=\"/t\">t</a>",
                    "/t" => "<a href=\"/u\">u</a>",
                    _ => "end",
                };
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        let shared = Shared::new();
        {
            let cfg_slot = crate::scan_config::shared_config(&shared);
            let mut c = cfg_slot.lock();
            c.crawl = crate::scan_config::CrawlLimits {
                max_depth: 2,
                max_locations: 100,
                robots: false,
                sitemap: false,
                ..Default::default()
            };
        }
        let mut memory = CrawlMemory::default();
        let url = |p: &str| format!("http://127.0.0.1:{port}{p}");
        // /a -> /s (links followed, 1 left) -> /t (at the limit).
        crawl_expanding_in(&shared, &url("/a"), false, &mut memory);
        // /b -> /s: covered with as much depth left; /s and /t not fetched.
        let (items, _) = crawl_expanding_in(&shared, &url("/b"), false, &mut memory);
        let paths: Vec<&str> = items.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["/b"]);
        // /c -> /t with 1 left: /t was only fetched at the limit before, so
        // it is fetched again and its link /u is followed.
        crawl_expanding_in(&shared, &url("/c"), false, &mut memory);
        let hits = hits.lock().clone();
        assert_eq!(hits.get("/s"), Some(&1), "{hits:?}");
        assert_eq!(hits.get("/t"), Some(&2), "{hits:?}");
        assert_eq!(hits.get("/u"), Some(&1), "{hits:?}");
        assert_eq!(memory.skipped, 1);
        assert!(
            shared
                .events
                .lock()
                .iter()
                .any(|l| l.contains("already covered"))
        );
    }

    /// A crawl cut short by a limit does not count for links followed: a
    /// later crawl fetches what it reaches.
    #[test]
    fn a_crawl_cut_short_does_not_cover_pages() {
        let mut memory = CrawlMemory::default();
        memory.fetched.insert("GET x".into());
        assert!(memory.covers("GET x", 0), "fetched at the limit");
        assert!(!memory.covers("GET x", 1), "links never followed");
        memory.expanded.insert("GET x".into(), 1);
        assert!(memory.covers("GET x", 1));
        assert!(
            !memory.covers("GET x", 2),
            "a later crawl has more depth left"
        );
    }

    /// #786: the pages a crawl took the links of are reported apart from the
    /// pages it fetched: at depth 1 the start page is expanded and the page
    /// it links to is fetched but not expanded.
    #[test]
    fn crawl_reports_which_pages_it_expanded() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = match path.as_str() {
                    "/" => "<a href=\"/a\">a</a>",
                    "/a" => "<a href=\"/b\">b</a>",
                    _ => "end",
                };
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        let shared = Shared::new();
        {
            let cfg_slot = crate::scan_config::shared_config(&shared);
            let mut c = cfg_slot.lock();
            c.crawl = crate::scan_config::CrawlLimits {
                max_depth: 1,
                max_locations: 100,
                robots: false,
                sitemap: false,
                ..Default::default()
            };
        }
        let (items, expanded) = crawl_expanding(&shared, &format!("http://127.0.0.1:{port}/"));
        let paths: Vec<&str> = items.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["/", "/a"]);
        let id = |path: &str| location_id("GET", false, "127.0.0.1", port, path);
        assert!(expanded.contains(&id("/")));
        assert!(
            !expanded.contains(&id("/a")),
            "/a was fetched at the depth limit, its links were not followed: {expanded:?}"
        );
    }

    /// `crawler.error_handling`: a page that got no response is tried again
    /// in a follow-up pass once the crawl is done; when it answers then,
    /// the links on it are fetched. With no follow-up passes it stays
    /// failed and its links are never found.
    #[test]
    fn a_page_that_timed_out_is_fetched_again_in_a_follow_up_pass() {
        use std::io::{Read, Write};
        let crawl = |passes: u64| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let flaky_hits = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let hits = flaky_hits.clone();
            std::thread::spawn(move || {
                for mut s in listener.incoming().flatten() {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let line = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let body = match path.as_str() {
                        "/" => "<a href=\"/flaky\">f</a>",
                        // Dropped unanswered the first time only.
                        "/flaky" if hits.fetch_add(1, Ordering::SeqCst) == 0 => continue,
                        "/flaky" => "<a href=\"/found\">x</a>",
                        _ => "end",
                    };
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
                }
            });
            let shared = Shared::in_memory();
            crate::scan_config::shared_config(&shared).lock().crawl =
                crate::scan_config::CrawlLimits {
                    max_depth: 5,
                    max_locations: 100,
                    robots: false,
                    sitemap: false,
                    errors: crate::scan_config::CrawlErrorHandling {
                        follow_up_passes: passes,
                        ..Default::default()
                    },
                    ..Default::default()
                };
            let (items, _) = crawl_expanding(&shared, &format!("http://127.0.0.1:{port}/"));
            items
                .iter()
                .map(|e| (e.path.clone(), !no_response(e)))
                .collect::<Vec<_>>()
        };
        let with = crawl(1);
        assert!(with.contains(&("/flaky".into(), true)), "{with:?}");
        assert!(with.contains(&("/found".into(), true)), "{with:?}");
        let without = crawl(0);
        assert!(without.contains(&("/flaky".into(), false)), "{without:?}");
        assert!(!without.iter().any(|(p, _)| p == "/found"), "{without:?}");
    }

    /// #1027: a scan with an excluded path does not request it, whether the
    /// path is linked from a page, listed in robots.txt, or is a start URL.
    #[test]
    fn an_excluded_path_is_never_requested() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let paths = Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
        let log = paths.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().push(path.clone());
                let body = match path.as_str() {
                    "/" => {
                        "<a href=\"/admin/delete\">x</a><a href=\"/ok\">ok</a><a href=\"/Logout\">bye</a>"
                    }
                    "/robots.txt" => "User-agent: *\nDisallow: /admin/hidden\n",
                    _ => "end",
                };
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        let shared = Shared::in_memory();
        {
            let cfg_slot = crate::scan_config::shared_config(&shared);
            let mut c = cfg_slot.lock();
            c.crawl = crate::scan_config::CrawlLimits {
                max_depth: 3,
                max_locations: 100,
                robots: true,
                sitemap: false,
                exclude: vec!["/admin".into(), format!("http://127.0.0.1:{port}/logout")],
                ..Default::default()
            };
        }
        let (items, _) = crawl_expanding(&shared, &format!("http://127.0.0.1:{port}/"));
        let fetched: Vec<&str> = items.iter().map(|e| e.path.as_str()).collect();
        assert!(fetched.contains(&"/ok"), "{fetched:?}");
        assert!(crawl_single(&shared, &format!("http://127.0.0.1:{port}/admin/x")).is_empty());
        let seen = paths.lock().clone();
        assert!(seen.iter().any(|p| p == "/ok"), "{seen:?}");
        assert!(
            !seen
                .iter()
                .any(|p| p.to_ascii_lowercase().starts_with("/admin")
                    || p.eq_ignore_ascii_case("/logout")),
            "an excluded path reached the origin: {seen:?}"
        );
    }

    /// A site with an application under /app/ and pages outside it; its port
    /// and the paths it was asked for.
    fn app_site() -> (u16, Arc<webprobe_support::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let log = got.clone();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut lines = std::io::BufReader::new(s.try_clone().unwrap()).lines();
                    let Some(Ok(first)) = lines.next() else {
                        return;
                    };
                    while lines.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
                    let path = first.split(' ').nth(1).unwrap_or_default().to_string();
                    let page = match path.as_str() {
                        "/app/" => concat!(
                            "<img src=/static/logo><a href=/app/ok>ok</a> <a href=/other/a>out</a> ",
                            "<a href=/app/admin/delete>delete</a> <a href=/app/logout>bye</a> ",
                            "<form action=/app/admin/save><input name=a><input type=submit></form>",
                            "<button onclick=\"fetch('/app/admin/wipe')\">Wipe</button> ",
                            "<button onclick=\"location='/other/b'\">Leave</button>"
                        ),
                        _ => "ok",
                    };
                    log.lock().push(path);
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                        page.len()
                    );
                });
            }
        });
        (port, got)
    }

    /// The Target scope of an [`app_site`]: its application without the
    /// administration.
    fn app_scope(port: u16) -> crate::net::ScopeRules {
        let rule = |path: &str, include| crate::net::ScopeRule {
            include,
            ..crate::net::ScopeRule::include(format!("http://127.0.0.1:{port}{path}"), false)
        };
        crate::net::ScopeRules::new(vec![rule("/app/", true), rule("/app/admin", false)])
    }

    fn asked(got: &webprobe_support::sync::Mutex<Vec<String>>, start: &str) -> bool {
        got.lock().iter().any(|p| p.starts_with(start))
    }

    /// #1794, #1885: a crawl that begins in the Target scope stays in it,
    /// and none requests what the scope excludes.
    #[test]
    fn a_crawl_keeps_to_the_target_scope() {
        let (port, got) = app_site();
        let shared = Shared::in_memory();
        let start = format!("http://127.0.0.1:{port}/app/");
        *shared.scope.lock() = app_scope(port);
        crawl_expanding(&shared, &start);
        assert!(asked(&got, "/app/ok") && asked(&got, "/app/logout"));
        let paths = got.lock().clone();
        assert!(
            paths
                .iter()
                .all(|p| p.starts_with("/app/") && !p.starts_with("/app/admin")),
            "{paths:?}"
        );
        assert!(crawl_single(&shared, &format!("{start}admin/x")).is_empty());

        // One that begins outside it is held back by the exclusions only.
        got.lock().clear();
        *shared.scope.lock() = app_scope(1);
        crawl_expanding(&shared, &start);
        assert!(asked(&got, "/other/a") && asked(&got, "/app/admin"));

        // A session does not follow the link that ends it.
        got.lock().clear();
        crate::crawl_login::seed(&shared, "127.0.0.1", "sid=1");
        crawl_expanding(&shared, &start);
        assert!(asked(&got, "/app/ok") && !asked(&got, "/app/logout"));
    }

    #[test]
    fn a_browser_crawl_keeps_to_the_target_scope_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        let (port, got) = app_site();
        let shared = Shared::in_memory();
        *shared.scope.lock() = app_scope(port);
        let start = format!("http://127.0.0.1:{port}/app/");
        let seen = browser_crawl_with(&shared, &start, false).unwrap();
        assert!(asked(&got, "/app/ok"));
        assert!(asked(&got, "/static/logo"), "the page loads whole");
        assert!(!asked(&got, "/app/admin") && !asked(&got, "/other/"));
        assert!(!seen.iter().any(|r| r.url.contains("/app/admin")));
    }

    /// A site of `/` linking to /p0../p11, answering after `delay_ms`;
    /// the first request gets `first` as its status. It counts the
    /// requests open at once (and the most), and when each arrived.
    type Arrivals = Arc<webprobe_support::sync::Mutex<Vec<std::time::Instant>>>;

    fn pool_site(
        first: &'static str,
        delay_ms: u64,
    ) -> (u16, Arc<std::sync::atomic::AtomicUsize>, Arrivals) {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let open = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let times = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let (m, t) = (most.clone(), times.clone());
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let (open, most, times) = (open.clone(), m.clone(), t.clone());
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let nth = {
                        let mut l = times.lock();
                        l.push(std::time::Instant::now());
                        l.len()
                    };
                    let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    open.fetch_sub(1, Ordering::SeqCst);
                    let path = String::from_utf8_lossy(&buf[..n])
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let body = if path == "/" {
                        (0..12)
                            .map(|i| format!("<a href=\"/p{i}\">{i}</a>"))
                            .collect()
                    } else {
                        "end".to_string()
                    };
                    let status = if nth == 1 { first } else { "200 OK" };
                    let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
                });
            }
        });
        (port, most, times)
    }

    fn pool_crawl_config(shared: &Shared) {
        let cfg_slot = crate::scan_config::shared_config(shared);
        cfg_slot.lock().crawl = crate::scan_config::CrawlLimits {
            max_depth: 2,
            max_locations: 100,
            robots: false,
            sitemap: false,
            ..Default::default()
        };
    }

    /// Review R-6: a crawl's requests share the resource pool with the
    /// audits'. A crawl and six audit sends at once, at a limit of 2, never
    /// have more than 2 open at the target.
    #[test]
    fn a_crawl_shares_the_resource_pool_with_audits() {
        use std::sync::atomic::Ordering;
        let (port, most, times) = pool_site("200 OK", 120);
        let shared = Shared::in_memory();
        pool_crawl_config(&shared);
        shared.scan_cfg.concurrency.store(2, Ordering::SeqCst);
        let req =
            format!("GET /p0 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        std::thread::scope(|scope| {
            let crawler =
                scope.spawn(|| crawl_expanding(&shared, &format!("http://127.0.0.1:{port}/")).0);
            for _ in 0..6 {
                let (shared, req) = (&shared, &req);
                scope.spawn(move || {
                    crate::scan_send::send_one(shared, false, "127.0.0.1", port, req.as_bytes())
                });
            }
            let items = crawler.join().unwrap();
            assert!(items.len() >= 10, "the crawl ran: {}", items.len());
        });
        assert!(times.lock().len() >= 16);
        assert!(
            most.load(Ordering::SeqCst) <= 2,
            "at most the pool's limit open: {}",
            most.load(Ordering::SeqCst)
        );
    }

    /// A crawl honours the pool's delay between requests and backs off
    /// after a 429.
    #[test]
    fn a_crawl_honours_the_pools_delay_and_back_off() {
        let gaps = |first: &'static str, options: crate::resource_pool::PoolOptions| {
            let (port, _most, times) = pool_site(first, 0);
            let shared = Shared::in_memory();
            pool_crawl_config(&shared);
            crate::resource_pool::pool_state(&shared).set_options(options);
            crawl_expanding(&shared, &format!("http://127.0.0.1:{port}/"));
            let t = times.lock().clone();
            t.windows(2).map(|w| w[1] - w[0]).collect::<Vec<_>>()
        };
        let delayed = gaps(
            "200 OK",
            crate::resource_pool::PoolOptions {
                throttle_interval_enabled: true,
                throttle_interval_millis: 150,
                ..Default::default()
            },
        );
        assert!(delayed.len() >= 3);
        // The gaps are measured where the requests arrive, and one that
        // arrives late makes the next gap shorter. Their sum has only the
        // error of the first, which can be a whole interval.
        let millis = std::time::Duration::from_millis;
        let mut sorted = delayed.clone();
        sorted.sort();
        assert!(sorted[sorted.len() / 2] >= millis(120), "{delayed:?}");
        let sum: std::time::Duration = delayed.iter().sum();
        assert!(
            sum + millis(150) >= millis(150) * u32::try_from(delayed.len()).unwrap(),
            "{delayed:?}"
        );
        let backed = gaps("429 Too Many Requests", Default::default());
        assert!(
            backed
                .first()
                .is_some_and(|g| *g >= std::time::Duration::from_millis(900)),
            "{backed:?}"
        );
    }

    /// #763: the robots.txt and sitemap.xml requests are made by the crawl
    /// that asks for them, and not by one that is told to leave them out
    /// (the later start URLs of one origin in a run).
    #[test]
    fn crawl_can_leave_out_robots_and_sitemap() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let paths = Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
        let log = paths.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().push(path);
                let body = "end";
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        let shared = Shared::new();
        {
            let cfg_slot = crate::scan_config::shared_config(&shared);
            let mut c = cfg_slot.lock();
            c.crawl = crate::scan_config::CrawlLimits {
                max_depth: 1,
                max_locations: 100,
                robots: true,
                sitemap: true,
                ..Default::default()
            };
        }
        let url = format!("http://127.0.0.1:{port}/");
        let count = |want: &str| paths.lock().iter().filter(|p| *p == want).count();
        crawl_expanding_with(&shared, &url, true);
        assert_eq!((count("/robots.txt"), count("/sitemap.xml")), (1, 1));
        crawl_expanding_with(&shared, &url, false);
        assert_eq!(
            (count("/robots.txt"), count("/sitemap.xml")),
            (1, 1),
            "the second crawl left both out"
        );
        assert_eq!(count("/"), 2, "it still fetched its start page");
    }

    /// #827 review: the extras key is the origin the crawler builds. Two
    /// scheme-less start URLs name different origins (the second host gets
    /// its own robots.txt and sitemap.xml), an explicit default port keys
    /// as the default, and a query with no path keys as the origin.
    #[test]
    fn origin_key_is_the_crawlers_origin() {
        assert_eq!(origin_key("a.test"), "http://a.test");
        assert_eq!(origin_key("b.test"), "http://b.test");
        assert_eq!(origin_key("http://h.test"), origin_key("http://h.test:80"));
        assert_eq!(
            origin_key("https://h.test"),
            origin_key("https://h.test:443")
        );
        assert_eq!(origin_key("http://h.test:8080"), "http://h.test:8080");
        assert_eq!(origin_key("http://host?x=1"), "http://host");
        assert_eq!(origin_key("http://host?x=1"), origin_key("http://host/"));
        // #876: the host and scheme are case-insensitive.
        assert_eq!(origin_key("http://A.Test/x"), "http://a.test");
        assert_eq!(origin_key("HTTPS://H.test:443/"), "https://h.test");
        assert_eq!(origin_key("Http://h.test:8080"), "http://h.test:8080");
        assert_eq!(split_scheme("HTTPS://h.test/p"), (true, "h.test/p"));
        assert_eq!(split_scheme("hTtP://h.test"), (false, "h.test"));
        assert_eq!(split_scheme("h.test"), (false, "h.test"));
        assert_eq!(
            split_scheme("é"),
            (false, "é"),
            "no panic on a short multibyte URL"
        );
        // #876 review: an IPv6 zone identifier keeps its case; links and
        // sitemap locations match the origin in any case and port spelling.
        assert_eq!(
            origin_key("http://[FE80::1%Eth0]:8080/"),
            "http://[fe80::1%Eth0]:8080"
        );
        assert!(same_origin(
            "HTTP://H.test:80/x",
            &origin_key("http://h.test")
        ));
        assert!(same_origin(
            "https://h.test:443/x",
            &origin_key("https://H.TEST")
        ));
        assert!(!same_origin(
            "http://[fe80::1%eth1]/",
            "http://[fe80::1%eth0]"
        ));
        assert!(!same_origin("http://h.test.evil.tld/", "http://h.test"));
        assert_eq!(
            crawl_links(
                "http://h.test",
                "/",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"HTTP://H.Test:80/next\">n</a>"
            ),
            vec!["/next".to_string()]
        );
    }

    /// #827 review: a start URL with a query and no path requests the
    /// origin's host, with the query kept on the start path.
    #[test]
    fn crawl_with_a_query_and_no_path_requests_the_right_host() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let got = Arc::new(webprobe_support::sync::Mutex::new(Vec::<String>::new()));
        let log = got.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                log.lock().push(line);
                let body = "end";
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        let shared = Shared::new();
        crawl_expanding_with(&shared, &format!("http://127.0.0.1:{port}?x=1"), false);
        assert!(
            got.lock().iter().any(|l| l == "GET /?x=1 HTTP/1.1"),
            "the start path keeps its query: {:?}",
            got.lock()
        );
    }

    /// #827 review: two scheme-less start URLs on different origins each
    /// get their robots.txt and sitemap.xml in one run's extras set. Before
    /// the key was `origin_of`, which is None without a scheme, so the
    /// second host shared the first host's slot and got nothing.
    #[test]
    fn scheme_less_start_urls_each_get_their_extras() {
        use std::io::{Read, Write};
        fn serve(
            listener: std::net::TcpListener,
            log: Arc<webprobe_support::sync::Mutex<Vec<String>>>,
        ) {
            std::thread::spawn(move || {
                for mut s in listener.incoming().flatten() {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let line = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    log.lock().push(path);
                    let body = "end";
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
                }
            });
        }
        let shared = Shared::new();
        {
            let cfg_slot = crate::scan_config::shared_config(&shared);
            let mut c = cfg_slot.lock();
            c.crawl = crate::scan_config::CrawlLimits {
                max_depth: 1,
                max_locations: 100,
                robots: true,
                sitemap: true,
                ..Default::default()
            };
        }
        let mut logs = Vec::new();
        let mut urls = Vec::new();
        for _ in 0..2 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let log = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
            serve(listener, log.clone());
            logs.push(log);
            urls.push(format!("127.0.0.1:{port}"));
        }
        // The two lines of crawl_run.
        let mut extras_done = std::collections::BTreeSet::new();
        for url in &urls {
            let first_of_origin = extras_done.insert(origin_key(url));
            crawl_expanding_with(&shared, url, first_of_origin);
        }
        for log in &logs {
            let got = log.lock();
            assert!(
                got.iter().filter(|p| *p == "/robots.txt").count() == 1
                    && got.iter().filter(|p| *p == "/sitemap.xml").count() == 1,
                "each origin got its extras once: {got:?}"
            );
        }
    }

    /// The crawl follows the configured limits: depth 1 stops after the
    /// start page's links, and robots.txt is not requested when switched off.
    #[test]
    fn crawl_honours_configured_limits() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                s2.lock().push(path.clone());
                let body = match path.as_str() {
                    "/" => "<a href=\"/a\">a</a>",
                    "/a" => "<a href=\"/b\">b</a>",
                    _ => "end",
                };
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        let shared = Shared::new();
        {
            let cfg_slot = crate::scan_config::shared_config(&shared);
            let mut c = cfg_slot.lock();
            c.crawl = crate::scan_config::CrawlLimits {
                max_depth: 1,
                max_locations: 100,
                robots: false,
                sitemap: false,
                ..Default::default()
            };
        }
        let _ = crawl(&shared, &format!("http://127.0.0.1:{port}/"));
        let paths = seen.lock().clone();
        assert!(
            paths.contains(&"/".to_string()) && paths.contains(&"/a".to_string()),
            "{paths:?}"
        );
        assert!(
            !paths.contains(&"/b".to_string()),
            "depth 1 stops at /a's links: {paths:?}"
        );
        assert!(
            !paths
                .iter()
                .any(|p| p == "/robots.txt" || p == "/sitemap.xml"),
            "{paths:?}"
        );
    }

    #[test]
    fn robots_and_sitemap_parsing() {
        assert_eq!(
            robots_paths("User-agent: *\nDisallow: /ftp\nAllow: /pub/*.css\n# x\nDisallow:"),
            vec!["/ftp", "/pub/"]
        );
        // no User-agent stanza needed: Disallow-only bodies still yield paths
        assert_eq!(
            robots_paths("Disallow: /admin\nDisallow: /tmp"),
            vec!["/admin", "/tmp"]
        );
        assert_eq!(
            sitemap_locs(
                "<urlset><url><loc> http://a/x </loc></url><url><loc>http://a/y</loc></url></urlset>"
            ),
            vec!["http://a/x", "http://a/y"]
        );
    }

    #[test]
    fn locations_ignore_parameter_values() {
        assert_eq!(location_key("/s?q=1&a=2"), location_key("/s?a=9&q=x"));
        assert_ne!(location_key("/s?q=1"), location_key("/s"));
    }
}

// ---------------------------------------------------------------------------
// Browser-driven crawl (Burp's crawler drives Chromium: "[142] [browser]" in
// its crawl debug log). Chromium runs headless through WebProbe's own proxy,
// so every navigation and every XHR/fetch the application makes is recorded
// in the proxy history; the DevTools protocol drives navigation and reads the
// links each rendered page exposes (including client-side routes).

/// Locate a Chromium/Chrome binary (the real one, not a wrapper script that
/// forces a shared profile).
pub fn chromium_binary() -> Option<String> {
    webprobe_support::paths::chromium()
        .ok()
        .map(|p| p.display().to_string())
}

/// A request the page made, as reported by DevTools.
#[derive(Clone, Debug)]
pub struct SeenRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// DevTools request id (shared by every hop of a redirect chain).
    pub id: String,
    /// The response the browser received: raw HTTP/1.x head and decoded body.
    pub resp_head: Option<String>,
    pub resp_body: Option<Vec<u8>>,
    /// The status of the response, also of one whose head or body is missing.
    pub(crate) status: Option<u64>,
    finished: bool,
    /// The end of a redirect the browser did not report
    /// ([`redirects`]).
    pub(crate) landed: bool,
}

impl SeenRequest {
    /// A request the browser left out of what it reported, under the `id` of
    /// the one it led to.
    pub(crate) fn unreported(sent: crate::crawl_confine::Forwarded, id: String) -> SeenRequest {
        SeenRequest {
            method: sent.method,
            url: sent.url,
            headers: sent.headers,
            body: Some(sent.body).filter(|body| !body.is_empty()),
            id,
            resp_head: None,
            resp_body: None,
            status: None,
            finished: true,
            landed: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(method: &str, url: &str, body: Option<String>) -> SeenRequest {
        SeenRequest {
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body,
            id: String::new(),
            resp_head: None,
            resp_body: None,
            status: None,
            finished: false,
            landed: false,
        }
    }
}

pub(crate) struct Cdp {
    ws: tungstenite::WebSocket<std::net::TcpStream>,
    /// The flat-mode session every command is sent to, when the browser
    /// serves pages only through `Target.attachToTarget` (Obscura).
    session: Option<String>,
    next: u64,
    seen: Vec<SeenRequest>,
    dom_route: Option<DomRoute>,
    /// What the crawl may load ([`Gate`]).
    gate: Option<Gate>,
    /// Puts back the requests the browser does not report.
    redirects: Option<redirects::Redirects>,
    /// Whose stopped scan ends every wait here (#1988): the browser crawl's.
    ends_with: Option<Arc<Shared>>,
    /// The connection has ended: the browser is gone.
    closed: bool,
    /// The page's load event fired since the last [`Cdp::settle`] began.
    loaded: bool,
    /// When it did.
    loaded_at: std::time::Instant,
    /// The last of the two that [`Cdp::mark`] tells of was a navigation.
    navigated: bool,
    /// When the last network event arrived.
    last_net: std::time::Instant,
    /// Requests that finished or failed, by id.
    settled: std::collections::HashSet<String>,
    /// Those whose response head sends the page on to nothing
    /// ([`stays_by_head`]), by id.
    stays: std::collections::HashSet<String>,
    /// `seen.len()` when the last navigation or script evaluation was sent.
    mark: usize,
    /// Dialogs pages opened (`alert`, `confirm`, `prompt`, `beforeunload`),
    /// each answered as it opened.
    dialogs: usize,
    /// A page that runs nothing is not waited for once it has loaded.
    looks_for_still_pages: bool,
}

/// The requests a browser crawl may send (#1665, #1794). It clicks controls
/// and submits forms, maybe with the tester's session, so every request is
/// held at the network layer first when there is something to hold back.
struct Gate {
    scope: Arc<CrawlScope>,
    /// The requests refused so far, "METHOD URL".
    refused: BTreeSet<String>,
}

impl Gate {
    /// The answer to one `Fetch.requestPaused`.
    fn reply(&mut self, event: &serde_json::Value) -> (&'static str, serde_json::Value) {
        let id = &event["requestId"];
        let url = event["request"]["url"].as_str().unwrap_or("");
        let method = event["request"]["method"].as_str().unwrap_or("GET");
        // What a page loads may lie outside the scope's paths; a page that a
        // click or a script opens may not.
        let page = event["resourceType"] == "Document";
        if self.scope.refuses(url) || page && !self.scope.follows(url) {
            self.refused.insert(format!("{method} {url}"));
            return (
                "Fetch.failRequest",
                serde_json::json!({"requestId": id, "errorReason": "BlockedByClient"}),
            );
        }
        (
            "Fetch.continueRequest",
            serde_json::json!({"requestId": id}),
        )
    }
}

/// Same-origin GET/HEAD requests one DOM probe may forward through the
/// scanner transport; over budget fails closed.
pub const DOM_MAX_REQUESTS_PER_PROBE: usize = 64;
/// Maximum bytes in one forwarded DOM request, including its headers.
pub const DOM_MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Maximum request headers accepted from one DevTools interception.
pub const DOM_MAX_REQUEST_HEADERS: usize = 128;
/// Response body bytes one DOM probe delivers to Chromium. Larger bodies
/// are truncated: the page still runs, the CDP exchange stays bounded.
pub const DOM_MAX_FULFILL_BODY: usize = 4 * 1024 * 1024;
/// Bytes of other hosts' scripts one scan keeps for its DOM probes.
const DOM_MAX_KEPT_SCRIPTS: usize = 32 * 1024 * 1024;
/// Total response header bytes one DOM probe delivers to Chromium.
pub const DOM_MAX_FULFILL_HEADERS: usize = 32 * 1024;

/// DOM requests never leave through Chromium's own HTTP stack. Fetch
/// interception sends same-origin GET/HEAD through the scanner transport.
/// Bodyless forwarded requests never inherit framing, proxy credentials,
/// hop-by-hop fields, or fields nominated by Connection.
pub fn dom_safe_header(name: &str, value: &str, connection: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !name.contains(['\r', '\n'])
        && !value.contains(['\r', '\n'])
        && ![
            "host",
            "connection",
            "content-length",
            "transfer-encoding",
            "accept-encoding",
            "proxy-authorization",
            "proxy-connection",
            "keep-alive",
            "te",
            "trailer",
            "upgrade",
            "expect",
            "content-type",
        ]
        .contains(&lower.as_str())
        && !connection
            .split(',')
            .any(|n| n.trim().eq_ignore_ascii_case(name))
}

fn dom_request_prefix_fits(method: &str, path: &str, host: &str) -> bool {
    method
        .len()
        .saturating_add(1)
        .saturating_add(path.len())
        .saturating_add(1)
        .saturating_add(
            "HTTP/1.1\r\nHost: \r\nConnection: close\r\nAccept-Encoding: identity\r\n".len(),
        )
        .saturating_add(host.len())
        .saturating_add(2)
        <= DOM_MAX_REQUEST_BYTES
}

fn dom_request_header_fits(current_len: usize, name: &str, value: &str) -> bool {
    current_len
        .saturating_add(name.len())
        .saturating_add(value.len())
        .saturating_add(4)
        .saturating_add(2)
        <= DOM_MAX_REQUEST_BYTES
}

struct DomRoute {
    shared: Arc<Shared>,
    origin: String,
    host: String,
    port: u16,
    https: bool,
    template: String,
    sent: usize,
    document_url: String,
    document_response: Option<Vec<u8>>,
    /// What the page may load from other hosts.
    pages: crate::crawl_confine::PageRules,
}

impl DomRoute {
    /// The answer to a request for a script of another host, if the page may
    /// have it. It is asked for once in a scan, without the session, and by no
    /// tool, so no session handling rule adds to it.
    fn script_of_another_host(&mut self, event: &serde_json::Value) -> Option<Vec<u8>> {
        let url = event["request"]["url"].as_str()?;
        let url = url.split('#').next().unwrap_or(url);
        if event["resourceType"] != "Script"
            || event["request"]["method"] != "GET"
            || !self.pages.may_load(&self.shared, "GET", url)
        {
            return None;
        }
        let state = self.shared.scan_dedup();
        if let Some(kept) = state.other_host_scripts.lock().get(url) {
            return kept.clone();
        }
        let (scheme, rest) = url.split_once("://")?;
        let https = scheme == "https";
        if !https && scheme != "http" {
            return None;
        }
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) if rest[at..].starts_with('/') => (&rest[..at], rest[at..].to_string()),
            Some(at) => (&rest[..at], format!("/{}", &rest[at..])),
            None => (rest, "/".to_string()),
        };
        let (host, port) = net::split_h_p(authority, if https { 443 } else { 80 });
        let template = util::parse_http(self.template.as_bytes()).headers;
        let agent = util::get_header(&template, "User-Agent");
        let raw = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {}\r\nAccept: */*\r\nOrigin: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            agent.as_deref().unwrap_or("Mozilla/5.0"),
            self.origin,
        );
        let ctx = net::SendContext::capture().for_browser(std::time::Duration::from_secs(30));
        self.sent += 1;
        let up = crate::scan_send::exchange_one_with(
            &self.shared,
            &ctx,
            https,
            &host,
            port,
            raw.as_bytes(),
        );
        self.shared.scan.bump_progress();
        let mut kept = state.other_host_scripts.lock();
        let bytes: usize = kept.values().flatten().map(Vec::len).sum();
        if bytes < DOM_MAX_KEPT_SCRIPTS {
            kept.insert(url.to_string(), up.resp.clone());
        }
        up.resp
    }

    fn reply(&mut self, event: &serde_json::Value) -> (&'static str, serde_json::Value) {
        let id = &event["requestId"];
        let blocked = || {
            (
                "Fetch.failRequest",
                serde_json::json!({"requestId": id, "errorReason": "BlockedByClient"}),
            )
        };
        let req = &event["request"];
        let url = req["url"].as_str().unwrap_or("");
        let method = req["method"].as_str().unwrap_or("");
        if self.shared.scan.run().stop.load(Ordering::SeqCst)
            || self.sent >= DOM_MAX_REQUESTS_PER_PROBE
        {
            return blocked();
        }
        if !same_origin(url, &self.origin) {
            let script = self.script_of_another_host(event);
            return script.map_or_else(blocked, |answer| self.fulfil(event, &answer));
        }
        if !matches!(method, "GET" | "HEAD") {
            return blocked();
        }
        let Some(path) = crate::scan_send::same_origin_path(
            url,
            self.https,
            self.origin.split_once("://").unwrap().1,
            "/",
        ) else {
            return blocked();
        };
        let host = self.origin.split_once("://").unwrap().1;
        if !dom_request_prefix_fits(method, &path, host) {
            return blocked();
        }
        let mut raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept-Encoding: identity\r\n"
        );
        let mut copied = std::collections::HashSet::new();
        if let Some(headers) = req["headers"].as_object() {
            if headers.len() > DOM_MAX_REQUEST_HEADERS {
                return blocked();
            }
            let mut connection = String::new();
            for (name, value) in headers {
                if name.eq_ignore_ascii_case("connection") {
                    let value = value.as_str().unwrap_or("");
                    if connection
                        .len()
                        .saturating_add(value.len())
                        .saturating_add(1)
                        > DOM_MAX_REQUEST_BYTES
                    {
                        return blocked();
                    }
                    if !connection.is_empty() {
                        connection.push(',');
                    }
                    connection.push_str(value);
                }
            }
            for (k, value) in headers {
                let lower = k.to_ascii_lowercase();
                let value = value.as_str().unwrap_or("");
                if !dom_safe_header(k, value, &connection) {
                    continue;
                }
                if !dom_request_header_fits(raw.len(), k, value) {
                    return blocked();
                }
                raw.push_str(&format!("{k}: {value}\r\n"));
                copied.insert(lower);
            }
        }
        let template = util::parse_http(self.template.as_bytes());
        let mut template_connection = String::new();
        for (name, value) in &template.headers {
            if name.eq_ignore_ascii_case("connection") {
                if template_connection
                    .len()
                    .saturating_add(value.len())
                    .saturating_add(1)
                    > DOM_MAX_REQUEST_BYTES
                {
                    return blocked();
                }
                if !template_connection.is_empty() {
                    template_connection.push(',');
                }
                template_connection.push_str(value);
            }
        }
        for name in ["Cookie", "Authorization", "User-Agent", "Accept-Language"] {
            if !copied.contains(&name.to_ascii_lowercase())
                && let Some(value) = util::get_header(&template.headers, name)
            {
                if !dom_safe_header(name, &value, &template_connection) {
                    continue;
                }
                if !dom_request_header_fits(raw.len(), name, &value) {
                    return blocked();
                }
                raw.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        raw.push_str("\r\n");
        crate::tasks::wait_while_paused(&self.shared);
        if self.shared.scan.run().stop.load(Ordering::SeqCst) {
            return blocked();
        }
        self.sent += 1;
        let response = crate::scan_send::send_one(
            &self.shared,
            self.https,
            &self.host,
            self.port,
            raw.as_bytes(),
        );
        self.shared.scan.bump_progress();
        response.map_or_else(blocked, |answer| self.fulfil(event, &answer))
    }

    /// Give the browser `response` as the answer to the request of `event`.
    fn fulfil(
        &mut self,
        event: &serde_json::Value,
        response: &[u8],
    ) -> (&'static str, serde_json::Value) {
        let id = &event["requestId"];
        let url = event["request"]["url"].as_str().unwrap_or("");
        let response_complete = dom_complete_navigation_response(response);
        let response = webprobe_codec::codec::normalize_response(response);
        let parsed = util::parse_http(&response);
        let status = parsed
            .first
            .split_whitespace()
            .nth(1)
            .and_then(|x| x.parse::<u16>().ok())
            .unwrap_or(502);
        let mut headers: Vec<_> = Vec::new();
        let csp = "worker-src 'none'; frame-src 'self'; connect-src 'self'";
        let mut header_bytes = "Content-Security-Policy".len() + csp.len() + 4;
        for (k, v) in &parsed.headers {
            if ["connection", "transfer-encoding", "content-length"]
                .contains(&k.to_ascii_lowercase().as_str())
            {
                continue;
            }
            let size = k.len().saturating_add(v.len()).saturating_add(4);
            if size > DOM_MAX_FULFILL_HEADERS.saturating_sub(header_bytes) {
                break;
            }
            header_bytes += size;
            headers.push(serde_json::json!({"name":k,"value":v}));
        }
        // Disallow new workers and off-origin subdocuments/connections,
        // which would otherwise create uninstrumented targets.
        headers.push(serde_json::json!({"name":"Content-Security-Policy", "value":csp}));
        use base64::Engine;
        let body_start = parsed.head_len.min(response.len());
        let body_len = (response.len() - body_start).min(DOM_MAX_FULFILL_BODY);
        if response_complete && event["resourceType"] == "Document" && url == self.document_url {
            self.document_response = Some(dom_fulfilled_evidence(
                status,
                &headers,
                &response[body_start..body_start + body_len],
            ));
        }
        let body = base64::engine::general_purpose::STANDARD
            .encode(&response[body_start..body_start + body_len]);
        (
            "Fetch.fulfillRequest",
            serde_json::json!({"requestId":id,"responseCode":status,"responseHeaders":headers,"body":body}),
        )
    }
}

pub fn dom_complete_final_response(response: &[u8]) -> bool {
    let Some(end) = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
    else {
        return false;
    };
    let head = &response[..end];
    let body = &response[end..];
    let p = util::parse_http(head);
    if !p.first.starts_with("HTTP/")
        || !p
            .first
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .is_some_and(|v| (200..600).contains(&v))
    {
        return false;
    }
    match webprobe_codec::codec::response_body_kind_strict(head, "GET") {
        Ok(webprobe_codec::codec::BodyKind::None) => body.is_empty(),
        Ok(webprobe_codec::codec::BodyKind::Length(n)) => body.len() == n,
        Ok(webprobe_codec::codec::BodyKind::Chunked) => {
            webprobe_codec::codec::decode_chunked(body).is_some_and(|(_, n)| n == body.len())
        }
        _ => false,
    }
}

/// [`dom_complete_final_response`] for the page the probe navigates to,
/// which also accepts a body that ends at connection close when the
/// response says so (`Connection: close`, or HTTP/1.0) and is not empty:
/// PHP's built-in server and many simple servers frame every page that
/// way, and DOM analysis would otherwise never run on them (DVWA's
/// `/vulnerabilities/xss_d/`). A page cut short can only lose hits, never
/// invent one: every hit still has to run in the browser. A stored
/// submission's acknowledgement stays strict.
pub fn dom_complete_navigation_response(response: &[u8]) -> bool {
    if dom_complete_final_response(response) {
        return true;
    }
    let Some(end) = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
    else {
        return false;
    };
    let head = &response[..end];
    let p = util::parse_http(head);
    let closes = p.first.starts_with("HTTP/1.0 ")
        || util::get_header(&p.headers, "Connection")
            .is_some_and(|c| c.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    closes
        && response.len() > end
        && p.first.starts_with("HTTP/")
        && p.first
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .is_some_and(|v| (200..600).contains(&v))
        && matches!(
            webprobe_codec::codec::response_body_kind_strict(head, "GET"),
            Ok(webprobe_codec::codec::BodyKind::UntilEof)
        )
}

/// The most hits one page load keeps.
const MAX_DOM_HITS: usize = 300;

/// Monotonic bounded evidence union: later successful empty/reset snapshots
/// cannot erase independently confirmed evidence. Stable fields form the key.
pub fn dom_merge_confirmed_hits(
    hits: &mut Vec<DomHit>,
    snapshot: impl IntoIterator<Item = DomHit>,
    origin: &str,
    hash: &str,
    query: &str,
    stored: &str,
) {
    for hit in snapshot.into_iter().take(MAX_DOM_HITS) {
        if hits.len() >= MAX_DOM_HITS {
            break;
        }
        if !dom_confirmed_hit(&hit, origin, hash, query, stored) {
            continue;
        }
        let duplicate = hits.iter().any(|old| {
            old.source == hit.source
                && old.sink == hit.sink
                && old.source_value == hit.source_value
                && old.sink_value == hit.sink_value
                && old.page_url == hit.page_url
        });
        if !duplicate {
            hits.push(hit);
        }
    }
}

/// Independently confirmed snapshots require bounded source-to-sink token
/// evidence. Missing source/provenance is withheld, not upgraded on failure.
fn dom_confirmed_hit(hit: &DomHit, origin: &str, hash: &str, query: &str, stored: &str) -> bool {
    if hit.sink.is_empty()
        || hit.sink.len() > 100
        || hit.source_value.len() > 1200
        || hit.sink_value.len() > 1200
        || hit.page_url.len() > 2000
        || !same_origin(&hit.page_url, origin)
    {
        return false;
    }
    let has = |t: &str| !t.is_empty() && hit.sink_value.contains(t);
    match hit.source.as_str() {
        "location.hash" => has(hash) && !has(query) && !has(stored),
        "location.search" => has(query) && !has(hash) && !has(stored),
        "location.hash+location.search" => has(hash) && has(query) && !has(stored),
        "stored" => has(stored),
        "window.name" => has(&seeded_token("wn", hash)) && !has(hash),
        "document.referrer" => has(&seeded_token("rf", hash)) && !has(hash),
        "unknown" => hash == query && has(hash),
        _ => false,
    }
}

/// Reconstruct retained evidence from the exact status, bounded filtered
/// header list (including injected CSP), and capped body sent to Fetch.
/// Content-Length is a local serialization aid, not an upstream claim.
fn dom_fulfilled_evidence(status: u16, headers: &[serde_json::Value], body: &[u8]) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for h in headers {
        if let (Some(name), Some(value)) = (h["name"].as_str(), h["value"].as_str()) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

/// The response as the browser saw it (Burp audits the crawl's own
/// responses passively): content and transfer codings are already undone by
/// DevTools, so they are dropped from the head and Content-Length is fixed.
pub fn browser_response(head: &str, body: &[u8]) -> Vec<u8> {
    let mut lines = head.trim_end_matches("\r\n").split("\r\n");
    let mut out = format!("{}\r\n", lines.next().unwrap_or("HTTP/1.1 200 OK"));
    for l in lines {
        let n = l
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(
            n.as_str(),
            "content-encoding" | "transfer-encoding" | "content-length"
        ) || l.is_empty()
        {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut v = out.into_bytes();
    v.extend_from_slice(body);
    v
}

impl Cdp {
    pub(crate) fn connect(ws_url: &str) -> Result<Cdp, CdpError> {
        let ws = crate::cdp::open(ws_url)?;
        Ok(Cdp {
            ws,
            session: None,
            next: 1,
            seen: Vec::new(),
            dom_route: None,
            gate: None,
            redirects: None,
            ends_with: None,
            closed: false,
            loaded: false,
            loaded_at: std::time::Instant::now(),
            navigated: false,
            last_net: std::time::Instant::now(),
            settled: std::collections::HashSet::new(),
            stays: std::collections::HashSet::new(),
            mark: 0,
            dialogs: 0,
            looks_for_still_pages: false,
        })
    }

    /// One command, addressed to [`Cdp::session`] when there is one.
    fn frame(&self, id: u64, method: &str, params: serde_json::Value) -> String {
        let mut msg = serde_json::json!({"id": id, "method": method, "params": params});
        if let Some(session) = &self.session {
            msg["sessionId"] = serde_json::Value::String(session.clone());
        }
        msg.to_string()
    }

    /// Open a page through the browser endpoint and send every later command
    /// to it (flat sessions): Obscura serves no page socket of its own.
    fn attach_new_page(&mut self) -> Result<(), CdpError> {
        self.attach_page(serde_json::json!({"url": "about:blank"}))
    }

    /// [`Cdp::attach_new_page`] with the page `target` describes.
    pub(crate) fn attach_page(&mut self, target: serde_json::Value) -> Result<(), CdpError> {
        let target = self.call("Target.createTarget", target)?;
        let id = target["targetId"].as_str().unwrap_or("").to_string();
        let attached = self.call(
            "Target.attachToTarget",
            serde_json::json!({"targetId": id, "flatten": true}),
        )?;
        let session = attached["sessionId"]
            .as_str()
            .ok_or_else(|| CdpError::Protocol("no sessionId from Target.attachToTarget".into()))?;
        self.session = Some(session.to_string());
        Ok(())
    }

    /// Dispose of the browser context the page is in, stopped or not.
    pub(crate) fn leave_context(&mut self, context: &str) {
        self.session = None;
        self.post(
            "Target.disposeBrowserContext",
            serde_json::json!({"browserContextId": context}),
        );
        let _ = self.ws.close(None);
        let _ = self.ws.flush();
    }

    /// The scan this browser works for was stopped.
    fn stopped(&self) -> bool {
        self.ends_with
            .as_ref()
            .is_some_and(|shared| shared.scan.run().stop.load(Ordering::SeqCst))
    }

    /// Send a command whose answer nobody waits for.
    fn post(&mut self, method: &str, params: serde_json::Value) {
        let msg = self.frame(self.next, method, params);
        self.next += 1;
        let _ = self.ws.send(tungstenite::Message::text(msg));
    }

    fn handle_event(&mut self, v: &serde_json::Value) {
        // An open dialog stops the page, and every command to it, until it
        // is answered (#1829): leave when the page asks to be left, and
        // cancel the others.
        if v["method"] == "Page.javascriptDialogOpening" {
            self.dialogs += 1;
            let leave = v["params"]["type"] == "beforeunload";
            self.post(
                "Page.handleJavaScriptDialog",
                serde_json::json!({"accept": leave}),
            );
            return;
        }
        if v["method"] == "Fetch.requestPaused" {
            let reply = match (&mut self.dom_route, &mut self.gate) {
                (Some(route), _) => Some(route.reply(&v["params"])),
                (None, Some(gate)) => Some(gate.reply(&v["params"])),
                (None, None) => None,
            };
            if let Some((method, params)) = reply {
                self.post(method, params);
            }
            if self.dom_route.is_some() {
                self.last_net = std::time::Instant::now();
            }
            return;
        }
        // DOM does not collect crawl history; keep hostile event volume bounded.
        if self.dom_route.is_some() {
            if v["method"] == "Page.loadEventFired" {
                self.loaded_at = std::time::Instant::now();
            }
            return;
        }

        let method = v["method"].as_str().unwrap_or("");
        if method == "Page.loadEventFired" && !self.loaded {
            self.loaded = true;
            self.loaded_at = std::time::Instant::now();
        }
        if method.starts_with("Network.") {
            self.last_net = std::time::Instant::now();
        }
        if method == "Network.loadingFailed"
            && let Some(id) = v["params"]["requestId"].as_str()
        {
            self.settled.insert(id.to_string());
        }
        if v["method"] == "Network.requestWillBeSent" {
            let r = &v["params"]["request"];
            let headers = r["headers"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, x)| (k.clone(), x.as_str().unwrap_or("").to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let id = v["params"]["requestId"].as_str().unwrap_or("");
            let url = r["url"].as_str().unwrap_or("");
            let method = r["method"].as_str().unwrap_or("GET");
            // What the hop before was answered with.
            if let Some(status) = v["params"]["redirectResponse"]["status"].as_u64()
                && let Some(hop) = self.seen.iter_mut().rev().find(|s| s.id == id)
            {
                hop.status.get_or_insert(status);
            }
            // Obscura delivers each event twice, the second time after the
            // request has finished; a redirect hop keeps its id but changes
            // the URL, so only an exact repeat is dropped. The method of one
            // that a redirect led to was put right meanwhile.
            if (self.seen.iter())
                .any(|s| s.id == id && s.url == url && (s.landed || s.method == method))
            {
                return;
            }
            self.seen.push(SeenRequest {
                method: r["method"].as_str().unwrap_or("GET").to_string(),
                url: r["url"].as_str().unwrap_or("").to_string(),
                headers,
                body: r["postData"].as_str().map(str::to_string),
                id: v["params"]["requestId"].as_str().unwrap_or("").to_string(),
                resp_head: None,
                resp_body: None,
                status: None,
                finished: false,
                landed: false,
            });
        } else if v["method"] == "Network.responseReceived" {
            let id = v["params"]["requestId"].as_str().unwrap_or("");
            if stays_by_head(&v["params"]["response"]) {
                self.stays.insert(id.to_string());
            }
            if let Some(r) = self.seen.iter_mut().rev().find(|r| r.id == id) {
                r.status = v["params"]["response"]["status"].as_u64();
            }
        } else if v["method"] == "Network.responseReceivedExtraInfo" {
            let id = v["params"]["requestId"].as_str().unwrap_or("");
            if let (Some(t), Some(r)) = (
                v["params"]["headersText"].as_str(),
                self.seen.iter_mut().rev().find(|r| r.id == id),
            ) {
                r.resp_head = Some(t.to_string());
            }
        } else if v["method"] == "Network.loadingFinished" {
            let id = v["params"]["requestId"].as_str().unwrap_or("");
            self.settled.insert(id.to_string());
            if let Some(r) = self.seen.iter_mut().rev().find(|r| r.id == id) {
                r.finished = true;
            }
        }
    }

    /// The body the browser received for the request `id`, if it still has it.
    fn body_of(&mut self, id: &str) -> Option<Vec<u8>> {
        let answer = self
            .call(
                "Network.getResponseBody",
                serde_json::json!({"requestId": id}),
            )
            .ok()?;
        let text = answer["body"].as_str()?;
        if answer["base64Encoded"].as_bool().unwrap_or(false) {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.decode(text).ok()
        } else {
            Some(text.as_bytes().to_vec())
        }
    }

    /// Fetch the bodies of finished requests while their page is still loaded
    /// (DevTools drops them on navigation). Redirect chains share one request
    /// id and keep no per-hop body, so they are left to be replayed.
    fn collect_bodies(&mut self, origin: &str) {
        let ids: Vec<String> = self
            .seen
            .iter()
            .filter(|r| {
                r.finished
                    && r.resp_body.is_none()
                    && r.resp_head.is_some()
                    && same_origin(&r.url, origin)
            })
            .filter(|r| self.seen.iter().filter(|o| o.id == r.id).count() == 1)
            .map(|r| r.id.clone())
            .collect();
        for id in ids {
            if self.stopped() {
                return;
            }
            let body = self.body_of(&id);
            if let Some(r) = self.seen.iter_mut().find(|r| r.id == id) {
                match body {
                    Some(b) => r.resp_body = Some(b),
                    // No body from DevTools (evicted, or none kept): replay instead.
                    None => r.resp_head = None,
                }
            }
        }
    }

    fn read_one(&mut self) -> Option<serde_json::Value> {
        match self.ws.read() {
            Ok(tungstenite::Message::Text(t)) => serde_json::from_str(t.as_str()).ok(),
            Ok(_) => None,
            // Nothing came in the time a read waits.
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                None
            }
            Err(tungstenite::Error::Capacity(_)) => None,
            Err(_) => {
                self.closed = true;
                None
            }
        }
    }

    pub(crate) fn call(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, CdpError> {
        if self.stopped() {
            return Err(CdpError::Stopped);
        }
        let id = self.next;
        self.next += 1;
        if method == "Page.navigate" || method == "Runtime.evaluate" {
            // What [`Cdp::settle`] waits for starts here.
            self.loaded = false;
            self.navigated = method == "Page.navigate";
            self.mark = self.seen.len();
        }
        let msg = self.frame(id, method, params);
        self.ws
            .send(tungstenite::Message::text(msg))
            .map_err(|e| CdpError::Send(e.to_string()))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if let Some(v) = self.read_one() {
                if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                    if let Some(e) = v.get("error") {
                        return Err(CdpError::Protocol(e.to_string()));
                    }
                    return Ok(v.get("result").cloned().unwrap_or_default());
                }
                self.handle_event(&v);
            }
            if self.stopped() {
                return Err(CdpError::Stopped);
            }
            if self.closed {
                return Err(CdpError::Ended);
            }
        }
        // A script that never ends holds the page: stop it, so the next
        // command does not wait as long.
        self.post("Runtime.terminateExecution", serde_json::json!({}));
        Err(CdpError::Timeout(method.to_string()))
    }

    /// Like [`Cdp::pump`], but returns as soon as the page has settled:
    /// (after a navigation) its load event fired, no request it started is
    /// still in flight, and the network has been quiet for
    /// [`SETTLE_QUIET_MS`]. Never shorter than [`SETTLE_MIN_MS`] nor longer
    /// than `max_ms`, the fixed wait this replaces. A crawl does not wait on
    /// a page that runs nothing: what it asks for, it has asked for.
    pub(crate) fn settle(&mut self, max_ms: u64, after_navigation: bool) {
        self.wait_settled(max_ms, after_navigation);
        self.put_back();
    }

    /// Complete what the browser told of so far.
    fn put_back(&mut self) {
        if let Some(redirects) = &mut self.redirects {
            redirects.put_back(&mut self.seen);
        }
    }

    fn wait_settled(&mut self, max_ms: u64, after_navigation: bool) {
        let start = std::time::Instant::now();
        let deadline = start + std::time::Duration::from_millis(max_ms);
        let first = self.mark;
        self.read_for(SETTLE_LOOK);
        let mut still = None;
        while std::time::Instant::now() < deadline && !self.stopped() && !self.closed {
            if let Some(v) = self.read_one() {
                self.handle_event(&v);
                continue;
            }
            let now = std::time::Instant::now();
            let in_flight = self.seen[first.min(self.seen.len())..]
                .iter()
                .any(|r| !self.settled.contains(&r.id));
            if in_flight || !self.loaded && after_navigation {
                continue;
            }
            let quiet = now.duration_since(self.last_net).as_millis() as u64;
            if now.duration_since(start).as_millis() as u64 >= SETTLE_MIN_MS
                && quiet >= SETTLE_QUIET_MS
            {
                break;
            }
            let since_load = now.duration_since(self.loaded_at).as_millis() as u64;
            if self.looks_for_still_pages
                && after_navigation
                && quiet.min(since_load) >= STILL_QUIET_MS
                // Asked once: what the server sent stays what it is.
                && *still.get_or_insert_with(|| self.is_still(first))
                && self.last_net.elapsed().as_millis() as u64 >= STILL_QUIET_MS
            {
                break;
            }
        }
        self.read_for(crate::cdp::READ_SLICE);
    }

    /// How long one read waits for an event.
    fn read_for(&self, slice: std::time::Duration) {
        self.ws.get_ref().set_read_timeout(Some(slice)).ok();
    }

    /// Whether the page navigated to can do nothing by itself, now or later.
    /// The document the server sent tells: a script that ran may have taken
    /// itself out of the page. It is the first of the requests from `first`
    /// on; one that is not known is taken for a page that runs something.
    fn is_still(&mut self, first: usize) -> bool {
        let Some(id) = self.seen.get(first).map(|r| r.id.clone()) else {
            return false;
        };
        self.navigated
            && self.stays.contains(&id)
            && self.body_of(&id).is_some_and(|body| runs_nothing(&body))
    }

    /// Keep collecting events for `ms` milliseconds (the page settles).
    fn pump(&mut self, ms: u64) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(ms);
        while std::time::Instant::now() < deadline && !self.closed {
            if let Some(v) = self.read_one() {
                self.handle_event(&v);
            }
        }
    }
}

/// The shortest wait after a navigation or an action in the browser crawl.
const SETTLE_MIN_MS: u64 = 600;
/// How long the network must stay quiet before a page counts as settled.
const SETTLE_QUIET_MS: u64 = 400;
/// The same, and since it has loaded, for a page that runs nothing.
const STILL_QUIET_MS: u64 = 100;
/// How often a page that settles is looked at.
const SETTLE_LOOK: std::time::Duration = std::time::Duration::from_millis(50);

/// Whether a document with this head (DevTools' `Network.Response`) cannot go
/// on by itself: no `Refresh` header sends it on, and it is no XML, whose
/// scripts can have any prefix.
fn stays_by_head(response: &serde_json::Value) -> bool {
    let Some(headers) = response["headers"].as_object() else {
        return false;
    };
    let kind = response["mimeType"].as_str().unwrap_or("");
    !kind.to_ascii_lowercase().contains("xml")
        && !headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("refresh"))
}

/// Whether nothing in this document can run or load another one: no script,
/// frame, plug-in, event handler or refresh. Read from the text, so what only
/// looks like one counts too. Neither does text in an encoding that would
/// hide one pass (UTF-16, ISO-2022).
fn runs_nothing(body: &[u8]) -> bool {
    static RUNS: std::sync::LazyLock<regex::bytes::Regex> = std::sync::LazyLock::new(|| {
        regex::bytes::Regex::new(
            r#"(?i-u)<(?:script|i?frame|object|embed|applet|portal|fencedframe)|http-equiv|[\s/"']on[a-z]+\s*=|[\x00\x1b]"#,
        )
        .expect("a fixed pattern")
    });
    !RUNS.is_match(body)
}

/// JavaScript run in each rendered page: absolute URLs of every link,
/// including Angular/React router links and hash routes.
const LINKS_JS: &str = r#"(() => {
  const out = new Set();
  document.querySelectorAll('a[href], area[href], [routerlink], [ng-reflect-router-link]').forEach(e => {
    let h = e.getAttribute('href');
    const r = e.getAttribute('routerlink') || e.getAttribute('ng-reflect-router-link');
    if (!h && r) h = '#/' + r.replace(/^\//, '');
    if (h) { try { out.add(new URL(h, location.href).href); } catch (_) {} }
  });
  return JSON.stringify(Array.from(out));
})()"#;

/// JavaScript run in each rendered page: every form with its resolved
/// action, method and successful-control candidates.
const FORMS_JS: &str = r#"(() => {
  const out = [];
  document.querySelectorAll('form').forEach(f => {
    const fields = [];
    Array.from(f.elements).forEach(e => {
      if (!e.name || e.disabled) return;
      const tag = e.tagName.toLowerCase();
      const type = (tag === 'input' ? (e.getAttribute('type') || 'text') : tag).toLowerCase();
      const opts = tag === 'select' ? Array.from(e.options).map(o => o.value) : [];
      const sel = tag === 'select' ? e.value : '';
      const limit = n => e.getAttribute(n) || '';
      fields.push({name: e.name, type, value: tag === 'select' ? sel : (e.value || ''), opts,
        min: limit('min'), max: limit('max'), minlength: limit('minlength'), maxlength: limit('maxlength'),
        accept: limit('accept')});
    });
    const buttons = Array.from(f.querySelectorAll('button, input[type=submit], input[type=image]'))
      .filter(SUBMITS)
      .map(b => [b.name, b.value, b.innerText, b.getAttribute('aria-label')].join(' ').slice(0, 200));
    out.push({index: out.length, action: f.action || location.href, method: (f.getAttribute('method') || 'get').toUpperCase(), fields, buttons});
  });
  return JSON.stringify(out);
})()"#;

/// JavaScript run before each page's own scripts: remembers which elements a
/// script gave a click listener, which nothing else in the page tells.
const LISTENERS_JS: &str = r#"(() => {
  const heard = new WeakSet();
  const add = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, ...rest) {
    if (type === 'click' && this instanceof Element) heard.add(this);
    return add.call(this, type, ...rest);
  };
  Object.defineProperty(window, '__wpHears', {value: e => heard.has(e)});
})();"#;

/// JavaScript: the visible clickable elements that are not plain links or
/// form submits (buttons, ARIA buttons, onclick handlers, menu items), as
/// "tag|text" signatures in document order. After them, with a `+` before
/// the signature, any other element a script listens for a click on, and with
/// POINTERS those the mouse pointer shows as clickable. `__wpClick` holds the
/// elements.
const CLICKABLES_JS: &str = r#"(() => {
  const sel = 'button, [role=button], [role=menuitem], [role=tab], [onclick], a:not([href]), [mat-button], [mat-icon-button], [mat-raised-button]';
  const els = Array.from(document.querySelectorAll(sel)).filter(e => {
    if (e.offsetParent === null || e.disabled) return false;
    // The form step presses these, and leaves out what destroys something.
    // From the attribute too: not every engine reports `type` for a button
    // that names none.
    const named = (e.getAttribute('type') || '').toLowerCase();
    const submits = e.type === 'submit' || named === 'submit'
      || (e.tagName === 'BUTTON' && !['button', 'reset'].includes(named));
    if (submits && (e.closest('form') || e.hasAttribute('form'))) return false;
    return true;
  });
  const controls = els.length;
  const known = sel + ', a[href], area[href], input, select, textarea, label, option, summary';
  const pointer = e => !!e && getComputedStyle(e).cursor === 'pointer';
  const alike = new Map();
  for (const e of document.querySelectorAll('body *')) {
    if (!(e instanceof HTMLElement) || e.offsetParent === null) continue;
    // A link that leads nowhere is a control when a script listens to it.
    const idle = e.matches('a[href]') && /^(#|javascript:)/i.test(e.getAttribute('href').trim());
    if (!idle && (e.matches(known) || e.closest('button, a[href], label, [onclick]'))) continue;
    const listens = typeof e.onclick === 'function' || (window.__wpHears && window.__wpHears(e));
    if (!listens && !(POINTERS && !idle && pointer(e) && !pointer(e.parentElement))) continue;
    // A listener around other controls hears their clicks, not its own.
    if (e.querySelector(known)) continue;
    // Rows of one list do the same: two of them tell what that is.
    const kind = e.tagName + '.' + e.className;
    const rows = alike.get(e.parentElement) || new Map();
    alike.set(e.parentElement, rows);
    rows.set(kind, (rows.get(kind) || 0) + 1);
    if (rows.get(kind) <= 2) els.push(e);
  }
  window.__wpClick = els;
  return JSON.stringify(els.map((e, at) => (at < controls ? '' : '+') + e.tagName.toLowerCase() + '|' + (e.getAttribute('aria-label') || e.innerText || e.id || '').trim().slice(0, 60)));
})()"#;

const MAX_CLICKS_PER_PAGE: usize = 12;
/// Clicks on controls that other clicks revealed, per page, and how many
/// clicks such a path may take (the usual link depth).
const MAX_REVEALED_CLICKS_PER_PAGE: usize = 24;
const MAX_CLICK_PATH: usize = 8;
/// What the revealed clicks of one crawl may cost, and how many of a page's
/// may ask the server nothing new, one after another, before it is left.
const MAX_REVEALED_CLICKS: usize = 24;
const BARREN_CLICKS: usize = 4;

/// JavaScript: what the page shows, to tell whether a click changed the view.
const VIEW_JS: &str = "JSON.stringify(document.body ? document.body.innerText.slice(0, 4000) : '')";

/// JavaScript put before a click when forms are not to be submitted: what the
/// click sets off submits none either. A form the page submits by itself, as
/// a sign-on page does, is left alone.
const NO_SUBMITS_JS: &str = r#"(() => {
  addEventListener('submit', e => { e.preventDefault(); e.stopImmediatePropagation(); }, true);
  HTMLFormElement.prototype.submit = HTMLFormElement.prototype.requestSubmit = function () {};
})();
"#;

/// JavaScript run before each page's own scripts with the extended crawl
/// on: `setTimeout` waits at most 50 ms and `setInterval` repeats at most
/// every 200 ms, as crawlergo's timer hooks do, so delayed requests are
/// sent while the crawl watches the page.
const TIMERS_JS: &str = r#"(() => {
  const st = window.setTimeout, si = window.setInterval;
  window.setTimeout = function (f, d, ...a) { return st.call(this, f, Math.min(Number(d) || 0, 50), ...a); };
  window.setInterval = function (f, d, ...a) { return si.call(this, f, Math.min(Math.max(Number(d) || 0, 10), 200), ...a); };
})();"#;

/// JavaScript, run with the extended crawl on (crawlergo's event
/// triggering): records the URLs the page hands to `window.open`,
/// `history.pushState`/`replaceState` and `location.assign`/`replace`
/// instead of following them, then fires the events that inline `on*`
/// handlers listen for (mouseover, focus, change, keyup, ...) and the
/// input events of every visible field. Clicks and submits are left to the
/// click and form passes. Returns the recorded URLs and how many events were
/// fired as JSON; the requests the handlers send are captured by DevTools like
/// any other.
const EVENTS_JS: &str = r#"(() => {
  const urls = [];
  const note = u => { try { if (u) urls.push(new URL(String(u), location.href).href); } catch (e) {} };
  try { window.open = function (u) { note(u); return null; }; } catch (e) {}
  for (const k of ['pushState', 'replaceState']) {
    try { const f = history[k].bind(history); history[k] = function (s, t, u) { note(u); return f(s, t, u); }; } catch (e) {}
  }
  try { location.assign = note; location.replace = note; } catch (e) {}
  const skip = new Set(['click', 'submit', 'load', 'unload', 'beforeunload', 'error', 'reset']);
  let fired = 0;
  const fire = (el, type) => {
    if (fired >= 400) return;
    fired++;
    try {
      const ev = /^key/.test(type) ? new KeyboardEvent(type, {bubbles: true, key: 'a'})
        : /^(mouse|dblclick|contextmenu)/.test(type) ? new MouseEvent(type, {bubbles: true})
        : /^(focus|blur)$/.test(type) ? new FocusEvent(type)
        : new Event(type, {bubbles: true});
      el.dispatchEvent(ev);
    } catch (e) {}
  };
  for (const el of Array.from(document.querySelectorAll('*'))) {
    for (const a of Array.from(el.attributes || [])) {
      const n = a.name.toLowerCase();
      if (n.length > 2 && n.startsWith('on') && !skip.has(n.slice(2))) fire(el, n.slice(2));
    }
  }
  for (const el of Array.from(document.querySelectorAll('input, select, textarea'))) {
    if (el.offsetParent === null || el.disabled) continue;
    const t = (el.getAttribute('type') || '').toLowerCase();
    if (['hidden', 'submit', 'button', 'image', 'reset', 'file', 'password'].includes(t)) continue;
    if (el.tagName !== 'SELECT' && t !== 'checkbox' && t !== 'radio' && !el.value) {
      try { el.value = 'webprobe'; } catch (e) {}
    }
    for (const type of ['focus', 'input', 'keyup', 'change', 'blur']) fire(el, type);
  }
  return JSON.stringify([urls, fired]);
})()"#;

/// A place a crawl has yet to go to, and how it came to know it (#2099).
struct Next {
    /// An address (the browser's crawl) or a path.
    at: String,
    depth: usize,
    way: Way,
    /// The address of the page it was found on; empty for the start.
    from: String,
    /// [`crate::site_graph::shape`] of `at`.
    shape: String,
}

/// The next page of the static crawl: of the shallowest depth, the first
/// found of the kind fetched least, so that copies of one page do not use up a
/// crawl's limit (#2259). The queue is in order of depth.
fn take_next(queue: &mut VecDeque<Next>, taken: &mut BTreeMap<String, usize>) -> Option<Next> {
    let depth = queue.front()?.depth;
    let best = (queue.iter().enumerate())
        .take_while(|(_, n)| n.depth == depth)
        .min_by_key(|(_, n)| taken.get(&n.shape).copied().unwrap_or(0))?
        .0;
    let next = queue.remove(best)?;
    *taken.entry(next.shape.clone()).or_default() += 1;
    Some(next)
}

/// What the browser's crawl has yet to load, and what it was led to so far.
struct ToLoad<'a> {
    origin: &'a str,
    scope: &'a CrawlScope,
    max: usize,
    seen: BTreeSet<String>,
    waiting: VecDeque<Next>,
    /// Views that repeat from one record to the next.
    alike: crate::crawl_lookalike::LookAlikes,
    /// Pages taken from each list so far.
    entered: BTreeMap<String, usize>,
    /// Pages taken of each kind so far (#2259).
    shapes: BTreeMap<String, usize>,
}

impl ToLoad<'_> {
    /// The next page to load: the shallowest, of the kind loaded least, from
    /// the list entered least, found first. A page that would only repeat a
    /// view is dropped.
    fn take(&mut self) -> Option<Next> {
        let alike = &self.alike;
        self.waiting.retain(|n| !alike.folds(&n.at));
        let best = self.waiting.iter().enumerate().min_by_key(|(_, n)| {
            let entered = self.entered.get(&crate::crawl_lookalike::list_of(&n.at));
            let alike = self.shapes.get(&n.shape);
            (
                n.depth,
                alike.copied().unwrap_or(0),
                entered.copied().unwrap_or(0),
            )
        });
        let next = self.waiting.remove(best?.0)?;
        *self.shapes.entry(next.shape.clone()).or_default() += 1;
        *self
            .entered
            .entry(crate::crawl_lookalike::list_of(&next.at))
            .or_default() += 1;
        Some(next)
    }

    /// `link` was found on `from`: load it, when it is of this crawl and new.
    fn offer(&mut self, link: &str, depth: usize, way: Way, from: &str) {
        let link = link.trim_end_matches('#');
        if same_origin(link, self.origin)
            && self.scope.follows(link)
            && self.seen.len() < self.max
            && self.seen.insert(link.to_string())
        {
            self.waiting.push_back(Next {
                shape: crate::site_graph::shape(link),
                at: link.to_string(),
                depth,
                way,
                from: from.to_string(),
            });
        }
    }
}

/// The page's address, title and DOM, the DOM cut at the length in place of
/// `LIMIT`, and how long it is whole.
const PAGE_JS: &str = r#"(() => {
  const html = document.documentElement ? document.documentElement.outerHTML : '';
  const whole = (s) => s.toWellFormed ? s.toWellFormed() : s;
  return JSON.stringify([location.href, whole(document.title || ''), whole(html.slice(0, LIMIT)), html.length]);
})()"#;

/// What the rendered page offers the crawl, as written in it: a relative link
/// reads the same wherever the page is shown.
const SHAPE_JS: &str = r#"(() => {
  const all = (s, f) => Array.from(document.querySelectorAll(s), f);
  const links = all('a[href], area[href], [routerlink], [ng-reflect-router-link]', e =>
    e.getAttribute('href') || e.getAttribute('routerlink') || e.getAttribute('ng-reflect-router-link') || '');
  const forms = all('form', f => [f.getAttribute('method'), f.getAttribute('action'),
    Array.from(f.elements, e => e.getAttribute('name'))]);
  const controls = all('button, input, select, textarea, [role=button], [role=menuitem], [role=tab], [onclick]', e =>
    [e.tagName, e.getAttribute('name'), e.getAttribute('aria-label') || e.innerText || '']);
  return JSON.stringify([document.title, location.hash, links, forms, controls]);
})()"#;

/// The body the server sent for the document at `url`.
fn document_body<'a>(seen: &'a [SeenRequest], url: &str) -> Option<&'a [u8]> {
    let address = |u: &'a str| u.split('#').next();
    let url = url.split('#').next();
    seen.iter()
        .rev()
        .filter(|r| r.method == "GET" && address(&r.url) == url)
        .find_map(|r| r.resp_body.as_deref())
}

pub(crate) fn fingerprint(body: impl AsRef<[u8]>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    body.as_ref().hash(&mut hasher);
    hasher.finish()
}

/// The browser has loaded `next`, by `action`: tell the live view, and keep
/// the page for the site map (#2099) with the requests since number `first` of
/// `cdp.seen`. Returns the page's own address, when it is one of the crawl's.
/// `next.at` is empty when nobody knew where a form would lead; what stays on
/// the page it is on is no page of its own then.
fn page_loaded(
    cdp: &mut Cdp,
    shared: &Shared,
    queue: &ToLoad<'_>,
    next: &Next,
    first: usize,
    action: &'static str,
    (pages, queued): (usize, usize),
) -> Option<String> {
    use crate::crawled_pages::{self, CrawledPage, MAX_DOM, PageRequest};
    let js = PAGE_JS.replace("LIMIT", &MAX_DOM.to_string());
    let (url, title, html, length): (String, String, String, usize) =
        eval_json(cdp, &js).unwrap_or_default();
    let counts = (pages, queued, cdp.seen.len());
    crate::crawl_live::page(shared, &url, &title, action, counts);
    // #2259: a form that was posted, whatever it led to. What the page it led
    // to sends by itself comes after it.
    let sent = (cdp.seen[first..].first())
        .filter(|r| next.way == Way::Form && r.method != "GET")
        .filter(|r| same_origin(&r.url, queue.origin))
        .map(|r| (r.method.clone(), r.url.clone()));
    if let Some((method, address)) = &sent {
        crate::form_paths::led(shared, ("GET", &next.from), (method, address));
    }
    // Led out of the crawl, or an error page of the browser's own: that is no
    // page of the site map.
    let of_the_crawl = same_origin(&url, queue.origin) && queue.scope.follows(&url);
    let unknown = next.at.is_empty();
    if !of_the_crawl || (unknown && crawled_pages::same_address(&url, &next.from)) {
        let shown = crate::crawl_live::watched(shared).then(|| picture(cdp));
        if let Some(jpeg) = shown.flatten() {
            crate::crawl_live::frame(shared, jpeg);
        }
        return None;
    }
    let picture = picture(cdp);
    if let Some(jpeg) = picture
        .as_ref()
        .filter(|_| crate::crawl_live::watched(shared))
    {
        crate::crawl_live::frame(shared, jpeg.clone());
    }
    let mut page = CrawledPage::new(&url, &title);
    if !unknown && !crawled_pages::same_address(&url, &next.at) {
        page.asked = next.at.clone();
    }
    page.way = next.way;
    page.from = next.from.clone();
    if !html.is_empty() {
        page.set_dom(&html, length > MAX_DOM);
    }
    if let Some(jpeg) = picture {
        page.set_picture(jpeg);
    }
    crate::site_graph::reached(shared, &page.from, "GET", &url, page.way);
    let refused = cdp.gate.as_ref().map(|gate| &gate.refused);
    if let Some(sent) = &sent {
        crate::form_paths::led(shared, (&sent.0, &sent.1), ("GET", &url));
    }
    for r in &cdp.seen[first..] {
        crate::site_graph::reached(shared, &url, &r.method, &r.url, Way::Script);
        let whole = r.resp_head.is_some() && r.resp_body.is_some();
        if whole && same_origin(&r.url, queue.origin) && queue.scope.follows(&r.url) {
            shared.scan.run().page_crawled(|| replay_seen(shared, r));
        }
    }
    page.set_requests(
        cdp.seen[first..]
            .iter()
            // DevTools announces a request before the gate refuses it.
            .filter(|r| refused.is_none_or(|all| !all.contains(&format!("{} {}", r.method, r.url))))
            .map(|r| PageRequest {
                method: r.method.clone(),
                url: r.url.clone(),
                status: (r.resp_head.as_deref())
                    .and_then(|head| head.split_whitespace().nth(1))
                    .unwrap_or_default()
                    .to_string(),
            }),
    );
    crawled_pages::keep(shared, page);
    Some(url)
}

/// A picture of the page (JPEG). An engine without the method (Obscura has no
/// renderer) answers with an error: there is none then.
fn picture(cdp: &mut Cdp) -> Option<Vec<u8>> {
    let shot = cdp.call(
        "Page.captureScreenshot",
        serde_json::json!({"format": "jpeg", "quality": 55}),
    );
    let shot = shot.ok()?;
    webprobe_support::util::b64_decode(shot.get("data")?.as_str()?).ok()
}

/// Tell the live view (#1665) where the browser is after `action`, and
/// take a picture of the page when someone is watching. The picture is the
/// only cost that matters (a render and a round trip), so an unwatched
/// crawl pays for the page title alone.
fn live_update(
    cdp: &mut Cdp,
    shared: &Shared,
    action: &'static str,
    (pages, queued): (usize, usize),
) {
    let counts = (pages, queued, cdp.seen.len());
    let at: Option<(String, String)> =
        eval_json(cdp, "JSON.stringify([location.href, document.title || ''])");
    let (url, title) = at.unwrap_or_default();
    crate::crawl_live::page(shared, &url, &title, action, counts);
    if !crate::crawl_live::watched(shared) {
        return;
    }
    if let Some(jpeg) = picture(cdp) {
        crate::crawl_live::frame(shared, jpeg);
    }
}

/// Evaluate a script that returns a JSON string and decode it.
///
/// Some pages give built-in types a `toJSON` of their own (Prototype.js 1.6),
/// with which `JSON.stringify` writes a list as a string. It is off while the
/// script runs.
fn eval_json<T: serde::de::DeserializeOwned>(cdp: &mut Cdp, js: &str) -> Option<T> {
    let js = format!(
        r#"(() => {{
  const kept = [Object, Array, String, Number].map(c => {{
    const own = Object.getOwnPropertyDescriptor(c.prototype, 'toJSON');
    return own && own.configurable && delete c.prototype.toJSON ? [c.prototype, own] : null;
  }});
  try {{ return {js}; }}
  finally {{ kept.forEach(k => k && Object.defineProperty(k[0], 'toJSON', k[1])); }}
}})()"#
    );
    let v = cdp
        .call(
            "Runtime.evaluate",
            serde_json::json!({"expression": js, "returnByValue": true}),
        )
        .ok()?;
    serde_json::from_str(v.pointer("/result/value")?.as_str()?).ok()
}

/// Fill in what Obscura's DevTools events leave out (the request headers, the
/// POST body and the raw answer) from the requests the proxy forwarded,
/// matching method, URL and a reported body in order; each forwarded request
/// is used once. A request DevTools already reported a body for keeps it.
fn fill_from_proxy(
    seen: &mut [crate::crawl::SeenRequest],
    mut forwarded: Vec<crate::crawl_confine::Forwarded>,
) {
    let mut at: std::collections::HashMap<String, VecDeque<usize>> = Default::default();
    let key = |method: &str, url: &str| format!("{} {url}", method.to_ascii_uppercase());
    for (i, f) in forwarded.iter().enumerate() {
        at.entry(key(&f.method, &f.url)).or_default().push_back(i);
    }
    for r in seen.iter_mut() {
        let Some(waiting) = at.get_mut(&key(&r.method, &r.url)) else {
            continue;
        };
        let same = |i: &usize| (r.body.as_ref()).is_some_and(|body| *body == forwarded[*i].body);
        let nearest = waiting.iter().position(same);
        // Not the answer to a request with another body.
        let its_own = r.body.is_none() || nearest.is_some();
        let Some(i) = waiting.remove(nearest.unwrap_or(0)) else {
            continue;
        };
        let f = &mut forwarded[i];
        if r.resp_head.is_none()
            && its_own
            && let Some(answer) = f.answer.take()
        {
            let head = util::parse_http(&answer).head_len.min(answer.len());
            r.resp_head = Some(String::from_utf8_lossy(&answer[..head]).into_owned());
            r.resp_body = Some(answer[head..].to_vec());
        }
        if r.body.is_none() && !f.body.is_empty() {
            r.body = Some(f.body.clone());
        }
        // The headers the browser actually sent, in its order.
        let mut headers = std::mem::take(&mut f.headers);
        for (k, v) in &r.headers {
            if !crate::crawl_confine::hop_header(k)
                && !headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k))
            {
                headers.push((k.clone(), v.clone()));
            }
        }
        r.headers = headers;
    }
}

/// Whether this Obscura binary has the WebProbe build's
/// `--ignore-certificate-errors` (asked once per binary path).
fn obscura_ignores_cert_errors(bin: &str) -> bool {
    static KNOWN: std::sync::OnceLock<webprobe_support::sync::Mutex<BTreeMap<String, bool>>> =
        std::sync::OnceLock::new();
    let known = KNOWN.get_or_init(Default::default);
    if let Some(&v) = known.lock().get(bin) {
        return v;
    }
    let v = webprobe_support::program::command(bin)
        .arg("--help")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--ignore-certificate-errors"));
    known.lock().insert(bin.to_string(), v);
    v
}

/// Say which hosts the pages asked for and were refused: without its scripts
/// a page may show nothing to crawl.
fn report_other_hosts(shared: &Shared, hosts: &[String]) {
    const NAMED: usize = 8;
    if hosts.is_empty() {
        return;
    }
    let more = match hosts.len().saturating_sub(NAMED) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    let hosts = hosts[..hosts.len().min(NAMED)].join(", ");
    shared.log_seldom(&format!(
        "Crawl: the pages asked for files of other hosts, which were not fetched: {hosts}{more}. If pages do not work without them, add the hosts to the target scope or turn on \"Load what pages need from other hosts\" in the scan configuration."
    ));
}

/// What one [`browser_crawl`] observed, or why it could not run.
pub type BrowserCrawl = Result<Vec<SeenRequest>, String>;

/// Visit `start_url` and the same-origin links each page exposes (depth 4,
/// 1500 locations) in a headless browser and return every same-origin
/// request the pages made. The browser reaches only the target host, and the
/// hosts the scope or the configuration lets its pages load files from,
/// through a proxy of ours that sends as the project's network settings say
/// (crawl_confine.rs). Its background services are off.
pub fn browser_crawl(shared: &Arc<Shared>, start_url: &str) -> BrowserCrawl {
    let engine = crate::scan_config::run_config(shared)
        .lock()
        .crawl
        .engine
        .clone();
    if engine.eq_ignore_ascii_case("obscura") {
        return browser_crawl_with(shared, start_url, true);
    }
    // Automatic (the default): the WebProbe build of Obscura when it is
    // installed (lighter than Chromium), and Chromium if it is not or its
    // crawl fails.
    let obscura = obscura_may_crawl(&engine);
    let chromium_first = needs_chromium(shared, start_url);
    if obscura
        && !chromium_first
        && let Ok(seen) = browser_crawl_with(shared, start_url, true)
    {
        return Ok(seen);
    }
    let crawled = browser_crawl_with(shared, start_url, false);
    if crawled.is_err() && obscura && chromium_first {
        return browser_crawl_with(shared, start_url, true);
    }
    crawled
}

/// Whether the automatic choice of an engine may be Obscura.
fn obscura_may_crawl(engine: &str) -> bool {
    engine.is_empty()
        && webprobe_support::paths::obscura()
            .is_ok_and(|bin| obscura_ignores_cert_errors(&bin.display().to_string()))
}

/// Whether the automatic choice for `start_url` is Chromium also where there
/// is Obscura. Someone has the live view open (#1665): Obscura has no renderer
/// and would give it no picture. Every request must pass the [`Gate`]: Obscura
/// does not hold stylesheets back for it. And a session kept in the browser's
/// storage is put back by Chromium.
fn needs_chromium(shared: &Arc<Shared>, start_url: &str) -> bool {
    let stored = origin_of(start_url)
        .is_some_and(|origin| crate::crawl_login::browser_store(shared, &origin).is_some());
    crate::crawl_live::watched(shared) || stored || CrawlScope::of(shared, start_url).holds()
}

/// Whether the crawl of `start_url` begins in Obscura.
pub(crate) fn starts_in_obscura(shared: &Arc<Shared>, start_url: &str) -> bool {
    let config = crate::scan_config::run_config(shared);
    let engine = config.lock().crawl.engine.clone();
    engine.eq_ignore_ascii_case("obscura")
        || obscura_may_crawl(&engine) && !needs_chromium(shared, start_url)
}

/// The session cookies a browser crawl of `start_url` begins with.
fn start_cookies(shared: &Shared, start_url: &str) -> Vec<webprobe_session::cookie_jar::Cookie> {
    let (https, rest) = split_scheme(start_url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    crate::crawl_login::browser_cookies(shared, authority, https)
}

/// `Network.setCookies` for the session: a host-only cookie is named by URL,
/// so the browser does not send it to subdomains either.
fn set_cookies_params(
    origin: &str,
    cookies: &[webprobe_session::cookie_jar::Cookie],
) -> serde_json::Value {
    let list: Vec<serde_json::Value> = cookies
        .iter()
        .map(|c| {
            let mut v = serde_json::json!({
                "name": c.name, "value": c.value, "path": c.path, "secure": c.secure,
            });
            if c.host_only {
                v["url"] = format!("{origin}/").into();
            } else {
                v["domain"] = format!(".{}", c.domain).into();
            }
            if let Some(expires) = c.expires {
                v["expires"] = expires.into();
            }
            v
        })
        .collect();
    serde_json::json!({ "cookies": list })
}

/// [`browser_crawl`] with Obscura (`obscura`) or Chromium, driven over the
/// same DevTools protocol.
fn browser_crawl_with(shared: &Arc<Shared>, start_url: &str, obscura: bool) -> BrowserCrawl {
    use crate::crawl_browser::{Engine, Unavailable, hold};
    let bin = if obscura {
        webprobe_support::paths::obscura()
    } else {
        webprobe_support::paths::chromium()
    }
    .map_err(|m| m.to_string())?;
    let any_certificate = !obscura || obscura_ignores_cert_errors(&bin.display().to_string());
    let engine = match obscura {
        true => Engine::Obscura { any_certificate },
        false => Engine::Chromium,
    };
    let stopped = || shared.scan.run().stop.load(Ordering::SeqCst);
    let crawl = Crawl {
        shared,
        start_url,
        obscura,
        any_certificate,
    };
    let own = |crawl: &Crawl| crawl.with(|proxy| own_obscura(shared, &bin, any_certificate, proxy));
    let held = hold(shared);
    let ask = |browser: &Running| contexts_are_apart(shared, browser);
    let browser = match held.browser(shared, &bin, &engine, ask) {
        Ok(browser) => browser,
        // Stopped before the first page: a crawl that found nothing, not a
        // browser that failed, for which another would be started.
        Err(Unavailable::Failed(_)) if stopped() => return Ok(Vec::new()),
        Err(Unavailable::Failed(why)) => return Err(why.to_string()),
        Err(Unavailable::NotShared) => return own(&crawl).0,
    };
    let (crawled, lost) = crawl.with(|proxy| Ok(open_tab(shared, &browser, proxy)?));
    if !lost && browser.is_running() || stopped() {
        return crawled;
    }
    // The browser died under it or answers no more. The start URL once more,
    // in a browser of its own: the page that ended this one may be here, and
    // must not end the next one for the others as well.
    held.forget(&browser);
    drop(browser);
    shared.event(
        webprobe_support::diagnostics::Level::Warn,
        "crawl.browser.lost",
        "The crawl's browser was lost; the start URL is crawled again in one of its own",
        &[],
    );
    if obscura {
        return own(&crawl).0;
    }
    match Running::start(shared, &bin, &engine) {
        Ok(browser) => crawl.with(|proxy| Ok(open_tab(shared, &browser, proxy)?)).0,
        Err(_) if stopped() => Ok(Vec::new()),
        Err(why) => Err(why.to_string()),
    }
}

/// An empty page in a new context of `browser` whose requests go to the proxy
/// on `proxy_port`.
fn open_tab(shared: &Arc<Shared>, browser: &Running, proxy_port: u16) -> Result<Tab, CdpError> {
    let mut cdp = Cdp::connect(browser.endpoint())?;
    cdp.ends_with = Some(shared.clone());
    let context = cdp.call(
        "Target.createBrowserContext",
        crate::crawl_browser::context(proxy_port),
    )?;
    let context = context["browserContextId"]
        .as_str()
        .ok_or_else(|| CdpError::Protocol("no browserContextId".into()))?
        .to_string();
    // A window of its own: a page behind another one is not drawn.
    cdp.attach_page(serde_json::json!({
        "url": "about:blank",
        "browserContextId": context,
        "newWindow": true,
        "width": 1280,
        "height": 800,
    }))?;
    Ok(Tab { cdp, context })
}

/// Whether a context keeps its cookies and storage from the next one, and
/// sends its requests to the proxy it was given: asked of the browser with
/// a page of our own. `None` when it gave no answer.
pub(crate) fn contexts_are_apart(shared: &Arc<Shared>, browser: &Running) -> Option<bool> {
    const PAGE: &str = "http://context.invalid/";
    const LEAVE: &str = "document.cookie = 'mark=1; path=/'; localStorage.setItem('mark', '1');";
    const LOOK: &str = "document.cookie + '|' + localStorage.getItem('mark')";
    let visit = |leave: &str| -> Option<(Tab, String)> {
        let proxy = OwnPage::serve().ok()?;
        let mut tab = open_tab(shared, browser, proxy.port).ok()?;
        tab.cdp.call("Page.enable", serde_json::json!({})).ok()?;
        tab.cdp
            .call("Page.navigate", serde_json::json!({"url": PAGE}))
            .ok()?;
        tab.cdp.settle(2500, true);
        let asked = serde_json::json!({
            "expression": format!("{leave}{LOOK}"),
            "returnByValue": true,
        });
        let answer = tab.cdp.call("Runtime.evaluate", asked).ok()?;
        let found = answer.pointer("/result/value")?.as_str()?.to_string();
        (proxy.asked.load(Ordering::SeqCst) > 0).then_some((tab, found))
    };
    // The first context stays open meanwhile, as another crawl's would.
    let (_first, left) = visit(LEAVE)?;
    let (_, next) = visit("")?;
    (left == "mark=1|1").then_some(next == "|null")
}

/// A proxy that answers every request with an empty page of its own.
struct OwnPage {
    port: u16,
    asked: Arc<AtomicUsize>,
    done: Arc<AtomicBool>,
}

impl OwnPage {
    fn serve() -> std::io::Result<OwnPage> {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let own = OwnPage {
            port: listener.local_addr()?.port(),
            asked: Default::default(),
            done: Default::default(),
        };
        let (asked, done) = (own.asked.clone(), own.done.clone());
        webprobe_support::util::spawn_contained("crawl-browser-check", move || {
            for client in listener.incoming() {
                if done.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut client) = client else { continue };
                let _ = client.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                // A connection opened in advance sends nothing.
                if client.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {
                    asked.fetch_add(1, Ordering::SeqCst);
                    let _ = client.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<html>",
                    );
                }
            }
        });
        Ok(own)
    }
}

impl Drop for OwnPage {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        // Wake the blocking accept.
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// A crawl's page and the conversation with it.
struct Tab {
    cdp: Cdp,
    context: String,
}

impl Drop for Tab {
    fn drop(&mut self) {
        // Told, not only cut off: the proxy waits for the connections of the
        // context to end.
        self.cdp.leave_context(&self.context);
    }
}

/// Obscura for one crawl alone, whose every request goes to the proxy on
/// `proxy`: a build whose contexts are not apart from each other.
fn own_obscura(
    shared: &Arc<Shared>,
    bin: &std::path::Path,
    any_certificate: bool,
    proxy: u16,
) -> Result<OwnBrowser, StartError> {
    let port = crate::crawl_browser::free_port()?;
    let profile = driven_browser::profile(driven_browser::Kind::Crawl, port);
    let mut cmd = webprobe_support::program::command(bin);
    webprobe_support::child_env::restore(&mut cmd);
    cmd.args(crate::crawl_browser::obscura_args(
        port,
        &profile,
        &format!("http://127.0.0.1:{proxy}"),
        any_certificate,
    ));
    let mut browser = DrivenBrowser::start(cmd, profile)?;
    let running = std::cell::RefCell::new(&mut browser);
    let address =
        crate::crawl_browser::devtools_address(shared, port, || running.borrow_mut().is_running())?;
    let mut cdp = Cdp::connect(&address)?;
    cdp.attach_new_page()?;
    Ok(OwnBrowser {
        cdp,
        _browser: browser,
    })
}

struct OwnBrowser {
    cdp: Cdp,
    _browser: DrivenBrowser,
}

/// A browser page a crawl can use. Dropping it ends its connections.
trait CrawlPage {
    fn cdp(&mut self) -> &mut Cdp;
}

impl CrawlPage for OwnBrowser {
    fn cdp(&mut self) -> &mut Cdp {
        &mut self.cdp
    }
}

impl CrawlPage for Tab {
    fn cdp(&mut self) -> &mut Cdp {
        &mut self.cdp
    }
}

/// The crawl of one start URL.
struct Crawl<'a> {
    shared: &'a Arc<Shared>,
    start_url: &'a str,
    obscura: bool,
    any_certificate: bool,
}

impl Crawl<'_> {
    /// Crawl in the page `open` gives, whose requests go to the proxy on the
    /// port it is told. Also whether the browser was lost: it gave no page,
    /// or the connection to it ended.
    fn with<P: CrawlPage>(
        &self,
        open: impl FnOnce(u16) -> Result<P, StartError>,
    ) -> (BrowserCrawl, bool) {
        let mut lost = false;
        let crawled = crawl_in(self, open, &mut lost);
        (crawled, lost)
    }
}

/// Turn on what a page of the scan's browser reports, and tell its scripts the
/// User-Agent the scan configuration sets. The proxy sets the header itself.
fn enable_page(shared: &Shared, cdp: &mut Cdp) -> Result<(), CdpError> {
    cdp.call("Page.enable", serde_json::json!({}))?;
    cdp.call("Network.enable", serde_json::json!({}))?;
    let agent = crate::scan_config::crawl_agent(shared);
    if !agent.is_empty() {
        let _ = cdp.call(
            "Emulation.setUserAgentOverride",
            serde_json::json!({"userAgent": agent}),
        );
    }
    Ok(())
}

fn crawl_in<P: CrawlPage>(
    crawl: &Crawl<'_>,
    open: impl FnOnce(u16) -> Result<P, StartError>,
    lost: &mut bool,
) -> BrowserCrawl {
    let Crawl {
        shared,
        start_url,
        obscura,
        any_certificate,
    } = *crawl;
    let scope = Arc::new(CrawlScope::of(shared, start_url));
    let limits = crate::scan_config::run_config(shared).lock().crawl.clone();
    let confine = crate::crawl_confine::Confine::new(shared, start_url, !obscura, any_certificate)
        .map_err(|e| e.to_string())?;
    let confine = Arc::new(confine.with_rules(page_rules(shared, start_url)));
    let started = std::time::Instant::now();
    let (scheme, rest) = start_url.split_once("://").unwrap_or(("http", start_url));
    let authority = rest.split('/').next().unwrap_or("").to_string();
    let origin = format!("{scheme}://{authority}");
    let stopped = || shared.scan.run().stop.load(Ordering::SeqCst);
    let no_submits = if limits.submit_forms {
        ""
    } else {
        NO_SUBMITS_JS
    };
    let run = |cdp: &mut Cdp| {
        cdp.ends_with = Some(shared.clone());
        cdp.redirects = obscura.then(|| redirects::Redirects::new(confine.clone()));
        cdp.looks_for_still_pages = true;
        enable_page(shared, cdp)?;
        // Without it only what the page itself marks as a control is clicked.
        let _ = cdp.call(
            "Page.addScriptToEvaluateOnNewDocument",
            serde_json::json!({"source": LISTENERS_JS}),
        );
        let clickables = CLICKABLES_JS.replace(
            "POINTERS",
            if limits.pointer_elements {
                "true"
            } else {
                "false"
            },
        );
        crate::crawl_live::start(shared, if obscura { "Obscura" } else { "Chromium" });
        let _live = crate::crawl_live::Running(shared);
        // Extended crawl: page timers are fast-forwarded (crawlergo), so a
        // request a page delays with setTimeout or setInterval is sent
        // within the settle window. An engine without the method keeps
        // real timers.
        if limits.extended_links {
            let _ = cdp.call(
                "Page.addScriptToEvaluateOnNewDocument",
                serde_json::json!({"source": TIMERS_JS}),
            );
        }
        // #1027: the browser does not load an excluded URL either.
        let blocked: Vec<String> = crate::scan_config::run_config(shared)
            .lock()
            .crawl
            .exclude
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .map(|p| {
                if p.starts_with('/') {
                    format!("*{p}*")
                } else {
                    format!("{p}*")
                }
            })
            .collect();
        if !blocked.is_empty() {
            cdp.call(
                "Network.setBlockedURLs",
                serde_json::json!({ "urls": blocked }),
            )?;
        }
        // What must not be requested is held back before the first page
        // loads. A browser that cannot do that crawls signed out, and not at
        // all where the scope excludes something.
        let held = scope.holds() && {
            cdp.gate = Some(Gate {
                scope: scope.clone(),
                refused: BTreeSet::new(),
            });
            let held = cdp.call(
                "Fetch.enable",
                serde_json::json!({"patterns": [{"urlPattern": "*"}]}),
            );
            if held.is_err() && shared.scope.lock().has_excludes() {
                return Err("the browser cannot hold back the pages out of scope".into());
            }
            held.is_ok()
        };
        // The crawl's session (#1665).
        let cookies = start_cookies(shared, start_url);
        let mut signed_in = false;
        if !cookies.is_empty() {
            signed_in = held
                && cdp
                    .call("Network.setCookies", set_cookies_params(&origin, &cookies))
                    .is_ok();
            let (level, name, message) = if signed_in {
                (
                    webprobe_support::diagnostics::Level::Info,
                    "crawl.browser.session",
                    "Browser crawl uses the scan's session",
                )
            } else {
                (
                    webprobe_support::diagnostics::Level::Warn,
                    "crawl.browser.signed_out",
                    "The browser did not take the session; it crawls signed out",
                )
            };
            shared.event(
                level,
                name,
                message,
                &[webprobe_support::diagnostics::Field::Count(
                    "cookies",
                    cookies.len() as u64,
                )],
            );
        }
        if let Some(store) = origin_of(start_url)
            .and_then(|origin| crate::crawl_login::browser_store(shared, &origin))
        {
            let source = crate::crawl_login::restore_script(&store);
            signed_in |= cdp
                .call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    serde_json::json!({ "source": source }),
                )
                .is_ok();
        }
        let mut queue = ToLoad {
            origin: &origin,
            scope: &scope,
            max: limits.max_locations,
            seen: BTreeSet::new(),
            waiting: VecDeque::new(),
            alike: Default::default(),
            entered: BTreeMap::new(),
            shapes: BTreeMap::new(),
        };
        if scope.follows(start_url) {
            queue.seen.insert(start_url.to_string());
            queue.waiting.push_back(Next {
                shape: crate::site_graph::shape(start_url),
                at: start_url.to_string(),
                depth: 0,
                way: Way::Start,
                from: String::new(),
            });
        }
        let mut pages = 0;
        let mut form_keys: BTreeSet<String> = BTreeSet::new();
        let mut clicked: BTreeSet<String> = BTreeSet::new();
        // What was asked for so far, and the clicks spent going further.
        let mut asked: BTreeSet<String> = BTreeSet::new();
        let (mut asked_upto, mut revealed_total) = (0, 0);
        // How far into `cdp.seen` the extended crawl has read responses.
        let mut extracted_upto = 0usize;
        // The bodies the extended crawl has read, and the pages followed, by
        // what was sent and how it rendered.
        let mut read: BTreeSet<u64> = BTreeSet::new();
        let mut followed: BTreeSet<(u64, String)> = BTreeSet::new();
        let mut repeats = 0u64;
        let mut known = crate::crawl_identity::Pages::default();
        while let Some(next) = queue.take() {
            let (url, depth) = (next.at.clone(), next.depth);
            if shared.scan.run().stop.load(Ordering::SeqCst)
                || pages >= limits.max_locations
                || limits.exhausted(started, pages)
            {
                break;
            }
            cdp.put_back();
            let first_request = cdp.seen.len();
            if cdp
                .call("Page.navigate", serde_json::json!({"url": url}))
                .is_err()
            {
                continue;
            }
            cdp.settle(2500, true);
            cdp.collect_bodies(&origin);
            pages += 1;
            // Live progress (D-05): the browser crawl used to say nothing
            // until it ended. Each loaded page now writes an event log row
            // and moves the task's counters (pages loaded of pages known so
            // far); the audit that follows sets its own totals.
            shared.event(
                webprobe_support::diagnostics::Level::Info,
                "crawl.browser.page",
                "Browser crawl: page loaded",
                &[
                    webprobe_support::diagnostics::Field::Count("pages", pages as u64),
                    webprobe_support::diagnostics::Field::Count(
                        "queued",
                        queue.waiting.len() as u64,
                    ),
                    webprobe_support::diagnostics::Field::Count("requests", cdp.seen.len() as u64),
                ],
            );
            let run = shared.scan.run();
            run.set_progress(Counting::Pages, pages, pages + queue.waiting.len());
            let counts = (pages, queue.waiting.len());
            // Where the page's links are found: its own address, which a
            // redirect or a script can have changed.
            let here = page_loaded(
                cdp,
                shared,
                &queue,
                &next,
                first_request,
                "Loaded the page",
                counts,
            )
            .unwrap_or_else(|| url.clone());
            // Which known page this is, told from what it offers.
            let outline = eval_json::<serde_json::Value>(cdp, crate::crawl_lookalike::OUTLINE_JS);
            if let Some(outline) = outline {
                let offers: Vec<crate::crawl_identity::Action> =
                    eval_json(cdp, crate::crawl_identity::ACTIONS_JS).unwrap_or_default();
                let page = known.place(&offers, &outline.to_string());
                queue.alike.arrived(&url, &page.to_string());
            }
            if depth >= limits.max_depth {
                continue;
            }
            // An application that answers any path with one page would be
            // crawled without end, each copy leading to made-up paths below
            // it (#2220): a page sent and rendered as one already followed
            // stays in the site map and is not followed again.
            let sent = document_body(&cdp.seen, &url)
                .or_else(|| document_body(&cdp.seen, &here))
                .map(fingerprint);
            if let Some(sent) = sent
                && let Some(shape) = eval_json::<serde_json::Value>(cdp, SHAPE_JS)
                && !followed.insert((sent, shape.to_string()))
            {
                repeats += 1;
                continue;
            }
            let r = cdp.call(
                "Runtime.evaluate",
                serde_json::json!({"expression": LINKS_JS, "returnByValue": true}),
            );
            let links: Vec<String> = r
                .ok()
                .and_then(|v| {
                    v.pointer("/result/value")
                        .and_then(|x| x.as_str())
                        .map(str::to_string)
                })
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            for l in links {
                queue.offer(&l, depth + 1, Way::Link, &here);
            }
            // Extended crawl (WebProbe only): the responses the browser has
            // received so far (scripts included) are read like the static
            // crawl reads them, so router-table routes, comment paths and
            // the like are loaded in the browser too, where their views
            // send their own requests.
            if limits.extended_links {
                let mut found = Vec::new();
                for r in cdp.seen.iter().skip(extracted_upto) {
                    let (Some(head), Some(body)) = (&r.resp_head, &r.resp_body) else {
                        continue;
                    };
                    // The same bytes at another address name no new place,
                    // only relative ones below that address.
                    if !read.insert(fingerprint(body)) {
                        continue;
                    }
                    let mut resp = head.clone().into_bytes();
                    resp.extend_from_slice(body);
                    let req_path = r
                        .url
                        .split_once("://")
                        .and_then(|(_, x)| x.find('/').map(|i| x[i..].to_string()))
                        .unwrap_or_else(|| "/".into());
                    found.extend(webprobe_crawl::crawl::resolve_links(
                        &origin,
                        &req_path,
                        crate::crawl_extended::extra_targets(&resp),
                    ));
                }
                extracted_upto = cdp.seen.len();
                for l in found {
                    let l = if l.starts_with('/') {
                        format!("{origin}{l}")
                    } else {
                        l
                    };
                    queue.offer(&l, depth + 1, Way::Script, &here);
                }
            }
            // What the form and click passes below go through, read while the
            // page is as it loaded. Each of them loads it anew by itself.
            let r = cdp.call(
                "Runtime.evaluate",
                serde_json::json!({"expression": FORMS_JS.replace("SUBMITS", SUBMITS_JS), "returnByValue": true}),
            );
            let specs: Vec<FormSpec> = r
                .ok()
                .and_then(|v| {
                    v.pointer("/result/value")
                        .and_then(|x| x.as_str())
                        .map(str::to_string)
                })
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            let sigs: Vec<String> = eval_json(cdp, &clickables).unwrap_or_default();
            // Extended crawl (WebProbe only): fire the page's inline event
            // handlers and field events, as crawlergo does; the URLs they
            // open or push join the queue, and the requests they send are
            // captured. A page that listens for nothing is not waited for.
            if limits.extended_links {
                let (opened, fired): (Vec<String>, usize) =
                    eval_json(cdp, &format!("{no_submits}{EVENTS_JS}")).unwrap_or_default();
                let mut revealed = Vec::new();
                if fired > 0 {
                    cdp.settle(1000, false);
                    cdp.collect_bodies(&origin);
                    revealed = eval_json(cdp, LINKS_JS).unwrap_or_default();
                }
                for l in opened.into_iter().chain(revealed) {
                    queue.offer(&l, depth + 1, Way::Script, &here);
                }
            }
            // Forms: submitted like Burp's crawler (filled and as-is), once per
            // action + method + field set.
            for f in specs {
                if stopped() || !limits.submit_forms {
                    break;
                }
                let key = format!(
                    "{} {} {}",
                    f.method,
                    f.action,
                    f.fields
                        .iter()
                        .map(|x| x.name.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                );
                if !same_origin(&f.action, &origin)
                    || !scope.follows(&f.action)
                    || !limits.login_failures && webprobe_crawl::crawl::signs_in(&f)
                    || !form_keys.insert(key)
                {
                    continue;
                }
                // Burp's crawler fills and submits in the browser, twice
                // (filled, then as-is), each on a fresh load of the page.
                // Each further button sends something of its own.
                let further = further_buttons(&f).into_iter().map(|b| (true, b));
                for (filled, button) in [(true, 0), (false, 0)].into_iter().chain(further) {
                    if cdp
                        .call("Page.navigate", serde_json::json!({"url": url}))
                        .is_err()
                    {
                        continue;
                    }
                    cdp.settle(1500, true);
                    let first_request = cdp.seen.len();
                    let plan = form_plan(&f, filled, &origin);
                    let js = fill_and_submit_js(f.index, &plan, button);
                    let _ = cdp.call("Runtime.evaluate", serde_json::json!({"expression": js}));
                    cdp.settle(1500, false);
                    cdp.collect_bodies(&origin);
                    let action = if button > 0 {
                        "Submitted a form with another button"
                    } else if filled {
                        "Submitted a form, filled in"
                    } else {
                        "Submitted a form as it was"
                    };
                    let result = Next {
                        shape: String::new(),
                        at: String::new(),
                        depth: depth + 1,
                        way: Way::Form,
                        from: here.clone(),
                    };
                    let counts = (pages, queue.waiting.len());
                    let led_to =
                        page_loaded(cdp, shared, &queue, &result, first_request, action, counts);
                    // The page a POST redirects to joins the queue: the next
                    // step may be a form there. So do the links of any page
                    // a form leads to (a "thanks, see your comment" page is
                    // often the only way to the page that shows what was
                    // stored).
                    if let Some(page) = &led_to
                        && !f.method.eq_ignore_ascii_case("get")
                        && cdp.seen[first_request..].iter().any(|r| {
                            r.method == "GET" && crate::crawled_pages::same_address(&r.url, page)
                        })
                    {
                        queue.offer(page, depth + 1, Way::Form, &here);
                    }
                    let revealed: Vec<String> = eval_json(cdp, LINKS_JS).unwrap_or_default();
                    for l in revealed {
                        match &led_to {
                            Some(page) => queue.offer(&l, depth + 1, Way::Link, page),
                            None => queue.offer(&l, depth + 1, Way::Form, &here),
                        }
                    }
                }
            }
            // Clickable elements, like Burp's browser crawler: each new one
            // (by tag + label, across the whole crawl) is clicked on a fresh
            // load of the page; the requests it triggers are captured, and the
            // route and links it reveals join the queue.
            // Each path is the clicks that lead to a control from a fresh
            // load of the page: what was there at load first, then what
            // those clicks revealed.
            let harmless = |sig: &str| !destructive(sig.split_once('|').map_or(sig, |s| s.1));
            // What is only listened to is not clicked when its text says that
            // it destroys something.
            let mut paths: VecDeque<(Vec<(usize, String)>, String)> = (sigs.iter().enumerate())
                .filter(|(_, sig)| !(sig.starts_with('+') && !harmless(sig)))
                .map(|(at, sig)| (vec![(at, sig.clone())], sig.clone()))
                .collect();
            let (mut done, mut revealed_done, mut barren) = (0, 0, 0);
            while let Some((path, key)) = paths.pop_front() {
                if shared.scan.run().stop.load(Ordering::SeqCst) {
                    break;
                }
                let first = path.len() == 1;
                if first && done >= MAX_CLICKS_PER_PAGE {
                    continue;
                }
                if !first
                    && (revealed_done >= MAX_REVEALED_CLICKS_PER_PAGE
                        || revealed_total >= MAX_REVEALED_CLICKS
                        || barren >= BARREN_CLICKS)
                {
                    break;
                }
                if !clicked.insert(key) {
                    continue;
                }
                if first {
                    done += 1;
                } else {
                    revealed_done += 1;
                    revealed_total += 1;
                }
                if cdp
                    .call("Page.navigate", serde_json::json!({"url": url}))
                    .is_err()
                {
                    continue;
                }
                cdp.settle(1500, true);
                let mut before = String::new();
                let mut reached = true;
                for (step, (at, sig)) in path.iter().enumerate() {
                    // Re-list and click the same control, where it was or
                    // wherever it now is.
                    let now: Vec<String> = eval_json(cdp, &clickables).unwrap_or_default();
                    let at = if now.get(*at) == Some(sig) {
                        Some(*at)
                    } else {
                        now.iter().position(|s| s == sig)
                    };
                    let Some(at) = at else {
                        reached = false;
                        break;
                    };
                    before = eval_json(cdp, VIEW_JS).unwrap_or_default();
                    let _ = cdp.call(
                        "Runtime.evaluate",
                        serde_json::json!({"expression": format!("{no_submits}window.__wpClick[{at}].click()")}),
                    );
                    // A step on the way was waited for in full before.
                    let wait = if step + 1 < path.len() { 600 } else { 1500 };
                    cdp.settle(wait, false);
                }
                if !reached {
                    continue;
                }
                cdp.collect_bodies(&origin);
                let mut new = false;
                for r in &cdp.seen[asked_upto..] {
                    new |= asked.insert(format!("{} {}", r.method, r.url));
                }
                asked_upto = cdp.seen.len();
                if !first {
                    barren = if new { 0 } else { barren + 1 };
                }
                live_update(
                    cdp,
                    shared,
                    "Clicked a control",
                    (pages, queue.waiting.len()),
                );
                let led_to: Option<String> = cdp
                    .call(
                        "Runtime.evaluate",
                        serde_json::json!({"expression": "location.href", "returnByValue": true}),
                    )
                    .ok()
                    .and_then(|v| {
                        v.pointer("/result/value")
                            .and_then(|x| x.as_str())
                            .map(str::to_string)
                    });
                // Still on this address with another view: what it now
                // offers is reached by going on from here. An address of
                // its own is visited for itself.
                let stayed = led_to.as_deref() == Some(url.as_str());
                // Going on from a destructive control would confirm what
                // it asks about.
                if stayed && path.len() < MAX_CLICK_PATH && path.iter().all(|(_, s)| harmless(s)) {
                    let view: String = eval_json(cdp, VIEW_JS).unwrap_or_default();
                    if view != before {
                        let offered: Vec<String> = eval_json(cdp, &clickables).unwrap_or_default();
                        let pressed = &path[path.len() - 1].1;
                        for (at, sig) in offered.into_iter().enumerate() {
                            if !harmless(&sig) || sigs.contains(&sig) && sig != *pressed {
                                continue;
                            }
                            // A menu on every page is walked once; only a button
                            // that stayed is pressed again for the new view.
                            let key = if sig == *pressed {
                                format!("{sig}\u{0}{view}")
                            } else {
                                sig.clone()
                            };
                            let mut longer = path.clone();
                            longer.push((at, sig));
                            paths.push_back((longer, key));
                        }
                    }
                }
                let revealed: Vec<String> = eval_json(cdp, LINKS_JS).unwrap_or_default();
                for l in led_to.into_iter().chain(revealed) {
                    queue.offer(&l, depth + 1, Way::Click, &here);
                }
            }
        }
        if repeats > 0 {
            shared.event(
                webprobe_support::diagnostics::Level::Info,
                "crawl.browser.repeats",
                "Browser crawl: pages that repeated one already followed were not followed again",
                &[webprobe_support::diagnostics::Field::Count(
                    "pages", repeats,
                )],
            );
        }
        if cdp.dialogs > 0 {
            shared.event(
                webprobe_support::diagnostics::Level::Info,
                "crawl.browser.dialogs",
                "Browser crawl: pages opened dialogs; each was closed",
                &[webprobe_support::diagnostics::Field::Count(
                    "dialogs",
                    cdp.dialogs as u64,
                )],
            );
        }
        let refused = cdp.gate.take().map(|g| g.refused).unwrap_or_default();
        if let Some(redirects) = cdp.redirects.take() {
            redirects.finish(&mut cdp.seen);
        }
        scope.report();
        let out: Vec<SeenRequest> = cdp
            .seen
            .iter()
            .filter(|r| same_origin(&r.url, &origin))
            // DevTools announces a request before the gate refuses it.
            .filter(|r| !refused.contains(&format!("{} {}", r.method, r.url)))
            .cloned()
            .collect();
        // The site may have renewed the session on the way.
        if signed_in {
            for r in &out {
                if let Some(head) = &r.resp_head {
                    let (_, rest) = split_scheme(&r.url);
                    let path = rest.find('/').map_or("/", |i| &rest[i..]);
                    crate::crawl_login::remember(shared, &authority, path, head.as_bytes());
                }
            }
        }
        Ok(out)
    };
    std::thread::scope(|scope| {
        scope.spawn(|| confine.serve());
        // The page goes first, so no tunnel it holds keeps the proxy's scope
        // open.
        let mut result = match open(confine.port()) {
            Ok(mut page) => {
                let result = run(page.cdp());
                *lost = page.cdp().closed;
                result
            }
            Err(why) => {
                *lost = true;
                Err(why.to_string())
            }
        };
        confine.stop();
        report_other_hosts(shared, &confine.turned_away());
        // Stopped before the first page: a crawl that found nothing, not a
        // browser that failed, for which another would be started.
        if result.is_err() && stopped() {
            return Ok(Vec::new());
        }
        if let Some(why) = confine.unreached() {
            return Err(format!("the target was not reached: {why}"));
        }
        if obscura && let Ok(seen) = &mut result {
            fill_from_proxy(seen, confine.take_forwarded());
            if confine.left_answers_out() {
                shared.event(
                    webprobe_support::diagnostics::Level::Warn,
                    "crawl.browser.answers_limit",
                    "Browser crawl: the responses took more than 64 MB; the items after that have none and get no passive checks",
                    &[],
                );
            }
        }
        result
    })
}

/// Prefix of the history note on a crawl item whose browser response was not
/// fully captured (see [`replay_seen`]).
pub const INCOMPLETE_CAPTURE_NOTE: &str = "Incomplete browser capture";

/// Record a browser-observed request as a crawl item (fragment dropped;
/// hop-by-hop headers left out). This sends nothing: the item carries the
/// request as captured and the response the browser received. When the
/// response head or body was not captured the item has no response and an
/// [`INCOMPLETE_CAPTURE_NOTE`] note; an explicit user replay is a separate
/// operation (Repeater).
pub fn replay_seen(shared: &Shared, r: &SeenRequest) -> HistEntry {
    let (scheme, rest) = r.url.split_once("://").unwrap_or(("http", &r.url));
    let https = scheme == "https";
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = path.split('#').next().unwrap_or("/");
    let (host, port) = net::split_h_p(authority, if https { 443 } else { 80 });
    let mut raw = format!("{} {path} HTTP/1.1\r\nHost: {authority}\r\n", r.method);
    for (k, v) in &r.headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "host" | "connection" | "content-length" | "accept-encoding"
        ) || kl.starts_with(':')
        {
            continue;
        }
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    let body = r.body.clone().unwrap_or_default();
    if !body.is_empty() || r.method != "GET" {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("Connection: close\r\n\r\n");
    raw.push_str(&body);
    // DevTools leaves the Cookie header out of the request it reports; the
    // browser sent the login session's cookies, and the audit needs them.
    let raw = crate::crawl_login::with_session(shared, raw.into_bytes(), &host, https);
    // Never send the request again: the browser already did, and a replay
    // repeats its effect at the origin (a POST would run twice). Missing
    // response metadata is recorded as incomplete evidence instead. A body
    // of zero bytes (`Some(vec![])`) is a captured body, not a missing one.
    let up = match (&r.resp_head, &r.resp_body) {
        (Some(h), Some(b)) => net::Upstream {
            resp: Some(browser_response(h, b)),
            error: None,
            protocol: "HTTP/1.1",
            timing: None,
            handled: None,
            reusable: false,
            interim: Vec::new(),
        },
        (head, body) => {
            let missing = match (head.is_some(), body.is_some()) {
                (false, false) => "response head and body",
                (false, true) => "response head",
                _ => "response body",
            };
            net::Upstream {
                resp: None,
                error: Some(format!(
                    "{INCOMPLETE_CAPTURE_NOTE}: {missing} not captured; request kept, not resent"
                )),
                ..net::Upstream::default()
            }
        }
    };
    let status = up
        .resp
        .as_ref()
        .map(|x| {
            util::parse_http(x)
                .first
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string()
        })
        .unwrap_or_default();
    let mut e = HistEntry {
        id: shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst),
        ts: util::now_secs(),
        method: r.method.clone(),
        host: host.clone(),
        port,
        https,
        path: path.to_string(),
        status,
        req_raw: raw.into(),
        resp_len: up.resp.as_ref().map(|x| x.len()).unwrap_or(0),
        resp_raw: up.resp.map(Into::into),
        note: up.error,
        ..Default::default()
    };
    let d = net::derive_history_fields(&e);
    e.params = d.0;
    e.extension = d.1;
    e.title = d.2;
    e.cookies = d.3;
    e
}

#[cfg(test)]
mod browser_resp_tests {
    use super::*;

    fn field(name: &str, kind: &str, value: &str) -> FormField {
        FormField {
            name: name.into(),
            kind: kind.into(),
            value: value.into(),
            ..Default::default()
        }
    }

    #[test]
    fn form_plan_fills_like_burp() {
        let o = "http://127.0.0.1:8143";
        let mut sel = field("color", "select", "");
        sel.opts = vec!["r".into(), "g".into()];
        let f = FormSpec {
            index: 0,
            action: format!("{o}/submit"),
            method: "POST".into(),
            fields: vec![
                field("fname", "text", ""),
                field("qty", "number", ""),
                field("phone", "tel", ""),
                sel,
                field("agree", "checkbox", "yes"),
                field("tok", "hidden", "abc"),
                field("pre", "text", "keep"),
                field("size", "radio", "s"),
                field("size", "radio", "l"),
                field("email", "text", ""),
            ],
            buttons: vec![],
        };
        let p = form_plan(&f, true, o);
        let get = |i: usize| p.iter().find(|x| x.0 == i).cloned();
        assert_eq!(get(0).unwrap().1.len(), 8);
        assert_eq!(get(1).unwrap().1, "40434");
        assert_eq!(get(2).unwrap().1, "521-547-2839");
        assert_eq!(get(3).unwrap().1, "r");
        assert!(get(4).unwrap().2);
        assert!(get(5).is_none() && get(6).is_none());
        assert!(get(7).is_some() && get(8).is_none());
        // SPA inputs typed "text" but named email get an address.
        assert!(get(9).unwrap().1.ends_with("@example.com"));
        assert!(form_plan(&f, false, o).is_empty());
        let js = fill_and_submit_js(2, &p, 0);
        assert!(js.contains("})(2, [[0,"));
    }

    #[test]
    fn referenced_images_and_fonts_become_audit_items() {
        let mk = |path: &str, ext: &str, ct: &str, body: &str| HistEntry {
            path: path.into(),
            extension: ext.into(),
            resp_raw: Some(
                format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n\r\n{body}")
                    .into_bytes()
                    .into(),
            ),
            ..Default::default()
        };
        let items = vec![
            mk(
                "/main.js",
                "js",
                "application/javascript",
                "logoSrc=`assets/public/images/JuiceShop_Logo.png`",
            ),
            mk(
                "/styles.css",
                "css",
                "text/css",
                ".fi-cn{background-image:url(\"./media/cn-P7M3XOME.svg\")}",
            ),
        ];
        let corpus = static_reference_corpus(&items);
        let logo = mk(
            "/assets/public/images/JuiceShop_Logo.png",
            "png",
            "image/png",
            "",
        );
        let flag = mk("/media/cn-P7M3XOME.svg", "svg", "image/svg+xml", "");
        let product = mk(
            "/assets/public/images/products/apple_juice-1x.avif",
            "avif",
            "image/avif",
            "",
        );
        assert!(!auditable(&logo) && referenced_static(&logo, &corpus));
        assert!(referenced_static(&flag, &corpus));
        assert!(
            !referenced_static(&product, &corpus),
            "API-data images are not audit items"
        );
    }

    #[test]
    fn browser_response_drops_codings_and_fixes_length() {
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nVary: Accept-Encoding\r\n\r\n";
        let r = String::from_utf8(browser_response(head, b"ok")).unwrap();
        assert_eq!(
            r,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nVary: Accept-Encoding\r\nContent-Length: 2\r\n\r\nok"
        );
    }
}

#[cfg(test)]
mod live {
    use super::*;

    /// Debug: which browser-crawl items carry a captured response, and what
    /// the referenced-static rule selects (WB_JUICE target).
    #[test]
    #[ignore]
    fn live_static_refs_debug() {
        let target = std::env::var("WB_JUICE").unwrap_or_else(|_| "127.0.0.1:3001".into());
        let shared = net::Shared::new();
        let seen = browser_crawl(&shared, &format!("http://{target}/")).unwrap();
        for r in seen.iter().filter(|r| {
            r.url.contains("main.js")
                || r.url.contains("styles.css")
                || r.url.contains("Logo")
                || r.url.contains("socket.io")
                || r.url.contains("woff")
        }) {
            eprintln!(
                "SEEN {} {} id={} head={} body={:?} finished={}",
                r.method,
                r.url,
                r.id,
                r.resp_head.is_some(),
                r.resp_body.as_ref().map(|b| b.len()),
                r.finished
            );
        }
        let items: Vec<HistEntry> = seen
            .iter()
            .filter(|r| {
                r.url.contains("main.js")
                    || r.url.contains("styles.css")
                    || r.url.contains("Logo")
                    || r.url.contains("woff")
            })
            .map(|r| replay_seen(&shared, r))
            .collect();
        let corpus = static_reference_corpus(&items);
        eprintln!("CORPUS {} bytes", corpus.len());
        for e in &items {
            eprintln!(
                "ITEM {} ext={} mime={} len={} auditable={} referenced={}",
                e.path,
                e.extension,
                crate::net::burp_mime_of(e),
                e.resp_len,
                auditable(e),
                referenced_static(e, &corpus)
            );
        }
    }

    #[test]
    #[ignore]
    fn live_browser_crawl_debug() {
        let shared = net::Shared::new();
        let r = browser_crawl(&shared, "http://127.0.0.1:3001/");
        eprintln!(
            "RESULT {:?}",
            r.as_ref().map(|v| v.len()).map_err(|e| e.clone())
        );
        if let Ok(v) = &r {
            for u in v {
                eprintln!(
                    "SEEN {} {} body={:?}",
                    u.method,
                    u.url,
                    u.body.as_deref().map(|b| b.len())
                );
            }
        }
    }
}

// ------------------------------------------------------------------ links

#[cfg(test)]
mod no_implicit_replay_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;

    /// A real origin on loopback that counts every request that reaches it.
    struct Origin {
        port: u16,
        hits: Arc<AtomicUsize>,
    }

    fn origin() -> Origin {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                if n > 0 {
                    h.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
            }
        });
        Origin { port, hits }
    }

    fn seen(o: &Origin, head: Option<&str>, body: Option<Vec<u8>>) -> SeenRequest {
        SeenRequest {
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/order?id=7", o.port),
            headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some("item=1&qty=2".into()),
            id: "req-1".into(),
            resp_head: head.map(str::to_string),
            resp_body: body,
            status: None,
            finished: true,
            landed: false,
        }
    }

    const HEAD: &str = "HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\n\r\n";

    fn assert_request_kept(o: &Origin, e: &HistEntry) {
        let raw = String::from_utf8(e.req_raw.to_vec()).unwrap();
        assert!(raw.starts_with("POST /order?id=7 HTTP/1.1\r\n"), "{raw}");
        assert!(raw.contains(&format!("Host: 127.0.0.1:{}\r\n", o.port)));
        assert!(raw.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
        assert!(raw.contains("Content-Length: 12\r\n"));
        assert!(raw.ends_with("\r\n\r\nitem=1&qty=2"), "{raw}");
        assert_eq!(e.method, "POST");
        assert_eq!(e.host, "127.0.0.1");
        assert_eq!(e.port, o.port);
        assert_eq!(e.path, "/order?id=7");
    }

    fn assert_incomplete(e: &HistEntry, what: &str) {
        assert!(e.resp_raw.is_none(), "no response may be manufactured");
        assert_eq!(e.resp_len, 0);
        assert_eq!(e.status, "");
        let note = e.note.as_deref().unwrap_or("");
        assert!(note.starts_with(INCOMPLETE_CAPTURE_NOTE), "{note}");
        assert!(note.contains(what), "{note}");
    }

    /// Give a stray resend time to arrive before counting.
    fn settle(o: &Origin) -> usize {
        std::thread::sleep(std::time::Duration::from_millis(300));
        o.hits.load(Ordering::SeqCst)
    }

    #[test]
    fn missing_head_and_body_makes_no_network_request() {
        let o = origin();
        let shared = Shared::new();
        let e = replay_seen(&shared, &seen(&o, None, None));
        assert_eq!(settle(&o), 0, "browser-observed POST must not be resent");
        assert_request_kept(&o, &e);
        assert_incomplete(&e, "response head and body");
    }

    #[test]
    fn missing_head_only_makes_no_network_request() {
        let o = origin();
        let shared = Shared::new();
        let e = replay_seen(&shared, &seen(&o, None, Some(b"ok".to_vec())));
        assert_eq!(settle(&o), 0);
        assert_request_kept(&o, &e);
        assert_incomplete(&e, "response head");
    }

    #[test]
    fn missing_body_only_makes_no_network_request() {
        let o = origin();
        let shared = Shared::new();
        let e = replay_seen(&shared, &seen(&o, Some(HEAD), None));
        assert_eq!(settle(&o), 0);
        assert_request_kept(&o, &e);
        assert_incomplete(&e, "response body");
    }

    #[test]
    fn completed_post_with_missing_metadata_has_exactly_one_origin_effect() {
        let o = origin();
        let shared = Shared::new();
        // The browser's own completed POST: one effect at the origin.
        let mut s = std::net::TcpStream::connect(("127.0.0.1", o.port)).unwrap();
        s.write_all(
            b"POST /order?id=7 HTTP/1.1\r\nHost: x\r\nContent-Length: 12\r\n\r\nitem=1&qty=2",
        )
        .unwrap();
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink);
        // The crawler then records it with its response metadata missing.
        let e = replay_seen(&shared, &seen(&o, None, None));
        assert_eq!(settle(&o), 1, "exactly one total origin effect");
        assert_incomplete(&e, "response head and body");
    }

    #[test]
    fn complete_capture_records_browser_response_without_traffic() {
        let o = origin();
        let shared = Shared::new();
        let e = replay_seen(&shared, &seen(&o, Some(HEAD), Some(b"made".to_vec())));
        assert_eq!(settle(&o), 0, "complete capture needs no traffic");
        assert_request_kept(&o, &e);
        assert_eq!(e.status, "201");
        assert!(e.note.is_none());
        assert!(e.resp_raw.as_ref().unwrap().to_vec().ends_with(b"made"));
    }

    #[test]
    fn zero_length_body_is_a_complete_capture_not_missing() {
        let o = origin();
        let shared = Shared::new();
        let head = "HTTP/1.1 204 No Content\r\n\r\n";
        let e = replay_seen(&shared, &seen(&o, Some(head), Some(Vec::new())));
        assert_eq!(settle(&o), 0);
        assert_eq!(e.status, "204");
        assert!(e.note.is_none(), "an empty body is not incomplete evidence");
        assert!(e.resp_raw.is_some());
    }
}

// ================= R-13 dynamic DOM analysis (vertical slice) =================

pub use webprobe_support::dedup::DomHit;

/// The instrumentation evaluated on every new document before the page's
/// own scripts (the shape of burp.Zel5's runAnalysis: an injected script,
/// then navigation, then getVulns()). WebProbe's first slice wraps the
/// XSS-family sinks the R-13 spec's delivery order starts with
/// (document.write, document.writeln, the innerHTML setter) and records
/// every call whose argument carries the canary. `%CANARY%` is replaced
/// by the probe's token.
pub const DOM_INSTRUMENT_JS: &str = r#"
(function () {
  if (window.__wpDomAnalysis) return;
  window.__wpDomAnalysis = true;
  window.__wpDomHits = [];
  var CANARY = "%CANARY%";
  // The canary is a qs-style payload (e.g. `__proto__[token]=token`);
  // the random token inside it is what attributes a value to this probe.
  var TOKEN = (function () { var m = /\[([^\]]+)\]/.exec(CANARY); return m ? m[1] : CANARY; })();
  // The query-string payload carries its OWN run-owned token (the
  // fragment payload carries TOKEN): a value carrying TOKEN came from
  // location.hash, QTOKEN from location.search, both from both. A probe
  // that runs one token in both URL parts cannot attribute: provenance
  // is honestly "unknown", never guessed.
  var QTOKEN = "%CANARY2%";
  // A third run-owned token marks the STORED variant (burp.Zf24): it was
  // submitted in an earlier request and can reach a sink only through
  // application storage, so its provenance is honestly "stored". Empty
  // when no stored submission ran.
  var STOKEN = "%CANARY3%";
  // Two more run-owned tokens seed sources the URL does not carry:
  // NTOKEN is written to window.name before any page script runs, RTOKEN
  // arrives in the Referer the probe navigates with. Neither contains
  // TOKEN, so a value carrying one is attributed to that source alone.
  var NTOKEN = "%CANARY4%";
  var RTOKEN = "%CANARY5%";
  try { if (NTOKEN.length > 0 && window === window.top) { window.name = NTOKEN; } } catch (e) {}
  function provenance(s) {
    if (STOKEN.length > 0 && s.indexOf(STOKEN) >= 0) { return "stored"; }
    if (NTOKEN.length > 0 && s.indexOf(NTOKEN) >= 0) { return "window.name"; }
    if (RTOKEN.length > 0 && s.indexOf(RTOKEN) >= 0) { return "document.referrer"; }
    var h = s.indexOf(TOKEN) >= 0;
    var q = QTOKEN.length > 0 && s.indexOf(QTOKEN) >= 0;
    if (!h && !q) { return null; }
    if (TOKEN === QTOKEN) { return "unknown"; }
    if (h && q) { return "location.hash+location.search"; }
    return h ? "location.hash" : "location.search";
  }
  // At most 300 characters of a sink value, with every token its source is
  // known by: a value written into a template can sit deep in it.
  function excerpt(s, src) {
    var tokens = src === "window.name" ? [NTOKEN] : src === "document.referrer" ? [RTOKEN] : src === "location.search" ? [QTOKEN] : src === "location.hash+location.search" ? [TOKEN, QTOKEN] : [TOKEN];
    var at = tokens.map(function (t) { return s.indexOf(t); });
    if (Math.max.apply(null, at) <= 250) { return s.slice(0, 300); }
    var room = Math.floor(230 / at.length);
    var parts = at.sort(function (a, b) { return a - b; }).map(function (i) { return s.slice(Math.max(0, i - 40), i - 40 + room); });
    return [s.slice(0, 60)].concat(parts).join(" ... ");
  }
  var seen = Object.create(null);
  // The native sink a running jQuery parse static delegates to (jQuery 3's
  // parseJSON is JSON.parse itself): that one sink must not add a second,
  // Firm hit for the same jQuery-dependent call. Every other sink reached
  // during the call (a reviver writing innerHTML, say) is still recorded.
  var jqDelegate = null;
  var jqDelegates = { parseJSON: "JSON.parse" };
  function record(sink, value) {
    if (jqDelegate !== null && sink === jqDelegate) { return; }
    try {
      var s = String(value);
      var src = provenance(s);
      if (src !== null && window.__wpDomHits.length < %MAX_HITS%) {
        // Ten different values of one sink from one source are enough: a
        // page that writes its address into every link must not use up the
        // room of the sinks after it.
        var known = seen[sink + " " + src] || (seen[sink + " " + src] = []);
        if (known.length >= 10 || known.indexOf(s) >= 0) { return; }
        known.push(s);
        // Evidence caps: values and the page URL are bounded so a hostile
        // page cannot grow a run's stored hits without limit.
        var sv = src === "window.name" ? NTOKEN : src === "document.referrer" ? String(document.referrer) : src === "location.hash" ? String(location.hash) : src === "location.search" ? String(location.search) : src === "stored" ? s : String(location.search) + " " + String(location.hash);
        // A stored value can sit deep in a long sink value (a list built up
        // with +=): keep the text around its newest occurrence.
        var at = src === "stored" ? s.lastIndexOf(STOKEN) : 0;
        var from = at > 100 ? at - 100 : 0;
        window.__wpDomHits.push({ source: src, sink: sink, sourceValue: src === "stored" ? sv.slice(from, from + 300) : sv.slice(0, 300), sinkValue: src === "stored" ? s.slice(from, from + 300) : excerpt(s, src), pageUrl: String(location.href).slice(0, 500) });
      }
    } catch (e) {}
  }
  // Sink names are literals on purpose: a unit test pins this set against
  // the Rust family tables so the two cannot drift apart.
  if (typeof document.write === "function") {
    var origWrite = document.write;
    document.write = function (v) { record("document.write", v); return origWrite.apply(document, arguments); };
  }
  if (typeof document.writeln === "function") {
    var origWriteln = document.writeln;
    document.writeln = function (v) { record("document.writeln", v); return origWriteln.apply(document, arguments); };
  }
  function wrapHtmlProp(prop, recordFn) {
    var desc = Object.getOwnPropertyDescriptor(Element.prototype, prop);
    if (desc && desc.set) {
      Object.defineProperty(Element.prototype, prop, {
        configurable: true,
        enumerable: desc.enumerable,
        get: desc.get,
        set: function (v) { recordFn(v); return desc.set.call(this, v); }
      });
    }
  }
  wrapHtmlProp("innerHTML", function (v) { record("element.innerHTML", v); });
  wrapHtmlProp("outerHTML", function (v) { record("element.outerHTML", v); });
  if (Element.prototype.insertAdjacentHTML) {
    var origIah = Element.prototype.insertAdjacentHTML;
    Element.prototype.insertAdjacentHTML = function (pos, html) { record("element.insertAdjacentHTML", html); return origIah.apply(this, arguments); };
  }
  // JavaScript-execution sinks (the string arguments only).
  // The record happens BEFORE the call, so detection does not depend on
  // the call succeeding. Caveat: any wrapper turns a direct eval into an
  // indirect one (global scope), so page code relying on local scope in
  // the evaluated string behaves differently under the probe - direct-eval
  // fidelity needs engine-level hooks (Burp patches Chromium); documented
  // gap, coverage kept.
  var origEval = window.eval;
  if (typeof origEval === "function") {
    window.eval = function (s) { record("eval", s); return origEval(s); };
  }
  var OrigFunction = window.Function;
  if (typeof OrigFunction === "function") {
    window.Function = function () {
      for (var i = 0; i < arguments.length; i++) { record("Function", arguments[i]); }
      return OrigFunction.apply(null, arguments);
    };
    window.Function.prototype = OrigFunction.prototype;
    // keep the constructor's other properties reachable through the wrapper
    Object.getOwnPropertyNames(OrigFunction).forEach(function (k) {
      if (k !== "prototype" && k !== "length" && k !== "name" && k !== "arguments" && k !== "caller") {
        try { window.Function[k] = OrigFunction[k]; } catch (e) {}
      }
    });
  }
  // Until when the page has something planned, for the probe to wait for: a
  // timer, or an animation a script draws. Later than five seconds is not
  // waited for. What repeats is watched for a while.
  var clock = performance.now.bind(performance);
  var planned = 0;
  function plan(ms) {
    ms = Number(ms) || 0;
    if (ms <= 5000) { planned = Math.max(planned, clock() + ms + 300); }
  }
  // The timers that have not run. A busy machine, or a page in the
  // background, runs one later than the page asked for.
  // Without a prototype: the page may have been made to pollute it. Each with
  // when it is due.
  var timers = Object.create(null), waiting = 0, asked = 0;
  function forget(id) {
    if (timers[id]) { delete timers[id]; waiting--; }
  }
  ["clearTimeout", "clearInterval"].forEach(function (name) {
    var orig = window[name];
    if (typeof orig !== "function") { return; }
    window[name] = function (id) { forget(id); return orig.apply(window, arguments); };
  });
  // What the browser does on the side and then tells the page of.
  function waits(type, name) {
    try {
      var proto = window[type].prototype;
      var orig = proto[name];
      if (typeof orig === "function") {
        proto[name] = function () { plan(2500); return orig.apply(this, arguments); };
      }
    } catch (e) {}
  }
  // The same of a function that takes what to call then, as its last two
  // arguments: until one is called. The browser always calls one, so a failure
  // the page does not ask for is asked for here.
  function callsBack(name, count) {
    var orig = window[name];
    if (typeof orig !== "function") { return; }
    window[name] = function () {
      var open = true;
      waiting++;
      asked++;
      function answered() {
        if (open) { open = false; waiting--; asked--; }
      }
      var given = Array.prototype.slice.call(arguments);
      if (typeof given[count - 1] !== "function") { given[count - 1] = function () {}; }
      var args = given.map(function (f) {
        if (typeof f !== "function") { return f; }
        return function () {
          answered();
          plan(0);
          return Reflect.apply(f, this, arguments);
        };
      });
      try {
        return Reflect.apply(orig, window, args);
      } catch (e) {
        answered();
        throw e;
      }
    };
  }
  callsBack("webkitRequestFileSystem", 4);
  callsBack("webkitResolveLocalFileSystemURL", 3);
  waits("IDBFactory", "open");
  waits("StorageManager", "getDirectory");
  waits("CacheStorage", "open");
  waits("CacheStorage", "match");
  ["Worker", "SharedWorker"].forEach(function (name) {
    try {
      window[name] = new Proxy(window[name], {
        construct: function (type, args, target) { plan(2500); return Reflect.construct(type, args, target); }
      });
    } catch (e) {}
  });
  window.__wpDomLeft = function () {
    var moving = false;
    try {
      moving = document.getAnimations().some(function (a) {
        return a.playState === "running" && isFinite(a.effect.getComputedTiming().endTime);
      });
    } catch (e) {}
    var now = clock(), overdue = asked > 0;
    for (var id in timers) { overdue = overdue || timers[id] + 500 < now; }
    return [moving || waiting > 0 ? 300 : Math.max(0, planned - now), window.length > 0, overdue];
  };
  if (typeof window.requestAnimationFrame === "function") {
    var origFrame = window.requestAnimationFrame;
    window.requestAnimationFrame = function () { plan(0); return origFrame.apply(window, arguments); };
  }
  if (typeof window.setTimeout === "function") {
    var origSetTimeout = window.setTimeout;
    window.setTimeout = function (h, t) {
      if (typeof h === "string") { plan(t); record("setTimeout", h); return origSetTimeout.call(window, h, t); }
      if (typeof h !== "function" || Number(t) > 5000) { return origSetTimeout.apply(window, arguments); }
      var args = Array.prototype.slice.call(arguments);
      var id;
      args[0] = function () {
        forget(id);
        // What it starts, such as a request, is seen a moment later.
        plan(0);
        return Reflect.apply(h, this, arguments);
      };
      id = origSetTimeout.apply(window, args);
      timers[id] = clock() + (Number(t) || 0);
      waiting++;
      return id;
    };
  }
  if (typeof window.setInterval === "function") {
    var origSetInterval = window.setInterval;
    window.setInterval = function (h, t) {
      plan(2500);
      if (typeof h === "string") { record("setInterval", h); return origSetInterval.call(window, h, t); }
      return origSetInterval.apply(window, arguments);
    };
  }
  // Navigation sinks that can be wrapped (location.href and friends are
  // non-configurable; javascript: URLs and execScript are not covered).
  // Navigation sinks: of burp.Zcwh's open-redirection family only
  // window.open is wrappable - the Location members (href, assign,
  // replace, host, hostname, protocol) are LegacyUnforgeable in Chromium
  // (non-writable, non-configurable own properties). The popup is
  // swallowed: the analysis must not leave the page, and a
  // navigated-away document's hits are unreachable.
  if (typeof window.open === "function") {
    var origOpen = window.open;
    // The swallowed popup must still look like a Window handle: a page
    // that uses the return value would throw on null before reaching a
    // later sink.
    window.open = function (u) {
      record("window.open", u);
      return { closed: true, close: function () {}, focus: function () {}, blur: function () {}, postMessage: function () {} };
    };
  }
  // The Location members cannot be wrapped, but the Navigation API sees
  // every script-started navigation of this document before it happens:
  // location.assign/replace/href = x arrive as a push or replace
  // navigation. A controllable destination is recorded as the
  // "location" sink and the navigation is cancelled, so the analysed
  // document (and its hits) survives. Same-document moves, reloads,
  // traversals and form submissions are not open redirections.
  if (typeof navigation !== "undefined" && navigation.addEventListener) {
    navigation.addEventListener("navigate", function (e) {
      try {
        var d = e.destination;
        if (!d || d.sameDocument || e.formData || e.userInitiated) { return; }
        if (e.navigationType !== "push" && e.navigationType !== "replace") { return; }
        if (provenance(String(d.url)) === null) { return; }
        record("location", d.url);
        if (e.cancelable) { e.preventDefault(); }
      } catch (err) {}
    });
  }
  // Storage setters: burp.Zcwh splits name and value; `this` names the
  // storage area.
  if (typeof Storage !== "undefined" && Storage.prototype.setItem) {
    var origSetItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function (k, v) {
      if (this === window.localStorage) {
        record("localStorage.setItem.name", k);
        record("localStorage.setItem.value", v);
      } else if (this === window.sessionStorage) {
        record("sessionStorage.setItem.name", k);
        record("sessionStorage.setItem.value", v);
      } else {
        record("storage.setItem.name", k);
        record("storage.setItem.value", v);
      }
      return origSetItem.apply(this, arguments);
    };
  }
  if (typeof JSON !== "undefined" && JSON.parse) {
    var origParse = JSON.parse;
    JSON.parse = function (t) { record("JSON.parse", t); return origParse.apply(JSON, arguments); };
  }
  if (document.evaluate) {
    var origEvalX = document.evaluate;
    document.evaluate = function (expr) { record("document.evaluate", expr); return origEvalX.apply(document, arguments); };
  }
  var domainDesc = Object.getOwnPropertyDescriptor(Document.prototype, "domain");
  if (domainDesc && domainDesc.set && domainDesc.configurable) {
    Object.defineProperty(Document.prototype, "domain", {
      configurable: true,
      enumerable: domainDesc.enumerable,
      get: domainDesc.get,
      set: function (v) { record("document.domain", v); return domainDesc.set.call(this, v); }
    });
  }
  // Client-side prototype pollution (KB 00200316): a page deep-merging
  // a URL part walks obj["__proto__"] into Object.prototype, which shows
  // up as a NEW own property there. There is no hookable call for the
  // merge itself, so the detector baselines the prototype's own keys and
  // polls: a later own key whose name or value carries either run-owned
  // URL-part token is pollution this page caused - not a pre-existing
  // property (baseline) and not a reflection (a reflected string reaches
  // a sink, never the prototype). Pollution in place, no executable
  // payload. The stored-submission token is deliberately NOT pollution
  // evidence this milestone: a key or value whose provenance is "stored"
  // (or "unknown") is skipped, so stored-provenance pollution has no
  // coverage and is never relabeled as query/hash pollution.
  var protoKnown = Object.getOwnPropertyNames(Object.prototype);
  var qhProvenance = function (p) {
    return p === "location.hash" || p === "location.search" || p === "location.hash+location.search";
  };
  origSetInterval.call(window, function () {
    try {
      var now = Object.getOwnPropertyNames(Object.prototype);
      for (var i = 0; i < now.length; i++) {
        var k = now[i];
        if (protoKnown.indexOf(k) < 0) {
          var v = "";
          try { v = String(Object.prototype[k]); } catch (e) {}
          var pk = provenance(k);
          var pv = provenance(v);
          if ((qhProvenance(pk) || qhProvenance(pv)) && pk !== "stored" && pv !== "stored" && pk !== "unknown" && pv !== "unknown") {
            record("Object.prototype", k + "=" + v);
          }
        }
      }
      protoKnown = now;
    } catch (e) {}
  }, 25);
  // webdatabase.executeSql (burp.Zcwh's client-side SQL sink) is not
  // wrapped: openDatabase is gone from current Chromium.
  var cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
  if (cookieDesc && cookieDesc.set) {
    Object.defineProperty(Document.prototype, "cookie", {
      configurable: true,
      enumerable: cookieDesc.enumerable,
      get: cookieDesc.get,
      set: function (v) { record("document.cookie", v); return cookieDesc.set.call(this, v); }
    });
  }
  // Setter-heavy sinks (burp.Zcwh's data-manipulation and
  // link-manipulation families, plus setAttribute's per-attribute split).
  function wrapSetter(proto, prop, sink, only) {
    try {
      var d = Object.getOwnPropertyDescriptor(proto, prop);
      if (d && d.set && d.configurable) {
        Object.defineProperty(proto, prop, {
          configurable: true,
          enumerable: d.enumerable,
          get: d.get,
          set: function (v) {
            if (!only || only(this)) { record(sink, v); }
            return d.set.call(this, v);
          }
        });
      }
    } catch (e) {}
  }
  // Text written into an ordinary element is displayed, not run or sent:
  // only a script element's text is a sink (Burp's script.text and
  // script.textContent; BurpSy's safe twins all write textContent).
  function isScript(n) { return n && n.nodeName === "SCRIPT"; }
  wrapSetter(Node.prototype, "textContent", "script.text", isScript);
  wrapSetter(HTMLElement.prototype, "innerText", "script.text", isScript);
  // Chromium gives script elements setters of their own (Trusted Types).
  wrapSetter(HTMLScriptElement.prototype, "textContent", "script.text");
  wrapSetter(HTMLScriptElement.prototype, "innerText", "script.text");
  wrapSetter(HTMLInputElement.prototype, "value", "input.value");
  wrapSetter(Document.prototype, "title", "document.title");
  wrapSetter(HTMLScriptElement.prototype, "text", "script.text");
  wrapSetter(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc");
  // File-handling APIs that take a path or name (Burp's root.getFile and
  // root.getDirectory sinks, and their origin-private file system
  // successors). Burp reaches these by static analysis only; here the call
  // itself is observed.
  // Chromium does not expose the legacy directory-entry interface by name:
  // its prototype is reachable only from a file system object, so it is
  // patched the first time webkitRequestFileSystem hands one over.
  try {
    var patchFsEntry = function (entry) {
      try {
        var proto = entry && Object.getPrototypeOf(entry);
        if (!proto || proto.__wpFsPatched) { return; }
        Object.defineProperty(proto, "__wpFsPatched", { value: true });
        if (typeof proto.getFile === "function") {
          var origGetFile = proto.getFile;
          proto.getFile = function (p) { record("FileSystemDirectoryEntry.getFile", p); return origGetFile.apply(this, arguments); };
        }
        if (typeof proto.getDirectory === "function") {
          var origGetDirectory = proto.getDirectory;
          proto.getDirectory = function (p) { record("FileSystemDirectoryEntry.getDirectory", p); return origGetDirectory.apply(this, arguments); };
        }
      } catch (e) {}
    };
    if (typeof window.webkitRequestFileSystem === "function") {
      var origRequestFs = window.webkitRequestFileSystem;
      window.webkitRequestFileSystem = function (type, size, ok, err) {
        return origRequestFs.call(window, type, size, function (fs) {
          patchFsEntry(fs && fs.root);
          if (typeof ok === "function") { ok(fs); }
        }, err);
      };
    }
  } catch (e) {}
  try {
    var fsHandle = window.FileSystemDirectoryHandle && window.FileSystemDirectoryHandle.prototype;
    if (fsHandle && typeof fsHandle.getFileHandle === "function") {
      var origGetFileHandle = fsHandle.getFileHandle;
      fsHandle.getFileHandle = function (p) { record("FileSystemDirectoryHandle.getFileHandle", p); return origGetFileHandle.apply(this, arguments); };
    }
    if (fsHandle && typeof fsHandle.getDirectoryHandle === "function") {
      var origGetDirectoryHandle = fsHandle.getDirectoryHandle;
      fsHandle.getDirectoryHandle = function (p) { record("FileSystemDirectoryHandle.getDirectoryHandle", p); return origGetDirectoryHandle.apply(this, arguments); };
    }
  } catch (e) {}
  wrapSetter(HTMLAnchorElement.prototype, "target", "anchor.target");
  wrapSetter(HTMLFormElement.prototype, "action", "form.action");
  wrapSetter(HTMLAnchorElement.prototype, "href", "anchor.href");
  wrapSetter(HTMLButtonElement.prototype, "formAction", "button.formaction");
  wrapSetter(HTMLInputElement.prototype, "formAction", "input.formaction");
  try {
    var wnd = Object.getOwnPropertyDescriptor(window, "name");
    if (wnd && wnd.set && wnd.configurable) {
      Object.defineProperty(window, "name", {
        configurable: true,
        enumerable: wnd.enumerable,
        get: wnd.get,
        set: function (v) { record("window.name", v); return wnd.set.call(window, v); }
      });
    }
  } catch (e) {}
  ["pushState", "replaceState"].forEach(function (name) {
    if (window.history && history[name]) {
      var origH = history[name];
      // the URL is the third argument; the state object is not a sink value
      history[name] = function (data, title, url) { if (url !== undefined) record("history." + name, url); return origH.apply(history, arguments); };
    }
  });
  if (Element.prototype.setAttribute) {
    var origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (n, v) {
      // Fires on every attribute set on the page: bail before building the
      // sink name unless the value can possibly hold the canary.
      if (provenance(String(v)) === null) { return origSetAttr.apply(this, arguments); }
      record("element.setAttribute." + String(n).toLowerCase(), v);
      return origSetAttr.apply(this, arguments);
    };
  }
  // jQuery sinks: jQuery loads after this script, so poll for it.
  // jQuery-dependent results are Tentative in burp.Zwf8.Zd; the jQuery.*
  // sink names carry that signal.
  // Every wrapper is tagged, so wrapping is idempotent per function: a
  // second jQuery copy assigned later gets its own wrappers, and a rerun
  // over an already wrapped copy changes nothing.
  function jqTag(f) { try { f.__wpJq = true; } catch (e) {} return f; }
  function jqWrapped(f) { return typeof f !== "function" || f.__wpJq === true; }
  // jQuery.parseJSON (JSON-injection family) and jQuery.parseXML (XPath
  // family) are statics on the constructor, not on jQuery.fn, so they are
  // wrapped independently of it. A static that is not there yet gets an
  // accessor that wraps it at assignment: a page that publishes the
  // constructor first and calls the parser in the same task is still seen.
  function jqWrapStatic(jq, name) {
    function wrap(orig) {
      if (jqWrapped(orig)) { return orig; }
      return jqTag(function (v) {
        record("jQuery." + name, v);
        var outer = jqDelegate;
        jqDelegate = jqDelegates[name] || null;
        try { return orig.apply(jq, arguments); } finally { jqDelegate = outer; }
      });
    }
    try {
      var desc = Object.getOwnPropertyDescriptor(jq, name);
      if (desc && (desc.get || desc.set)) { return; }
      if (desc) {
        if (!jqWrapped(desc.value)) { jq[name] = wrap(desc.value); }
        return;
      }
      var cur;
      Object.defineProperty(jq, name, {
        configurable: true,
        enumerable: true,
        get: function () { return cur; },
        set: function (v) { cur = wrap(v); }
      });
    } catch (e) {}
  }
  // Wrap the moment jQuery arrives, not on the next poll tick: a setter on
  // window.jQuery catches the assignment. The fast poll stays: jQuery.fn is
  // often attached a tick after the assignment, and some pages define the
  // property themselves.
  try {
    var jqVal = window.jQuery;
    Object.defineProperty(window, "jQuery", {
      configurable: true,
      enumerable: true,
      get: function () { return jqVal; },
      set: function (v) { jqVal = v; wrapJQuery(); }
    });
  } catch (e) {}
  function wrapJQuery() {
    var jq = window.jQuery;
    if (typeof jq !== "function") { return; }
    jqWrapStatic(jq, "parseJSON");
    jqWrapStatic(jq, "parseXML");
    if (!jq.fn) { return; }
    // jQuery(markup): the constructor builds DOM from a string, so markup
    // that is the receiver of appendTo / prependTo / insertBefore /
    // insertAfter / replaceAll is seen here (burp.Zcwh lists jQuery.init).
    // jQuery calls `new jQuery.fn.init(...)` and reads the property at call
    // time, so replacing it is enough; the prototype is kept.
    if (typeof jq.fn.init === "function" && !jqWrapped(jq.fn.init)) {
      var origInit = jq.fn.init;
      var init = jqTag(function (sel) {
        if (typeof sel === "string") { record("jQuery.init", sel); }
        return origInit.apply(this, arguments);
      });
      init.prototype = origInit.prototype;
      jq.fn.init = init;
    }
    ["html", "append", "prepend", "before", "after", "wrap", "wrapAll", "wrapInner", "replaceWith"].forEach(function (m) {
      var wrapFn = function (orig) {
        if (jqWrapped(orig)) { return orig; }
        return jqTag(function (v) { record("jQuery." + m, v); return orig.apply(this, arguments); });
      };
      if (!jqWrapped(jq.fn[m])) {
        jq.fn[m] = wrapFn(jq.fn[m]);
        return;
      }
      // Not there yet (a plugin or a late build step adds it): an accessor
      // wraps it when it is assigned, so a call in the same task is seen
      // without waiting for the next poll.
      try {
        if (typeof jq.fn[m] === "undefined" && !Object.getOwnPropertyDescriptor(jq.fn, m)) {
          var late;
          Object.defineProperty(jq.fn, m, {
            configurable: true,
            enumerable: true,
            get: function () { return late; },
            set: function (v) { late = wrapFn(v); }
          });
        }
      } catch (e) {}
    });
    if (!jqWrapped(jq.parseHTML)) {
      var origPh = jq.parseHTML;
      jq.parseHTML = jqTag(function (v) { record("jQuery.parseHTML", v); return origPh.apply(jq, arguments); });
    }
    if (!jqWrapped(jq.globalEval)) {
      var origGe = jq.globalEval;
      jq.globalEval = jqTag(function (v) { record("jQuery.globalEval", v); return origGe.apply(jq, arguments); });
    }
    ["attr", "prop"].forEach(function (m) {
      if (!jqWrapped(jq.fn[m])) {
        var orig = jq.fn[m];
        jq.fn[m] = jqTag(function (n, v) { record("jQuery." + m + "." + String(n).toLowerCase(), v); return orig.apply(this, arguments); });
      }
    });
  }
  // The poll never stops: members attached after the constructor (or a
  // later jQuery copy on a page that defines the property itself) are
  // wrapped on the next tick. A tick over a fully wrapped copy is a few
  // property reads.
  origSetInterval.call(window, wrapJQuery, 25);
  // webdatabase.executeSql (burp.Zcwh's client-side SQL sink) is not
  // wrapped: openDatabase is gone from current Chromium.
  // Constructors need Reflect.construct (`new` semantics).
  if (typeof WebSocket === "function") {
    var OrigWs = window.WebSocket;
    window.WebSocket = function (u) { record("websocket", u); return Reflect.construct(OrigWs, arguments); };
    window.WebSocket.prototype = OrigWs.prototype;
    // pages read the readyState constants off the constructor
    ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (k) { window.WebSocket[k] = OrigWs[k]; });
  }
  if (typeof RegExp === "function") {
    // A proxy, not a function: pages read RegExp.$1 and the other members
    // of the last match, which change all the time, call RegExp.escape, and
    // extend the class. The real constructor, not the proxy, is the
    // receiver of its own accessors.
    var proxyRe = new Proxy(window.RegExp, {
      construct: function (re, args, nt) { record("RegExp", args[0]); return Reflect.construct(re, args, nt); },
      apply: function (re, self, args) { record("RegExp", args[0]); return Reflect.apply(re, self, args); },
      get: function (re, k, r) { return Reflect.get(re, k, r === proxyRe ? re : r); },
      set: function (re, k, v, r) { return Reflect.set(re, k, v, r === proxyRe ? re : r); }
    });
    window.RegExp = proxyRe;
  }
  if (typeof XMLHttpRequest === "function" && XMLHttpRequest.prototype.open) {
    var origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (m, u) {
      record("xhr.open.url", String(u));
      return origOpen.apply(this, arguments);
    };
  }
  if (typeof XMLHttpRequest === "function" && XMLHttpRequest.prototype.setRequestHeader) {
    var origSrh = XMLHttpRequest.prototype.setRequestHeader;
    XMLHttpRequest.prototype.setRequestHeader = function (n, v) {
      record("xhr.setRequestHeader.name", n);
      record("xhr.setRequestHeader.value", v);
      return origSrh.apply(this, arguments);
    };
  }
  // (writable, configurable) property of the window instance, not
  // Window.prototype. Objects are stringified so a canary nested in the
  // message still shows up.
  try {
    var origPM = window.postMessage;
    window.postMessage = function (message) {
      try {
        var mv = typeof message === "string" ? message : JSON.stringify(message);
        // The page URL itself is not controllable data entering a message:
        // iframe resize, analytics and auth flows post location.href, and
        // the probe URL always carries the canary.
        if (mv !== String(location.href)) {
          record("postMessage", mv);
        }
      } catch (e) {}
      return origPM.apply(this, arguments);
    };
  } catch (e) {}
})();
"#;

/// The first `[...]` group's content, the token slot of the qs-style
/// probe payloads.
fn bracket_token(s: &str) -> Option<&str> {
    let i = s.find('[')? + 1;
    let j = s[i..].find(']')? + i;
    (j > i).then(|| &s[i..j])
}

/// The query payload's token in a probe URL. The payload is appended last,
/// so a bracket in the page's own query (`?filter[x]=1`) is not read as it.
fn query_token(url: &str) -> Option<&str> {
    let (_, query) = url.split_once('?')?;
    bracket_token(&query[query.rfind("__proto__[")?..])
}

/// The instrumentation with both probe tokens substituted. TOKEN (from
/// `canary`) marks the fragment payload; QTOKEN marks the query payload
/// and is read back out of the probe URL's query string. A probe whose
/// URL carries no query payload reuses the fragment token for both, and
/// attribution then reports "unknown" rather than guessing a source.
pub fn dom_instrument_js(url: &str, canary: &str, stored: &str) -> String {
    let fragment_token = bracket_token(canary).unwrap_or(canary).to_string();
    let query_token = query_token(url).unwrap_or(&fragment_token).to_string();
    DOM_INSTRUMENT_JS
        .replace("%MAX_HITS%", &MAX_DOM_HITS.to_string())
        .replace("%CANARY%", canary)
        .replace("%CANARY2%", &query_token)
        .replace("%CANARY3%", stored)
        .replace("%CANARY4%", &seeded_token("wn", &fragment_token))
        .replace("%CANARY5%", &seeded_token("rf", &fragment_token))
}

/// The token seeded into `window.name` ("wn") or the Referer ("rf") for a
/// probe. It is the fragment token reversed behind a prefix: derived, so
/// the confirmation step can recompute it, and never containing the
/// fragment token itself, so the two sources cannot be confused.
fn seeded_token(prefix: &str, fragment_token: &str) -> String {
    let reversed: String = fragment_token.chars().rev().collect();
    if reversed == fragment_token {
        // A palindrome would read as the fragment token; seed nothing.
        return String::new();
    }
    format!("{prefix}{reversed}")
}

/// R-13 option (b) vertical slice: navigate to `url` with `#{canary}` in a
/// headless browser (locked to the target host, like the crawl) and
/// return the source-to-sink hits the instrumentation recorded. The page's
/// browser context is gone afterwards on every path, and the browser with
/// its profile once no page uses it.
pub struct DomProbeResult {
    pub hits: Vec<DomHit>,
    pub document_response: Option<Vec<u8>>,
    /// The page's rendered text (`innerText`, at most 200,000 characters)
    /// when the watch finished cleanly.
    pub rendered_text: Option<String>,
    pub complete: bool,
    pub cancelled: bool,
    /// The browser ended while the page was watched, maybe because of
    /// another page: the page is worth another load.
    pub browser_lost: bool,
    pub diagnostic: String,
}

pub use crate::dom_browser::DomProbeError;

#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
pub fn dom_analysis_probe(
    shared: &Arc<Shared>,
    url: &str,
    canary: &str,
    template: &str,
    host: &str,
    port: u16,
    https: bool,
    stored: &str,
    submit: impl FnOnce() -> Result<(), String>,
) -> Result<DomProbeResult, DomProbeError> {
    dom_probe_with_binary(
        shared,
        url,
        canary,
        template,
        host,
        port,
        https,
        stored,
        submit,
        webprobe_support::paths::chromium()
            .map(|p| p.display().to_string())
            .map_err(|e| e.to_string()),
    )
}

/// Count and attempt the optional stored-variant request. An empty token means
/// the variant is disabled: do not call its sender or consume the per-probe
/// intercepted-request budget for a request that will not be sent.
fn submit_dom_stored_variant(
    route: &mut DomRoute,
    stored: &str,
    submit: impl FnOnce() -> Result<(), String>,
) -> Result<(), DomProbeError> {
    if stored.is_empty() {
        return Ok(());
    }
    route.sent += 1;
    submit().map_err(DomProbeError::Submit)
}

/// An empty page in a new context of the browser for `host`. When the browser
/// ends under it, once more in the next one.
/// Keeps the DOM checks' browser open while this lives, so that pages loaded
/// one after another do not each start it. `None` without a browser.
pub fn dom_browser_hold(shared: &Arc<Shared>, host: &str) -> Option<Box<dyn std::any::Any + Send>> {
    let bin = chromium_binary()?;
    let browser =
        crate::dom_browser::DomBrowser::of(shared, std::path::Path::new(&bin), host).ok()?;
    Some(Box::new(browser))
}

fn dom_page(
    shared: &Arc<Shared>,
    bin: &std::path::Path,
    host: &str,
) -> Result<(Arc<crate::dom_browser::DomBrowser>, Cdp), DomProbeError> {
    let mut again = true;
    loop {
        let browser = crate::dom_browser::DomBrowser::of(shared, bin, host)?;
        let page = (|| -> Result<Cdp, CdpError> {
            let mut cdp = Cdp::connect(browser.endpoint())?;
            // The context goes when this connection is closed.
            let context = cdp.call(
                "Target.createBrowserContext",
                serde_json::json!({"disposeOnDetach": true}),
            )?;
            cdp.attach_page(serde_json::json!({
                "url": "about:blank",
                "browserContextId": context["browserContextId"],
                "newWindow": true,
            }))?;
            Ok(cdp)
        })();
        match page {
            Ok(cdp) => return Ok((browser, cdp)),
            Err(_) if again && !browser.is_running() => again = false,
            Err(why) => return Err(why.into()),
        }
    }
}

/// How long a loaded page must have asked for nothing before it can count as
/// done.
const DOM_QUIET: std::time::Duration = std::time::Duration::from_millis(500);
/// How long a page is watched at most whose timers are overdue, or that the
/// browser owes an answer: the machine has not come to it.
const DOM_OVERDUE_ENDS: std::time::Duration = std::time::Duration::from_secs(15);
/// The end of a watch whatever the page does, such as load itself again.
const DOM_WATCH_ENDS: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether the page opened at `started` has been watched for long enough: it
/// has loaded and has nothing planned (`__wpDomLeft`), or its time is up. A
/// slow server does not use up a page's time.
fn watched_enough(
    cdp: &mut Cdp,
    started: std::time::Instant,
    dynamic: crate::scan_config::DynamicJs,
) -> bool {
    if started.elapsed() >= DOM_WATCH_ENDS {
        return true;
    }
    let answered = (cdp.dom_route.as_ref()).is_some_and(|r| r.document_response.is_some());
    if !answered || cdp.loaded_at < started {
        return cdp.last_net.max(started).elapsed() >= dynamic.longest_watch();
    }
    let loaded = cdp.loaded_at.elapsed();
    let time_is_up = loaded >= dynamic.longest_watch();
    if !time_is_up && loaded.min(cdp.last_net.elapsed()) < DOM_QUIET {
        return false;
    }
    let left = eval_json::<(f64, bool, bool)>(cdp, "JSON.stringify(window.__wpDomLeft())");
    match left {
        // The user's own limit holds for a busy machine too.
        Some((_, _, true)) if time_is_up => {
            loaded >= DOM_OVERDUE_ENDS.min(std::time::Duration::from_secs(dynamic.seconds))
        }
        _ if time_is_up => true,
        // What a frame has planned is not known here.
        Some((left, frames, _)) => left <= 0.0 && (!frames || loaded >= dynamic.watch()),
        None => false,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
fn dom_probe_with_binary(
    shared: &Arc<Shared>,
    url: &str,
    canary: &str,
    template: &str,
    host: &str,
    port: u16,
    https: bool,
    stored: &str,
    submit: impl FnOnce() -> Result<(), String>,
    binary: Result<String, String>,
) -> Result<DomProbeResult, DomProbeError> {
    // Run budget first: over-budget probes fail closed without spawning
    // a browser, and concurrent callers wait for a browser slot.
    let budget = &shared.scan_dedup().dom_budget;
    if !budget.spend_probe() {
        return Err(DomProbeError::BudgetSpent);
    }
    let stop = shared.clone();
    let _permit = budget
        .acquire_browser(&move || stop.scan.run().stop.load(Ordering::SeqCst))
        .ok_or(DomProbeError::StoppedWaitingForBrowser)?;
    let bin = binary.map_err(DomProbeError::Binary)?;
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or("");
    let target_host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest).to_string()
    } else {
        authority
            .rsplit_once(':')
            .map(|x| x.0)
            .unwrap_or(authority)
            .to_string()
    };
    let (browser, mut cdp) = dom_page(shared, std::path::Path::new(&bin), &target_host)?;
    if shared.scan.run().stop.load(Ordering::SeqCst) {
        return Err(DomProbeError::Stopped);
    }
    cdp.dom_route = Some(DomRoute {
        shared: shared.clone(),
        origin: origin_of(url).ok_or(DomProbeError::InvalidOrigin)?,
        host: host.into(),
        port,
        https,
        template: template.into(),
        sent: 0,
        document_url: url.split('#').next().unwrap_or(url).into(),
        document_response: None,
        pages: page_rules(shared, url),
    });
    enable_page(shared, &mut cdp)?;
    cdp.call(
        "Network.setBypassServiceWorker",
        serde_json::json!({"bypass":true}),
    )?;
    cdp.call(
        "Network.setBlockedURLs",
        serde_json::json!({"urls":["ws://*","wss://*","ftp://*"]}),
    )?;
    cdp.call(
        "Fetch.enable",
        serde_json::json!({"patterns":[{"urlPattern":"*","requestStage":"Request"}]}),
    )?;
    cdp.call(
        "Page.addScriptToEvaluateOnNewDocument",
        serde_json::json!({"source": dom_instrument_js(url, canary, stored)}),
    )?;
    if shared.scan.run().stop.load(Ordering::SeqCst) {
        return Err(DomProbeError::StoppedBeforeStored);
    }
    // Count an optional stored submission against the same per-probe
    // request budget. With an empty token the variant is disabled, so
    // neither a request nor a budget unit is consumed.
    submit_dom_stored_variant(
        cdp.dom_route.as_mut().expect("DOM route installed"),
        stored,
        submit,
    )?;
    if shared.scan.run().stop.load(Ordering::SeqCst) {
        return Err(DomProbeError::StoppedBeforeNavigation);
    }
    // A URL that names a hash route (`#/…`, `#!…`) already carries its
    // payload in the route's values; replacing the fragment would leave the
    // route.
    let target = match url.split_once('#') {
        Some((_, route)) if route.starts_with(['/', '!']) => url.to_string(),
        Some((base, _)) => format!("{base}#{canary}"),
        None => format!("{url}#{canary}"),
    };
    let started = std::time::Instant::now();
    cdp.call(
        "Page.navigate",
        serde_json::json!({
            "url": target,
            // A same-origin Referer carrying its own token, so a page
            // that reads document.referrer into a sink is attributed.
            "referrer": format!(
                "{}/?{}",
                origin_of(url).unwrap_or_default(),
                seeded_token("rf", bracket_token(canary).unwrap_or(canary))
            ),
        }),
    )?;
    // Snapshot evidence while running. If later evaluation fails or stop
    // arrives, retain only the previously confirmed bounded snapshot.
    let mut hits = Vec::<DomHit>::new();
    let mut evaluation_failed = false;
    // scanner.javascript_analysis.max_dynamic_time_per_item caps the
    // watch.
    let dynamic = crate::scan_config::run_config(shared).lock().dynamic_js;
    let mut enough = false;
    loop {
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        if !enough {
            cdp.pump(100);
        }
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            break;
        }
        match eval_json::<Vec<DomHit>>(&mut cdp, "JSON.stringify(window.__wpDomHits || [])") {
            Some(snapshot) => {
                let hash = bracket_token(canary).unwrap_or(canary);
                let query = query_token(url).unwrap_or(hash);
                dom_merge_confirmed_hits(
                    &mut hits,
                    snapshot,
                    &origin_of(url).unwrap_or_default(),
                    hash,
                    query,
                    stored,
                );
            }
            None => {
                evaluation_failed = true;
                break;
            }
        }
        // What the page did since the hits were read, while it was asked what it
        // has left, is in one more look.
        if enough {
            break;
        }
        enough = watched_enough(&mut cdp, started, dynamic);
    }
    let cancelled = shared.scan.run().stop.load(Ordering::SeqCst);
    let rendered_text = if cancelled || evaluation_failed {
        None
    } else {
        eval_json::<String>(
            &mut cdp,
            "JSON.stringify(String(((document.body || document.documentElement || {}).innerText) || '').slice(0, 200000))",
        )
    };
    let response = cdp
        .dom_route
        .as_ref()
        .and_then(|r| r.document_response.clone());
    // Without a navigation response, provenance confirmation is unfinished.
    if response.is_none() {
        hits.clear();
    }
    let complete = !cancelled && !evaluation_failed && response.is_some();
    let diagnostic = if cancelled {
        "cancelled; retained only independently confirmed hit snapshot"
    } else if evaluation_failed {
        "browser evaluation failed; retained only confirmed prior snapshot"
    } else if response.is_none() {
        "navigation response unavailable; unconfirmed hits withheld"
    } else {
        ""
    }
    .to_string();
    Ok(DomProbeResult {
        hits,
        document_response: response,
        rendered_text,
        complete,
        cancelled,
        // A page of another host's checks, or the machine, can take the
        // shared browser down under this one.
        browser_lost: !complete && !cancelled && !browser.is_running(),
        diagnostic,
    })
}

#[cfg(test)]
mod dom_route_tests {
    use super::*;

    #[test]
    fn disabled_stored_variant_does_not_send_or_spend_request_budget() {
        let mut route = DomRoute {
            shared: Shared::new(),
            origin: "http://127.0.0.1".into(),
            host: "127.0.0.1".into(),
            port: 80,
            https: false,
            template: String::new(),
            sent: 0,
            document_url: String::new(),
            document_response: None,
            pages: Default::default(),
        };
        let calls = std::sync::atomic::AtomicUsize::new(0);
        submit_dom_stored_variant(&mut route, "", || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(route.sent, 0);

        submit_dom_stored_variant(&mut route, "stored-token", || {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(route.sent, 1);
    }

    #[test]
    fn dom_denied_admission_never_submits_or_opens_target_connection() {
        use std::sync::atomic::AtomicUsize;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/");
        for mode in ["budget", "missing", "cancelled", "broken"] {
            let shared = Shared::new();
            if mode == "budget" {
                let state = shared.scan_dedup();
                for _ in 0..webprobe_support::dedup::DOM_MAX_PROBES_PER_RUN {
                    assert!(state.dom_budget.spend_probe());
                }
            }
            if mode == "cancelled" {
                shared.scan.run().stop.store(true, Ordering::SeqCst);
            }
            let calls = AtomicUsize::new(0);
            let binary = if mode == "missing" {
                Err("no browser".into())
            } else {
                Ok("/definitely/missing/chromium".into())
            };
            let result = dom_probe_with_binary(
                &shared,
                &url,
                "token",
                "",
                "127.0.0.1",
                port,
                false,
                "stored",
                || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                binary,
            );
            assert!(result.is_err(), "{mode}");
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{mode}");
            assert!(
                listener.accept().is_err(),
                "unexpected target egress: {mode}"
            );
        }
    }

    #[test]
    fn dom_cancellation_after_admitted_submission_prevents_navigation() {
        if chromium_binary().is_none() {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Shared::new();
        let result = dom_analysis_probe(
            &shared,
            &format!("http://127.0.0.1:{port}/"),
            "token",
            "",
            "127.0.0.1",
            port,
            false,
            "stored",
            || {
                shared.scan.run().stop.store(true, Ordering::SeqCst);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(
            listener.accept().is_err(),
            "navigation must not start after stop"
        );
    }

    /// #2197: pages tested at once share one browser and nothing else.
    #[test]
    fn dom_probes_of_a_host_share_a_browser_but_no_cookies_against_live_browser() {
        use std::io::{Read, Write};
        if chromium_binary().is_none() {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let _ = stream.read(&mut [0; 4096]);
                    // Only a page without another page's cookie has the flaw.
                    let body = "<body><script>if (!document.cookie) { \
                        document.cookie = 'seen=1; path=/'; \
                        document.body.innerHTML = decodeURIComponent(location.hash); }</script>";
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        let shared = Shared::in_memory();
        let bin = &webprobe_support::paths::chromium().unwrap();
        let browser = crate::dom_browser::DomBrowser::of(&shared, bin, "127.0.0.1").unwrap();
        std::thread::scope(|threads| {
            for page in 0..4 {
                let shared = &shared;
                threads.spawn(move || {
                    let probe = dom_analysis_probe(
                        shared,
                        &format!("http://127.0.0.1:{port}/{page}?q=[qtoken{page}]"),
                        &format!("[htoken{page}]"),
                        "",
                        "127.0.0.1",
                        port,
                        false,
                        "",
                        || Ok(()),
                    )
                    .unwrap();
                    assert!(
                        probe.complete && !probe.browser_lost,
                        "{}",
                        probe.diagnostic
                    );
                    assert!(!probe.hits.is_empty(), "page {page} saw another's cookie");
                });
            }
        });
        let same = crate::dom_browser::DomBrowser::of(&shared, bin, "127.0.0.1").unwrap();
        assert!(Arc::ptr_eq(&browser, &same), "the pages used this browser");
        // One that ended is replaced.
        browser.end();
        let next = crate::dom_browser::DomBrowser::of(&shared, bin, "127.0.0.1").unwrap();
        assert!(!Arc::ptr_eq(&browser, &next) && next.is_running());
        // One that ends before the page is opened is told from other failures,
        // so that the page can be loaded again.
        let ended = dom_analysis_probe(
            &shared,
            &format!("http://127.0.0.1:{port}/?q=[qtoken]"),
            "[htoken]",
            "",
            "127.0.0.1",
            port,
            false,
            "stored",
            || {
                next.end();
                Ok(())
            },
        );
        assert!(ended.is_err_and(|why| why.browser_ended()));
    }

    #[test]
    fn a_page_gets_scripts_of_other_hosts_when_allowed_once_and_without_the_session() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = [0; 4096];
            let n = stream.read(&mut raw).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Length: 3\r\nConnection: close\r\n\r\n1+1")
                .unwrap();
            String::from_utf8_lossy(&raw[..n]).into_owned()
        });
        let shared = Shared::new();
        let route = |other_hosts| DomRoute {
            shared: shared.clone(),
            origin: "http://target.test".into(),
            host: "target.test".into(),
            port: 80,
            https: false,
            template: "GET / HTTP/1.1\r\nCookie: sid=1\r\nUser-Agent: Acme\r\n\r\n".into(),
            sent: 0,
            document_url: String::new(),
            document_response: None,
            pages: crate::crawl_confine::PageRules {
                other_hosts,
                ..Default::default()
            },
        };
        let asks = |kind: &str, method: &str| {
            serde_json::json!({"requestId": "r", "resourceType": kind, "request": {
                "url": format!("http://127.0.0.1:{port}/lib.js?v=2"), "method": method, "headers": {}
            }})
        };
        assert_eq!(
            route(false).reply(&asks("Script", "GET")).0,
            "Fetch.failRequest"
        );
        for (kind, method) in [("XHR", "GET"), ("Document", "GET"), ("Script", "POST")] {
            assert_eq!(
                route(true).reply(&asks(kind, method)).0,
                "Fetch.failRequest"
            );
        }
        // The server answers one request; the second probe gets the kept one.
        for sent in [1, 0] {
            let mut route = route(true);
            let (method, params) = route.reply(&asks("Script", "GET"));
            assert_eq!(method, "Fetch.fulfillRequest");
            assert_eq!(params["body"], "MSsx");
            assert_eq!(route.sent, sent);
        }
        let request = server.join().unwrap();
        assert!(
            request.starts_with("GET /lib.js?v=2 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.contains("User-Agent: Acme\r\n"), "{request}");
        assert!(!request.contains("Cookie"), "{request}");
    }

    #[test]
    fn dom_retained_head_drops_unfulfilled_oversized_upstream_headers() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = [0; 4096];
            let _ = stream.read(&mut raw);
            let huge = "x".repeat(DOM_MAX_FULFILL_HEADERS + 1024);
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Oversized: {huge}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
        });
        let url = format!("http://127.0.0.1:{port}/");
        let mut route = DomRoute {
            shared: Shared::new(),
            origin: url.trim_end_matches('/').into(),
            host: "127.0.0.1".into(),
            port,
            https: false,
            template: String::new(),
            sent: 0,
            document_url: url.clone(),
            document_response: None,
            pages: Default::default(),
        };
        let (method, params) = route.reply(&serde_json::json!({"requestId":"head",
            "resourceType":"Document","request":{"url":url,"method":"GET","headers":{}}}));
        server.join().unwrap();
        assert_eq!(method, "Fetch.fulfillRequest");
        let evidence = route.document_response.unwrap();
        assert!(evidence.len() < DOM_MAX_FULFILL_HEADERS + 1024);
        assert!(!String::from_utf8_lossy(&evidence).contains("X-Oversized"));
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD
            .decode(params["body"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            evidence,
            dom_fulfilled_evidence(200, params["responseHeaders"].as_array().unwrap(), &body)
        );
    }

    #[test]
    fn dom_retained_response_is_fulfilled_status_headers_and_body() {
        let headers = vec![
            serde_json::json!({"name":"Content-Type","value":"text/html"}),
            serde_json::json!({"name":"Content-Security-Policy","value":"worker-src 'none'"}),
        ];
        let evidence = dom_fulfilled_evidence(201, &headers, b"<script>probe</script>");
        let text = String::from_utf8(evidence).unwrap();
        assert_eq!(
            text,
            "HTTP/1.1 201\r\nContent-Type: text/html\r\nContent-Security-Policy: worker-src 'none'\r\nContent-Length: 22\r\n\r\n<script>probe</script>"
        );
        assert!(!text.contains("Transfer-Encoding"));
    }

    #[test]
    fn dom_confirmed_union_survives_successful_shorter_and_empty_snapshots() {
        let make = |sink: &str| DomHit {
            source: "location.hash".into(),
            sink: sink.into(),
            source_value: "hash".into(),
            sink_value: "hash".into(),
            page_url: "http://h/".into(),
        };
        let mut hits = Vec::new();
        dom_merge_confirmed_hits(
            &mut hits,
            [make("document.write"), make("document.cookie")],
            "http://h",
            "hash",
            "query",
            "stored",
        );
        dom_merge_confirmed_hits(
            &mut hits,
            [make("document.write")],
            "http://h",
            "hash",
            "query",
            "stored",
        );
        dom_merge_confirmed_hits(&mut hits, Vec::new(), "http://h", "hash", "query", "stored");
        assert_eq!(
            hits.len(),
            2,
            "shorter/empty successful evaluations must not erase proof"
        );
        for _ in 0..60 {
            dom_merge_confirmed_hits(
                &mut hits,
                [make("document.write")],
                "http://h",
                "hash",
                "query",
                "stored",
            );
        }
        assert_eq!(hits.len(), 2, "stable-field dedup");
        for n in 0..MAX_DOM_HITS + 10 {
            dom_merge_confirmed_hits(
                &mut hits,
                [make(&format!("sink{n}"))],
                "http://h",
                "hash",
                "query",
                "stored",
            );
        }
        assert_eq!(hits.len(), MAX_DOM_HITS, "bounded union");
    }

    #[test]
    fn dom_unconfirmed_snapshot_is_withheld_on_failure() {
        let hit = DomHit {
            source: "".into(),
            sink: "document.write".into(),
            source_value: "hash".into(),
            sink_value: "hash".into(),
            page_url: "http://h/".into(),
        };
        assert!(!dom_confirmed_hit(
            &hit, "http://h", "hash", "query", "stored"
        ));
        let mut hit = hit;
        hit.source = "location.search".into();
        assert!(!dom_confirmed_hit(
            &hit, "http://h", "hash", "query", "stored"
        ));
        hit.source = "location.hash".into();
        assert!(dom_confirmed_hit(
            &hit, "http://h", "hash", "query", "stored"
        ));
    }

    /// Serve one page to the probe's browser and stop the scan once the
    /// probe has read a snapshot holding a hit for every sink in `sinks`.
    ///
    /// Not after a fixed delay: a slow machine needs longer than any
    /// delay that still falls inside the probe's run. Once the hits are
    /// recorded, a watcher in the page hooks the hit list's `toJSON`.
    /// Only the probe's `JSON.stringify(window.__wpDomHits)` calls it, and
    /// from there the page asks for `/done`, on which the scan is stopped.
    /// If that never comes the scan is stopped after 30 seconds and the
    /// test's own assertions report what was missing.
    fn serve_and_stop_once_probe_saw(
        l: std::net::TcpListener,
        stop: Arc<Shared>,
        page_script: &'static str,
        sinks: &'static [&'static str],
    ) -> std::thread::JoinHandle<()> {
        use std::io::{Read, Write};
        std::thread::spawn(move || {
            l.set_nonblocking(true).unwrap();
            let give_up = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let wanted = serde_json::to_string(sinks).unwrap();
            let body = format!(
                "<html><head><link rel='icon' href='data:,'><script>setInterval(function(){{var want={wanted},h=window.__wpDomHits||[],seen=Object.create(null);for(var i=0;i<h.length;i++)seen[h[i].sink]=1;for(var j=0;j<want.length;j++)if(!seen[want[j]])return;if(!h.toJSON)h.toJSON=function(){{if(!window.__wpAsked){{window.__wpAsked=1;new Image().src='/done';}}return Array.prototype.slice.call(this);}};}},20);</script></head><script>{page_script}</script></html>"
            );
            while std::time::Instant::now() < give_up {
                let Ok((mut stream, _)) = l.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut raw = [0; 4096];
                let n = stream.read(&mut raw).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                if raw[..n].starts_with(b"GET /done") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    break;
                }
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
            stop.scan.run().stop.store(true, Ordering::SeqCst);
        })
    }

    /// The paths a test site was asked for, with when.
    type Visits = Arc<webprobe_support::sync::Mutex<Vec<(String, std::time::Instant)>>>;

    /// A site of HTML pages, "/" first; its port and visits.
    fn page_site(pages: &'static [(&'static str, &'static str)]) -> (u16, Visits) {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let log = got.clone();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut lines = std::io::BufReader::new(s.try_clone().unwrap()).lines();
                    let Some(Ok(first)) = lines.next() else {
                        return;
                    };
                    while lines.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
                    let path = first.split(' ').nth(1).unwrap_or_default().to_string();
                    let page = pages.iter().find(|(p, _)| *p == path);
                    log.lock().push((path, std::time::Instant::now()));
                    let (status, body) = page.map_or(("404 Not Found", ""), |p| ("200 OK", p.1));
                    let _ = write!(
                        s,
                        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        (port, got)
    }

    /// #1829: a page that opens dialogs is crawled like any other, and so is
    /// what it links to.
    #[test]
    fn a_page_with_dialogs_does_not_hold_the_browser_crawl_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        let (port, got) = page_site(&[
            (
                "/",
                "<a href=/second>second</a><script>alert(1);\
                 if (!confirm('go on?')) fetch('/dismissed');\
                 window.onbeforeunload = () => 'stay?';</script>",
            ),
            (
                "/second",
                "<button onclick=\"prompt('name'); fetch('/clicked')\">Name</button>",
            ),
        ]);
        let shared = Shared::in_memory();
        browser_crawl_with(&shared, &format!("http://127.0.0.1:{port}/"), false).unwrap();
        let requests = got.lock().clone();
        for wanted in ["/", "/dismissed", "/second", "/clicked"] {
            assert!(
                requests.iter().any(|(path, _)| path == wanted),
                "{wanted}: {requests:?}"
            );
        }
        let first = requests.iter().find(|(p, _)| p == "/").unwrap().1;
        let second = requests.iter().find(|(p, _)| p == "/second").unwrap().1;
        // Unanswered, each dialog cost four calls of 30 s.
        assert!(
            second - first < std::time::Duration::from_secs(25),
            "{:?}",
            second - first
        );
    }

    /// #1828: the browser's requests go where the network settings send
    /// everything else, and a crawl that reached nothing says so.
    #[test]
    fn a_browser_crawl_uses_the_upstream_proxy_and_host_overrides_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        let crawl = |shared: &Arc<Shared>, url: &str| browser_crawl_with(shared, url, false);
        // The upstream proxy answers for a name only it knows.
        let (proxy, asked) = page_site(&[
            ("http://shop.test:80/", "<a href=/second>second</a>"),
            (
                "http://shop.test:80/second",
                "<script>fetch('/api')</script>",
            ),
        ]);
        let shared = Shared::in_memory();
        *shared.egress.upstream.lock() = webprobe_upstream::upstream::UpstreamConfig {
            kind: webprobe_upstream::upstream::UpstreamKind::Http,
            host: "127.0.0.1".into(),
            port: proxy.to_string(),
            ..Default::default()
        };
        crawl(&shared, "http://shop.test/").unwrap();
        let requests = asked.lock().clone();
        for wanted in ["", "second", "api"] {
            let wanted = format!("http://shop.test:80/{wanted}");
            assert!(
                requests.iter().any(|(path, _)| *path == wanted),
                "{wanted}: {requests:?}"
            );
        }

        let (port, asked) = page_site(&[("/", "<script>fetch('/api')</script>")]);
        let url = format!("http://crawl-1828.test:{port}/");
        let shared = Shared::in_memory();
        let failed = crawl(&shared, &url).unwrap_err();
        assert!(failed.contains("not reached"), "{failed}");
        let mut rows = webprobe_support::dns::hostname_overrides();
        rows.push(webprobe_support::dns::HostnameOverride {
            enabled: true,
            hostname: "crawl-1828.test".into(),
            ip_address: "127.0.0.1".into(),
        });
        webprobe_support::dns::set_hostname_overrides(rows);
        let crawled = crawl(&shared, &url);
        let mut rows = webprobe_support::dns::hostname_overrides();
        rows.retain(|r| r.hostname != "crawl-1828.test");
        webprobe_support::dns::set_hostname_overrides(rows);
        crawled.unwrap();
        assert!(asked.lock().iter().any(|(path, _)| path == "/api"));
    }

    /// #1829: a script that never ends costs one time limit, not one for
    /// each command that follows.
    #[test]
    fn an_endless_script_is_stopped_after_one_time_limit_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        let (port, _got) = page_site(&[("/", "<script>for (;;) {}</script>")]);
        let folder = driven_browser::profile(driven_browser::Kind::Crawl, port);
        let dport = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let bin = chromium_binary().unwrap();
        let mut cmd = std::process::Command::new(&bin);
        cmd.args(webprobe_support::browser_sandbox::args_for(
            std::path::Path::new(&bin),
        ))
        .args([
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            &format!("--remote-debugging-port={dport}"),
            &format!("--user-data-dir={}", folder.display()),
            "about:blank",
        ]);
        let _browser = DrivenBrowser::start(cmd, folder).unwrap();
        let page = (0..100)
            .find_map(|_| {
                std::thread::sleep(std::time::Duration::from_millis(200));
                let list = crate::cdp::http_get_local(dport, "/json/list")?;
                let list: serde_json::Value = serde_json::from_str(&list).ok()?;
                list.as_array()?.iter().find(|t| t["type"] == "page")?["webSocketDebuggerUrl"]
                    .as_str()
                    .map(str::to_string)
            })
            .unwrap();
        let mut cdp = Cdp::connect(&page).unwrap();
        cdp.call("Page.enable", serde_json::json!({})).unwrap();
        cdp.call(
            "Page.navigate",
            serde_json::json!({"url": format!("http://127.0.0.1:{port}/")}),
        )
        .unwrap();
        cdp.pump(1000);
        let sum = serde_json::json!({"expression": "1 + 1", "returnByValue": true});
        let held = cdp.call("Runtime.evaluate", sum.clone());
        assert_eq!(held, Err(CdpError::Timeout("Runtime.evaluate".into())));
        // The stop may still take the first command after it.
        let t0 = std::time::Instant::now();
        let after = (0..5).find_map(|_| cdp.call("Runtime.evaluate", sum.clone()).ok());
        assert_eq!(after.unwrap()["result"]["value"], 2);
        assert!(t0.elapsed() < std::time::Duration::from_secs(10));
    }

    /// A site whose menu needs the session `sid=s3`: it links to a member
    /// page, a log-out, and a page the target scope excludes, and a button
    /// posts to the excluded part. Returns its port and the requests it got,
    /// "METHOD path signed-in|signed-out".
    fn member_site() -> (u16, Arc<webprobe_support::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let log = got.clone();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let log = log.clone();
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf) {
                            Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let head = String::from_utf8_lossy(&raw).into_owned();
                    let mut first = head.split(' ');
                    let (method, path) = (first.next().unwrap(), first.next().unwrap());
                    let member = head.lines().any(|l| {
                        l.to_ascii_lowercase().starts_with("cookie:") && l.contains("sid=s3")
                    });
                    log.lock().push(format!(
                        "{method} {path} {}",
                        if member { "signed-in" } else { "signed-out" }
                    ));
                    let page = match (path, member) {
                        ("/", true) => concat!(
                            "<a href=/members>members</a> <a href=/log-out.php?x=1>bye</a> ",
                            "<a href=/admin/users>admin</a> ",
                            "<button onclick=\"fetch('/admin/wipe',{method:'POST'})\">Wipe</button> ",
                            "<button onclick=\"fetch('/api/list')\">List</button>"
                        ),
                        ("/", false) => "please sign in",
                        ("/members", true) => "<a href=/members/2>next</a>",
                        _ => "ok",
                    };
                    let renew = if path == "/members/2" {
                        "Set-Cookie: csrf=new; Path=/\r\n"
                    } else {
                        ""
                    };
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{renew}Content-Length: {}\r\nConnection: close\r\n\r\n{page}",
                            page.len()
                        )
                        .as_bytes(),
                    );
                });
            }
        });
        (port, got)
    }

    /// #1665: the browser crawl carries the scan's session, and with it
    /// sends nothing to a URL the scope excludes or one that logs out, not
    /// even from a clicked control.
    #[test]
    fn a_signed_in_browser_crawl_stays_in_the_session_and_in_scope_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        let (port, got) = member_site();
        let shared = Shared::in_memory();
        *shared.scope.lock() = crate::net::ScopeRules::new(vec![crate::net::ScopeRule {
            include: false,
            ..crate::net::ScopeRule::include("http://127.0.0.1/admin", false)
        }]);
        crate::crawl_login::seed(&shared, "127.0.0.1", "sid=s3");
        let seen = browser_crawl(&shared, &format!("http://127.0.0.1:{port}/")).unwrap();
        let requests = got.lock().clone();
        for wanted in [
            "GET /members signed-in",
            "GET /members/2 signed-in",
            "GET /api/list signed-in",
        ] {
            assert!(
                requests.iter().any(|r| r == wanted),
                "{wanted}: {requests:?}"
            );
        }
        assert!(
            !requests
                .iter()
                .any(|r| r.contains("/admin") || r.contains("/log-out")),
            "{requests:?}"
        );
        assert!(
            !seen
                .iter()
                .any(|r| r.url.contains("/admin") || r.url.contains("/log-out")),
            "a refused request is not a crawl item"
        );
        let members = seen.iter().find(|r| r.url.ends_with("/members")).unwrap();
        let item = String::from_utf8(replay_seen(&shared, members).req_raw.to_vec()).unwrap();
        assert!(item.contains("sid=s3"), "{item}");
        assert!(
            item.contains("csrf=new"),
            "the renewed cookie is kept: {item}"
        );
    }

    /// Without a session the browser crawl sends no cookie; the project's
    /// cookie jar is a session when the Scanner uses the jar.
    #[test]
    fn the_cookie_jar_signs_the_browser_crawl_in_only_when_the_scanner_uses_it() {
        let shared = Shared::in_memory();
        let names = || -> Vec<String> {
            start_cookies(&shared, "http://app.test:8080/x")
                .into_iter()
                .map(|c| format!("{}={}", c.name, c.value))
                .collect()
        };
        assert!(names().is_empty());
        {
            let mut jar = shared.session.cookie_jar.lock();
            jar.set_cookie("app.test", "/", "sid=jar; Path=/", 0);
            jar.set_cookie("app.test", "/", "tls=1; Path=/; Secure", 0);
            jar.set_cookie("other.test", "/", "no=1; Path=/", 0);
        }
        assert_eq!(names(), ["sid=jar"]);
        crate::crawl_login::seed(&shared, "app.test", "sid=login; more=1");
        assert_eq!(
            names(),
            ["sid=login", "more=1"],
            "the scan's own session wins"
        );
        shared.session.cookie_jar.lock().apply_to.clear();
        crate::crawl_login::clear(&shared);
        assert!(names().is_empty());
    }

    #[test]
    fn a_host_only_cookie_is_given_to_the_browser_by_url() {
        let mut jar = webprobe_session::cookie_jar::CookieJar::default();
        jar.set_cookie("a.app.test", "/", "own=1; Path=/x", 0);
        jar.set_cookie(
            "a.app.test",
            "/",
            "wide=2; Domain=app.test; Path=/; Max-Age=60",
            0,
        );
        let v = set_cookies_params("https://a.app.test", &jar.cookies);
        assert_eq!(v["cookies"][0]["url"], "https://a.app.test/");
        assert_eq!(v["cookies"][0]["path"], "/x");
        assert!(v["cookies"][0].get("domain").is_none());
        assert_eq!(v["cookies"][1]["domain"], ".app.test");
        assert_eq!(v["cookies"][1]["expires"], 60);
        assert!(v["cookies"][1].get("url").is_none());
    }

    /// A link that appears only on the page a submitted form leads to is
    /// crawled.
    #[test]
    fn links_on_the_page_after_a_form_submission_are_crawled_against_live_browser() {
        use std::io::{Read, Write};
        if chromium_binary().is_none() {
            return;
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        // One thread per connection: the browser opens idle speculative
        // connections, and a serial server would sit on one until its read
        // timeout while the real request waits behind it.
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut s) = stream else { continue };
                std::thread::spawn(move || {
                    // Long enough for a speculative connection the browser
                    // opens early and uses much later.
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = s.read(&mut buf).unwrap_or(0);
                        raw.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&raw);
                        let done = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                            let length = head
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            body.len() >= length
                        });
                        if n == 0 || done {
                            break;
                        }
                    }
                    if raw.is_empty() {
                        // An unused speculative connection: nothing to answer.
                        return;
                    }
                    let head = String::from_utf8_lossy(&raw).into_owned();
                    let page = if head.starts_with("POST /comment") {
                        "<html><body>thanks <a href=\"/after\">see it</a></body></html>"
                    } else if head.starts_with("GET /after") {
                        "<html><body>the comment</body></html>"
                    } else if head.starts_with("GET / ") {
                        "<html><body><form method=\"POST\" action=\"/comment\"><input name=\"c\" value=\"hi\"><input type=\"submit\"></form></body></html>"
                    } else {
                        ""
                    };
                    let status = if page.is_empty() {
                        "404 Not Found"
                    } else {
                        "200 OK"
                    };
                    let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                        page.len()
                    )
                    .as_bytes(),
                );
                });
            }
        });
        let shared = Shared::new();
        let seen = browser_crawl(&shared, &format!("http://127.0.0.1:{port}/")).unwrap();
        let has = |method: &str, path: &str| {
            seen.iter()
                .any(|r| r.method == method && r.url.ends_with(path))
        };
        assert!(
            has("POST", "/comment"),
            "the form was not submitted; seen: {:?}",
            seen.iter()
                .map(|r| format!("{} {}", r.method, r.url))
                .collect::<Vec<_>>()
        );
        assert!(
            has("GET", "/after"),
            "seen: {:?}",
            seen.iter()
                .map(|r| format!("{} {}", r.method, r.url))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn dom_proven_hit_survives_later_cancellation_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let shared = Shared::new();
        let server = serve_and_stop_once_probe_saw(
            l,
            shared.clone(),
            "document.write(location.hash)",
            &["document.write"],
        );
        let result = dom_analysis_probe(
            &shared,
            &format!("http://127.0.0.1:{port}/?__proto__[query]=query"),
            "__proto__[hash]=hash",
            "",
            "127.0.0.1",
            port,
            false,
            "stored",
            || Ok(()),
        )
        .unwrap();
        server.join().unwrap();
        assert!(result.cancelled);
        assert!(!result.complete);
        assert!(
            !result.hits.is_empty(),
            "confirmed snapshot must survive cancellation"
        );
        assert!(result.diagnostic.contains("confirmed"));
    }

    /// A page is watched for as long as it has something planned, not longer.
    #[test]
    fn a_dom_probe_waits_for_what_the_page_planned_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        const SINK: &str = "document.body.innerHTML = decodeURIComponent(location.hash)";
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for mut stream in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut raw = [0; 4096];
                    let n = stream.read(&mut raw).unwrap_or(0);
                    let asked = String::from_utf8_lossy(&raw[..n]).to_string();
                    let script = match asked.split([' ', '?']).nth(1).unwrap_or_default() {
                        "/now" => SINK.to_string(),
                        "/timer" => format!("setTimeout(() => {{ {SINK} }}, 3500)"),
                        "/chain" => format!(
                            "setTimeout(() => fetch('/data').then(() => \
                             setTimeout(() => {{ {SINK} }}, 1200)), 1200)"
                        ),
                        // The timer is due while another one keeps the page busy.
                        "/late" => format!(
                            "setTimeout(() => {{ const end = performance.now() + 1500; \
                             while (performance.now() < end) {{}} }}, 600); \
                             setTimeout(() => {{ {SINK} }}, 700)"
                        ),
                        // Due within the five seconds, and run after them.
                        "/overdue" => format!(
                            "setTimeout(() => {{ const end = performance.now() + 2500; \
                             while (performance.now() < end) {{}} }}, 3900); \
                             setTimeout(() => {{ {SINK} }}, 4000)"
                        ),
                        "/files" => format!(
                            "const f = () => {{ {SINK} }}; \
                             if (window.webkitRequestFileSystem) {{ webkitRequestFileSystem(0, 1024, f, f); }} \
                             else {{ f(); }}"
                        ),
                        // One that was taken back is not waited for.
                        "/cleared" => {
                            format!("clearTimeout(setTimeout(() => {{}}, 4500)); {SINK}")
                        }
                        "/frames" => format!(
                            "let n = 0; const f = () => {{ if (++n < 60) requestAnimationFrame(f); \
                             else {{ {SINK} }} }}; requestAnimationFrame(f)"
                        ),
                        _ => String::new(),
                    };
                    let body = format!("<body><p>text</p><script>{script}</script></body>");
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        let shared = Shared::in_memory();
        let _browser = dom_browser_hold(&shared, "127.0.0.1");
        let mut quickest = std::time::Duration::MAX;
        let pages = [
            "now", "now", "timer", "chain", "late", "overdue", "files", "cleared", "frames",
        ];
        for page in pages {
            let started = std::time::Instant::now();
            let probe = dom_analysis_probe(
                &shared,
                &format!("http://127.0.0.1:{port}/{page}?__proto__[query]=query"),
                "__proto__[hash]=hash",
                "",
                "127.0.0.1",
                port,
                false,
                "",
                || Ok(()),
            )
            .unwrap();
            assert!(probe.complete, "{page}: {}", probe.diagnostic);
            assert!(
                (probe.hits.iter()).any(|h| h.sink == "element.innerHTML"),
                "{page}: {:?}",
                probe.hits
            );
            if page == "now" {
                quickest = quickest.min(started.elapsed());
            }
        }
        // Every page used to take more than five seconds.
        assert!(quickest < std::time::Duration::from_secs(4), "{quickest:?}");
    }

    #[test]
    fn dom_pollution_and_xss_survive_later_cancellation_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let shared = Shared::new();
        let server = serve_and_stop_once_probe_saw(
            l,
            shared.clone(),
            r#"var m=/__proto__\[([^\]]+)\]=(.*)/.exec(location.hash);if(m)Object.prototype[m[1]]=m[2];document.write(location.hash)"#,
            &["Object.prototype", "document.write"],
        );
        let result = dom_analysis_probe(
            &shared,
            &format!("http://127.0.0.1:{port}/?__proto__[query]=query"),
            "__proto__[hash]=hash",
            "",
            "127.0.0.1",
            port,
            false,
            "stored",
            || Ok(()),
        )
        .unwrap();
        server.join().unwrap();
        assert!(result.cancelled);
        assert!(!result.complete);
        for sink in ["Object.prototype", "document.write"] {
            assert!(
                result
                    .hits
                    .iter()
                    .any(|h| h.sink == sink && h.source == "location.hash"),
                "missing proven {sink}"
            );
        }
        assert!(result.diagnostic.contains("confirmed"));
    }

    #[test]
    fn window_name_and_referrer_are_attributed_sources_against_live_browser() {
        if chromium_binary().is_none() {
            return;
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let shared = Shared::new();
        let server = serve_and_stop_once_probe_saw(
            l,
            shared.clone(),
            "document.write(window.name);document.body.innerHTML=document.referrer;document.createElement('iframe').srcdoc=location.hash",
            &["document.write", "element.innerHTML", "iframe.srcdoc"],
        );
        let result = dom_analysis_probe(
            &shared,
            &format!("http://127.0.0.1:{port}/?__proto__[query]=query"),
            "__proto__[hash]=hash",
            "",
            "127.0.0.1",
            port,
            false,
            "stored",
            || Ok(()),
        )
        .unwrap();
        server.join().unwrap();
        for (sink, source) in [
            ("document.write", "window.name"),
            ("element.innerHTML", "document.referrer"),
            ("iframe.srcdoc", "location.hash"),
        ] {
            assert!(
                result
                    .hits
                    .iter()
                    .any(|h| h.sink == sink && h.source == source),
                "missing {source} -> {sink}: {:?}",
                result.hits
            );
        }
    }

    #[test]
    fn dom_bodyless_header_filter_preserves_session_not_framing() {
        for name in [
            "Connection",
            "Content-Length",
            "Transfer-Encoding",
            "Proxy-Authorization",
            "Proxy-Connection",
            "Keep-Alive",
            "TE",
            "Trailer",
            "Upgrade",
            "Expect",
            "Content-Type",
            "X-Remove",
        ] {
            assert!(!dom_safe_header(name, "value", "X-Remove"), "{name}");
        }
        for name in ["Cookie", "Authorization", "X-Session", "Accept-Language"] {
            assert!(dom_safe_header(name, "value", "X-Remove"), "{name}");
        }
        assert!(!dom_safe_header("X-Test", "value\r\nInjected: yes", ""));
    }

    #[test]
    fn dom_interception_blocks_unsafe_methods_and_wrong_origins_before_sending() {
        let mut route = DomRoute {
            shared: Shared::new(),
            origin: "http://127.0.0.1:1".into(),
            host: "127.0.0.1".into(),
            port: 1,
            https: false,
            template: String::new(),
            sent: 0,
            document_url: String::new(),
            document_response: None,
            pages: Default::default(),
        };
        for (method, url) in [
            ("POST", "http://127.0.0.1:1/"),
            ("PUT", "http://127.0.0.1:1/"),
            ("GET", "http://127.0.0.1:2/"),
            ("GET", "http://127.0.0.1.evil.invalid:1/"),
            ("GET", "https://127.0.0.1:1/"),
        ] {
            let event = serde_json::json!({"requestId":"test","request":{"url":url,"method":method,"headers":{}}});
            assert_eq!(route.reply(&event).0, "Fetch.failRequest");
        }
        assert_eq!(route.sent, 0);
        route.sent = DOM_MAX_REQUESTS_PER_PROBE;
        let event = serde_json::json!({"requestId":"budget","request":{"url":"http://127.0.0.1:1/","method":"GET","headers":{}}});
        assert_eq!(route.reply(&event).0, "Fetch.failRequest");
    }
}

#[cfg(test)]
mod cdp_error_tests {
    use super::*;

    /// A DevTools server that answers the first command with `reply`.
    fn server(reply: Option<serde_json::Value>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let Ok(mut ws) = tungstenite::accept(stream) else {
                return;
            };
            let Ok(message) = ws.read() else { return };
            let id = serde_json::from_str::<serde_json::Value>(&message.into_text().unwrap())
                .map(|v| v["id"].clone())
                .unwrap_or_default();
            if let Some(mut reply) = reply {
                reply["id"] = id;
                let _ = ws.send(tungstenite::Message::text(reply.to_string()));
            }
            // Keep the socket open until the client is done with it.
            let _ = ws.read();
        });
        format!("ws://127.0.0.1:{port}/devtools")
    }

    /// #34: the DevTools client's failures are typed, and read as the text
    /// they used to be.
    #[test]
    fn devtools_errors_are_typed_and_keep_their_text() {
        assert_eq!(
            Cdp::connect("http://127.0.0.1:1/").err(),
            Some(CdpError::NotWebSocketUrl)
        );
        assert_eq!(CdpError::NotWebSocketUrl.to_string(), "not a ws:// url");
        // Nothing listens: a connection error.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let error = Cdp::connect(&format!("ws://127.0.0.1:{port}/x"))
            .err()
            .expect("refused");
        assert!(matches!(error, CdpError::Connect(_)), "{error:?}");
        // A server that is not a WebSocket: the handshake fails.
        let plain = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let plain_port = plain.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::Write;
            if let Ok((mut s, _)) = plain.accept() {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let error = Cdp::connect(&format!("ws://127.0.0.1:{plain_port}/x"))
            .err()
            .expect("not a websocket");
        assert!(matches!(error, CdpError::Handshake(_)), "{error:?}");
        // A command the browser answers with an error object.
        let mut cdp = Cdp::connect(&server(Some(
            serde_json::json!({"error": {"code": -32601, "message": "no such method"}}),
        )))
        .unwrap();
        let error = cdp.call("Nope.nothing", serde_json::json!({})).unwrap_err();
        assert!(
            matches!(&error, CdpError::Protocol(text) if text.contains("no such method")),
            "{error:?}"
        );
        // And an answer is its result.
        let mut cdp =
            Cdp::connect(&server(Some(serde_json::json!({"result": {"ok": true}})))).unwrap();
        assert_eq!(
            cdp.call("Page.enable", serde_json::json!({})).unwrap(),
            serde_json::json!({"ok": true})
        );
        // The text the entry points show.
        assert_eq!(
            String::from(CdpError::Timeout("Page.navigate".into())),
            "Page.navigate: timeout"
        );
    }
}

#[cfg(test)]
mod request_file_tests {
    use super::*;

    #[test]
    fn a_request_saved_with_bare_newlines_is_sent_with_crlf_and_its_real_length() {
        let raw = b"POST /login HTTP/1.1\nHost: example.test\nContent-Length: 3\n\nuser=a&pass=b";
        let out = normalise_request(raw);
        assert_eq!(
            out,
            b"POST /login HTTP/1.1\r\nHost: example.test\r\nContent-Length: 13\r\n\r\nuser=a&pass=b"
        );
    }

    #[test]
    fn a_crlf_request_keeps_its_body_bytes() {
        let raw = b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\na\nb\n";
        assert_eq!(normalise_request(raw), raw);
    }

    #[test]
    fn a_get_without_a_blank_line_gets_one() {
        let out = normalise_request(b"GET /x HTTP/1.1\nHost: h\n");
        assert_eq!(out, b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n");
    }

    #[test]
    fn a_request_without_a_host_header_is_refused() {
        let shared = Arc::new(Shared::in_memory());
        let err = fetch_request(&shared, false, b"GET / HTTP/1.1\r\n\r\n").err();
        assert_eq!(err, Some(BadRequestFile::NoHost));
    }

    #[test]
    fn a_posted_body_reaches_the_server_and_the_entry_keeps_the_method() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let shared = Arc::new(Shared::in_memory());
        let raw = format!(
            "POST /api/items?x=1 HTTP/1.1\nHost: 127.0.0.1:{port}\nContent-Type: application/json\n\n{{\"name\":\"a\"}}"
        );
        let Ok(e) = fetch_request(&shared, false, raw.as_bytes()) else {
            panic!("refused");
        };
        let seen = server.join().unwrap();
        assert!(seen.ends_with("\r\n\r\n{\"name\":\"a\"}"), "{seen}");
        assert!(seen.contains("Content-Length: 12\r\n"), "{seen}");
        assert_eq!(
            (e.method.as_str(), e.path.as_str(), e.port),
            ("POST", "/api/items?x=1", port)
        );
        assert_eq!(e.status, "200");
    }
}

#[cfg(test)]
mod confine_fill_tests {
    use super::*;

    #[test]
    fn headers_and_missing_post_bodies_are_filled_once_each() {
        let mk =
            |m: &str, u: &str, b: Option<&str>| SeenRequest::for_test(m, u, b.map(str::to_string));
        let mut seen = vec![
            mk("POST", "http://t/x", None),
            mk("POST", "http://t/x", None),
            mk("POST", "http://t/y", Some("kept")),
            mk("GET", "http://t/x", None),
        ];
        let fwd = |path: &str, b: &str| crate::crawl_confine::Forwarded {
            method: "POST".into(),
            url: format!("http://t{path}"),
            headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: b.into(),
            answer: Some(format!("HTTP/1.1 200 OK\r\nX: {b}\r\n\r\nto {b}").into_bytes()),
        };
        let forwarded = [
            ("/x", "one"),
            ("/x", "two"),
            ("/y", "other"),
            ("/y", "kept"),
        ];
        fill_from_proxy(&mut seen, forwarded.map(|(path, b)| fwd(path, b)).to_vec());
        let bodies: Vec<_> = seen.iter().map(|r| r.body.clone()).collect();
        assert_eq!(
            bodies,
            [
                Some("one".into()),
                Some("two".into()),
                Some("kept".into()),
                None
            ]
        );
        let answers: Vec<_> = (seen.iter())
            .map(|r| (r.resp_head.as_deref(), r.resp_body.as_deref()))
            .collect();
        assert_eq!(answers[1].0, Some("HTTP/1.1 200 OK\r\nX: two\r\n\r\n"));
        assert_eq!(answers[2].1, Some(b"to kept".as_slice()));
        assert_eq!(answers[3], (None, None));
        assert_eq!(
            seen[0].headers,
            [(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string()
            )]
        );
        assert!(seen[3].headers.is_empty(), "no forwarded GET to match");
    }
}
